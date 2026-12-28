"""
linux.codexrollout.CodexRollout - affiche les rollouts Codex (~/.codex/sessions/**/rollout-*.jsonl)
retrouves dans le page cache, en signalant les trous (pages absentes de la RAM).

    vol -p plugins -s symbols -f dump.elf linux.codexrollout
    vol -p plugins -s symbols -f dump.elf linux.codexrollout --all --max-len 0
    vol -p plugins -s symbols -f dump.elf -o out/ linux.codexrollout --dump
    vol -p plugins -s symbols -f dump.elf linux.codexrollout --pretty
"""
import json
import posixpath
import re
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pagecache
from volatility3.plugins.linux.codexpretty import Pretty, text_of

# types affiches par defaut (--all pour tout voir)
IMPORTANT = {"session", "msg:user", "msg:assistant", "tool_call", "tool_output", "turn_aborted"}
SESSION_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl")


def summarize(o: dict):
    """Renvoie (kind, texte) pour un enregistrement de rollout."""
    t = o.get("type")
    p = o.get("payload") if isinstance(o.get("payload"), dict) else {}
    pt = p.get("type")
    if t == "session_meta":
        return "session", f"id={p.get('id')} cwd={p.get('cwd')} cli={p.get('cli_version')} originator={p.get('originator')}"
    if t == "response_item":
        if pt == "message":
            return f"msg:{p.get('role')}", text_of(p.get("content"))
        if pt in ("custom_tool_call", "function_call"):
            return "tool_call", f"{p.get('name')}: {text_of(p.get('input', p.get('arguments')))}"
        if pt in ("custom_tool_call_output", "function_call_output"):
            return "tool_output", text_of(p.get("output"))
        if pt == "reasoning":
            return "reasoning", text_of(p.get("summary")) or "(chiffre)"
    if pt == "turn_aborted":
        return "turn_aborted", str(p.get("reason"))
    return f"{t}/{pt}" if pt else str(t), json.dumps(p, ensure_ascii=False)


def clip(s: str, max_len: int) -> str:
    s = s.replace("\n", " ⏎ ")
    return s if not max_len or len(s) <= max_len else s[:max_len] + f"... (+{len(s) - max_len})"


def gap_bounds(recs, i):
    """Pour le TROU recs[i] : (ordinal avant, ordinal apres, timestamp avant, timestamp apres)."""
    before = next((r[2] for r in reversed(recs[:i]) if r[1] == "ok"), {})
    after = next((r[2] for r in recs[i + 1:] if r[1] == "ok"), {})
    return before.get("ordinal"), after.get("ordinal"), before.get("timestamp"), after.get("timestamp")


class CodexRollout(interfaces.plugins.PluginInterface):
    """Affiche les rollouts Codex du page cache et signale les pages manquantes."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 2, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="files", component=pagecache.Files, version=(1, 0, 0)),
            requirements.StringRequirement(name="path", description="Filtre sur le chemin (sous-chaine)",
                                           optional=True),
            requirements.BooleanRequirement(name="all", description="Afficher tous les types d'enregistrements",
                                            default=False, optional=True),
            requirements.IntRequirement(name="max-len", description="Longueur max du contenu (0 = illimite)",
                                        default=200, optional=True),
            requirements.BooleanRequirement(name="dump", description="Ecrire le rollout reconstruit (trous = 0x00)",
                                            default=False, optional=True),
            requirements.BooleanRequirement(name="pretty", description="Affichage lisible (style rollout_print.py)",
                                            default=False, optional=True),
            requirements.IntRequirement(name="truncate", description="--pretty : coupe les textes a N caracteres (0 = jamais)",
                                        default=3000, optional=True),
        ]

    @classmethod
    def list_rollouts(cls, context, kernel_name: str, flt: str = None):
        """Renvoie (chemin, taille, {index_page: octets}) pour chaque rollout en cache."""
        for inode_in in pagecache.Files.get_inodes(context, kernel_name, follow_symlinks=False):
            path = inode_in.path
            if not isinstance(path, str) or "/.codex/" not in path:
                continue
            if not posixpath.basename(path).startswith("rollout-") or ".jsonl" not in path:
                continue
            if flt and flt not in path:
                continue
            try:
                if not inode_in.inode.is_reg:
                    continue
                yield path, int(inode_in.inode.i_size), dict(inode_in.inode.get_contents())
            except exceptions.InvalidAddressException:
                continue

    @staticmethod
    def parse(size: int, pages: dict, psize: int):
        """Decoupe le fichier en lignes -> (donnees, [(offset, statut, valeur)]).
        statut : 'ok' (valeur = dict), 'CASSE' (octets) ou 'TROU' (valeur = pages absentes)."""
        data = bytearray(size)
        for idx, content in pages.items():
            start = idx * psize
            if start < size:
                chunk = content[: size - start]
                data[start: start + len(chunk)] = chunk

        out, pos = [], 0
        while pos < size:
            end = data.find(b"\n", pos)
            end = size if end == -1 else end
            first, last = pos // psize, max(pos, end - 1) // psize
            missing = [i for i in range(first, last + 1) if i not in pages]
            if missing:
                out.append((pos, "TROU", missing))
            elif data[pos:end].strip(b"\x00 \r"):
                try:
                    out.append((pos, "ok", json.loads(data[pos:end])))
                except ValueError:
                    out.append((pos, "CASSE", bytes(data[pos:end])))
            pos = end + 1
        return bytes(data), out

    def _generator(self):
        vmlinux = self.context.modules[self.config["kernel"]]
        psize = self.context.layers[vmlinux.layer_name].page_size
        max_len = self.config.get("max-len")
        show_all = self.config.get("all")
        NA = renderers.NotAvailableValue()

        for path, size, pages in self.list_rollouts(self.context, self.config["kernel"], self.config.get("path")):
            name = posixpath.basename(path)
            npages = -(-size // psize)
            data, recs = self.parse(size, pages, psize)

            yield (0, (name, format_hints.Hex(0), NA, NA, "FICHIER",
                       f"{path} | {size} o | {len(pages)}/{npages} pages en cache"))

            for i, (off, status, val) in enumerate(recs):
                if status == "TROU":
                    lo, hi, _, _ = gap_bounds(recs, i)
                    lost = f"ordinals {'?' if lo is None else lo + 1}..{'?' if hi is None else hi - 1}"
                    yield (0, (name, format_hints.Hex(off), NA, NA, "TROU",
                               f"pages {val[0]}-{val[-1]} absentes ({len(val) * psize} o) -> {lost} perdus"))
                elif status == "CASSE":
                    yield (0, (name, format_hints.Hex(off), NA, NA, "CASSE",
                               clip(val.decode("utf-8", "replace"), max_len)))
                else:
                    kind, txt = summarize(val)
                    if show_all or kind in IMPORTANT:
                        ordv = val.get("ordinal")
                        yield (0, (name, format_hints.Hex(off), ordv if isinstance(ordv, int) else NA,
                                   str(val.get("timestamp", "")), kind, clip(txt, max_len)))

            if self.config.get("dump"):
                with self.open(f"codex.{name}") as f:
                    f.write(data)

    def _pretty(self):
        """Affiche chaque rollout en chronologie lisible, puis renvoie un bilan par rollout."""
        vmlinux = self.context.modules[self.config["kernel"]]
        psize = self.context.layers[vmlinux.layer_name].page_size
        out = Pretty(self.config.get("truncate"), self.config.get("all"))
        rows = []
        for path, size, pages in self.list_rollouts(self.context, self.config["kernel"], self.config.get("path")):
            _, recs = self.parse(size, pages, psize)
            info = f"{size} o | {len(pages)}/{-(-size // psize)} pages en cache"
            out.banner(path, info)
            for i, (off, status, val) in enumerate(recs):
                if status == "ok":
                    out.record(val)
                elif status == "TROU":
                    lo, hi, _, _ = gap_bounds(recs, i)
                    out.gap(f"pages {val[0]}-{val[-1]} absentes ({len(val) * psize} o), ordinals "
                            f"{'?' if lo is None else lo + 1}..{'?' if hi is None else hi - 1} perdus")
            rows.append((0, (posixpath.basename(path), info)))
        return rows

    def run(self):
        if self.config.get("pretty"):
            return renderers.TreeGrid([("Rollout", str), ("Bilan", str)], iter(self._pretty()))
        return renderers.TreeGrid(
            [("Rollout", str), ("Offset", format_hints.Hex), ("Ordinal", int),
             ("Timestamp", str), ("Kind", str), ("Content", str)],
            self._generator(),
        )
