"""
linux.codexheap.CodexHeap - comble les trous des rollouts Codex avec la memoire des processus codex.

1. Liste les rollouts du page cache (meme logique que linux.codexrollout) et leurs trous.
2. Scanne la memoire anonyme des processus codex et y decoupe les lignes de rollout
   ({"timestamp":...,"ordinal":N,...}) encore presentes.
3. Rattache chaque enregistrement a UN rollout, sinon il est marque AMBIGU / NON-ATTRIBUE :
   - candidats = rollouts ouverts par le processus (fd) + sessions dont l'UUID est en memoire
   - si l'enregistrement contient l'UUID d'une session, seuls ces rollouts restent candidats
   - il doit tomber dans un trou : ordinal dans les ordinals perdus ET timestamp entre ceux
     des enregistrements qui encadrent le trou (ou apres la fin du fichier : APRES)
   - si l'ordinal est deja lisible sur disque : CONNU (identique) ou CONFLIT (differe, UUID present)
4. --strings : fragments de texte bruts (sans ordinal ni horodatage), uniquement si le processus
   n'est lie qu'a une seule session. Tres bruite : a utiliser avec --grep.

    vol -p plugins -s symbols -f dump.elf linux.codexheap
    vol -p plugins -s symbols -f dump.elf linux.codexheap --pid 10634 --strings --grep "sudo|curl"
    vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty
    vol -p plugins -s symbols -f dump.elf linux.codexheap --pretty --strings --grep "sudo|curl" | less -R
"""
import json
import posixpath
import re
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols import linux
from volatility3.plugins.linux import codexrollout, pslist
from volatility3.plugins.linux.codexpretty import Pretty
from volatility3.plugins.linux.codexrollout import CodexRollout, IMPORTANT, SESSION_RE, clip, gap_bounds, summarize

RECORD_RE = re.compile(rb'\{"timestamp":"([0-9T:.+\-Z]{10,40})","ordinal":(\d+),"type":"(\w+)"')
PTYPE_RE = re.compile(rb'"payload":\{"type":"(\w+)"(?:.{0,200}?"role":"(\w+)")?', re.S)
CTRL_RE = re.compile(rb"[\x00-\x08\x0a-\x1f]")  # interdit dans une ligne JSONL : fin de la partie lisible
TEXT_RE = re.compile(rb"(?:[\x20-\x7e\t\n\r]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){%d,}")
CHUNK = 32 << 20
DEC = json.JSONDecoder()


class Rollout:
    """Ce que l'on sait d'un rollout du page cache : lignes lisibles et trous."""

    def __init__(self, path, size, pages, psize):
        self.path, self.name = path, posixpath.basename(path)
        m = SESSION_RE.search(self.name)
        self.uuid = m.group(1) if m else None
        self.data, recs = CodexRollout.parse(size, pages, psize)
        self.known = {}  # ordinal -> octets de la ligne lue sur disque
        self.gaps = []   # (premier ordinal perdu, dernier, timestamp avant, timestamp apres)
        self.last = (-1, "")
        for i, (off, status, val) in enumerate(recs):
            if status == "ok" and isinstance(val.get("ordinal"), int):
                end = self.data.find(b"\n", off)
                self.known[val["ordinal"]] = self.data[off: None if end == -1 else end]
                self.last = max(self.last, (val["ordinal"], str(val.get("timestamp", ""))))
            elif status == "TROU":
                lo, hi, tlo, thi = gap_bounds(recs, i)
                self.gaps.append((0 if lo is None else lo + 1, hi if hi is None else hi - 1, tlo, thi))
        self.filled = {}     # ordinal -> octets retrouves en RAM
        self.partial = {}    # ordinal -> debut lisible d'un enregistrement tronque en RAM
        self.fragments = []  # (adresse, texte) pour --pretty --strings

    def place(self, n: int, ts: str, raw: bytes, partial=False):
        """Ou tombe l'enregistrement (n, ts) dans ce rollout ? None s'il n'y a pas sa place."""
        if n in self.known:
            if partial:  # copie tronquee, parfois ecrasee : ne prouve pas une falsification
                return "CONNU" if self.known[n].startswith(raw) else None
            return "CONNU" if self.known[n] == raw else "CONFLIT"
        for lo, hi, tlo, thi in self.gaps:
            if n >= lo and (hi is None or n <= hi) and (not tlo or ts >= tlo) and (not thi or ts <= thi):
                return "COMBLE"
        if n > self.last[0] and ts >= self.last[1]:
            return "APRES"
        return None

    def lost(self):
        """Ordinals perdus (trous bornes uniquement)."""
        return {n for lo, hi, _, _ in self.gaps if hi is not None for n in range(lo, hi + 1)}

    def missing_ranges(self):
        """Ordinals perdus et non retrouves en RAM, regroupes en plages [(debut, fin)]."""
        still, ranges = sorted(self.lost() - set(self.filled) - set(self.partial)), []
        for n in still:
            if ranges and ranges[-1][1] == n - 1:
                ranges[-1][1] = n
            else:
                ranges.append([n, n])
        return [tuple(r) for r in ranges]


def carve(layer, addr):
    """Decode l'objet JSON qui commence a addr ; None s'il est tronque ou abime."""
    for win in (1 << 16, 4 << 20):
        buf = layer.read(addr, win, pad=True)
        text = buf.decode("utf-8", "replace")
        try:
            obj, end = DEC.raw_decode(text)
        except ValueError:
            continue
        raw = text[:end].encode("utf-8")
        return (obj, raw) if buf.startswith(raw) else None
    return None


def partial_prefix(layer, addr):
    """Partie lisible d'un enregistrement tronque : jusqu'au premier octet de controle."""
    buf = layer.read(addr, 4 << 20, pad=True)
    m = CTRL_RE.search(buf)
    return buf[: m.start() if m else len(buf)]


class CodexHeap(interfaces.plugins.PluginInterface):
    """Comble les trous des rollouts Codex avec la memoire des processus codex."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.VersionRequirement(name="linuxutils", component=linux.LinuxUtilities, version=(2, 0, 0)),
            requirements.VersionRequirement(name="codexrollout", component=codexrollout.CodexRollout,
                                            version=(1, 1, 0)),
            requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                         description="PIDs a scanner (defaut : processus dont le nom contient 'codex')"),
            requirements.StringRequirement(name="path", description="Filtre sur le chemin des rollouts",
                                           optional=True),
            requirements.BooleanRequirement(name="all", description="Tous les types + enregistrements non attribues",
                                            default=False, optional=True),
            requirements.IntRequirement(name="max-len", description="Longueur max du contenu (0 = illimite)",
                                        default=200, optional=True),
            requirements.BooleanRequirement(name="strings", description="Fragments de texte bruts (session unique)",
                                            default=False, optional=True),
            requirements.IntRequirement(name="min-len", description="Longueur min. d'un fragment (--strings)",
                                        default=40, optional=True),
            requirements.StringRequirement(name="grep", description="Regex de filtre des fragments (--strings)",
                                           optional=True),
            requirements.BooleanRequirement(name="pretty", description="Chronologie lisible disque + RAM (style rollout_print.py)",
                                            default=False, optional=True),
            requirements.IntRequirement(name="truncate", description="--pretty : coupe les textes a N caracteres (0 = jamais)",
                                        default=3000, optional=True),
        ]

    def _tasks(self):
        pids = self.config.get("pid")
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"],
                                             filter_func=pslist.PsList.create_pid_filter(pids)):
            name = utility.array_to_string(task.comm)
            if (pids or "codex" in name) and task.mm:
                yield task, name

    def _open_paths(self, task):
        symbols = self.context.modules[self.config["kernel"]].symbol_table_name
        try:
            return {p for _, _, p in linux.LinuxUtilities.files_descriptors_for_process(self.context, symbols, task) or []}
        except exceptions.InvalidAddressException:
            return set()

    def _scan(self, task, layer, uuids, want_text):
        """Parcourt la memoire anonyme : (adresses d'enregistrements, uuids vus, fragments texte)."""
        hits, seen, texts = [], set(), {}
        text_re = re.compile(TEXT_RE.pattern % self.config.get("min-len")) if want_text else None
        for vma in task.mm.get_vma_iter():
            try:
                start, end = int(vma.vm_start), int(vma.vm_end)
                if int(vma.vm_file):
                    continue  # on ne garde que le heap / les mmap anonymes
            except exceptions.InvalidAddressException:
                continue
            self._progress_callback(0, f"PID {task.tgid} VMA {start:#x}")
            for run_s, run_e in self._mapped_runs(layer, start, end):
                for pos in range(run_s, run_e, CHUNK):
                    data = layer.read(pos, min(CHUNK + 4096, run_e - pos), pad=True)
                    if not data.strip(b"\x00"):
                        continue
                    limit = min(CHUNK, run_e - pos)  # ce qui depasse sera vu au bloc suivant
                    hits += [pos + m.start() for m in RECORD_RE.finditer(data) if m.start() < limit]
                    seen |= {u for u in uuids if u.encode() in data}
                    if text_re:
                        for m in text_re.finditer(data):
                            if m.start() < limit:
                                texts.setdefault(m.group(), pos + m.start())
        return hits, seen, texts

    @staticmethod
    def _mapped_runs(layer, start, end):
        """Plages contigues reellement presentes en RAM (saute les zones reservees non mappees)."""
        run_s = run_e = None
        for off, size, *_ in layer.mapping(start, end - start, ignore_errors=True):
            if off == run_e:
                run_e += size
            else:
                if run_s is not None:
                    yield run_s, run_e
                run_s, run_e = off, off + size
        if run_s is not None:
            yield run_s, run_e

    def _generator(self):
        vmlinux = self.context.modules[self.config["kernel"]]
        psize = self.context.layers[vmlinux.layer_name].page_size
        max_len, show_all = self.config.get("max-len"), self.config.get("all")
        NA = renderers.NotAvailableValue()
        rollouts = [Rollout(p, s, pg, psize) for p, s, pg in
                    CodexRollout.list_rollouts(self.context, self.config["kernel"], self.config.get("path"))]
        by_uuid = {r.uuid: r for r in rollouts if r.uuid}
        self._rollouts, pretty = rollouts, self.config.get("pretty")

        for task, comm in self._tasks():
            pid = int(task.tgid)
            layer_name = task.add_process_layer()
            if not layer_name:
                continue
            layer = self.context.layers[layer_name]
            open_paths = self._open_paths(task)
            opened = [r for r in rollouts if r.path in open_paths]
            hits, seen, texts = self._scan(task, layer, list(by_uuid), self.config.get("strings"))
            cands = list({id(r): r for r in opened + [by_uuid[u] for u in seen]}.values())

            yield (0, (pid, comm, format_hints.Hex(0), NA, NA, "PROCESSUS", "-",
                       f"rollouts ouverts: {[r.name for r in opened] or '-'} | "
                       f"sessions en memoire: {[r.uuid for r in cands if r not in opened] or '-'}"))

            known_raw, done = [], set()
            for addr in hits:
                res = carve(layer, addr)
                is_partial = res is None
                if is_partial:  # enregistrement tronque : on garde sa partie lisible
                    raw = partial_prefix(layer, addr)
                    head = RECORD_RE.match(raw)
                    if not head:
                        continue
                    pt = PTYPE_RE.search(raw)
                    obj = {"timestamp": head.group(1).decode(), "ordinal": int(head.group(2)),
                           "type": head.group(3).decode(),
                           "payload": {"type": pt.group(1).decode()} if pt else {}}
                    if pt and pt.group(2):
                        obj["payload"]["role"] = pt.group(2).decode()
                else:
                    obj, raw = res
                if raw in done:
                    continue
                done.add(raw)
                known_raw.append(raw)
                n, ts = obj.get("ordinal"), str(obj.get("timestamp", ""))
                if not isinstance(n, int):
                    continue

                by_id = [r for r in cands if r.uuid and r.uuid.encode() in raw]
                places = [(r, r.place(n, ts, raw, is_partial)) for r in (by_id or cands)]
                good = [(r, s) for r, s in places if s and s != "CONFLIT"]
                if len(good) > 1 and any(s == "CONNU" for _, s in good):
                    good = [(r, s) for r, s in good if s == "CONNU"]  # octets identiques : preuve forte

                if len(good) == 1:
                    rl, status = good[0]
                    if status == "CONNU":
                        continue
                    if not is_partial:
                        rl.filled.setdefault(n, raw)
                    elif len(raw) > len(rl.partial.get(n, b"")):
                        rl.partial[n] = raw  # on garde la copie la plus longue
                    if is_partial:
                        status = "PARTIEL"
                    if pretty:
                        continue  # affiche dans la chronologie
                    target = rl.name
                elif good:
                    status, target = "AMBIGU", " | ".join(r.name for r, _ in good)
                elif by_id and any(s == "CONFLIT" for _, s in places):
                    status, target = "CONFLIT", by_id[0].name
                else:
                    if not show_all:
                        continue
                    status, target = "NON-ATTRIBUE", "-"

                kind, txt = summarize(obj)
                if is_partial:
                    kind, txt = f"{obj['type']}/{obj['payload'].get('type')}", raw.decode("utf-8", "replace")
                if show_all or kind in IMPORTANT or status in ("CONFLIT", "AMBIGU", "PARTIEL"):
                    yield (0, (pid, comm, format_hints.Hex(addr), n, ts, status, kind,
                               f"[{target}] {clip(txt, max_len)}"))

            if self.config.get("strings"):
                if not cands:
                    pass  # processus sans lien avec un rollout : rien a attribuer
                elif len(cands) > 1:
                    yield (0, (pid, comm, format_hints.Hex(0), NA, NA, "FRAGMENTS", "-",
                               f"ignores : processus lie a {len(cands)} sessions, attribution impossible"))
                else:
                    rl = cands[0]
                    blob = rl.data + b"\n".join(known_raw)
                    grep = re.compile(self.config["grep"]) if self.config.get("grep") else None
                    for frag, addr in sorted(texts.items(), key=lambda kv: kv[1]):
                        txt = frag.decode("utf-8", "replace")
                        esc = json.dumps(txt, ensure_ascii=False)[1:-1].encode("utf-8")
                        if frag in blob or esc in blob:
                            continue
                        if grep and not grep.search(txt):
                            continue
                        if pretty:
                            rl.fragments.append((addr, txt))
                            continue
                        yield (0, (pid, comm, format_hints.Hex(addr), NA, NA, "FRAGMENT", "texte",
                                   f"[{rl.name}] {clip(txt, max_len)}"))

        for rl in rollouts:
            lost = rl.lost()
            ranges = [f"{a}-{b}" if a != b else str(a) for a, b in rl.missing_ranges()]
            after = sum(1 for n in rl.filled if n not in lost)
            npart = sum(1 for n in rl.partial if n not in rl.filled)
            yield (0, (0, "-", format_hints.Hex(0), NA, NA, "BILAN", "-",
                       f"[{rl.name}] perdus: {len(lost)} | combles: {len(rl.filled) - after} | partiels: {npart} | "
                       f"apres la fin du fichier: {after} | restants: {', '.join(ranges) or 'aucun'}"))

    def _print_timeline(self):
        """Chronologie de chaque rollout : disque + enregistrements RAM ([RAM]) + trous restants."""
        out = Pretty(self.config.get("truncate"), self.config.get("all"))
        for rl in self._rollouts:
            missing = dict(rl.missing_ranges())
            out.banner(rl.path, f"disque: {len(rl.known)} enr. | RAM: {len(rl.filled)} comble(s), {len(rl.partial)} partiel(s) | "
                                f"non retrouves: {sum(b - a + 1 for a, b in missing.items())}")
            lines = {**rl.known, **rl.filled}
            partial = {n: raw for n, raw in rl.partial.items() if n not in lines}
            for n in sorted(set(lines) | set(missing) | set(partial)):
                if n in missing:
                    out.gap(f"ordinals {n}..{missing[n]} non retrouves ({missing[n] - n + 1} enr.)")
                elif n in partial:
                    out.partial(partial[n])
                else:
                    out.record(json.loads(lines[n]), "RAM" if n in rl.filled else "")
            for lo, hi, _, _ in rl.gaps:
                if hi is None:
                    out.gap(f"fin du fichier absente du cache (ordinals >= {lo})")
            if rl.fragments:
                out.section(f"FRAGMENTS RAM NON DATES ({len(rl.fragments)}) : ni ordre, ni horodatage, ni role")
                for addr, txt in rl.fragments:
                    out.fragment(addr, txt)

    def run(self):
        cols = [("PID", int), ("Process", str), ("Address", format_hints.Hex), ("Ordinal", int),
                ("Timestamp", str), ("Status", str), ("Kind", str), ("Content", str)]
        if self.config.get("pretty"):
            rows = list(self._generator())  # tout calculer d'abord, afficher, puis rendre le bilan
            self._print_timeline()
            return renderers.TreeGrid(cols, iter(rows))
        return renderers.TreeGrid(cols, self._generator())
