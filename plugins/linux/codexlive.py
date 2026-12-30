"""
linux.codexlive.CodexLive - activite de Codex CLI retrouvee en RAM, SANS rollout
(session --ephemeral, rollout supprime, ou processus deja termine avec --physical).

    vol -p plugins -s symbols -f dump.elf linux.codexlive --pretty
    vol -p plugins -s symbols -f dump.elf linux.codexlive --physical      # processus termine
    vol -p plugins -s symbols -f dump.elf linux.codexlive --max-len 0

Colonne Preuve (COMMANDE / OUTIL), de la plus forte a la plus faible :
  RESULTAT   le resultat renvoye par l'outil est en memoire (avec le code retour s'il existe)
  SHELL      la ligne donnee au shell est en memoire, pas son resultat
  REPONDUE   le script qui la contient a repondu (voir SORTIE), la commande seule n'est pas verifiee
  TRANSMISE  appel transmis a l'outil, pas de resultat retrouve
  DEMANDEE   seulement ecrite par le modele : l'execution n'est PAS prouvee
Preuve TERMINAL (AGENT) : reponse affichee par `codex exec`, sans heure ni session. AGENT? : la fin a ete
ecrasee, le texte peut etre etranger en partie ou en entier (memoire reutilisee).
Heure precedee de ~ : heure de la sortie de l'appel, faute d'avoir celle de l'appel.
Source phys : quelque part en RAM, processus d'origine inconnu. Avec --owners :
  phys:codex(3004)  page presente dans la memoire de ce processus
  phys:?            page d'aucun processus : memoire liberee, cache de fichiers ou noyau (normal apres la fin de Codex)
  Un proprietaire qui n'est pas Codex est suspect : donnee copiee, affichee ou plantee par un autre programme.
Note CONFLIT : une autre copie complete du meme enregistrement dit autre chose. Elle est donnee juste apres
(VARIANTE). Le plugin ne sait pas laquelle est vraie : rapporter les deux.
"""
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.codexcarve_core import OVERLAP, Carver, hms

CHUNK = 32 << 20


def runs(layer, start, size):
    """Plages contigues reellement presentes en RAM."""
    s = e = None
    for off, length, *_ in layer.mapping(start, size, ignore_errors=True):
        if off == e:
            e += length
            continue
        if s is not None:
            yield s, e
        s, e = off, off + length
    if s is not None:
        yield s, e


class CodexLive(interfaces.plugins.PluginInterface):
    """Reconstruit l'activite de Codex CLI depuis la RAM, sans rollout."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 2, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        def flag(name, desc):
            return requirements.BooleanRequirement(name=name, description=desc, default=False, optional=True)
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                         description="PIDs a scanner (defaut : processus dont le nom contient 'codex')"),
            flag("physical", "Scanner aussi toute la RAM physique (processus termine)"),
            flag("owners", "Avec --physical : nommer le processus qui detient chaque page trouvee"),
            flag("all", "Afficher aussi le contexte ajoute par Codex"),
            flag("pretty", "Chronologie lisible"),
            flag("ignore-rollout", "Ignorer les enregistrements de rollout en RAM (pour valider le plugin)"),
            requirements.IntRequirement(name="max-len", optional=True,
                                        description="Longueur max du contenu (0 = illimite ; defaut : 300, illimite avec --pretty)"),
        ]

    def _feed(self, carver, layer, start, size, src):
        for s, e in runs(layer, start, size):
            for pos in range(s, e, CHUNK):
                self._progress_callback(100 * (pos - start) / size, f"{src} {pos:#x}")
                data = layer.read(pos, min(CHUNK + OVERLAP, e - pos), pad=True)
                carver.feed(data, pos, min(CHUNK, e - pos), src)

    def _collect(self):
        carver, kernel = Carver(self.config.get("ignore-rollout")), self.context.modules[self.config["kernel"]]
        pids = self.config.get("pid")
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"],
                                             filter_func=pslist.PsList.create_pid_filter(pids)):
            if not task.mm or not (pids or "codex" in utility.array_to_string(task.comm)):
                continue
            name = task.add_process_layer()
            if not name:
                continue
            for vma in task.mm.get_vma_iter():
                try:
                    start, end = int(vma.vm_start), int(vma.vm_end)
                    if int(vma.vm_file):
                        continue
                except exceptions.InvalidAddressException:
                    continue
                self._feed(carver, self.context.layers[name], start, end - start, f"pid {int(task.tgid)}")
        if self.config.get("physical"):
            phys = self.context.layers[self.context.layers[kernel.layer_name].config["memory_layer"]]
            self._feed(carver, phys, phys.minimum_address, phys.maximum_address - phys.minimum_address + 1, "phys")
        rows, missing, extra = carver.timeline()
        if self.config.get("physical") and self.config.get("owners"):
            who = self._owners({r["addr"] >> 12 for r in rows if r["src"] == "phys"} | {a >> 12 for _, s, a in extra if s == "phys"})

            def label(src, addr):
                return src if src != "phys" else "phys:" + ("+".join(sorted(who.get(addr >> 12, ()))) or "?")
            for r in rows:
                r["src"] = label(r["src"], r["addr"])
            extra = [(c, label(s, a), a) for c, s, a in extra]
        return rows, missing, extra

    def _owners(self, pages):
        """{page physique: {"comm(pid)"}} pour les seules pages demandees."""
        who = {}
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"]):
            name = task.add_process_layer() if task.mm else None
            if not name:
                continue
            label = f"{utility.array_to_string(task.comm)}({int(task.tgid)})"
            self._progress_callback(0, f"proprietaires : {label}")
            for vma in task.mm.get_vma_iter():
                try:
                    start, end = int(vma.vm_start), int(vma.vm_end)
                except exceptions.InvalidAddressException:
                    continue
                for _, _, phys, size, _ in self.context.layers[name].mapping(start, end - start, ignore_errors=True):
                    for page in range(phys >> 12, (phys + size - 1 >> 12) + 1):
                        if page in pages:
                            who.setdefault(page, set()).add(label)
        return who

    def _clip(self, s):
        n = self.config.get("max-len")
        if n is None:
            n = 0 if self.config.get("pretty") else 300
        return s if not n or len(s) <= n else f"{s[:n]}... (+{len(s) - n})"

    @staticmethod
    def _notes(r):
        return ",".join(n for n, on in (("TRONQUE", r["partial"]), ("MULTI-PAGES", r["spans"]),
                                          ("CONFLIT", r["conflict"])) if on)

    def _generator(self, rows, missing, extra):
        NA = renderers.NotAvailableValue()
        for r in rows:
            if r["kind"] == "CONTEXTE" and not self.config.get("all"):
                continue
            yield (0, (("~" if r["approx"] and r["time"] else "") + hms(r["time"]) or NA, r["src"],
                       format_hints.Hex(r["addr"]), r["thread"] or NA, r["kind"], r["proof"] or NA,
                       NA if r["exit"] is None else r["exit"], r["call_id"][-8:] or NA, r["cwd"] or NA,
                       self._notes(r) or NA, self._clip(r["text"]).replace("\n", " ⏎ ")))
        for cmd, src, addr in extra:
            yield (0, (NA, src, format_hints.Hex(addr), NA, "COMMANDE", "SHELL", NA, NA, NA, "NON-RELIEE",
                       self._clip(cmd).replace("\n", " ⏎ ")))
        for sess, cells in missing.items():
            if cells:
                yield (0, (NA, "-", format_hints.Hex(0), NA, "BILAN", NA, NA, NA, NA, NA,
                           f"session code-mode {sess} : appels non retrouves, cellules {cells}"))

    def _print(self, rows, extra):
        for r in rows:
            if r["kind"] == "CONTEXTE" and not self.config.get("all"):
                continue
            tags = [r["proof"], "" if r["exit"] is None else f"exit={r['exit']}", r["cwd"], r["call_id"][-8:],
                    self._notes(r), r["src"]]
            when = ("~" if r["approx"] and r["time"] else "") + (hms(r["time"]) or "heure inconnue")
            print(f"\n[{when}] {r['kind']}  ({' | '.join(t for t in tags if t)})")
            print("   " + self._clip(r["text"]).replace("\n", "\n   "))
        if extra:
            print("\n--- commandes shell non reliees a un appel ---")
            for cmd, src, addr in extra:
                print(f"   ({src} {addr:#x}) {self._clip(cmd)}")
        print()

    def run(self):
        rows, missing, extra = self._collect()
        cols = [("Heure", str), ("Source", str), ("Adresse", format_hints.Hex), ("Session", str), ("Type", str),
                ("Preuve", str), ("Exit", int), ("Appel", str), ("Dossier", str), ("Notes", str), ("Contenu", str)]
        if self.config.get("pretty"):
            self._print(rows, extra)
            rows, extra = [], []
        return renderers.TreeGrid(cols, self._generator(rows, missing, extra))
