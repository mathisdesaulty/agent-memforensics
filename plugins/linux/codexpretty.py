"""
Rendu lisible d'un rollout Codex (meme esprit que rollout_print.py), partage par
linux.codexrollout et linux.codexheap (option --pretty). Ce module ne contient pas de plugin.
"""
import json
import re
import sys

COLORS = {"dim": "2", "bold": "1", "red": "31", "green": "32", "yellow": "33",
          "blue": "34", "magenta": "35", "cyan": "36", "grey": "90"}
# bruit masque sauf avec --all
NOISE = {"token_count", "token_usage_record", "item_completed", "world_state", "thread_settings_applied",
         "task_started", "task_complete", "additional_tools", "user_message", "agent_message"}


def text_of(x) -> str:
    """content/output Codex : str ou liste de {type, text}."""
    if isinstance(x, str):
        return x
    if isinstance(x, list):
        return "\n".join(text_of(i.get("text", i)) if isinstance(i, dict) else str(i) for i in x)
    return json.dumps(x, ensure_ascii=False)


class Pretty:
    def __init__(self, trunc=3000, show_all=False, out=sys.stdout):
        self.trunc, self.show_all, self.out = trunc, show_all, out
        self.color = out.isatty()

    def c(self, txt, *styles):
        if not self.color or not styles:
            return txt
        return f"\033[{';'.join(COLORS[s] for s in styles)}m{txt}\033[0m"

    def cut(self, s):
        s = s if isinstance(s, str) else json.dumps(s, ensure_ascii=False)
        if self.trunc and len(s) > self.trunc:
            return s[: self.trunc] + self.c(f"\n[... {len(s) - self.trunc} caracteres coupes]", "grey")
        return s

    @staticmethod
    def indent(s, pad="   "):
        return "\n".join(pad + line for line in str(s).splitlines())

    def p(self, s=""):
        print(s, file=self.out)

    # ------------------------------------------------------------------ blocs
    def banner(self, title, info=""):
        self.p(self.c("═" * 100, "cyan"))
        self.p(self.c(f" {title}", "bold", "cyan"))
        if info:
            self.p(self.c(f" {info}", "grey"))
        self.p(self.c("═" * 100, "cyan"))
        self.p()

    def gap(self, txt):
        self.p(self.c(f"░░░ TROU : {txt} ░░░", "bold", "red"))
        self.p()

    def section(self, title):
        self.p(self.c(f"─── {title} " + "─" * max(0, 90 - len(title)), "magenta"))
        self.p()

    def fragment(self, addr, txt):
        self.p(self.c(f"[{addr:#x}]", "grey") + " " + self.c("FRAGMENT", "magenta"))
        self.p(self.c(self.indent(self.cut(txt)), "dim"))
        self.p()

    def partial(self, raw: bytes):
        """Enregistrement tronque retrouve en RAM : en-tete + partie lisible (JSON echappe rendu lisible)."""
        m = re.match(rb'\{"timestamp":"([^"]+)","ordinal":(\d+),"type":"(\w+)"', raw)
        ts, n, t = (g.decode() for g in m.groups())
        txt = raw.decode("utf-8", "replace")
        txt = re.sub(r'\\(["\\/nt])', lambda e: {"n": "\n", "t": "\t"}.get(e.group(1), e.group(1)), txt)
        self.p(self.c("[RAM partiel] ", "bold", "magenta") + self.c(f"[{ts.split('T')[-1].rstrip('Z')[:12]}] #{n}", "grey")
               + " " + self.c(f"{t} : ENREGISTREMENT TRONQUE ({len(raw)} octets lisibles)", "bold", "yellow"))
        self.p(self.c(self.indent(self.cut(txt)), "dim"))
        self.p(self.c("   [... suite absente de la RAM]", "red"))
        self.p()

    def record(self, o, source=""):
        body = self._render(o)
        if body is None:
            return
        tag = self.c(f"[{source}] ", "bold", "magenta") if source else ""
        self.p(tag + body)
        self.p()

    # ------------------------------------------------------------------ un enregistrement
    def _render(self, o):
        t = o.get("type")
        p = o.get("payload") if isinstance(o.get("payload"), dict) else {}
        pt = p.get("type")
        ts = str(o.get("timestamp", "?"))
        head = self.c(f"[{ts.split('T')[-1].rstrip('Z')[:12]}]", "grey") + self.c(f" #{o.get('ordinal', '?')}", "grey")

        if (t in NOISE or pt in NOISE) and not self.show_all:
            return None

        if t == "session_meta":
            lines = [head + " " + self.c("=== SESSION ===", "bold", "cyan")]
            lines += [f"   {k:13}: {p[k]}" for k in ("id", "timestamp", "cwd", "originator", "cli_version",
                                                       "model_provider", "source") if k in p]
            return "\n".join(lines)

        if t == "turn_context":
            info = {k: p[k] for k in ("model", "effort", "cwd") if k in p}
            return head + " " + self.c("--- nouveau tour --- " + json.dumps(info, ensure_ascii=False), "cyan")

        if t == "response_item":
            if pt == "message":
                role = p.get("role", "?")
                if role == "developer" and not self.show_all:
                    return None
                col = {"user": "green", "assistant": "blue"}.get(role, "grey")
                label = {"user": "UTILISATEUR", "assistant": "AGENT"}.get(role, role.upper())
                return head + " " + self.c(f"{label} :", "bold", col) + "\n" + self.indent(self.cut(text_of(p.get("content"))))
            if pt == "reasoning":
                summ = text_of(p.get("summary"))
                if not summ and not self.show_all:
                    return None
                return head + " " + self.c("RAISONNEMENT :", "magenta") + "\n" + self.c(self.indent(self.cut(summ or "(chiffre)")), "dim")
            if pt in ("custom_tool_call", "function_call"):
                arg = p.get("input", p.get("arguments"))
                return (head + " " + self.c(f"OUTIL -> {p.get('name')}", "bold", "yellow")
                        + self.c(f"  ({p.get('call_id')})", "grey") + "\n" + self.indent(self.cut(text_of(arg))))
            if pt in ("custom_tool_call_output", "function_call_output"):
                return (head + " " + self.c("RESULTAT", "yellow") + self.c(f"  ({p.get('call_id')})", "grey")
                        + "\n" + self.c(self.indent(self.cut(text_of(p.get("output")))), "dim"))

        if pt == "turn_aborted":
            return head + " " + self.c(f"TOUR INTERROMPU ({p.get('reason')})", "bold", "red")
        if t == "compacted":
            return head + " " + self.c("=== HISTORIQUE COMPACTE ===", "bold", "magenta")

        if not self.show_all:
            return None
        rest = {k: v for k, v in p.items() if k != "type"}
        return head + " " + self.c(f"({t}/{pt})" if pt else f"({t})", "cyan") + " " + self.c(self.cut(json.dumps(rest, ensure_ascii=False)), "grey")
