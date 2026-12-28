#!/usr/bin/env python3
"""
codex_rollout_print.py - Affiche de facon lisible un rollout Codex CLI (rollout-*.jsonl),
y compris un fichier partiel extrait de la RAM (pages manquantes remplies de zeros).

Usage :
    python3 codex_rollout_print.py fichier.jsonl|fichier.dmp [options]

Options :
    --no-color        desactive les couleurs
    --truncate N      coupe les textes longs a N caracteres (defaut 3000, 0 = jamais)
    --no-tokens       masque les evenements token_count
    --show-broken     affiche aussi les fragments illisibles (lignes cassees)
    --offsets         affiche l'offset (octets) de chaque enregistrement dans le fichier
"""

import argparse
import json
import sys

# ---------------------------------------------------------------- couleurs
class C:
    on = True
    codes = {
        "dim": "2", "bold": "1", "red": "31", "green": "32", "yellow": "33",
        "blue": "34", "magenta": "35", "cyan": "36", "grey": "90",
    }

    @classmethod
    def c(cls, txt, *styles):
        if not cls.on or not styles:
            return txt
        seq = ";".join(cls.codes[s] for s in styles)
        return f"\033[{seq}m{txt}\033[0m"


TRUNC = 3000


def cut(s):
    if s is None:
        return ""
    if not isinstance(s, str):
        s = json.dumps(s, ensure_ascii=False)
    if TRUNC and len(s) > TRUNC:
        return s[:TRUNC] + C.c(f"\n   [... {len(s) - TRUNC} caracteres coupes]", "grey")
    return s


def indent(s, pad="   "):
    return "\n".join(pad + line for line in str(s).splitlines()) if s else ""


def short_ts(ts):
    # 2026-12-10T15:44:27.123Z -> 15:44:27.123
    if not ts or "T" not in ts:
        return ts or "?"
    return ts.split("T", 1)[1].rstrip("Z")[:12]


# ---------------------------------------------------------------- lecture tolerante
def read_records(path):
    """Renvoie (records, stats). Chaque record = (offset, obj, statut)."""
    data = open(path, "rb").read()
    dec = json.JSONDecoder()
    records = []
    stats = {"taille": len(data), "octets_nuls": data.count(b"\x00"),
             "ok": 0, "recupere": 0, "casse": 0, "vides": 0}

    offset = 0
    for seg in data.split(b"\n"):
        seg_off = offset
        offset += len(seg) + 1
        had_nulls = b"\x00" in seg
        clean = seg.replace(b"\x00", b"").strip()
        if not clean:
            stats["vides"] += 1
            continue
        txt = clean.decode("utf-8", errors="replace")

        # 1) ligne intacte
        try:
            obj = json.loads(txt)
            records.append((seg_off, obj, "partiel" if had_nulls else "ok"))
            stats["ok"] += 1
            continue
        except json.JSONDecodeError:
            pass

        # 2) tentative de recuperation : un objet commence plus loin dans le segment
        recovered = False
        start = 0
        while True:
            i = txt.find('{"timestamp"', start)
            if i == -1:
                i = txt.find('{"type"', start)
            if i == -1:
                break
            try:
                obj, _ = dec.raw_decode(txt[i:])
                records.append((seg_off + i, obj, "recupere"))
                stats["recupere"] += 1
                recovered = True
            except json.JSONDecodeError:
                pass
            start = i + 1
            if recovered:
                break

        if not recovered:
            stats["casse"] += 1
            records.append((seg_off, txt, "casse"))
    return records, stats


# ---------------------------------------------------------------- rendu
def content_text(content):
    """content = liste [{type: input_text/output_text, text: ...}] ou str."""
    if isinstance(content, str):
        return content
    parts = []
    for p in content or []:
        if isinstance(p, dict):
            parts.append(p.get("text") or p.get("image_url") or json.dumps(p, ensure_ascii=False))
        else:
            parts.append(str(p))
    return "\n".join(parts)


def parse_args_field(a):
    if isinstance(a, str):
        try:
            return json.loads(a)
        except json.JSONDecodeError:
            return a
    return a


def fmt_command(args):
    """Rend la commande shell d'un function_call si possible."""
    if isinstance(args, dict):
        cmd = args.get("command") or args.get("cmd")
        if isinstance(cmd, list):
            # ["bash","-lc","..."] -> on garde la partie utile
            if len(cmd) >= 3 and cmd[1] in ("-lc", "-c"):
                cmd = cmd[2]
            else:
                cmd = " ".join(cmd)
        extra = {k: v for k, v in args.items() if k not in ("command", "cmd")}
        out = cmd if cmd else json.dumps(args, ensure_ascii=False, indent=1)
        if cmd and extra:
            out += C.c("   " + json.dumps(extra, ensure_ascii=False), "grey")
        return out
    return str(args)


def fmt_output(out):
    """function_call_output.output peut etre une str JSON {output, metadata}."""
    meta = ""
    if isinstance(out, str):
        try:
            j = json.loads(out)
            if isinstance(j, dict) and "output" in j:
                m = j.get("metadata") or {}
                if m:
                    meta = C.c(f"   (exit={m.get('exit_code')}, {m.get('duration_seconds')}s)", "grey")
                out = j["output"]
        except json.JSONDecodeError:
            pass
    elif isinstance(out, dict):
        out = out.get("content") or json.dumps(out, ensure_ascii=False)
    return cut(out), meta


def render(obj, args):
    if not isinstance(obj, dict):
        return C.c(cut(json.dumps(obj, ensure_ascii=False)), "grey")

    ts = short_ts(obj.get("timestamp"))
    t = obj.get("type")
    p = obj.get("payload", {}) if isinstance(obj.get("payload"), dict) else {}
    pt = p.get("type")
    head = C.c(f"[{ts}]", "grey")

    # ---- session_meta
    if t == "session_meta":
        lines = [head + " " + C.c("=== SESSION ===", "bold", "cyan")]
        for k in ("id", "timestamp", "cwd", "originator", "cli_version", "model_provider", "source"):
            if k in p:
                lines.append(f"   {k:15}: {p[k]}")
        git = p.get("git")
        if isinstance(git, dict):
            for k, v in git.items():
                lines.append(f"   git.{k:11}: {v}")
        if p.get("instructions"):
            lines.append(C.c("   instructions:", "grey"))
            lines.append(C.c(indent(cut(p["instructions"]), "      "), "grey"))
        return "\n".join(lines)

    # ---- turn_context
    if t == "turn_context":
        keys = ("cwd", "model", "effort", "approval_policy", "sandbox_policy")
        info = ", ".join(f"{k}={json.dumps(p[k], ensure_ascii=False)}" for k in keys if k in p)
        return head + " " + C.c("--- contexte de tour --- ", "cyan") + C.c(info, "grey")

    # ---- response_item
    if t == "response_item":
        if pt == "message":
            role = p.get("role", "?")
            col = {"user": "green", "assistant": "blue", "developer": "grey", "system": "grey"}.get(role, "yellow")
            label = {"user": "UTILISATEUR", "assistant": "AGENT"}.get(role, role.upper())
            return head + " " + C.c(f"{label} :", "bold", col) + "\n" + indent(cut(content_text(p.get("content"))))
        if pt == "reasoning":
            summ = content_text(p.get("summary")) or ""
            enc = " (contenu chiffre present)" if p.get("encrypted_content") else ""
            body = indent(cut(summ)) if summ else "   (pas de resume)"
            return head + " " + C.c("RAISONNEMENT" + enc + " :", "magenta") + "\n" + C.c(body, "dim")
        if pt in ("function_call", "custom_tool_call"):
            a = parse_args_field(p.get("arguments", p.get("input")))
            name = p.get("name", "?")
            return (head + " " + C.c(f"OUTIL -> {name}", "bold", "yellow")
                    + C.c(f"  (call_id={p.get('call_id')})", "grey") + "\n"
                    + indent(cut(fmt_command(a))))
        if pt in ("function_call_output", "custom_tool_call_output"):
            out, meta = fmt_output(p.get("output"))
            return (head + " " + C.c("RESULTAT", "yellow") + C.c(f"  (call_id={p.get('call_id')})", "grey")
                    + meta + "\n" + C.c(indent(out), "dim"))
        if pt == "local_shell_call":
            act = p.get("action", {})
            return head + " " + C.c("SHELL LOCAL", "bold", "yellow") + "\n" + indent(cut(fmt_command(act)))
        if pt == "web_search_call":
            return head + " " + C.c("RECHERCHE WEB", "yellow") + " " + cut(json.dumps(p.get("action", p), ensure_ascii=False))
        return head + " " + C.c(f"response_item/{pt}", "yellow") + "\n" + indent(cut(json.dumps(p, ensure_ascii=False)))

    # ---- event_msg
    if t == "event_msg":
        if pt == "token_count":
            if args.no_tokens:
                return None
            info = p.get("info") or {}
            tot = (info.get("total_token_usage") or {}) if isinstance(info, dict) else {}
            return head + " " + C.c(f"tokens: {json.dumps(tot, ensure_ascii=False)}", "grey")
        if pt == "user_message":
            return head + " " + C.c("(evt) message utilisateur :", "green") + "\n" + C.c(indent(cut(p.get("message"))), "dim")
        if pt == "agent_message":
            return head + " " + C.c("(evt) message agent :", "blue") + "\n" + C.c(indent(cut(p.get("message"))), "dim")
        if pt in ("agent_reasoning", "agent_reasoning_raw_content"):
            return head + " " + C.c("(evt) raisonnement :", "magenta") + "\n" + C.c(indent(cut(p.get("text"))), "dim")
        if pt and pt.startswith("exec_command"):
            cmd = p.get("command")
            if isinstance(cmd, list):
                cmd = " ".join(cmd)
            extra = {k: p[k] for k in ("exit_code", "duration", "cwd") if k in p}
            return head + " " + C.c(f"(evt) {pt}", "yellow") + f" {cmd or ''} " + C.c(json.dumps(extra, ensure_ascii=False), "grey")
        if pt and pt.startswith("patch_apply"):
            files = list((p.get("changes") or {}).keys())
            return head + " " + C.c(f"(evt) {pt}", "yellow") + " " + ", ".join(files) + C.c(f"  success={p.get('success')}", "grey")
        rest = {k: v for k, v in p.items() if k != "type"}
        return head + " " + C.c(f"(evt) {pt}", "cyan") + " " + C.c(cut(json.dumps(rest, ensure_ascii=False)), "grey")

    # ---- compacted / inconnu
    if t == "compacted":
        return head + " " + C.c("=== HISTORIQUE COMPACTE ===", "bold", "magenta") + "\n" + indent(cut(p.get("message") or json.dumps(p, ensure_ascii=False)))

    return head + " " + C.c(f"[{t}]", "red") + "\n" + indent(cut(json.dumps(obj, ensure_ascii=False)))


# ---------------------------------------------------------------- main
def main():
    global TRUNC
    ap = argparse.ArgumentParser(description="Affiche un rollout Codex (meme partiel / extrait de RAM).")
    ap.add_argument("fichier")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--truncate", type=int, default=3000)
    ap.add_argument("--no-tokens", action="store_true")
    ap.add_argument("--show-broken", action="store_true")
    ap.add_argument("--offsets", action="store_true")
    args = ap.parse_args()

    TRUNC = args.truncate
    C.on = sys.stdout.isatty() and not args.no_color

    records, st = read_records(args.fichier)

    for off, obj, status in records:
        if status == "casse":
            if args.show_broken:
                frag = "".join(ch if ch.isprintable() else "." for ch in obj[:300])
                print(C.c(f"[@{off:#x}] FRAGMENT CASSE ({len(obj)} car.) : ", "red") + C.c(frag, "dim"))
                print()
            continue
        out = render(obj, args)
        if out is None:
            continue
        tag = ""
        if args.offsets:
            tag += C.c(f"@{off:#08x} ", "grey")
        if status != "ok":
            tag += C.c(f"<{status}> ", "red")
        print(tag + out)
        print()

    # ---- resume
    total = st["ok"] + st["recupere"] + st["casse"]
    pct_nul = 100 * st["octets_nuls"] / st["taille"] if st["taille"] else 0
    print(C.c("=" * 60, "grey"))
    print(C.c("RESUME", "bold"))
    print(f"  taille fichier       : {st['taille']} octets")
    print(f"  octets nuls (trous)  : {st['octets_nuls']} ({pct_nul:.1f} %)")
    print(f"  enregistrements      : {total}")
    print(f"    intacts            : {st['ok']}")
    print(f"    recuperes          : {st['recupere']}")
    print(f"    casses             : {st['casse']}" + ("" if args.show_broken else "  (--show-broken pour les voir)"))


if __name__ == "__main__":
    main()
