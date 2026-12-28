#!/usr/bin/env python3
"""
check_jsonl.py - Verifie l'integrite d'un fichier JSONL (rollout Codex ou autre).

Usage : python3 check_jsonl.py fichier [fichier ...]

Signale :
  - lignes qui ne sont pas du JSON valide (avec position de l'erreur)
  - octets nuls (trous de pages) et caracteres de controle
  - lignes coupees : une ligne cassee suivie d'une ligne qui ne commence pas par '{'
  - longueurs de ligne suspectes (multiples de 1000 ou de 4096)
  - ruptures dans le champ "ordinal" (manquants, doublons, retours en arriere)
  - horodatages qui reculent
"""
import json
import sys


def check(path):
    data = open(path, "rb").read()
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()

    problems = 0
    valid = 0
    prev_bad = False
    prev_ord = None
    prev_ts = None
    seen_ord = {}
    off = 0

    def warn(n, o, msg, extra=b""):
        nonlocal problems
        problems += 1
        tail = ""
        if extra:
            tail = "  | " + extra.decode("utf-8", "replace").replace("\x00", "␀")
        print(f"  ligne {n:<6} @0x{o:08x}  {msg}{tail}")

    for n, raw in enumerate(lines, 1):
        o = off
        off += len(raw) + 1
        L = len(raw)

        nul = raw.count(b"\x00")
        ctrl = sum(1 for c in raw if c < 32 and c not in (9, 13) and c != 0)
        if nul:
            first = raw.find(b"\x00")
            warn(n, o, f"{nul} octet(s) nul(s), premier a la colonne {first}")
        if ctrl:
            warn(n, o, f"{ctrl} caractere(s) de controle")

        if L and (L % 4096 == 0 or L % 1000 in (0, 1)):
            warn(n, o, f"longueur suspecte : {L} octets (coupure d'outil ou de page ?)")

        txt = raw.replace(b"\x00", b"").decode("utf-8", "replace").strip()
        if not txt:
            warn(n, o, "ligne vide")
            prev_bad = True
            continue

        if prev_bad and not txt.startswith("{"):
            warn(n, o, "suite probable de la ligne precedente (ne commence pas par '{')",
                 raw[:40])

        try:
            obj = json.loads(txt)
        except json.JSONDecodeError as e:
            ctx = raw[max(0, e.pos - 20): e.pos + 20]
            warn(n, o, f"JSON invalide ({e.msg}, col {e.pos}) longueur {L}", ctx)
            prev_bad = True
            continue

        prev_bad = False
        valid += 1
        if not isinstance(obj, dict):
            continue

        # ordinal
        ordv = obj.get("ordinal")
        if isinstance(ordv, int):
            if ordv in seen_ord:
                warn(n, o, f"ordinal {ordv} en double (deja vu ligne {seen_ord[ordv]})")
            seen_ord[ordv] = n
            if prev_ord is not None:
                if ordv > prev_ord + 1:
                    warn(n, o, f"ordinal saute de {prev_ord} a {ordv} "
                               f"({ordv - prev_ord - 1} enregistrement(s) manquant(s))")
                elif ordv <= prev_ord:
                    warn(n, o, f"ordinal recule : {prev_ord} -> {ordv}")
            prev_ord = ordv

        # timestamp
        ts = obj.get("timestamp")
        if isinstance(ts, str):
            if prev_ts and ts < prev_ts:
                warn(n, o, f"horodatage recule : {prev_ts} -> {ts}")
            prev_ts = ts

    print(f"  -> {len(lines)} lignes, {valid} JSON valides, {problems} probleme(s)"
          + (f", ordinals {min(seen_ord)}..{max(seen_ord)} ({len(seen_ord)} vus)" if seen_ord else ""))
    return problems


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    total = 0
    for p in sys.argv[1:]:
        print(f"=== {p}")
        total += check(p)
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
