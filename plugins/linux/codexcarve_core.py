"""
Analyse des traces Codex CLI en memoire, SANS rollout. Aucun import Volatility : testable seul.
Ce n'est pas un plugin, voir codexlive.py.

Trois familles de traces (observees sur Codex CLI 0.175.0) :
  1. JSON de l'API : {"type":"message"...}, {"type":"custom_tool_call"...}, ..._output
     -> role, texte, call_id, heure (create_time)
  2. protobuf echange entre codex et codex-code-mode :
       demande  : session, exec_id, call_id, code JS
       appel    : session, exec_id, cellule, appel_id, outil, arguments JSON ({"cmd":...})
       resultat : session, appel_id, {"chunk_id":...,"exit_code":...,"output":...}
     -> relie chaque commande a son code retour
  3. enveloppe shell : exec '/bin/bash' -c '<commande>'
Et pour les reponses de l'agent (observe sur 0.180.0) :
  4. historique interne : "turn_id":..,"message_id":"msg_..","text":..,"complete":true,"phase":..
  5. sortie terminal de `codex exec` : en-tete "codex" en couleur, puis le texte (ni heure, ni identifiant)
"""
import datetime
import json
import re

U = rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
ITEM_RE = re.compile(rb'\{"type":"(message|custom_tool_call_output|custom_tool_call|function_call_output|function_call|'
                     rb'response\.output_text\.done|response\.content_part\.done)",')
PB_RE = re.compile(rb"\n\$(" + U + rb")\x12\$(" + U + rb")")
SHELL_RE = re.compile(rb"exec '/bin/(?:ba|z|da)?sh' -l?c '((?:[^'\x00]|'\"'\"')+)'")
THREAD_RE = re.compile(rb'\\?"thread_id\\?":\\?"(' + U + rb')\\?"[^{}\x00]{0,300}?\\?"turn_id\\?":\\?"(' + U + rb')\\?"')
AGENT_RE = re.compile(rb'"id":"(msg_[0-9a-f]{40,60})","text":"((?:[^"\\\x00-\x1f]|\\.){1,200000})","phase":"\w+"')
KEPT_RE = re.compile(rb'"turn_id":"(' + U + rb')","message_id":"(msg_[0-9a-f]{40,60})","text":"((?:[^"\\\x00-\x1f]|\\.){1,200000})",'
                     rb'"complete":true')
TERM_RE = re.compile(rb"\x1b\[35m\x1b\[3mcodex\x1b\[0m\x1b\[0m\r?\n([^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]{1,200000})")
USER_RE = re.compile(rb'\{"type":"text","text":"((?:[^"\\\x00-\x1f]|\\.){1,200000})","text_elements":\[')
CELL_RE = re.compile(rb'"(?:item_id":"(call_\w{16,64})","cell_id":"(\d+)"|cell_id":"(\d+)","parent_call_id":"(call_\w{16,64})")')
CTRL_RE = re.compile(rb"[\x00-\x1f]")
JS_CMD_RE = re.compile(r'\bcmd\s*:\s*("(?:[^"\\]|\\.)*")')
ID_TIME_RE = re.compile(r"^[a-z]+_([0-9a-f]{8})-([0-9a-f]{4})-7")
SRV_TIME_RE = re.compile(r"^(?:msg|ctc|fc)_[0-9a-f]{16}01([0-9a-f]{8})")
CALL_ID_RE = re.compile(r"^call_[0-9A-Za-z]{16,64}$")
OVERLAP = 1 << 20  # un enregistrement plus long que ca est traite comme tronque
DEC = json.JSONDecoder()


def hms(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if t else ""


def text_of(c):
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(x["text"] for x in c if isinstance(x, dict) and isinstance(x.get("text"), str))
    return ""


def id_time(ident):
    """Heure contenue dans l'identifiant : UUIDv7 (cree par codex) ou secondes Unix (cree par l'API)."""
    m = ID_TIME_RE.match(ident or "")
    if m:
        return int(m.group(1) + m.group(2), 16) / 1000
    m = SRV_TIME_RE.match(ident or "")
    return float(int(m.group(1), 16)) if m else None


def pb_fields(buf, pos, end):
    """Lit des champs protobuf (varint et longueur prefixee) jusqu'au premier octet invalide."""
    def varint(p):
        val = shift = 0
        while p < end and shift < 35:
            b = buf[p]
            val |= (b & 0x7F) << shift
            p += 1
            if not b & 0x80:
                return val, p
            shift += 7
        return None, p

    last = 0
    while pos < end:
        tag, p = varint(pos)
        if not tag or tag & 7 not in (0, 2) or not last <= tag >> 3 <= 15:
            return
        num = last = tag >> 3
        val, p = varint(p)
        if val is None:
            return
        if tag & 7 == 0:
            yield num, val
        else:
            if p + val > end:
                return
            yield num, bytes(buf[p:p + val])
            p += val
        pos = p


def disagree(a, b):
    """Deux copies completes du meme enregistrement se contredisent-elles ?
    Une copie tronquee, recollee entre pages, vide ou simplement plus courte (en cours d'ecriture) ne compte pas."""
    if any(e.get("partial") or e.get("spans") for e in (a, b)):
        return False
    x, y = (a.get("text") or "").strip(), (b.get("text") or "").strip()
    return not (x.startswith(y) or y.startswith(x))


def commands_in_js(code):
    """Commandes ecrites en clair dans le code JS du modele."""
    out = []
    for m in JS_CMD_RE.finditer(code or ""):
        try:
            out.append(json.loads(m.group(1), strict=False))
        except ValueError:
            pass
    return out


def _utf8(b):
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return None


class Carver:
    """Accumule les traces de plusieurs tampons, puis les relie (timeline)."""

    def __init__(self, ignore_rollout=False):
        self.ignore_rollout = ignore_rollout
        self.messages = {}  # id -> dict
        self.calls = {}     # call_id -> dict (appel demande par le modele)
        self.outputs = {}   # call_id -> dict
        self.execs = {}     # exec_id -> dict(call_id, code)
        self.invocs = {}    # appel_id -> dict(exec_id, cell, tool, args)
        self.results = {}   # appel_id -> dict
        self.printed = {}   # texte affiche par `codex exec` -> dict
        self.shell = {}     # commande -> (source, adresse)
        self.cells = {}     # numero de cellule -> {call_id} (telemetrie)
        self.turns = {}     # turn_id -> thread_id

    # ---------- collecte ----------
    @staticmethod
    def _keep(store, key, new):
        """Garde la meilleure copie : complete, puis memoire de processus, puis la plus longue."""
        def rank(e):
            return (not e.get("partial"), not e.get("spans"), e["src"] != "phys", len(e.get("text") or ""))
        if "\x00" in (new.get("text") or ""):
            new["partial"] = True  # tampon en partie efface : copie abimee, pas une contradiction
        old = store.get(key)
        if old:  # ne jamais ecarter en silence une copie qui contredit l'autre
            variants = old.setdefault("variants", [])
            if disagree(old, new) and all((new.get("text") or "").strip() != (v.get("text") or "").strip() for v in variants):
                variants.append(new)
            new["variants"] = variants
        if old is None or rank(new) > rank(old):
            if old:
                if new in variants:  # la nouvelle devient la principale, l'ancienne devient la variante
                    variants[variants.index(new)] = old
                Carver._inherit(new, old)
            store[key] = new
        else:
            Carver._inherit(old, new)

    @staticmethod
    def _inherit(best, other):
        """La copie gardee reprend de l'autre la session, et l'heure si elle manque ou n'est qu'a la seconde."""
        t, u = best.get("time"), other.get("time")
        if u and (not t or t == int(t) and u != int(u) and abs(u - t) < 60):
            best["time"] = u
        if other.get("turn") and not best.get("turn"):
            best["turn"] = other["turn"]

    def feed(self, buf, base, limit, src):
        """Analyse buf (adresse base). Seuls les debuts < limit comptent, le reste est du recouvrement."""
        for m in ITEM_RE.finditer(buf):
            if m.start() >= limit:
                break
            if not self._in_rollout(buf, m.start()):
                self._item(buf, m, base, src)
        for m in AGENT_RE.finditer(buf):
            if m.start() < limit and not self._in_rollout(buf, m.start()):
                self._text(m.group(2), m.group(1).decode(), "assistant", base + m.start(), m.end() - m.start(), src)
        for m in KEPT_RE.finditer(buf):
            if m.start() < limit and not self._in_rollout(buf, m.start()):
                self._text(m.group(3), m.group(2).decode(), "assistant", base + m.start(), m.end() - m.start(), src,
                           m.group(1).decode())
        for m in TERM_RE.finditer(buf):
            if m.start() < limit:
                self._printed(m, base, src)
        for m in USER_RE.finditer(buf):
            if m.start() < limit and not self._in_rollout(buf, m.start()):
                self._text(m.group(1), None, "user", base + m.start(), m.end() - m.start(), src)
        for m in PB_RE.finditer(buf):
            if m.start() >= limit:
                break
            self._pb(buf, m, base, src)
        for m in SHELL_RE.finditer(buf):
            if m.start() < limit:
                cmd = _utf8(m.group(1))
                if cmd:
                    self.shell.setdefault(cmd.replace("'\"'\"'", "'"), (src, base + m.start()))
        for m in CELL_RE.finditer(buf):
            cid, cell = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), m.group(3))
            self.cells.setdefault(int(cell), set()).add(cid.decode())
        for m in THREAD_RE.finditer(buf):
            self.turns.setdefault(m.group(2).decode(), m.group(1).decode())

    def _in_rollout(self, buf, pos):
        """--ignore-rollout : la trace fait-elle partie d'une ligne de rollout copiee en RAM ?"""
        if not self.ignore_rollout:
            return False
        before = bytes(buf[max(0, pos - 2000):pos])
        return b'"ordinal":' in before[max(before.rfind(b"\n"), before.rfind(b"\x00")) + 1:]

    def _printed(self, m, base, src):
        """Reponse affichee par `codex exec`. Codex finit par un saut de ligne : s'il manque, la fin a ete ecrasee
        et des octets etrangers peuvent suivre le texte."""
        raw = m.group(1)
        text = raw.decode("utf-8", "replace").split("\ufffd")[0].replace("\r\n", "\n")
        whole = text.endswith("\n") and "\ufffd" not in raw.decode("utf-8", "replace")[:len(text)]
        text, addr = text.strip(), base + m.start()
        if len(text) >= 2:
            self._keep(self.printed, text, {
                "src": src, "addr": addr, "partial": not whole, "turn": None, "text": text, "time": None,
                "spans": src == "phys" and addr // 4096 != (base + m.end() - 1) // 4096})

    def _unseen_printed(self):
        """Reponses affichees absentes des messages deja connus. Une copie entiere qui differe est toujours gardee ;
        une copie abimee est ecartee si elle commence comme un texte connu."""
        known = [e["text"].strip() for e in self.messages.values() if e["role"] == "assistant"]
        for e in sorted(self.printed.values(), key=lambda e: (e["partial"], e["spans"], -len(e["text"]))):
            t = e["text"]
            if t in known or e["partial"] and any(k[:40] == t[:40] for k in known):
                continue
            known.append(t)
            yield e

    def _text(self, raw, ident, role, addr, size, src, turn=None):
        """Message au format interne de Codex (interface), sans heure pour l'utilisateur."""
        try:
            text = json.loads(b'"' + raw + b'"')
        except ValueError:
            return
        self._keep(self.messages, ident or "ui:" + text, {
            "src": src, "addr": addr, "partial": False, "turn": turn, "role": role, "text": text,
            "kinds": ["user.text"] if role == "user" else [], "time": id_time(ident),
            "spans": src == "phys" and addr // 4096 != (addr + size - 1) // 4096})

    def _item(self, buf, m, base, src):
        start, kind = m.start(), m.group(1).decode()
        c = CTRL_RE.search(buf, start, start + OVERLAP)  # un JSON sur une ligne n'a aucun octet de controle
        raw = bytes(buf[start:c.start() if c else min(len(buf), start + OVERLAP)])
        text, partial = raw.decode("utf-8", "replace"), False
        try:
            obj, end = DEC.raw_decode(text)
            size = len(text[:end].encode("utf-8"))
            if "\ufffd" in text[:end]:
                return  # octets abimes au milieu : on ne s'y fie pas
        except ValueError:
            obj, size, partial = self._salvage(text.split("\ufffd")[0], kind), len(raw), True
            if obj is None:
                return
        addr = base + start
        meta = obj.get("internal_chat_message_metadata_passthrough") or {}
        meta = meta if isinstance(meta, dict) else {}
        turn = meta.get("turn_id") or (obj.get("metadata") or {}).get("turn_id")
        t = meta.get("create_time")
        e = {"src": src, "addr": addr, "partial": partial, "turn": turn,
             "spans": src == "phys" and addr // 4096 != (addr + size - 1) // 4096,
             "time": t if isinstance(t, (int, float)) else None}
        if kind == "message" and obj.get("role") in ("user", "assistant"):
            e.update(role=obj["role"], text=text_of(obj.get("content")), kinds=meta.get("content_item_kinds") or [])
            e["time"] = e["time"] or id_time(obj.get("id"))
            if e["text"]:
                self._keep(self.messages, obj.get("id") or e["text"][:200], e)
        elif kind.startswith("response."):
            part = obj.get("part") if isinstance(obj.get("part"), dict) else obj
            e.update(role="assistant", text=str(part.get("text") or ""), kinds=[], time=id_time(obj.get("item_id")))
            if e["text"] and obj.get("item_id"):
                self._keep(self.messages, obj["item_id"], e)
        elif CALL_ID_RE.match(str(obj.get("call_id"))):
            if kind.endswith("_output"):
                e.update(text=text_of(obj.get("output")))
                e["time"] = e["time"] or id_time(obj.get("id"))
                self._keep(self.outputs, obj["call_id"], e)
            else:
                e["time"] = e["time"] or id_time(obj.get("id"))
                e.update(name=str(obj.get("name")), text=str(obj.get("input", obj.get("arguments")) or ""))
                self._keep(self.calls, obj["call_id"], e)

    @staticmethod
    def _salvage(text, kind):
        """Enregistrement tronque : recupere ce qui est lisible, sinon None."""
        def grab(name):
            m = re.search(r'"%s":"((?:[^"\\]|\\.)*)' % name, text)
            if not m:
                return None
            s = m.group(1)
            for cut in range(0, 7):  # l'echappement final peut etre coupe
                try:
                    return json.loads('"' + s[:len(s) - cut] + '"')
                except ValueError:
                    continue
            return None
        out = {"id": grab("id"), "role": grab("role"), "call_id": grab("call_id"), "name": grab("name"),
               "item_id": grab("item_id")}
        body = grab("input" if kind == "custom_tool_call" else "arguments" if kind == "function_call" else "text")
        if not body or len(body) < 20 or not (out["id"] or out["item_id"]):
            return None
        out.update(content=body, output=body, input=body, text=body)
        return out

    def _pb(self, buf, m, base, src):
        end = min(len(buf), m.start() + OVERLAP)
        f = {}
        for num, val in pb_fields(buf, m.start(), end):
            f.setdefault(num, val)
            if num >= 8:
                break
        second, addr = m.group(2).decode(), base + m.start()
        e = {"src": src, "addr": addr, "session": m.group(1).decode()}
        three, four = f.get(3), f.get(4)
        if isinstance(three, bytes) and three.startswith(b"call_") and isinstance(four, bytes):
            code, cid = _utf8(four), _utf8(three)
            if code and cid and CALL_ID_RE.match(cid):
                self._keep(self.execs, second, dict(e, call_id=cid, text=code))
        elif isinstance(f.get(8), bytes) and isinstance(f.get(6), bytes) and isinstance(four, bytes):
            args, cell, inv = _utf8(f[8]), _utf8(three or b""), _utf8(four)
            tool = next((v for n, v in pb_fields(f[6], 0, len(f[6])) if n == 1 and isinstance(v, bytes)), b"?")
            try:
                parsed = json.loads(args or "")
            except ValueError:
                return
            if isinstance(parsed, str):  # outil a texte libre (apply_patch) : l'argument est une chaine, pas un objet
                args, parsed = parsed, {}
            if isinstance(parsed, dict) and inv:
                self._keep(self.invocs, inv, dict(e, exec_id=second, tool=_utf8(tool) or "?", args=parsed, text=args,
                                                  cell=int(cell) if cell and cell.isdigit() else None))
        elif isinstance(three, bytes):
            body = next((v for n, v in pb_fields(three, 0, len(three)) if n == 1 and isinstance(v, bytes)), None)
            txt = _utf8(body) if body else None
            if txt and txt.startswith("{"):
                try:
                    res = json.loads(txt)
                except ValueError:
                    return
                if isinstance(res, dict):
                    self._keep(self.results, second, dict(e, res=res, text=txt))

    # ---------- mise en relation ----------
    def timeline(self):
        """Renvoie (lignes triees, cellules manquantes {session: [n]}, commandes shell non reliees)."""
        rows, used_shell, shown = [], set(), set()

        def row(kind, t, approx, text, e, **kw):
            rows.append(dict(kind=kind, time=t, approx=approx, text=text, src=e["src"], addr=e["addr"],
                             thread=self.turns.get(e.get("turn")), call_id="", cwd="", exit=None, proof="",
                             partial=bool(e.get("partial")), spans=bool(e.get("spans")), cell=None,
                             conflict=bool(e.get("variants"))) | kw)
            for v in e.get("variants") or ():
                if (v["src"], v["addr"]) not in shown:
                    shown.add((v["src"], v["addr"]))
                    rows.append(dict(rows[-1], kind="VARIANTE", text=v["text"], src=v["src"], addr=v["addr"], exit=None,
                                     proof="", partial=False, spans=False, conflict=True))

        api_prompts = {e["text"] for k, e in self.messages.items() if e["role"] == "user" and not k.startswith("ui:")}
        for ident, e in self.messages.items():
            if ident.startswith("ui:") and e["text"] in api_prompts:
                continue  # deja vu dans une requete API, avec son heure
            kind = "AGENT"
            if e["role"] == "user":
                if e["text"].startswith("Generate a concise, single-line task title"):
                    kind = "CONTEXTE"  # demande de titre envoyee par Codex, pas par l'utilisateur
                elif any(str(k).startswith("user.") for k in e["kinds"]):
                    kind = "PROMPT"
                elif e["text"].lstrip().startswith("# AGENTS.md instructions"):
                    kind = "INSTRUCTIONS"
                else:
                    kind = "CONTEXTE" if e["text"].lstrip().startswith("<") else "PROMPT?"
            row(kind, e["time"], False, e["text"], e)

        for e in self._unseen_printed():
            row("AGENT?" if e["partial"] else "AGENT", None, False, e["text"], e, proof="TERMINAL")

        exec_call = {x: e["call_id"] for x, e in self.execs.items()}
        by_call, orphans = {}, []
        # La telemetrie relie cellule et appel, mais sans la session : utilisable s'il n'y en a qu'une.
        one_session = len({e["session"] for e in [*self.invocs.values(), *self.execs.values()]}) == 1
        for inv, e in self.invocs.items():
            cid = exec_call.get(e["exec_id"])
            if not cid and one_session and len(self.cells.get(e["cell"], ())) == 1:
                cid = next(iter(self.cells[e["cell"]]))
            if cid:
                by_call.setdefault(cid, []).append((inv, e))
            else:
                orphans.append((inv, e))
        codes = {e["call_id"]: e for e in self.execs.values()}

        def level(cmd, cid):
            if cmd in self.shell:
                used_shell.add(cmd)
                return "SHELL"
            return "REPONDUE" if cid in self.outputs else None

        def invocation(inv, e, t, approx, cid, turn):
            r, cmd = self.results.get(inv), e["args"].get("cmd", e["args"].get("command"))
            cmd = " ".join(map(str, cmd)) if isinstance(cmd, list) else cmd
            seen = level(cmd, cid)
            code = r["res"].get("exit_code") if r else None
            proof = "RESULTAT" if r else seen or "TRANSMISE"
            row("COMMANDE" if cmd else "OUTIL", t, approx, str(cmd) if cmd else f"{e['tool']} {e['text']}",
                dict(e, turn=turn), call_id=cid, cwd=str(e["args"].get("workdir") or ""), proof=proof,
                exit=code if isinstance(code, int) else None, cell=e["cell"])
            if r and str(r["res"].get("output") or ""):
                row("SORTIE", t, True, str(r["res"]["output"]), dict(r, turn=turn), call_id=cid, cell=e["cell"])
            return cmd

        for cid in sorted(set(self.calls) | set(self.outputs) | set(codes)):
            call, out = self.calls.get(cid), self.outputs.get(cid)
            # Le code demande a l'API et celui transmis en protobuf doivent etre identiques.
            if call and cid in codes and disagree(call, codes[cid]):
                call = dict(call, variants=[*call.get("variants", ()), codes[cid]])
            t = (call or {}).get("time")
            approx = not t
            t = t or (out or {}).get("time")
            ref = call or codes.get(cid) or out
            turn = (call or {}).get("turn") or (out or {}).get("turn")
            if (call or {}).get("variants") and by_call.get(cid):
                row("CODE", t, approx, call["text"], call, call_id=cid)
            invs = sorted(by_call.get(cid, []), key=lambda x: x[1]["addr"])
            done = [invocation(inv, e, t, approx, cid, turn) for inv, e in invs]
            js = (call or {}).get("text") or (codes.get(cid) or {}).get("text") or ""
            cmds = commands_in_js(js)
            if call and not cmds and js.startswith("{"):  # ancien format : function_call shell
                try:
                    a = json.loads(js)
                    c = a.get("cmd", a.get("command"))
                    cmds = [" ".join(map(str, c)) if isinstance(c, list) else str(c)] if c else []
                except (ValueError, AttributeError):
                    pass
            for c in cmds:
                if c not in done:
                    row("COMMANDE", t, approx, c, dict(ref, turn=turn), call_id=cid, proof=level(c, cid) or "DEMANDEE")
            if js and not cmds and not done:
                row("OUTIL", t, approx, js, dict(ref, turn=turn), call_id=cid, proof=level(None, cid) or "DEMANDEE")
            if out and not any(self.results.get(inv) for inv, _ in invs):
                row("SORTIE", out["time"], False, out["text"], out, call_id=cid,
                    cell=max((e["cell"] for _, e in invs if e["cell"] is not None), default=None))
        for inv, e in orphans:
            invocation(inv, e, None, True, "", None)

        # Sans heure : juste apres la derniere cellule datee de numero inferieur, sinon juste avant la suivante.
        dated = sorted((r["cell"], r["time"]) for r in rows if r["cell"] is not None and r["time"])
        order = {"COMMANDE": 1, "OUTIL": 1, "SORTIE": 2, "VARIANTE": 3}

        def key(r):
            t, n = r["time"], r["cell"]
            if not t and n is not None and dated:
                t = max((x for c, x in dated if c <= n), default=None) or min(x for _, x in dated) - 1e-3
            return (t is None, t or 0, r["cell"] or 0, r["call_id"], order.get(r["kind"], 0))
        rows.sort(key=key)

        cells = {}
        for e in self.invocs.values():
            if e["cell"] is not None:
                cells.setdefault(e["session"], set()).add(e["cell"])
        missing = {s: [n for n in range(1, max(c) + 1) if n not in c] for s, c in cells.items()}
        extra = [(c, *v) for c, v in self.shell.items() if c not in used_shell]
        return rows, missing, extra
