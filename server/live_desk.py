"""Mesa de tickets en directo: cada alerta que llega (del SIEM o de «En directo») abre un ticket o se suma a uno abierto.

Funciona como un gestor de tickets de verdad:
  · número fijo y correlativo (TKT-LIVE-0001, 0002…) que no cambia aunque lleguen más alertas;
  · una alerta nueva se suma al ticket con el que comparte equipo, usuario, IP o IOC, con las mismas claves y ventanas que la
    agrupación por lotes (soc/correlate.py). Si une dos tickets, el más reciente se fusiona en el más antiguo y queda apuntando a él;
  · cada ticket lleva su historial con la hora de cada cambio: apertura, alertas que se suman, cambios de severidad, de veredicto
    o de estado, paso al N2, acciones, decisiones de las personas y fusiones;
  · se guarda en disco (out/tickets_en_directo/) y sobrevive a un reinicio. El historial es de solo añadir. Las acciones y las
    decisiones no se guardan aquí: se recuperan de sus propios registros de auditoría, como las del resto de tickets.
La web pregunta por los cambios (/api/tickets/feed?since=N) cada segundo y medio y actualiza la Cola, el panel y los avisos.

Está en server/ y no en soc/ a propósito: no cambia el triaje, así que no invalida la caché de la reproducción.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
import time

from soc import correlate as CO, investigate as INV, priority as PR, timeutil as T, workflow as WF

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DIR = os.environ.get("TARVIA_LIVE_DIR") or os.path.join(ROOT, "out", "tickets_en_directo")  # otra carpeta: para pruebas
STATE = os.path.join(DIR, "estado.json")
HISTORY = os.path.join(DIR, "historial.jsonl")
PREFIX = "TKT-LIVE-"
BATCH_WINDOW_S = 24 * 3600  # el ruido con la misma explicación se junta en el mismo lote durante un día
SEVW = {"critical": "crítica", "high": "alta", "medium": "media", "low": "baja", "informational": "informativa"}
VERD = {"true_positive": "Verdadero positivo", "benign_true_positive": "Benigno autorizado", "false_positive": "Falso positivo",
        "needs_more_info": "Falta información"}
SOURCE = {"siem": "el SIEM en directo", "manual": "«En directo» (alerta pegada a mano)"}
RUNTIME = ("executed_actions", "failed_actions", "human_decisions", "vigia_disagrees")  # vienen de los registros de auditoría
BOOT = str(int(time.time()))


def _now() -> str:
    return T.iso(dt.datetime.now(T.UTC))


def _ts(r) -> float:
    return T.parse(r["created_at"]).timestamp()


class LiveDesk:
    def __init__(self, S: dict):
        self.S = S
        self.mu = threading.RLock()
        self.seq = 0
        self.tickets: dict[str, dict] = {}  # todos, también los fusionados (para que su número siga llevando a algún sitio)
        self.members: dict[str, str] = {}   # alerta -> ticket
        self.raw: dict[str, dict] = {}      # alerta tal como llegó (para reconstruir tras un reinicio)
        self.feed: list[dict] = []          # cambios recientes para la web
        self.rev = 0
        self.dirty = False
        threading.Thread(target=self._flusher, daemon=True, name="live-desk").start()

    # ------------------------------------------------------------------ lectura para la API
    def is_live(self, tid: str) -> bool:
        return tid in self.tickets

    def changes(self, since: int) -> dict:
        with self.mu:
            ev = [e for e in self.feed if e["rev"] > since][-60:]
            return {"boot": BOOT, "rev": self.rev, "events": ev,
                    "open": sum(1 for t in self.tickets.values() if not t.get("merged_into") and t.get("state") != "Cerrado"),
                    "total": sum(1 for t in self.tickets.values() if not t.get("merged_into"))}

    # ------------------------------------------------------------------ entrada: una alerta triada
    def ingest(self, raw: dict, r: dict, source: str) -> str:
        """Mete en la mesa una alerta ya triada. Devuelve el ticket en el que queda. Llamar con S["lock"] cogido."""
        S, aid = self.S, r["alert_id"]
        with self.mu:
            self.raw[aid] = raw
            S["results"][aid] = r
            S["live"][aid] = r
            prev = self.members.get(aid)
            if prev:
                prev = self._resolve(prev)
            core = CO._is_core(r)
            linked = self._linked_incidents(r, windowed=core)
            if core:
                was = prev if prev and self.tickets[prev]["kind"] != "incident" else None  # estaba en un lote o suelto
                targets = set(linked) | ({prev} if prev and not was else set())
                if not targets:
                    tid = self._open("incident", [aid], source)
                else:
                    main = min(targets, key=lambda t: self.tickets[t]["number"])
                    for other in sorted(targets - {main}, key=lambda t: self.tickets[t]["number"]):
                        self._merge(other, main)
                    tid = self._add(main, aid, source)
                if was:
                    self._remove(was, aid, into=tid)
                return tid
            if prev:
                return self._add(prev, aid, source)  # una alerta que ya estaba (el SIEM la ha ampliado): sigue en su ticket
            if r["verdict"] == "true_positive" and len(linked) == 1:
                return self._add(next(iter(linked)), aid, source)  # satélite: bloqueado o sin efecto, se adjunta al incidente
            if r.get("pattern"):
                for t in sorted(self.tickets.values(), key=lambda t: -t["number"]):
                    if (not t.get("merged_into") and t["kind"] == "batch" and t.get("pattern") == r["pattern"]
                            and abs(_ts(r) - T.parse(t["last_seen"]).timestamp()) <= BATCH_WINDOW_S):
                        return self._add(t["ticket_id"], aid, source)
                return self._open("batch", [aid], source, pattern=r["pattern"])
            return self._open("single", [aid], source)

    def note(self, tid: str, text: str, kind: str):
        """Algo que ha hecho una persona o Vigía sobre un ticket en directo (acción, decisión, discrepancia)."""
        with self.mu:
            t = self.tickets.get(tid)
            if not t:
                return
            self._hist(t, kind, text)
            self._refresh_state(t)
            self._emit(t, "actualizado", [text])

    def drop(self, source: str) -> int:
        """Retira los tickets de una fuente (las pruebas de «En directo»). Lo retirado queda en el historial."""
        S, ds = self.S, self.S["ds"]
        with self.mu:
            gone = [t for t in self.tickets.values() if t.get("source") == source]
            for t in gone:
                tid = t["ticket_id"]
                if not t.get("merged_into"):
                    self._hist(t, "retirado", "Retirado de la cola: era una prueba de «En directo»")
                    self._emit(t, "retirado", ["Retirado: era una prueba"])
                S["reports"].pop(tid, None)
                S["by_ticket"].pop(tid, None)
                for aid in t["alert_ids"]:
                    if self.members.get(aid) != tid:
                        continue
                    self.members.pop(aid, None)
                    self.raw.pop(aid, None)
                    S["results"].pop(aid, None)
                    S["live"].pop(aid, None)
                    a = ds.alerts.get(aid)
                    if a is not None and aid.startswith("ALR-LIVE-"):
                        for k in ds.alert_keys(a):
                            if aid in ds.alert_idx.get(k, []):
                                ds.alert_idx[k].remove(aid)
                        ds.alerts.pop(aid, None)
                self.tickets.pop(tid, None)
            ids = {t["ticket_id"] for t in gone}
            S["tickets"] = [t for t in S["tickets"] if t["ticket_id"] not in ids]
            self.dirty = True
            return sum(1 for t in gone if not t.get("merged_into"))

    # ------------------------------------------------------------------ agrupación incremental
    def _resolve(self, tid: str) -> str:
        seen = set()
        while self.tickets.get(tid, {}).get("merged_into") and tid not in seen:
            seen.add(tid)
            tid = self.tickets[tid]["merged_into"]
        return tid

    def _linked_incidents(self, r: dict, windowed: bool) -> set[str]:
        """Incidentes abiertos con los que comparte una clave de correlación (en su ventana, si la alerta es núcleo)."""
        res = self.S["results"]
        keys = set(CO._keys(r))
        t0 = _ts(r)
        out = set()
        for tid, t in self.tickets.items():
            if t.get("merged_into") or t["kind"] != "incident":
                continue
            for a in t["alert_ids"]:
                o = res.get(a)
                if a == r["alert_id"] or not o or not CO._is_core(o):
                    continue
                okeys = set(CO._keys(o))
                if f"alert:{a}" in keys or f"alert:{r['alert_id']}" in okeys:
                    out.add(tid)
                    break
                shared = [k for k in keys & okeys if not k.startswith("alert:")]
                if any(not windowed or abs(t0 - _ts(o)) <= CO.WINDOWS.get(k.split(":", 1)[0], CO.DEFAULT_WINDOW_DAYS) * 86400 for k in shared):
                    out.add(tid)
                    break
        return out

    def _open(self, kind: str, aids: list[str], source: str, pattern: str = "") -> str:
        self.seq += 1
        tid = f"{PREFIX}{self.seq:04d}"
        now = _now()
        t = {"ticket_id": tid, "number": self.seq, "kind": kind, "alert_ids": list(aids), "pattern": pattern, "source": source,
             "opened_at": now, "updated_at": now, "history": [], "state": ""}
        self.tickets[tid] = t
        for a in aids:
            self.members[a] = tid
        built = self._rebuild(tid)
        r = self.S["results"][aids[0]]
        line = (f"Abierto por la IA con la alerta {aids[0]} ({r['rule_id']}), que llega desde {SOURCE.get(source, source)}: "
                f"{VERD[built['verdict']].lower()}, severidad {SEVW[built['severity']]}, prioridad {built['priority']['score']}")
        self._hist(built, "abierto", line)
        if built["escalation"]["escalate"]:
            self._hist(built, "n2", f"Sube a {built['escalation'].get('to') or 'N2'}: {built['escalation'].get('reason', '')}".rstrip(": "))
        self._refresh_state(built, quiet=True)
        self._emit(built, "nuevo", [line])
        return tid

    def _add(self, tid: str, aid: str, source: str) -> str:
        t = self.tickets[tid]
        before = self._snap(t)
        new = aid not in t["alert_ids"]
        if new:
            t["alert_ids"].append(aid)
        self.members[aid] = tid
        built = self._rebuild(tid)
        r = self.S["results"][aid]
        diff = self._diff(before, built)
        if new:
            self._hist(built, "alerta", f"Se suma la alerta {aid} ({r['rule_id']}): {r['title']}")
        elif diff:
            self._hist(built, "alerta", f"La alerta {aid} se ha ampliado con eventos nuevos y la IA la ha vuelto a triar")
        for ln in diff:
            self._hist(built, "cambio", ln)
        st = built.get("state")
        self._refresh_state(built)
        lines = ([f"+1 alerta: {r['title']}"] if new else []) + diff + ([f"Estado: {built['state']}"] if built.get("state") != st else [])
        self._emit(built, "actualizado", lines)  # sin líneas: la web solo refresca, sin avisar
        return tid

    def _remove(self, tid: str, aid: str, into: str):
        """La alerta pasa a otro ticket (un lote que resulta ser parte de un incidente)."""
        t = self.tickets[tid]
        if aid in t["alert_ids"]:
            t["alert_ids"].remove(aid)
        self._hist(t, "fusion", f"La alerta {aid} pasa a {into}, que es el incidente al que pertenece")
        if not t["alert_ids"]:
            t["merged_into"] = into
            t["state"] = "Fusionado"
            self._emit(t, "fusionado", [f"Fusionado en {into}"])
            self._unlist(tid)
            return
        self._rebuild(tid)
        self._emit(self.tickets[tid], "actualizado", [])

    def _merge(self, src: str, dst: str):
        a, b = self.tickets[src], self.tickets[dst]
        moved = [x for x in a["alert_ids"] if x not in b["alert_ids"]]
        b["alert_ids"].extend(moved)
        for x in a["alert_ids"]:
            self.members[x] = dst
        for k in ("executed_actions", "failed_actions", "human_decisions"):  # lo que hizo una persona sobre el antiguo no se pierde
            b[k] = (b.get(k) or []) + [x for x in a.get(k) or [] if x not in (b.get(k) or [])]
        a["merged_into"] = dst
        a["state"] = "Fusionado"
        self._hist(a, "fusion", f"Fusionado en {dst}: una alerta nueva demuestra que es el mismo ataque")
        self._emit(a, "fusionado", [f"Fusionado en {dst}"])
        self._unlist(src)
        before = self._snap(b)
        built = self._rebuild(dst)
        lines = [f"Absorbe {src} ({len(moved)} alerta{'s' if len(moved) != 1 else ''}): una alerta nueva demuestra que es el mismo ataque"] + self._diff(before, built)
        for ln in lines:
            self._hist(built, "fusion", ln)

    def _unlist(self, tid: str):
        S = self.S
        S["tickets"] = [t for t in S["tickets"] if t["ticket_id"] != tid]
        S["reports"].pop(tid, None)
        S["by_ticket"][tid] = self.tickets[tid]  # su número sigue abriendo algo: el ticket fusionado, que apunta al bueno
        self.dirty = True

    def _rebuild(self, tid: str) -> dict:
        """Rehace el contenido del ticket con sus alertas, sin cambiarle el número ni perder lo que ya ha pasado."""
        S = self.S
        old = self.tickets[tid]
        res = {a: S["results"][a] for a in old["alert_ids"] if a in S["results"]}
        g = {"kind": old["kind"], "alert_ids": sorted(res, key=lambda a: res[a]["created_at"]), "pattern": old.get("pattern", "")}
        t = CO.build_ticket(tid, g, res)
        PR.annotate(res, [t])
        for k in ("number", "source", "opened_at", "history", "state", "merged_into") + RUNTIME:
            if k in old:
                t[k] = old[k]
        t["executed_actions"] = old.get("executed_actions") or []
        t["updated_at"] = _now()
        for a in t["alert_ids"]:
            res[a]["ticket_id"] = tid
        self.tickets[tid] = t
        if t["kind"] == "incident" and t["escalation"]["escalate"]:
            S["reports"][tid] = INV.build_report(t, res, S["ds"])
        else:
            S["reports"].pop(tid, None)
        S["by_ticket"][tid] = t
        S["tickets"] = [x for x in S["tickets"] if x["ticket_id"] != tid] + [t]
        self.dirty = True
        return t

    # ------------------------------------------------------------------ historial, estado y avisos
    @staticmethod
    def _snap(t: dict) -> dict:
        return {"severity": t["severity"], "verdict": t["verdict"], "escalate": t["escalation"]["escalate"],
                "to": t["escalation"].get("to", ""), "priority": (t.get("priority") or {}).get("score", 0)}

    def _diff(self, a: dict, t: dict) -> list[str]:
        b = self._snap(t)
        out = []
        if a["severity"] != b["severity"]:
            rank = list(SEVW)
            verb = "Sube" if rank.index(b["severity"]) < rank.index(a["severity"]) else "Baja"
            out.append(f"{verb} de severidad: {SEVW[a['severity']]} → {SEVW[b['severity']]} (prioridad {a['priority']} → {b['priority']})")
        if a["verdict"] != b["verdict"]:
            out.append(f"Cambia el veredicto: {VERD[a['verdict']].lower()} → {VERD[b['verdict']].lower()}")
        if b["escalate"] and not a["escalate"]:
            out.append(f"Sube a {b['to'] or 'N2'}: {t['escalation'].get('reason', '')}".rstrip(": "))
        return out

    def _refresh_state(self, t: dict, quiet: bool = False):
        S = self.S
        if t.get("merged_into"):
            return
        w = WF.build(t, S["results"], S["reports"].get(t["ticket_id"]), S.get("autonomy", "asistido"))
        if w["state"] != t.get("state"):
            if t.get("state") or not quiet:
                self._hist(t, "estado", f"Estado: {w['state']} (le toca a {w['waiting_for']})")
            else:
                self._hist(t, "estado", f"Estado inicial: {w['state']} (le toca a {w['waiting_for']})")
            t["state"] = w["state"]
        self.dirty = True

    def _hist(self, t: dict, kind: str, text: str):
        e = {"t": _now(), "kind": kind, "what": text}
        t.setdefault("history", []).append(e)
        os.makedirs(DIR, exist_ok=True)
        with open(HISTORY, "a", encoding="utf-8") as f:  # solo añadir: la auditoría del ticket
            f.write(json.dumps({"ticket_id": t["ticket_id"], **e}, ensure_ascii=False) + "\n")

    def _emit(self, t: dict, typ: str, lines: list[str]):
        self.rev += 1
        self.feed.append({"rev": self.rev, "t": _now(), "type": typ, "ticket_id": t["ticket_id"], "title": t.get("title", ""),
                          "severity": t.get("severity"), "verdict": t.get("verdict"), "escalate": bool((t.get("escalation") or {}).get("escalate")),
                          "state": t.get("state", ""), "n": len(t.get("alert_ids") or []), "lines": lines[:4], "merged_into": t.get("merged_into")})
        del self.feed[:-300]

    # ------------------------------------------------------------------ disco
    def _flusher(self):
        while True:
            time.sleep(1.0)
            if self.dirty:
                try:
                    self.save()
                except Exception as ex:  # nunca tumbar el servidor por no poder guardar
                    print("[tickets en directo] no se pudo guardar:", ex)

    def save(self):
        with self.mu:
            self.dirty = False
            tks = [{k: v for k, v in t.items() if k not in RUNTIME} for t in self.tickets.values()]
            data = {"seq": self.seq, "saved_at": _now(), "tickets": tks, "alerts": self.raw,
                    "results": {a: self.S["results"][a] for a in self.members if a in self.S["results"]}}
            blob = json.dumps(data, ensure_ascii=False, default=str)
        os.makedirs(DIR, exist_ok=True)
        tmp = STATE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(blob)
        os.replace(tmp, STATE)

    def load(self) -> int:
        """Recupera los tickets en directo de la sesión anterior (con S["lock"] o antes de servir peticiones)."""
        S, ds = self.S, self.S["ds"]
        seq_hist = 0
        if os.path.exists(HISTORY):  # el número nunca se repite, aunque el estado no llegara a guardarse
            for line in open(HISTORY, encoding="utf-8"):
                m = re.search(r'"ticket_id": "' + PREFIX + r'(\d+)"', line)
                if m:
                    seq_hist = max(seq_hist, int(m.group(1)))
        if not os.path.exists(STATE):
            self.seq = seq_hist
            return 0
        d = json.load(open(STATE, encoding="utf-8"))
        with self.mu:
            self.seq = max(int(d.get("seq") or 0), seq_hist)
            for aid, raw in (d.get("alerts") or {}).items():
                self.raw[aid] = raw
                if aid not in ds.alerts:
                    ds.alerts[aid] = raw
                    for k in ds.alert_keys(raw):
                        if aid not in ds.alert_idx[k]:
                            ds.alert_idx[k].append(aid)
            for aid, r in (d.get("results") or {}).items():
                S["results"][aid] = r
                S["live"][aid] = r
            for t in d.get("tickets") or []:
                t["executed_actions"] = []
                self.tickets[t["ticket_id"]] = t
                S["by_ticket"][t["ticket_id"]] = t
                if t.get("merged_into"):
                    continue
                for a in t["alert_ids"]:
                    self.members[a] = t["ticket_id"]
                S["tickets"].append(t)
                if t["kind"] == "incident" and t["escalation"]["escalate"]:
                    res = {a: S["results"][a] for a in t["alert_ids"] if a in S["results"]}
                    S["reports"][t["ticket_id"]] = INV.build_report(t, res, ds)
        return sum(1 for t in self.tickets.values() if not t.get("merged_into"))
