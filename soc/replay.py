"""Reproducción en tiempo real: los logs y las alertas, en orden cronológico, como si estuvieran llegando.

Regla de oro: la IA no puede ver el futuro. Cada alerta se tría en el instante en que llega, con una vista del dataset
que solo contiene lo ocurrido hasta ese segundo (CausalView). Si después llega evidencia nueva, el caso se reevalúa:
a las 24 h (seguimiento) o, como muy tarde, en la revisión final con todo el periodo, que coincide con el triaje por lotes.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import os
import threading
import time

from . import correlate as CO, engine, timeutil as T
from .data import LOG_SOURCES
from .tools import Toolkit

HERE = os.path.dirname(__file__)
CACHE = os.path.abspath(os.path.join(HERE, "..", "out", "cache", "replay_v1.json.gz"))
BUCKET_S = 600  # caudal de logs por fuente en tramos de 10 minutos
NOT_TRIAGE = {"llm.py", "defensa.py", "checklist.py", "priority.py", "simulate.py", "workflow.py", "__main__.py"}  # no cambian el triaje: no invalidan la caché
SEV = ["informational", "low", "medium", "high", "critical"]
VER = ["true_positive", "benign_true_positive", "false_positive", "needs_more_info"]


class CausalView:
    """El dataset tal como se veía en el instante `now`: nada posterior existe todavía."""

    def __init__(self, ds, now: dt.datetime):
        self._ds = ds
        self.now = now
        self._ts = now.timestamp()
        day = T.local(now).date().isoformat()
        iso = T.iso(now)
        # Lo que tiene fecha tampoco existe antes de tiempo: informes de sandbox, vulnerabilidades, RRHH e inteligencia
        self.sandbox = {k: v for k, v in ds.sandbox.items() if str(v.get("analyzed_at") or "") <= iso}
        self.vulns = {h: [v for v in vs if str(v.get("detectada") or "") <= day] for h, vs in ds.vulns.items()}
        self.hr = {u: [e for e in es if str(e.get("fecha") or "") <= day] for u, es in ds.hr.items()}
        self.ti = {k: v for k, v in ds.ti.items() if str(v.get("first_seen") or "") <= day}

    def __getattr__(self, k):
        return getattr(self._ds, k)

    def query(self, key, t0=None, t1=None, src=None, limit=None):
        if t1 is None or t1 > self.now:
            t1 = self.now
        return self._ds.query(key, t0, t1, src, limit)

    def range(self, src, t0, t1):
        return self._ds.range(src, t0, min(t1, self.now))

    def event(self, eid):
        e = self._ds.event(eid)
        # 10 min de margen: el SIEM a veces sella la alerta un poco antes que sus propios eventos
        return e if e is not None and e["_ts"] <= self._ts + 600 else None


def triage_at(ds, alert: dict, when: dt.datetime) -> dict:
    """Triaje de una alerta con la información disponible en `when`."""
    tk = Toolkit(CausalView(ds, when))
    a = json.loads(json.dumps(alert))  # el motor normaliza la alerta: trabajar sobre una copia
    return engine.triage(a, tk).to_dict()


def _code_stamp(ds) -> str:
    h = hashlib.sha1()
    for root, _, files in os.walk(HERE):
        for f in sorted(files):
            if f.endswith(".py") and f not in NOT_TRIAGE:
                with open(os.path.join(root, f), "rb") as fh:
                    h.update(fh.read())
    h.update(repr(getattr(ds, "_stamp", "")).encode())
    return h.hexdigest()[:16]


def _key(r):
    return (r["verdict"], r["severity"], bool(r["escalation"]["escalate"]))


class Replay:
    """Precalcula la línea temporal (en segundo plano) y la sirve a la interfaz."""

    def __init__(self, ds, results: dict, tickets: list[dict]):
        self.ds, self.results, self.tickets = ds, results, tickets
        self.ready, self.progress, self.error = False, 0.0, ""
        self.data = None
        self.lock = threading.Lock()

    def start(self):
        threading.Thread(target=self._build_safe, daemon=True).start()

    def _build_safe(self):
        try:
            self._build()
        except Exception as ex:  # nunca tumbar el servidor por la reproducción
            import traceback
            traceback.print_exc()
            self.error = f"{type(ex).__name__}: {ex}"

    def _build(self):
        stamp = _code_stamp(self.ds)
        if os.path.exists(CACHE):
            try:
                with gzip.open(CACHE, "rt", encoding="utf-8") as f:
                    d = json.load(f)
                if d.get("stamp") == stamp and len(d["alerts"]) == len(self.results):
                    self.data, self.ready, self.progress = d, True, 1.0
                    print("[replay] línea temporal desde caché")
                    return
            except Exception:
                pass
        t0 = time.time()
        ds = self.ds
        tix = {t["ticket_id"]: i for i, t in enumerate(self.tickets)}
        alert_ticket = {a: t["ticket_id"] for t in self.tickets for a in t["alert_ids"]}
        order = [a for a in ds.alert_order if a in self.results]
        end = max(T.parse(ds.alerts[a]["created_at"]) for a in order)
        rows, changed = [], 0
        # Para la reevaluación: qué alertas comparten entidad o IOC con cada una (llegan después = evidencia nueva)
        by_key = {}
        for aid in order:
            for k in self.results[aid].get("links") or []:
                by_key.setdefault(k, []).append(aid)
        link_alerts = {aid: sorted({x for k in self.results[aid].get("links") or [] if len(by_key.get(k, ())) <= 200 for x in by_key[k] if x != aid},
                                   key=lambda x: ds.alerts[x]["created_at"]) for aid in order}
        seen_key = {}  # clave -> [(t, alerta núcleo)] llegadas hasta ahora
        for k, aid in enumerate(order):
            a = ds.alerts[aid]
            t_arr = T.parse(a["created_at"])
            arr = triage_at(ds, a, t_arr)
            fin = self.results[aid]
            # Con qué alertas anteriores se une, sabiendo solo lo que se sabía al llegar
            joins = []
            if CO._is_core(arr):
                for key in CO._keys(arr):
                    if key.startswith("alert:"):
                        joins.append(key.split(":", 1)[1])
                        continue
                    prev = seen_key.setdefault(key, [])
                    typ = key.split(":", 1)[0]
                    win = CO.WINDOWS.get(typ, CO.DEFAULT_WINDOW_DAYS) * 86400
                    if prev and (len(prev) <= CO.HUB_LIMIT or typ == "sender") and t_arr.timestamp() - prev[-1][0] <= win:
                        joins.append(prev[-1][1])
                    prev.append((t_arr.timestamp(), aid))
            row = {"t": int(t_arr.timestamp()), "id": aid, "rule": a.get("rule_id"), "tk": tix.get(alert_ticket.get(aid), -1),
                   "a": [VER.index(arr["verdict"]), SEV.index(arr["severity"]), int(arr["escalation"]["escalate"]), round(arr["confidence"], 2)],
                   "at": arr["title"][:140]}
            if CO._is_core(arr):
                row["g"] = sorted(set(joins))[:6]  # agrupación causal: la interfaz une estas alertas al llegar
            if _key(arr) != _key(fin):
                changed += 1
                when, why = self._reevaluate(a, t_arr, end, fin, link_alerts)
                row["c"] = {"t": int(when.timestamp()), "why": why, "f": [VER.index(fin["verdict"]), SEV.index(fin["severity"]), int(fin["escalation"]["escalate"]), round(fin["confidence"], 2)],
                            "ft": fin["title"][:140]}
            rows.append(row)
            if k % 200 == 0:
                self.progress = round(k / len(order), 3)
        # caudal de logs por fuente
        tmin = min(r["t"] for r in rows) - 3600
        tmax = max(r["t"] for r in rows) + 3600
        nb = (tmax - tmin) // BUCKET_S + 1
        buckets = {}
        for src in LOG_SOURCES:
            arr_ = [0] * nb
            for ts in ds.src_ts.get(src, []):
                b = int((ts - tmin) // BUCKET_S)
                if 0 <= b < nb:
                    arr_[b] += 1
            buckets[src] = arr_
        tickets = [{"id": t["ticket_id"], "title": t["title"].split(" ⟶ ").pop()[:150], "kind": t["kind"], "severity": t["severity"],
                    "escalate": t["escalation"]["escalate"], "n": len(t["alert_ids"])} for t in self.tickets]
        d = {"stamp": stamp, "tmin": tmin, "tmax": tmax, "bucket_s": BUCKET_S, "buckets": buckets, "alerts": rows, "tickets": tickets,
             "sev": SEV, "ver": VER, "changed": changed, "built_s": round(time.time() - t0, 1),
             "catalog": {k: v["nombre"] for k, v in ds.catalog.items()}}
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        with gzip.open(CACHE, "wt", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        self.data, self.ready, self.progress = d, True, 1.0
        print(f"[replay] línea temporal lista en {d['built_s']} s; {changed} alertas cambian al llegar evidencia nueva")

    def _reevaluate(self, a, t_arr, end, fin, link_alerts):
        """Primer momento en que la evidencia disponible ya lleva al veredicto final: al llegar una alerta relacionada
        (misma entidad o IOC) o en el seguimiento diario. Si no, en la revisión final con todo el periodo."""
        ds = self.ds
        cands = []
        for x in link_alerts.get(a["alert_id"], [])[:40]:
            tx = T.parse(ds.alerts[x]["created_at"])
            if t_arr < tx <= end:
                cands.append((tx, f"al llegar la alerta relacionada {x} ({ds.alerts[x].get('rule_id')})"))
        d = 1
        while t_arr + dt.timedelta(days=d) < end and d <= 30:
            cands.append((t_arr + dt.timedelta(days=d), f"seguimiento diario (día {d})"))
            d += 1
        for when, why in sorted(cands, key=lambda c: c[0]):
            if _key(triage_at(ds, a, when)) == _key(fin):
                return when, why
        return end, "revisión final con todo el periodo"

    def status(self):
        return {"ready": self.ready, "progress": self.progress, "error": self.error,
                "changed": (self.data or {}).get("changed"), "tmin": (self.data or {}).get("tmin"), "tmax": (self.data or {}).get("tmax")}

    def events(self, t0: int, t1: int, limit: int = 40):
        """Eventos crudos en [t0, t1] (muestreados si son muchos), descritos en una línea."""
        from .investigate import describe
        a, b = dt.datetime.fromtimestamp(t0, T.UTC), dt.datetime.fromtimestamp(t1, T.UTC)
        evs = []
        for src in LOG_SOURCES:
            evs += self.ds.range(src, a, b)
        total = len(evs)
        evs.sort(key=lambda e: e["_ts"])
        if total > limit:
            step = total / limit
            evs = [evs[int(i * step)] for i in range(limit)]
        return {"total": total, "items": [{"t": e.get("timestamp"), "src": e["_src"], "id": e.get("event_id"), "d": describe(e)[:200]} for e in evs]}
