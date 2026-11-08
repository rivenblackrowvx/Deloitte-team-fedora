"""Conector con un SIEM en directo: la IA del SOC tría, en tiempo real, cada alerta que genera el SIEM.

Escucha el SIEM por SSE (/api/stream: el mini SIEM del laboratorio, o cualquiera con la misma API). Con cada alerta nueva o que
cambia:
  1. trae sus eventos (/api/eventos) y los añade a los logs en memoria, igual que los logs nuevos de la defensa (el dataset no se toca);
  2. la tría con el mismo motor que el resto del SOC (veredicto, severidad con la matriz de la política, traza, acciones);
  3. agrupa las alertas del SIEM entre sí en tickets TKT-LIVE-SIEM-…: salen en la Cola y en «En directo», pero no cuentan en las
     cifras del panel, que son las del dataset.

Si no hay SIEM, espera en silencio y reintenta. Configuración: TARVIA_SIEM_URL (por defecto http://127.0.0.1:8099; «off» lo apaga).
"""
from __future__ import annotations

import json
import os
import threading
import time

import requests

from soc import correlate as CO, defensa as DEF, engine, investigate as INV, priority as PR
from soc.tools import Toolkit

URL = os.environ.get("TARVIA_SIEM_URL", "http://127.0.0.1:8099").rstrip("/")
PREFIX = "TKT-LIVE-SIEM-"
KEEP = 300  # alertas del SIEM que se recuerdan (las más recientes)


class SiemLink:
    def __init__(self, S: dict):
        self.S = S
        self.state = {"url": URL, "connected": False, "since": None, "error": "", "events": 0, "triaged": 0, "last": None}
        self.order: list[str] = []   # IDs de alertas del SIEM, la más reciente primero
        self.siem: dict[str, dict] = {}  # ID -> la alerta tal como la da el SIEM (con su criticidad y el comentario de su Vigía)
        self.sig: dict[str, str] = {}    # ID -> huella de lo que obliga a volver a triar
        self.mu = threading.Lock()

    # ------------------------------------------------------------------ conexión
    def start(self):
        if URL.lower() in ("off", "no", "0", ""):
            self.state["error"] = "desactivado (TARVIA_SIEM_URL=off)"
            return
        threading.Thread(target=self._run, daemon=True, name="siem-link").start()

    def _run(self):
        wait = 1
        while True:
            try:
                st = requests.get(URL + "/api/state", timeout=3).json()
                for a in reversed(st.get("alerts", [])):  # lo que ya tenía el SIEM al conectar
                    self.on_alert(a)
                with requests.get(URL + "/api/stream", stream=True, timeout=(3, 40)) as r:
                    self.state.update(connected=True, since=time.time(), error="")
                    wait = 1
                    for line in r.iter_lines(decode_unicode=True):
                        if not line or not line.startswith("data: "):
                            continue
                        d = json.loads(line[6:])
                        try:
                            if d.get("type") == "alert":
                                self.on_alert(d["alert"])
                            elif d.get("type") == "ai" and d.get("state") == "done" and d.get("id") in self.siem:
                                self.siem[d["id"]]["_ai"] = d.get("text", "")
                        except Exception as ex:  # una alerta rara no corta la escucha
                            self.state["error"] = f"{type(ex).__name__}: {ex}"[:200]
            except Exception as ex:
                self.state.update(connected=False, error=type(ex).__name__)
            time.sleep(wait)
            wait = min(30, wait * 2)

    # ------------------------------------------------------------------ cada alerta
    def on_alert(self, a: dict):
        aid = a.get("alert_id")
        if not aid or not a.get("rule_id"):
            return
        sig = json.dumps([a.get("severity"), a.get("rule_name"), sorted(a.get("related_events") or []), a.get("evidence")], sort_keys=True, default=str)
        with self.mu:
            first = aid not in self.siem
            self.siem[aid] = {**self.siem.get(aid, {}), **a}
            if first:
                self.order.insert(0, aid)
                for old in self.order[KEEP:]:
                    self.siem.pop(old, None)
                    self.sig.pop(old, None)
                del self.order[KEEP:]
            if self.sig.get(aid) == sig:
                return  # solo ha cambiado algo que no afecta al triaje (contadores, el texto de su Vigía)
            self.sig[aid] = sig
        self._ingest(a)
        self._triage(a)

    def _ingest(self, a: dict):
        """Trae del SIEM los eventos de la alerta que aún no tiene el SOC y los añade a sus logs en memoria."""
        ds = self.S["ds"]
        need = [i for i in a.get("related_events") or [] if i not in ds.by_id]
        if not need:
            return
        try:
            evs = requests.get(URL + "/api/eventos", params={"ids": ",".join(need)}, timeout=3).json().get("events", [])
        except (requests.RequestException, ValueError):
            return
        by_src: dict[str, list] = {}
        for x in evs:
            by_src.setdefault(x["src"], []).append(x["event"])
        with self.S["lock"]:
            for src, rows in by_src.items():
                try:
                    r = DEF.add_logs(ds, src, "\n".join(json.dumps(e, ensure_ascii=False) for e in rows), "siem en directo", persist=False)
                    self.state["events"] += r["added"]
                except ValueError:
                    continue

    def _triage(self, a: dict):
        S, ds = self.S, self.S["ds"]
        aid = a["alert_id"]
        raw = json.loads(json.dumps({k: v for k, v in a.items() if not k.startswith("_")}, default=str))
        with S["lock"]:
            ds.alerts[aid] = raw
            for k in ds.alert_keys(raw):
                if aid not in ds.alert_idx[k]:
                    ds.alert_idx[k].append(aid)
            r = engine.triage(raw, Toolkit(ds)).to_dict()
            r["siem"] = True
            S["results"][aid] = r
            S["live"][aid] = r
            self._regroup()
        self.state["triaged"] += 1
        self.state["last"] = time.time()

    def _regroup(self):
        """Agrupa las alertas del SIEM entre sí (un atacante que escanea, ataca la web y prueba contraseñas es un solo incidente)."""
        S = self.S
        res = {aid: S["results"][aid] for aid in self.siem if aid in S["results"]}
        old = [t for t in S["tickets"] if t["ticket_id"].startswith(PREFIX)]
        done = {}  # lo que ya hizo una persona sobre un ticket anterior no se pierde al reagrupar
        for t in old:
            for aid in t["alert_ids"]:
                done[aid] = (t.get("executed_actions") or [], t.get("human_decisions") or [])
            S["by_ticket"].pop(t["ticket_id"], None)
            S["reports"].pop(t["ticket_id"], None)
        S["tickets"] = [t for t in S["tickets"] if not t["ticket_id"].startswith(PREFIX)]
        tks = [CO.build_ticket(f"{PREFIX}{i:02d}", g, res) for i, g in enumerate(CO.group(res), 1)]
        PR.annotate(res, tks)
        for t in tks:
            for aid in t["alert_ids"]:
                res[aid]["ticket_id"] = t["ticket_id"]
                acts, hums = done.get(aid, ([], []))
                t["executed_actions"] = list({json.dumps(x, sort_keys=True): x for x in (t.get("executed_actions") or []) + acts}.values())
                t["human_decisions"] = list({json.dumps(x, sort_keys=True): x for x in (t.get("human_decisions") or []) + hums}.values())
            S["tickets"].append(t)
            S["by_ticket"][t["ticket_id"]] = t
            if t["kind"] == "incident" and t["escalation"]["escalate"]:
                S["reports"][t["ticket_id"]] = INV.build_report(t, res, S["ds"])

    # ------------------------------------------------------------------ para la web
    def items(self, limit: int = 60) -> list[dict]:
        out = []
        with self.mu:
            ids = list(self.order[:limit])
        for aid in ids:
            a, r = self.siem.get(aid) or {}, self.S["results"].get(aid)
            out.append({"alert_id": aid, "created_at": a.get("created_at"), "rule_id": a.get("rule_id"), "siem_rule_name": a.get("rule_name"),
                        "src": ((a.get("entities") or {}).get("ips") or [""])[0], "siem_severity": a.get("severity"), "siem_score": a.get("_score"),
                        "updates": a.get("_n", 1), "updated": a.get("_updated"), "triaged": bool(r),
                        **({"verdict": r["verdict"], "severity": r["severity"], "title": r["title"], "confidence": r["confidence"],
                            "priority": (r.get("priority") or {}).get("score"), "escalate": r["escalation"]["escalate"], "ticket_id": r.get("ticket_id")} if r else {})})
        return out

    def status(self) -> dict:
        return {**self.state, "alerts": len(self.siem), "items": self.items()}
