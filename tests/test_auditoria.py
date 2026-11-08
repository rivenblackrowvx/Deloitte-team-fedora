"""La auditoría es de solo añadir: el reinicio de la demo no borra acciones ni decisiones firmadas, y la web se cuadra
con el registro de la API simulada. No toca los ficheros reales: trabaja con copias temporales.

Uso:  python -m tests.test_auditoria      (sale con código 1 si algo falla)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading

import requests

import server.app as A
from server import live_desk as LD


class _DS:  # lo mínimo del dataset que usa _drop_live
    def __init__(self):
        self.alerts = {"ALR-LIVE-ABC123": {"alert_id": "ALR-LIVE-ABC123"}}
        self.alert_idx = {"host:X": ["ALR-LIVE-ABC123"]}

    def alert_keys(self, a):
        return ["host:X"]


def main():
    fails = []
    tmp = tempfile.mkdtemp()
    A.ACTIONS_LOG, A.DECISIONS_LOG = os.path.join(tmp, "acciones.jsonl"), os.path.join(tmp, "decisiones.jsonl")
    act = {"ticket_id": "TKT-INC-0004", "action": "isolate_host", "target": "WS-BCN-1770", "approval_token": "APR-x", "approver": "N2"}
    dec = {"ticket_id": "TKT-INC-0011", "decision": "confirm", "analyst": "Artur"}
    for p, rec in ((A.ACTIONS_LOG, act), (A.DECISIONS_LOG, dec)):
        with open(p, "w", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    before = {p: open(p, encoding="utf-8").read() for p in (A.ACTIONS_LOG, A.DECISIONS_LOG)}
    real = {"ticket_id": "TKT-INC-0004", "executed_actions": [dict(act)], "human_decisions": [], "alert_ids": []}
    live = {"ticket_id": "TKT-LIVE-0001", "number": 1, "source": "manual", "executed_actions": [], "alert_ids": ["ALR-LIVE-ABC123"]}
    siem = {"ticket_id": "TKT-LIVE-0002", "number": 2, "source": "siem", "executed_actions": [], "alert_ids": ["ALR-LAB-1"]}
    A.S.update(lock=threading.Lock(), ds=_DS(), tickets=[real, live, siem], by_ticket={t["ticket_id"]: t for t in (real, live, siem)},
               reports={"TKT-LIVE-0001": {"ticket_id": "TKT-LIVE-0001"}}, results={"ALR-LIVE-ABC123": {}, "ALR-LAB-1": {}},
               live={"ALR-LIVE-ABC123": {}, "ALR-LAB-1": {}})
    LD.DIR = os.path.join(tmp, "tickets_en_directo")  # la mesa de tickets en directo, también en una carpeta temporal
    LD.STATE, LD.HISTORY = os.path.join(LD.DIR, "estado.json"), os.path.join(LD.DIR, "historial.jsonl")
    desk = A.S["desk"] = LD.LiveDesk(A.S)
    for t in (live, siem):
        desk.tickets[t["ticket_id"]] = t
        desk.members[t["alert_ids"][0]] = t["ticket_id"]

    r = A.demo_reset()
    if r.get("live_tickets_removed") != 1:
        fails.append(f"el reinicio debería quitar 1 ticket de «En directo»: {r}")
    if "TKT-LIVE-0002" not in A.S["by_ticket"] or "ALR-LAB-1" not in A.S["results"]:
        fails.append("el reinicio ha quitado un ticket del SIEM en directo, que es vigilancia real")
    for p, txt in before.items():
        if not os.path.exists(p) or open(p, encoding="utf-8").read() != txt:
            fails.append(f"el reinicio ha tocado la auditoría: {os.path.basename(p)}")
    if A.S["by_ticket"]["TKT-INC-0004"]["executed_actions"] != [act]:
        fails.append("el reinicio ha quitado acciones ejecutadas de un ticket")
    if "TKT-LIVE-0001" in A.S["reports"] or "ALR-LIVE-ABC123" in A.S["ds"].alerts or "TKT-LIVE-0001" in A.S["by_ticket"]:
        fails.append("quedan restos de «En directo» (informe o alerta) tras el reinicio")

    try:  # cuadre con la API simulada: solo si está arrancada
        log = requests.get(A.MOCK_API + "/containment/log", timeout=2).json()
    except Exception:
        log = None
    if log:
        e = log[0]
        t = {"ticket_id": e["ticket_id"], "executed_actions": [], "alert_ids": []}
        A.S["by_ticket"] = {t["ticket_id"]: t}
        n1, n2 = A._reconcile_mock(), A._reconcile_mock()
        if n1 < 1 or n2 != 0:
            fails.append(f"el cuadre con la API simulada debería recuperar y no duplicar ({n1}, {n2})")
    if log is not None:  # una acción rechazada por la API (aislar un PLC) no puede quedar como hecha
        t = {"ticket_id": "TKT-TEST-0001", "executed_actions": [], "alert_ids": [], "recommended_actions": []}
        A.S["by_ticket"] = {t["ticket_id"]: t}
        rec = A.execute_action("TKT-TEST-0001", {"action": "isolate_host", "api": "isolate_host", "target": "PLC-SORT01", "requires_approval": True, "approver": "test"})
        if rec.get("ok") or t["executed_actions"]:
            fails.append(f"una acción rechazada por la API se ha marcado como hecha: {rec.get('result')}")
    print("auditoría: reinicio sin borrar, limpieza de «En directo»" + (", cuadre con la API simulada y acciones rechazadas" if log else " (API simulada apagada: cuadre no comprobado)"))
    if fails:
        print("FALLOS:\n  " + "\n  ".join(fails))
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
