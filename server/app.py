"""API + UI de la demo. Arranque:  uvicorn server.app:app --port 8080   (y la API simulada del SOC en el 8000)

Contrato JSON pensado para que el equipo pueda rehacer la UI sin tocar el motor (ver docs/API.md).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import threading
import uuid

import requests
from fastapi import FastAPI, HTTPException, Body
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from soc import engine, pipeline, correlate as CO, investigate as INV, llm, workflow as WF, simulate as SIM, replay as RP, defensa as DEF  # noqa: E402
from soc import timeutil as T  # noqa: E402
from soc import priority as PR  # noqa: E402
from soc.data import Dataset  # noqa: E402
from soc.tools import Toolkit  # noqa: E402
from server import siem_link as SL  # noqa: E402
from server import live_desk as LD  # noqa: E402

MOCK_API = os.environ.get("TARVIA_MOCK_API", "http://127.0.0.1:8000")
OUT = os.path.join(ROOT, "out")
ACTIONS_LOG = os.path.join(OUT, "actions_log.jsonl")
DECISIONS_LOG = os.path.join(OUT, "human_decisions.jsonl")

app = FastAPI(title="Tarvia SOC · Triaje N1 con IA", version="1.0")
from fastapi.middleware.gzip import GZipMiddleware  # noqa: E402
app.add_middleware(GZipMiddleware, minimum_size=2048)


@app.middleware("http")
async def _ui_no_cache(request, call_next):
    """La web (app.js, index.html) se revalida siempre: tras un pull o un reinicio, F5 trae la versión nueva."""
    resp = await call_next(request)
    if not request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp
S = {"ds": None, "results": {}, "tickets": [], "by_ticket": {}, "reports": {}, "metrics": {}, "live": {}, "lock": threading.Lock(), "autonomy": "asistido"}


def _load():
    ds = Dataset.load()
    results, tickets, reports, metrics = pipeline.run(ds, verbose=False, write=True)
    PR.annotate(results, tickets)
    S.update(ds=ds, results=results, tickets=tickets, by_ticket={t["ticket_id"]: t for t in tickets},
             reports={r["ticket_id"]: r for r in reports}, metrics=metrics)
    try:  # logs nuevos de la defensa (antes de la reproducción, que lee el dataset en segundo plano)
        S["defensa_logs"] = DEF.load_saved_logs(ds)
    except Exception as ex:
        S["defensa_logs"] = []
        print("[defensa] no se pudieron recuperar los logs:", ex)
    S["replay"] = RP.Replay(ds, results, tickets)
    S["replay"].start()  # en segundo plano: la web funciona mientras se prepara
    try:
        saved = DEF.load_saved()
        if saved:
            _apply_defensa(DEF.run(ds, saved, results))
            S["defensa"]["reviews"] = DEF.load_reviews()
            print(f"[defensa] {len(saved)} alertas de la defensa recuperadas de out/defensa/")
    except Exception as ex:
        print("[defensa] no se pudieron recuperar:", ex)
    S["desk"] = LD.LiveDesk(S)  # tickets en directo: número fijo, historial y disco
    try:
        n = S["desk"].load()
        if n:
            print(f"[tickets en directo] {n} ticket(s) recuperados de out/tickets_en_directo/")
    except Exception as ex:
        print("[tickets en directo] no se pudieron recuperar:", ex)
    # acciones ya ejecutadas en sesiones anteriores
    if os.path.exists(ACTIONS_LOG):
        for l in open(ACTIONS_LOG, encoding="utf-8"):
            rec = json.loads(l)
            t = S["by_ticket"].get(rec.get("ticket_id"))
            if t is not None:
                (t["executed_actions"] if _action_ok(rec) else t.setdefault("failed_actions", [])).append(rec)
    if os.path.exists(DECISIONS_LOG):
        for l in open(DECISIONS_LOG, encoding="utf-8"):
            rec = json.loads(l)
            t = S["by_ticket"].get(rec.get("ticket_id"))
            if t is not None:
                t.setdefault("human_decisions", []).append(rec)
    if os.path.exists(VIGIA_LOG):
        for l in open(VIGIA_LOG, encoding="utf-8"):
            rec = json.loads(l)
            t = S["by_ticket"].get(rec.get("ticket_id"))
            if t is not None:
                t["vigia_disagrees"] = None if rec.get("agree") else rec
    n = _reconcile_mock()
    if n:
        print(f"[auditoría] {n} acción(es) ejecutadas en la API simulada recuperadas en el registro")


def _drop_defensa():
    old = S.get("defensa")
    if not old:
        return
    ds = S["ds"]
    for aid in old["ids"]:
        S["results"].pop(aid, None)
        a = ds.alerts.get(aid)
        if a is not None and a.get("_defensa_order"):
            for k in ds.alert_keys(a):
                if aid in ds.alert_idx.get(k, []):
                    ds.alert_idx[k].remove(aid)
            ds.alerts.pop(aid, None)
    S["tickets"] = [t for t in S["tickets"] if not t.get("defensa")]
    S["by_ticket"] = {t["ticket_id"]: t for t in S["tickets"]}
    for tid in list(S["reports"]):
        if tid.startswith("TKT-DEF"):
            S["reports"].pop(tid)
    S["defensa"] = None


def _apply_defensa(d):
    _drop_defensa()
    S["results"].update(d["results"])
    S["tickets"] = d["tickets"] + S["tickets"]
    S["by_ticket"] = {t["ticket_id"]: t for t in S["tickets"]}
    S["reports"].update(d["reports"])
    S["defensa"] = d


@app.on_event("startup")
def startup():
    _load()
    S["siem_link"] = SL.SiemLink(S)  # la IA tría en directo lo que llega del SIEM (si hay uno escuchando)
    S["siem_link"].start()


def _brief(t):
    return {k: t[k] for k in ("ticket_id", "kind", "title", "verdict", "confidence", "severity", "first_seen", "last_seen", "rules", "categories", "pattern")} | {
        "n_alerts": len(t["alert_ids"]), "escalate": t["escalation"]["escalate"], "escalate_to": t["escalation"].get("to", ""),
        "has_report": t["ticket_id"] in S["reports"], "executed": len(t["executed_actions"]),
        "pending_approvals": sum(1 for a in t["recommended_actions"] if a["requires_approval"]),
        "human": (t.get("human_decisions") or [{}])[-1].get("decision"), "manipulation": bool(t.get("injection")),
        "priority": (t.get("priority") or {}).get("score", 0),
        "live": t.get("source") or "", "opened_at": t.get("opened_at"), "updated_at": t.get("updated_at"), "state": t.get("state") or "",
    }


# ------------------------------------------------------------------------------------------- lectura
@app.get("/api/summary")
def summary():
    m = S["metrics"]
    return {**m, "mock_api": _mock_ok(), "llm": _cached_status("llm", llm.available)["available"]}


@app.get("/api/overview")
def overview():
    """Datos compactos para el embudo y la línea de tiempo del panel: una fila por alerta."""
    tks = [t for t in S["tickets"] if not t["ticket_id"].startswith("TKT-LIVE")]
    idx = {t["ticket_id"]: i for i, t in enumerate(tks)}
    sev = {s: i for i, s in enumerate(["informational", "low", "medium", "high", "critical"])}
    rows = []
    for aid, r in S["results"].items():
        if r.get("ticket_id") in idx:
            rows.append([int(T.parse(r["created_at"]).timestamp()), idx[r["ticket_id"]], sev[r["severity"]], r["rule_id"]])
    rules = sorted({x[3] for x in rows})
    ridx = {r: i for i, r in enumerate(rules)}
    for x in rows:
        x[3] = ridx[x[3]]
    return {
        "alerts": rows, "rules": rules,
        "tickets": [{"id": t["ticket_id"], "title": t["title"], "kind": t["kind"], "severity": t["severity"], "verdict": t["verdict"],
                     "escalate": t["escalation"]["escalate"], "n": len(t["alert_ids"]), "first": t["first_seen"], "last": t["last_seen"],
                     "categories": t.get("categories", []), "report": t["ticket_id"] in S["reports"]} for t in tks],
        "by_rule": S["metrics"].get("by_rule", {}),
        "catalog": {k: v["nombre"] for k, v in S["ds"].catalog.items()},
    }


@app.get("/api/tickets")
def tickets(kind: str = "", severity: str = "", verdict: str = "", q: str = "", escalated: bool = False, min_priority: int = 0, sort: str = ""):
    out = []
    for t in S["tickets"]:
        if kind and t["kind"] != kind:
            continue
        if severity and t["severity"] != severity:
            continue
        if verdict and t["verdict"] != verdict:
            continue
        if escalated and not t["escalation"]["escalate"]:
            continue
        if q and q.lower() not in (t["ticket_id"] + " " + t["title"] + " " + " ".join(t["alert_ids"]) + json.dumps(t["affected"], ensure_ascii=False)).lower():
            continue
        if min_priority and (t.get("priority") or {}).get("score", 0) < min_priority:
            continue
        out.append(_brief(t))
    if sort == "priority":
        out.sort(key=lambda b: -b["priority"])
    return {"total": len(out), "items": out}


@app.get("/api/tickets/feed")
def tickets_feed(since: int = 0):
    """Cambios en los tickets en directo desde `since` (la web pregunta cada segundo y medio): nuevos, actualizados, fusionados.
    `boot` cambia si el servidor se reinicia; entonces la web vuelve a pedir desde 0."""
    return S["desk"].changes(since)


@app.get("/api/priority/levels")
def priority_levels():
    """Los niveles de criticidad con su franja de prioridad, su SLA y qué pasa en cada uno."""
    return [{"severity": k, "name": n, "from": lo, "to": hi, "sla": sla, "what": what} for k, n, lo, hi, sla, what in PR.LEVELS]


@app.get("/api/tickets/{tid}")
def ticket(tid: str):
    t = S["by_ticket"].get(tid) or S["desk"].tickets.get(tid)
    if not t:
        raise HTTPException(404)
    alerts = []
    for aid in t["alert_ids"][:300]:
        r = S["results"][aid]
        alerts.append({k: r[k] for k in ("alert_id", "rule_id", "rule_name", "created_at", "verdict", "confidence", "severity", "title")} | {"steps": len(r["trace"]), "priority": (r.get("priority") or {}).get("score", 0)})
    acts = []
    for a in t["recommended_actions"]:
        bi, appr = INV.impact_for(S["ds"], a)
        acts.append({**a, "business_impact": bi, "approver_named": appr})
    return {**t, "recommended_actions": acts, "alerts": alerts, "alerts_truncated": len(t["alert_ids"]) > 300, "has_report": tid in S["reports"]}


@app.get("/api/alerts/{aid}")
def alert(aid: str):
    r = S["results"].get(aid) or S["live"].get(aid)
    if not r:
        raise HTTPException(404)
    raw = S["ds"].alerts.get(aid)
    return {**r, "raw_alert": raw, "runbook_text": S["ds"].runbooks.get(r.get("runbook"), "")}


@app.get("/api/incidents")
def incidents():
    return [{"incident_id": r["incident_id"], "ticket_id": r["ticket_id"], "title": r["title"], "severity": S["by_ticket"][r["ticket_id"]]["severity"],
             "patient_zero": r["patient_zero"], "n_alerts": len(r["alert_ids"]), "stats": r["stats"], "first_seen": S["by_ticket"][r["ticket_id"]]["first_seen"]}
            for r in list(S["reports"].values()) if r["ticket_id"] in S["by_ticket"]]


@app.get("/api/incidents/{tid}")
def incident(tid: str):
    r = S["reports"].get(tid) or next((x for x in S["reports"].values() if x["incident_id"] == tid), None)
    if not r:
        raise HTTPException(404)
    return r


# ------------------------------------------------------------------------------------------- triaje en directo
@app.post("/api/triage")
def triage(payload: dict | list = Body(...)):
    """Tría alertas nuevas (una o una lista). Cada una abre un ticket o se suma a uno abierto, con número fijo e historial
    (server/live_desk.py). Devuelve las evaluaciones con su traza y los tickets en los que han quedado."""
    alerts = payload if isinstance(payload, list) else payload.get("alerts") or [payload]
    ds = S["ds"]
    tk = Toolkit(ds)
    desk = S["desk"]
    tids = []
    with S["lock"]:
        rev0 = desk.rev
        for a in alerts:
            if "alert_id" not in a:
                a["alert_id"] = "ALR-LIVE-" + uuid.uuid4().hex[:6].upper()
            if a["alert_id"] not in ds.alerts:
                ds.alerts[a["alert_id"]] = a
                for k in ds.alert_keys(a):
                    ds.alert_idx[k].append(a["alert_id"])
            r = engine.triage(a, tk).to_dict()
            tid = desk.ingest(ds.alerts[a["alert_id"]], r, "manual")
            if tid not in tids:
                tids.append(tid)
        opened = {e["ticket_id"] for e in desk.changes(rev0)["events"] if e["type"] == "nuevo"}
        out = [S["results"][a["alert_id"]] for a in alerts]
    return {"assessments": out, "tickets": [_brief(S["by_ticket"][t]) | {"new": t in opened} for t in tids]}


@app.get("/api/siem")
def siem_status():
    """El SIEM en directo: si está conectado y sus alertas, cada una con lo que ha concluido la IA del SOC (la más reciente primero)."""
    link = S.get("siem_link")
    if not link:
        return {"url": SL.URL, "connected": False, "error": "sin arrancar", "alerts": 0, "items": []}
    return link.status()


@app.get("/api/siem/{aid}")
def siem_alert(aid: str):
    """Una alerta del SIEM triada por la IA del SOC, con la traza completa (lo mismo que devuelve /api/triage)."""
    link, r = S.get("siem_link"), S["results"].get(aid)
    if not link or aid not in link.siem or not r:
        raise HTTPException(404, "Esa alerta del SIEM aún no se ha triado")
    t = S["by_ticket"].get(r.get("ticket_id"))
    return {"assessments": [r], "tickets": [_brief(t)] if t else [], "siem": {k: v for k, v in link.siem[aid].items() if k not in ("_sent",)}}


@app.get("/api/sample-alerts")
def sample_alerts(n: int = 12):
    """Alertas de ejemplo para la demo en directo (de la muestra de desarrollo)."""
    p = os.path.join(S["ds"].root, "03_alertas", "alertas_muestra_desarrollo.jsonl")
    rows = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
    return rows[:n]


# ------------------------------------------------------------------------------------------- la persona decide
_STATUS = {}


def _cached_status(key, fn, ttl=10):
    """Rendimiento: las comprobaciones de servicios externos se guardan unos segundos para no bloquear cada petición."""
    import time as _t
    hit = _STATUS.get(key)
    if hit and _t.time() - hit[0] < ttl:
        return hit[1]
    val = fn()
    _STATUS[key] = (_t.time(), val)
    return val


def _mock_ok():
    def check():
        try:
            return requests.get(MOCK_API + "/containment/log", timeout=0.8).ok
        except Exception:
            return False
    return _cached_status("mock", check)


@app.post("/api/tickets/{tid}/actions")
def execute_action(tid: str, body: dict = Body(...)):
    """Ejecuta una acción recomendada. Si requiere aprobación, pide el token a /approvals con el nombre del aprobador
    (la persona) y luego llama a /containment/{acción} de la API simulada."""
    t = S["by_ticket"].get(tid)
    if not t:
        raise HTTPException(404)
    idx = body.get("index")
    act = t["recommended_actions"][idx] if idx is not None else body
    api_action = act.get("api")
    approver = (body.get("approver") or "").strip()
    if act.get("requires_approval") and not approver:
        raise HTTPException(400, f"Esta acción requiere aprobación de {act.get('approver') or 'N2'}: indica quién aprueba")
    rec = {"timestamp": T.iso(dt.datetime.now(T.UTC)), "ticket_id": tid, "action": act["action"], "api": api_action, "target": act["target"],
           "approver": approver or "IA (N1, permitido por política)", "justification": act.get("justification", ""), "requires_approval": act.get("requires_approval")}
    if not api_action:
        rec["result"] = "registrada (acción manual / notificación: la ejecuta una persona fuera del sistema)"
    else:
        try:
            token = ""
            if act.get("requires_approval"):
                a = requests.post(MOCK_API + "/approvals", json={"action": api_action, "target": act["target"], "approver": approver,
                                                                  "reason": f"{tid}: {act.get('justification', '')}"}, timeout=3)
                a.raise_for_status()
                token = a.json()["approval_token"]
                rec["approval_token"] = token
            c = requests.post(MOCK_API + f"/containment/{api_action}", json={"target": act["target"], "justification": act.get("justification", ""),
                                                                              "approval_token": token, "ticket_id": tid}, timeout=3)
            if c.status_code == 403:
                rec["result"] = "rechazada por la API: " + c.json().get("detail", "")
            else:
                c.raise_for_status()
                rec["result"] = c.json().get("result", "ok")
        except requests.RequestException as ex:
            rec["result"] = f"API simulada no disponible ({type(ex).__name__}); acción NO ejecutada"
    rec["ok"] = _action_ok(rec)
    os.makedirs(OUT, exist_ok=True)
    with open(ACTIONS_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    # Solo lo que la API ha ejecutado cuenta como hecho; lo rechazado o fallido queda registrado y se puede reintentar
    (t["executed_actions"] if rec["ok"] else t.setdefault("failed_actions", [])).append(rec)
    if S["desk"].is_live(tid):
        S["desk"].note(tid, f"{'Acción ejecutada' if rec['ok'] else 'Acción NO ejecutada'}: {act['action'].replace('_', ' ')} sobre {act['target']}, "
                            f"aprobada por {rec['approver']} ({rec['result']})", "accion")
    return rec


def _action_ok(rec) -> bool:
    if "ok" in rec:
        return bool(rec["ok"])
    r = str(rec.get("result", ""))
    return not (r.startswith("rechazada") or "NO ejecutada" in r or r.startswith("error"))


@app.post("/api/tickets/{tid}/decision")
def decision(tid: str, body: dict = Body(...)):
    """La persona confirma o corrige el veredicto de la IA. Queda firmado en un registro de solo añadir (auditoría); no reentrena el motor."""
    t = S["by_ticket"].get(tid)
    if not t:
        raise HTTPException(404)
    rec = {"timestamp": T.iso(dt.datetime.now(T.UTC)), "ticket_id": tid, "decision": body.get("decision", "confirm"),
           "verdict": body.get("verdict") or t["verdict"], "severity": body.get("severity") or t["severity"],
           "analyst": body.get("analyst", "analista"), "note": body.get("note", "")}
    with open(DECISIONS_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    t.setdefault("human_decisions", []).append(rec)
    if S["desk"].is_live(tid):
        S["desk"].note(tid, f"{rec['analyst']} {'confirma el veredicto' if rec['decision'] == 'confirm' else 'corrige el veredicto a ' + rec['verdict']}"
                            f"{': ' + rec['note'] if rec['note'] else ''}", "persona")
    return rec


def _drop_live():
    """Quita los tickets de prueba de «En directo» (y sus informes, resultados y alertas), sin dejar referencias colgando.
    Lo que viene del SIEM en directo es vigilancia real y se queda."""
    return S["desk"].drop("manual")


@app.post("/api/demo/reset")
def demo_reset():
    """Quita los tickets de prueba de «En directo». No borra nada de la auditoría: el registro de acciones y las
    decisiones firmadas son de solo añadir, y lo ejecutado en la API simulada sigue ejecutado (no se puede deshacer)."""
    with S["lock"]:
        n = _drop_live()
    return {"ok": True, "live_tickets_removed": n, "audit": "intacta"}


def _reconcile_mock():
    """La API simulada es la fuente de verdad de lo ejecutado: si allí consta una acción que la web no tiene, se recupera."""
    try:
        log = requests.get(MOCK_API + "/containment/log", timeout=2).json()
    except Exception:
        return 0
    n = 0
    with S["lock"]:
        for e in log or []:
            t = S["by_ticket"].get(e.get("ticket_id"))
            if t is None:
                continue
            key = (e.get("action"), e.get("target"), e.get("approval_token") or "")
            if any((x.get("action"), x.get("target"), x.get("approval_token") or "") == key for x in t["executed_actions"]):
                continue
            rec = {"timestamp": e.get("timestamp", ""), "ticket_id": t["ticket_id"], "action": e.get("action"), "api": e.get("action"), "target": e.get("target"),
                   "approver": "(no consta en la web: recuperado de la API simulada)", "justification": e.get("justification", ""),
                   "requires_approval": bool(e.get("approval_token")), "approval_token": e.get("approval_token", ""), "result": e.get("result", ""), "recovered": True}
            t["executed_actions"].append(rec)
            with open(ACTIONS_LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n += 1
    return n


@app.get("/api/defensa")
def defensa_get():
    d = S.get("defensa")
    from soc.data import LOG_SOURCES
    if not d:
        return {"loaded": False, "sources": LOG_SOURCES, "logs": S.get("defensa_logs") or []}
    items = []
    for aid in d["ids"]:
        r = d["results"][aid]
        items.append({"alert_id": aid, "original_id": r["original_id"], "order": r["order"], "rule_id": r["rule_id"], "rule_name": r["rule_name"],
                      "created_at": r["created_at"], "title": r["title"], "verdict": r["verdict"], "confidence": r["confidence"], "severity": r["severity"],
                      "escalate": r["escalation"]["escalate"], "escalate_to": r["escalation"].get("to", ""), "ticket_id": r.get("ticket_id"),
                      "related": d["related"].get(aid, []), "triage_ms": r["triage_ms"], "injection": bool(r.get("injection")),
                      "questions": r.get("open_questions", [])[:3], "dataset_twin": r.get("dataset_twin"), "priority": r["priority"]["score"]})
    tk = [{"ticket_id": t["ticket_id"], "title": t["title"], "severity": t["severity"], "verdict": t["verdict"], "kind": t["kind"],
           "n": len(t["alert_ids"]), "escalate": t["escalation"]["escalate"], "report": t["ticket_id"] in d["reports"]} for t in d["tickets"]]
    return {"loaded": True, "loaded_at": d["loaded_at"], "seconds": d["seconds"], "items": items, "tickets": tk,
            "sources": LOG_SOURCES, "logs": S.get("defensa_logs") or []}


@app.post("/api/defensa/logs")
async def defensa_logs(request: __import__("fastapi").Request, src: str = "", name: str = ""):
    """Logs nuevos que acompañen a las alertas (se añaden en memoria; el dataset original no se toca)."""
    rp = S.get("replay")
    if rp is not None and not rp.ready and not rp.error:
        raise HTTPException(409, f"Espera unos segundos: el tiempo real aún se está preparando ({round(rp.progress * 100)} %)")
    src = src or DEF.log_source(name) or ""
    body = (await request.body()).decode("utf-8", "replace")
    try:
        with S["lock"]:
            r = DEF.add_logs(S["ds"], src, body, name)
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    S.setdefault("defensa_logs", []).append(r)
    return r


def _load_defensa_text(body: str):
    try:
        raw = DEF.parse(body)
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    with S["lock"]:
        _drop_defensa()  # antes de triar: si repiten IDs de una carga anterior, que no choquen
        DEF.archive()
        d = DEF.run(S["ds"], raw, {k: v for k, v in S["results"].items() if not v.get("defensa")})
        DEF.save(raw)
        DEF.save_reviews({})
        _apply_defensa(d)
    return defensa_get()


@app.post("/api/defensa")
async def defensa_load(request: __import__("fastapi").Request):
    return _load_defensa_text((await request.body()).decode("utf-8", "replace"))


@app.post("/api/defensa/ensayo")
def defensa_ensayo():
    """Carga el ensayo: 10 alertas reales del dataset de Tarvia (demo/ensayo_10.jsonl), como si nos las dieran el día de la defensa."""
    with open(DEF.ENSAYO, encoding="utf-8") as f:
        return _load_defensa_text(f.read())


@app.get("/api/defensa/demo")
def defensa_demo():
    """Todo lo que necesita la demo guiada: por alerta, el triaje completo y el checklist N1 derivado de él."""
    from soc import checklist as CK
    d = S.get("defensa")
    if not d:
        raise HTTPException(404, "No hay alertas de la defensa cargadas")
    tk = {t["ticket_id"]: t for t in d["tickets"]}
    rv = d.setdefault("reviews", {})
    esc_known = {t["ticket_id"] for t in S["tickets"] if not t.get("defensa") and t["escalation"]["escalate"]}
    out = []
    for aid in d["ids"]:
        r = d["results"][aid]
        a = S["ds"].alerts.get(aid) or {}
        raw = {k: v for k, v in a.items() if not k.startswith("_")}
        raw["alert_id"] = r["original_id"]
        ck = CK.build(r, a, tk.get(r.get("ticket_id")), d["related"].get(aid), esc_known)
        out.append({"alert_id": aid, "original_id": r["original_id"], "order": r["order"], "rule_id": r["rule_id"], "rule_name": r["rule_name"],
                    "created_at": r["created_at"], "title": r["title"], "summary": r["summary"], "verdict": r["verdict"], "confidence": r["confidence"],
                    "severity": r["severity"], "rule_severity": r["rule_severity"], "severity_rationale": r.get("severity_rationale", ""),
                    "escalate": r["escalation"]["escalate"], "escalate_to": r["escalation"].get("to", ""), "escalate_reason": CK.es(r["escalation"].get("reason", "")),
                    "ticket_id": r.get("ticket_id"), "related": d["related"].get(aid, []), "dataset_twin": r.get("dataset_twin"),
                    "triage_ms": r["triage_ms"], "injection": bool(r.get("injection")), "questions": r.get("open_questions", [])[:3],
                    "reasoning": r.get("reasoning", [])[:3], "findings": r.get("findings", [])[:6], "trace": r.get("trace", []),
                    "mitre": r.get("mitre", []), "facts": r.get("facts", {}), "raw": raw, "review": rv.get(aid), "priority": r["priority"]["score"],
                    "priority_band": r["priority"]["band"], "priority_factors": r["priority"]["factors"], **ck})
    return {"loaded_at": d["loaded_at"], "items": out}


@app.post("/api/defensa/review")
def defensa_review(body: dict = Body(...)):
    """Lo que opina la persona que presenta (o el analista) de cada veredicto: sirve para comparar IA frente a humano."""
    d = S.get("defensa")
    aid = body.get("alert_id")
    if not d or aid not in d["results"]:
        raise HTTPException(404, "Esa alerta no es de la defensa")
    rv = d.setdefault("reviews", {})
    if body.get("clear"):
        rv.pop(aid, None)
    else:
        agree = bool(body.get("agree"))
        verdict = d["results"][aid]["verdict"] if agree else body.get("verdict") or ""
        if verdict not in ("true_positive", "benign_true_positive", "false_positive", "needs_more_info"):
            raise HTTPException(400, "Indica el veredicto que daría el analista")
        rv[aid] = {"agree": agree, "verdict": verdict, "note": str(body.get("note") or "")[:400], "analyst": str(body.get("analyst") or "Analista")[:60],
                   "at": T.iso(dt.datetime.now(T.UTC))}
    DEF.save_reviews(rv)
    return rv.get(aid) or {}


@app.delete("/api/defensa")
def defensa_clear():
    with S["lock"]:
        _drop_defensa()
        DEF.clear()
    return {"loaded": False}


@app.get("/api/actions")
def actions():
    _reconcile_mock()
    rows = [json.loads(l) for l in open(ACTIONS_LOG, encoding="utf-8")] if os.path.exists(ACTIONS_LOG) else []
    return rows[::-1]


# ------------------------------------------------------------------------------------------- IA generativa (Ollama)
def _case(tid):
    t = S["by_ticket"].get(tid)
    if not t:
        raise HTTPException(404)
    rep = S["reports"].get(tid)
    wf = WF.build(t, S["results"], rep)
    return t, llm.case_context(t, [S["results"][a] for a in t["alert_ids"][:30] if a in S["results"]], rep, wf)


@app.get("/api/llm/status")
def llm_status():
    return _cached_status("llm", llm.available)


def _cached_resp(c):
    """Texto guardado: se entrega entero y se dice que está guardado (fecha y modelo), no se simula que se genera."""
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(c["text"], headers={"X-Cached": f"{c.get('at', '')}, {c.get('model', '')}"})


VIGIA_LOG = os.path.join(OUT, "vigia_desacuerdos.jsonl")


def _vigia_check(ticket_id, text, source):
    """Si Vigía discrepa del motor («ACUERDO: no»), el caso pasa a una persona; si vuelve a estar de acuerdo, se levanta."""
    t = S["by_ticket"].get(ticket_id)
    r = llm.agreement_line(text or "")
    if t is None or r is None:
        return
    ag, why = r
    rec = {"timestamp": T.iso(dt.datetime.now(T.UTC)), "ticket_id": ticket_id, "agree": bool(ag), "model": llm.current_model(), "source": source,
           "why": why[:300]}
    with open(VIGIA_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    was = bool(t.get("vigia_disagrees"))
    t["vigia_disagrees"] = None if ag else rec
    if S.get("desk") and S["desk"].is_live(ticket_id) and was != (not ag):
        S["desk"].note(ticket_id, "Vigía discrepa del motor: el caso pasa a una persona" + (f" ({why[:160]})" if why.strip() else "") if not ag else "Vigía vuelve a estar de acuerdo con el motor", "vigia")


def _stream_text(gen, tid=None, save=False, on_done=None):
    def run():
        buf = []
        try:
            for ch in gen:
                buf.append(ch)
                yield ch
        except Exception as ex:
            yield f"\n\n[La IA no ha podido responder: {type(ex).__name__}. Comprueba la API de la UAB o que Ollama esté arrancado.]"
            return
        if save and tid and buf:
            llm.store(tid, "".join(buf))
        if on_done and buf:
            on_done("".join(buf))
    return StreamingResponse(run(), media_type="text/plain; charset=utf-8")


@app.get("/api/llm/analyze/{tid}")
def llm_analyze(tid: str, cached: bool = False, refresh: bool = True, brief: bool = False):
    """Vigía analiza el caso en directo cada vez (nada predefinido). Con ?cached=true devuelve el último análisis guardado.
    Con ?brief=true, la versión corta que abre el chat de cada alerta en la demo (qué ha pasado, por qué y qué recomienda)."""
    t, ctx = _case(tid)
    key = tid + ("|chat" if brief else "")
    c = llm.cached(key) if cached else None
    if c:
        return _cached_resp(c)
    if not llm.available()["available"]:
        raise HTTPException(503, llm.available()["reason"])
    return _stream_text(llm.stream(llm.analyze_messages(ctx, brief), num_predict=500 if brief else None), key, save=True,
                        on_done=lambda txt: _vigia_check(tid, txt, "análisis del caso"))


@app.post("/api/llm/chat/{tid}")
def llm_chat(tid: str, body: dict = Body(...)):
    t, ctx = _case(tid)
    if not llm.available()["available"]:
        raise HTTPException(503, llm.available()["reason"])
    return _stream_text(llm.stream(llm.chat_messages(ctx, body.get("history") or [], body.get("question", "")), num_predict=380))


@app.post("/api/llm/sim")
def llm_sim(body: dict = Body(...)):
    item = body["item"]
    key = "sim|" + item["alert_id"] + "|" + (item.get("mutation") or "")
    c = llm.cached(key)
    if c:
        return _cached_resp(c)
    if not llm.available()["available"]:
        raise HTTPException(503, llm.available()["reason"])
    ctx = llm.sim_context(item)
    return _stream_text(llm.stream([{"role": "system", "content": llm.SYSTEM}, {"role": "user", "content": ctx + "\n\n" + llm.SIM_PROMPT}]), key, save=True)


@app.get("/api/llm/config")
def llm_config():
    return llm.config()


@app.post("/api/llm/config")
def llm_config_set(body: dict = Body(...)):
    _STATUS.pop("llm", None)
    return llm.configure(body.get("mode"), body.get("model"))


def _alert_item(aid, at):
    ds = S["ds"]
    a = ds.alerts.get(aid)
    if not a:
        raise HTTPException(404)
    if at == "final":
        r = S["results"][aid]
    else:
        r = RP.triage_at(ds, a, T.parse(a["created_at"]))
    return r


@app.post("/api/llm/alert")
def llm_alert(body: dict = Body(...), cached: bool = False):
    """Nota de Vigía sobre una alerta, escrita en directo cada vez. El texto guardado solo sale con ?cached=true o si la IA no está disponible (y lo dice)."""
    aid, at, short = body["alert_id"], body.get("at", "arrival"), bool(body.get("short"))
    key = f"alert|{aid}|{at}|{'short' if short else 'full'}"
    dr = (S.get("defensa") or {}).get("results", {}).get(aid)
    if dr is not None:  # alertas de la defensa: la clave lleva la huella del triaje, para no reutilizar notas de otra carga con el mismo ID
        key += "|" + __import__("hashlib").sha1(json.dumps([dr["title"], dr["verdict"], dr["severity"], dr["summary"]], ensure_ascii=False).encode()).hexdigest()[:10]
    c, live = llm.cached(key), _cached_status("llm", llm.available)["available"]
    if c and (cached or not live):
        return _cached_resp(c)
    if not live:
        raise HTTPException(503, llm.available()["reason"])
    r = _alert_item(aid, at)
    item = {"alert_id": aid, "rule_id": r["rule_id"], "title": r["title"], "verdict": r["verdict"], "confidence": r["confidence"], "severity": r["severity"],
            "escalate": r["escalation"]["escalate"], "summary": r["summary"], "explain": SIM.explain(r), "comparison": None,
            "mutation": "" if at == "final" else "triaje en el momento de llegada (solo con lo ocurrido hasta entonces)"}
    if short:
        msgs = [{"role": "system", "content": llm.SYSTEM}, {"role": "user", "content": llm.note_context(item) + "\n\n" + llm.ALERT_NOTE}]
    else:
        msgs = [{"role": "system", "content": llm.SYSTEM}, {"role": "user", "content": llm.sim_context(item) + "\n\n" + llm.SIM_PROMPT}]
    done = (lambda txt: _vigia_check(r.get("ticket_id"), txt, f"nota de {aid}")) if at == "final" else None
    return _stream_text(llm.stream(msgs, num_predict=150 if short else None), key, save=True, on_done=done)


# ------------------------------------------------------------------------------------------- reproducción en tiempo real
@app.get("/api/replay/status")
def replay_status():
    rp = S.get("replay")
    return rp.status() if rp else {"ready": False, "progress": 0}


@app.get("/api/replay/timeline")
def replay_timeline():
    rp = S.get("replay")
    if not rp or not rp.ready:
        raise HTTPException(409, "La reproducción todavía se está preparando")
    return rp.data


@app.get("/api/replay/events")
def replay_events(t0: int, t1: int, limit: int = 40):
    rp = S.get("replay")
    if not rp:
        raise HTTPException(409)
    return rp.events(t0, min(t1, t0 + 7 * 86400), min(limit, 200))


@app.get("/api/replay/alert/{aid}")
def replay_alert(aid: str, at: str = "arrival"):
    r = _alert_item(aid, at)
    return {**r, "raw_alert": S["ds"].alerts.get(aid), "final": {k: S["results"][aid][k] for k in ("verdict", "severity", "title", "confidence")} | {"escalate": S["results"][aid]["escalation"]["escalate"]}}


# ------------------------------------------------------------------------------------------- seguimiento
@app.get("/api/workflow")
def workflow_list(filter: str = ""):
    out = []
    for t in S["tickets"]:
        w = WF.build(t, S["results"], S["reports"].get(t["ticket_id"]), S["autonomy"])
        if filter == "human" and not w["needs_human"]:
            continue
        if filter == "auto" and w["needs_human"]:
            continue
        if filter == "approval" and not w["pending_approvals"]:
            continue
        w["phases"] = [{"key": p["key"], "name": p["name"], "status": p["status"]} for p in w["phases"]]
        w["priority"] = (t.get("priority") or {}).get("score", 0)
        out.append(w)
    rank = {"Esperando aprobación": 0, "Esperando a un analista": 1, "En curso, automático": 2, "Cerrado": 3}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    out.sort(key=lambda w: (-w["priority"], rank.get(w["state"], 9), sev.get(w["severity"], 9), w["first_seen"]))  # lo más prioritario (0–100) arriba
    return {"items": out, "counts": {k: sum(1 for w in out if w["state"] == k) for k in rank}}


@app.get("/api/workflow/{tid}")
def workflow_one(tid: str):
    t = S["by_ticket"].get(tid)
    if not t:
        raise HTTPException(404)
    return WF.build(t, S["results"], S["reports"].get(tid), S["autonomy"])


# ------------------------------------------------------------------------------------------- modo de autonomía y dashboard
def _run_auto_actions():
    """Modo AUTO: ejecuta las acciones que la política permite al N1 sin aprobación (purgar correo, bloquear IOC)."""
    n = 0
    for t in S["tickets"]:
        done = {(x["action"], x["target"]) for x in t["executed_actions"]}
        for i, a in enumerate(t["recommended_actions"]):
            if not a["requires_approval"] and a.get("api") and (a["action"], a["target"]) not in done:
                execute_action(t["ticket_id"], {"index": i, "approver": ""})
                n += 1
    return n


@app.get("/api/autonomy")
def autonomy_get():
    return {"mode": S["autonomy"], "modes": WF.AUTONOMY}


@app.post("/api/autonomy")
def autonomy_set(body: dict = Body(...)):
    m = body.get("mode")
    if m not in WF.AUTONOMY:
        raise HTTPException(400, "Modo desconocido: auto, asistido o manual")
    S["autonomy"] = m
    executed = _run_auto_actions() if m == "auto" else 0
    return {"mode": m, "description": WF.AUTONOMY[m], "executed": executed}


@app.get("/api/dashboard")
def dashboard():
    """Todo lo que pinta el panel principal, calculado del estado real (nada fijo)."""
    import statistics
    res = S["results"]
    # El trabajo abierto incluye los tickets en directo (SIEM y «En directo»): es la cola de verdad en este momento.
    # Las cifras históricas (alertas, % cerradas, escaladas por día) siguen siendo solo las del dataset.
    wfs = [WF.build(t, res, S["reports"].get(t["ticket_id"]), S["autonomy"]) for t in S["tickets"]]
    open_ = [w for w in wfs if w["state"] != "Cerrado"]
    sevs = ["critical", "high", "medium", "low", "informational"]
    rank = {s: i for i, s in enumerate(sevs)}
    for w in wfs:
        w["priority"] = (S["by_ticket"].get(w["ticket_id"], {}).get("priority") or {}).get("score", 0)
    nxt = sorted([w for w in wfs if w["needs_human"]], key=lambda w: (-w["priority"], rank[w["severity"]], 0 if w["pending_approvals"] else 1, w["first_seen"]))
    ms = [r["triage_ms"] for r in res.values()]
    n = len(res)
    v = {}
    for r in res.values():
        v[r["verdict"]] = v.get(r["verdict"], 0) + 1
    esc_alerts = sum(len(t["alert_ids"]) for t in S["tickets"] if t["escalation"]["escalate"] and not t["ticket_id"].startswith("TKT-LIVE"))
    decisions = {
        "Escalado al N2": esc_alerts,
        "Ataque bloqueado, sin efecto": sum(1 for r in res.values() if r["verdict"] == "true_positive" and not r["escalation"]["escalate"] and r["facts"].get("blocked_no_effect")),
        ("Campaña purgada y bloqueada por la IA" if S["autonomy"] == "auto" else "Campaña por purgar y bloquear (con un clic)"): sum(1 for r in res.values() if r["verdict"] == "true_positive" and not r["escalation"]["escalate"] and not r["facts"].get("blocked_no_effect") and r.get("ticket_id") and not S["by_ticket"].get(r["ticket_id"], {}).get("escalation", {}).get("escalate")),
        "Actividad autorizada": v.get("benign_true_positive", 0),
        "Falso positivo": v.get("false_positive", 0),
        "Falta información": v.get("needs_more_info", 0),
    }
    labs = SIM.labels()
    reg = {aid: l for aid, l in labs.items() if l.get("source") == "revisión manual del equipo"}  # los 46 del test: regresión
    agree = sum(1 for aid, l in reg.items() if aid in res and res[aid]["verdict"] == l.get("verdict"))
    human = [d for t in S["tickets"] for d in t.get("human_decisions", [])]
    # Validación independiente: lo que deciden analistas sobre casos que el motor no se ha aprendido
    ana = [(aid, l) for aid, l in labs.items() if l.get("source") != "revisión manual del equipo" and aid in res]
    revs = [("ok" if res[aid]["verdict"] == l.get("verdict") else "no") for aid, l in ana]
    revs += ["ok" if d.get("decision") == "confirm" else "no" for d in human]
    revs += ["ok" if r.get("agree") else "no" for r in ((S.get("defensa") or {}).get("reviews") or {}).values()]
    by_day = {}
    for r in res.values():
        day = T.local(T.parse(r["created_at"])).strftime("%Y-%m-%d")
        d = by_day.setdefault(day, [0, 0])
        d[0] += 1
        if S["by_ticket"].get(r.get("ticket_id"), {}).get("escalation", {}).get("escalate"):
            d[1] += 1
    acts = [json.loads(l) for l in open(ACTIONS_LOG, encoding="utf-8")] if os.path.exists(ACTIONS_LOG) else []
    h = S["metrics"]["headline"]
    return {
        "autonomy": {"mode": S["autonomy"], "description": WF.AUTONOMY[S["autonomy"]], "modes": WF.AUTONOMY},
        "next": nxt[0] | {"phases": None} if nxt else None, "next_count": len(nxt),
        "kpi": {
            "abiertos": len(open_), "criticos_abiertos": sum(1 for w in open_ if w["severity"] == "critical"),
            "esperando_aprobacion": sum(1 for w in wfs if w["state"] == "Esperando aprobación"),
            "esperando_analista": sum(1 for w in wfs if w["needs_human"]),
            "escalados_n2": sum(1 for w in wfs if w["escalate"] and w["state"] != "Cerrado"),
            "autocerradas": h["alertas_cerradas_sin_humano"], "pct_cerradas": h["pct_alertas_cerradas_sin_humano"],
            "pct_sin_escalar": h["pct_alertas_sin_escalar"], "documentadas": h["alertas_documentadas_sin_escalar"], "en_n2": h["alertas_en_tickets_escalados"],
            "pct_fp": round(100 * v.get("false_positive", 0) / max(1, n), 1), "fp": v.get("false_positive", 0),
            "ms_medio": round(statistics.mean(ms), 1) if ms else 0, "ms_p95": round(sorted(ms)[int(0.95 * len(ms)) - 1], 1) if ms else 0,
            "alertas_min": round(60 * n / max(0.1, h["segundos_triaje"])), "regresion_ok": agree, "regresion_n": len(reg),
            "revisiones": len(revs), "revisiones_ok": revs.count("ok"),
            "revisiones_humanas": len(human), "acciones": len(acts), "alertas": h["alertas"], "tickets": h["tickets"],
        },
        "severity_open": {s: sum(1 for w in open_ if w["severity"] == s) for s in sevs},
        "triage_time": {"< 2 ms": sum(1 for x in ms if x < 2), "2–10 ms": sum(1 for x in ms if 2 <= x < 10), "10–50 ms": sum(1 for x in ms if 10 <= x < 50), "> 50 ms": sum(1 for x in ms if x >= 50)},
        "sla": {k: v["triage"] for k, v in __import__("soc.policy", fromlist=["SLA"]).SLA.items()},
        "decisions": decisions, "by_day": by_day,
        "llm": {**_cached_status("llm", llm.available), **{k: llm.STATS[k] for k in ("fallbacks", "last_fallback", "latency_ms")}},
    }


# ------------------------------------------------------------------------------------------- simulador
@app.get("/api/sim/scenarios")
def sim_scenarios():
    return SIM.scenarios(S["tickets"], S["reports"])


@app.get("/api/sim/mutations")
def sim_mutations():
    return SIM.MUTATIONS


@app.get("/api/sim/search")
def sim_search(rule: str = "", q: str = "", n: int = 20):
    ds = S["ds"]
    out = []
    for aid in ds.alert_order:
        a = ds.alerts[aid]
        if "LIVE" in aid:
            continue
        if rule and a.get("rule_id") != rule:
            continue
        if q and q.lower() not in json.dumps(a, ensure_ascii=False).lower():
            continue
        out.append({"alert_id": aid, "rule_id": a.get("rule_id"), "rule_name": a.get("rule_name"), "created_at": a.get("created_at"), "severity": a.get("severity")})
        if len(out) >= n:
            break
    return {"rules": sorted({a.get("rule_id") for a in ds.alerts.values() if a.get("rule_id")}), "items": out}


@app.post("/api/sim/run")
def sim_run(body: dict = Body(...)):
    ds = S["ds"]
    alerts = list(body.get("alerts") or [])
    for aid in body.get("alert_ids") or []:
        if aid in ds.alerts:
            alerts.append(ds.alerts[aid])
    if body.get("mutation") and alerts:
        alerts = [SIM.mutate(ds, a, body["mutation"]) for a in alerts]
    if not alerts:
        raise HTTPException(400, "No hay alertas que simular")
    with S["lock"]:
        return SIM.run(ds, alerts[:500])


@app.post("/api/sim/mutate")
def sim_mutate(body: dict = Body(...)):
    return SIM.mutate(S["ds"], body["alert"], body["mutation"])


@app.get("/api/sim/labels")
def sim_labels():
    return SIM.labels()


@app.post("/api/sim/labels")
def sim_label_save(body: dict = Body(...)):
    if not body.get("alert_id") or not body.get("verdict"):
        raise HTTPException(400, "Indica alert_id y verdict")
    return SIM.save_label(body)


@app.post("/api/sim/validate")
def sim_validate(body: dict = Body(default={})):
    ds = S["ds"]
    labs = SIM.labels()
    ids = [a for a in labs if a in ds.alerts]
    extra = body.get("sample", 0)
    if extra:
        import random
        rnd = random.Random(7)
        ids += rnd.sample([a for a in ds.alert_order if a not in labs and "LIVE" not in a], min(extra, 2000))
    with S["lock"]:
        out = SIM.run(ds, [ds.alerts[a] for a in ids])
    out["results"] = [{k: v for k, v in r.items() if k not in ("trace", "explain")} for r in out["results"]]
    return out


@app.get("/api/export/tickets.jsonl")
def export_tickets():
    return FileResponse(os.path.join(OUT, "tickets.jsonl"), filename="tickets.jsonl")


@app.get("/api/export/incidents.json")
def export_incidents():
    return FileResponse(os.path.join(OUT, "incidents.json"), filename="incidents.json")


app.mount("/", StaticFiles(directory=os.path.join(ROOT, "ui"), html=True), name="ui")
