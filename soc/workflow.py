"""Seguimiento: en qué fase está cada caso, qué se ha comprobado, qué falta y si espera a una persona.

Las fases siguen el apartado 1 de la política del SOC (entender, contextualizar, enriquecer, correlacionar, veredicto,
severidad, documentar y cerrar/escalar, proponer contención) más la respuesta y la investigación de lo escalado.
"""
from __future__ import annotations

from . import timeutil as T

PHASES = [
    ("recepcion", "Recepción", "La alerta llega del SIEM"),
    ("comprension", "Comprensión", "Qué ha detectado la regla y sobre qué entidades"),
    ("contexto", "Contexto", "Criticidad del activo, rol del usuario, RRHH y cambios aprobados"),
    ("enriquecimiento", "Enriquecimiento", "TIP, GeoIP, sandbox y prevalencia"),
    ("correlacion", "Correlación", "Otras alertas y logs de las mismas entidades; agrupación en el ticket"),
    ("veredicto", "Veredicto y severidad", "Veredicto, confianza y matriz de severidad de la política"),
    ("decision", "Cerrar o escalar", "Criterios de escalado obligatorio"),
    ("contencion", "Contención", "Acciones del N1 y acciones con aprobación"),
    ("investigacion", "Investigación", "Cadena de ataque, alcance y huecos de detección"),
    ("cierre", "Cierre", "Ticket documentado y cerrado"),
]
TOOL_PHASE = {
    "GET /alerts/{id}": "comprension", "GET /logs (related_events)": "comprension",
    "GET /assets/{host}": "contexto", "GET /users/{upn}": "contexto", "GET /changes": "contexto",
    "GET /intel/{indicator}": "enriquecimiento", "GET /sandbox/{sha256}": "enriquecimiento", "prevalencia de dominio (proxy+dns)": "enriquecimiento",
    "GET /alerts (correlación)": "correlacion",
}
CHECK_LABEL = {
    "GET /alerts/{id}": "Alerta leída", "GET /logs (related_events)": "Eventos de la alerta recuperados",
    "GET /assets/{host}": "Activo consultado en la CMDB", "GET /users/{upn}": "Identidad y RRHH consultados", "GET /changes": "Calendario de cambios revisado",
    "GET /intel/{indicator}": "Indicador consultado en el TIP y GeoIP", "GET /sandbox/{sha256}": "Fichero consultado en la sandbox",
    "prevalencia de dominio (proxy+dns)": "Prevalencia del dominio en la red", "GET /alerts (correlación)": "Otras alertas de las mismas entidades",
}


def _phase_of(tool: str) -> str:
    if tool in TOOL_PHASE:
        return TOOL_PHASE[tool]
    if tool.startswith("GET /logs"):
        return "correlacion"
    return ""


AUTONOMY = {
    "auto": "La IA cierra el ruido con su argumento y ejecuta sola las acciones que la política permite al N1 (purgar correo, bloquear IOC). Lo disruptivo sigue necesitando a una persona.",
    "asistido": "La IA cierra el ruido con su argumento; cualquier acción, incluso las del N1, la lanza una persona con un clic.",
    "manual": "La IA solo investiga y propone: ningún caso se cierra ni se ejecuta nada sin que una persona lo revise.",
}


def build(ticket: dict, results: dict, report: dict | None, autonomy: str = "asistido") -> dict:
    rs = [results[a] for a in ticket["alert_ids"] if a in results]
    sample = rs[:40]
    checks = {p[0]: {} for p in PHASES}
    for r in sample:
        for s in r.get("trace", []):
            ph = _phase_of(s["tool"])
            if not ph:
                continue
            label = CHECK_LABEL.get(s["tool"]) or ("Búsqueda en logs: " + s["tool"].replace("GET /logs/", "").replace("(caza)", "caza de actividad sin alerta").strip())
            c = checks[ph].setdefault(label, {"label": label, "status": "done", "count": 0, "detail": s["summary"][:160]})
            c["count"] += 1
    esc = ticket["escalation"]["escalate"]
    decided = ticket.get("human_decisions") or []
    executed = ticket.get("executed_actions") or []
    done_keys = {(x["action"], x["target"]) for x in executed}
    acts = [a for a in ticket["recommended_actions"] if a["action"] not in ("close",)]
    auto_acts = [a for a in acts if not a["requires_approval"]]
    appr_acts = [a for a in acts if a["requires_approval"]]
    auto_pending = [a for a in auto_acts if (a["action"], a["target"]) not in done_keys and a.get("api")]
    appr_pending = [a for a in appr_acts if (a["action"], a["target"]) not in done_keys and a["action"] != "tune_rule" and (esc or a.get("api"))]
    first = ticket["first_seen"]
    triage_s = ticket.get("triage_seconds", 0)
    ph = []

    def add(key, status, actor, items, note=""):
        name, desc = next((n, d) for k, n, d in PHASES if k == key)
        ph.append({"key": key, "name": name, "desc": desc, "status": status, "actor": actor, "checks": items, "note": note})

    add("recepcion", "done", "SIEM", [{"label": f"{len(ticket['alert_ids'])} alerta(s) recibidas", "status": "done", "detail": f"primera {T.human_local(first)}, última {T.human_local(ticket['last_seen'])}"}])
    for key in ("comprension", "contexto", "enriquecimiento", "correlacion"):
        items = list(checks[key].values())
        if key == "correlacion":
            items.append({"label": f"Agrupado en {ticket['ticket_id']} ({'incidente' if ticket['kind'] == 'incident' else 'lote' if ticket['kind'] == 'batch' else 'ticket'})", "status": "done", "detail": ""})
        status = "done" if items else "skipped"
        add(key, status, "IA", items or [{"label": "No aplica a esta regla", "status": "skipped", "detail": ""}])
    pend_q = [{"label": q, "status": "pending", "detail": "Lo tiene que mirar una persona"} for q in ticket.get("open_questions", [])[:6]]
    v_items = [{"label": f"Veredicto: {ticket['verdict']} (confianza {int(ticket['confidence'] * 100)} %)", "status": "done", "detail": ""},
               {"label": f"Severidad: {ticket['severity']}", "status": "done", "detail": ticket["severity_rationale"][:200]}]
    if decided:
        d = decided[-1]
        v_items.append({"label": f"Revisado por {d['analyst']}: {'confirmado' if d['decision'] == 'confirm' else 'corregido a ' + d['verdict']}", "status": "done", "detail": d.get("note", "")})
    elif ticket["verdict"] == "needs_more_info":
        v_items.append({"label": "Falta información: confirmar el veredicto", "status": "waiting", "detail": "Un analista debe decidir"})
    add("veredicto", "waiting" if ticket["verdict"] == "needs_more_info" and not decided else "done", "IA", v_items + pend_q[:2])
    if esc:
        d_items = [{"label": f"Escalado a {ticket['escalation'].get('to')}", "status": "done", "detail": ticket["escalation"].get("reason", "")},
                   {"label": "N2 confirma el escalado", "status": "done" if decided else "waiting", "detail": ""}]
        add("decision", "done" if decided else "waiting", "IA → N2", d_items)
    else:
        add("decision", "done", "IA", [{"label": "Se cierra sin escalar", "status": "done", "detail": "No cumple ningún criterio de escalado obligatorio"}])
    c_items = [{"label": f"{a['action'].replace('_', ' ')} {a['target']}", "status": "done" if (a["action"], a["target"]) in done_keys else ("pending" if a.get("api") else "pending"),
                "detail": "La IA (N1) puede ejecutarla"} for a in auto_acts]
    c_items += [{"label": f"{a['action'].replace('_', ' ')} {a['target']}", "status": "done" if (a["action"], a["target"]) in done_keys else ("waiting" if a in appr_pending else "pending"),
                 "detail": f"Requiere aprobación: {a.get('approver') or 'N2'}" + ("" if a in appr_pending else " (sugerencia, no bloquea el cierre)")} for a in appr_acts]
    if not c_items:
        add("contencion", "skipped", "—", [{"label": "No hace falta contención", "status": "skipped", "detail": ""}])
    else:
        st = "waiting" if appr_pending else ("pending" if auto_pending else "done")
        add("contencion", st, "IA + persona", c_items)
    if report:
        i_items = [{"label": f"Cadena reconstruida: {report['stats']['timeline_events']} eventos, {report['stats']['unalerted_events']} sin alerta", "status": "done", "detail": ""},
                   {"label": f"Paciente cero: {report['patient_zero']}", "status": "done", "detail": ""},
                   {"label": "Notificar: " + "; ".join(report.get("notifications", [])[:3]), "status": "waiting", "detail": ""} if report.get("notifications") else None,
                   {"label": "Revisión del informe por el N2", "status": "done" if decided else "waiting", "detail": ""}]
        i_items = [x for x in i_items if x] + pend_q[2:]
        add("investigacion", "waiting" if not decided else "done", "IA → N2", i_items)
    elif esc:
        add("investigacion", "waiting", "N2", [{"label": "Investigación manual del N2", "status": "waiting", "detail": ""}] + pend_q)
    else:
        add("investigacion", "skipped", "—", [{"label": "No se escala: no hace falta investigación", "status": "skipped", "detail": ""}])
    closed = (not esc and ticket["verdict"] in ("false_positive", "benign_true_positive", "true_positive") and not appr_pending and not auto_pending and ticket["verdict"] != "needs_more_info")
    if esc:
        closed = bool(decided) and not appr_pending
    if autonomy == "manual" and not decided:
        closed = False
    add("cierre", "done" if closed else "pending", "IA" if not esc else "N2",
        [{"label": "Cerrado automáticamente con su argumento (revisión diaria en lote)" if closed and not esc else ("Cerrado por el N2" if closed else "Pendiente de cierre"), "status": "done" if closed else "pending", "detail": ""}])
    # Estado global y siguiente paso
    waiting = [p for p in ph if p["status"] == "waiting"]
    current = next((p for p in ph if p["status"] in ("waiting", "pending")), None)
    if closed:
        state, who = "Cerrado", "Nadie"
    elif appr_pending:
        state, who = "Esperando aprobación", appr_pending[0].get("approver") or "N2"
    elif waiting:
        state, who = "Esperando a un analista", "N2" if esc else "Analista N1"
    elif autonomy == "manual":
        state, who = "Esperando a un analista", "Analista N1"
    else:
        state, who = "En curso, automático", "IA"
    dis = ticket.get("vigia_disagrees")
    if dis and not (decided and str(decided[-1].get("timestamp", "")) > str(dis.get("timestamp", ""))):
        # Vigía discrepa del motor y nadie lo ha revisado después: decide una persona
        if state in ("Cerrado", "En curso, automático"):
            state, who, closed = "Esperando a un analista", "Analista N1", False
        nxt = "Vigía discrepa del motor: revisar el veredicto" + (f" ({dis['why'][:120]})" if dis.get("why") else "")
    elif appr_pending:
        nxt = f"Aprobar {appr_pending[0]['action'].replace('_', ' ')} sobre {appr_pending[0]['target']} ({appr_pending[0].get('approver') or 'N2'})"
    elif auto_pending:
        nxt = f"La IA puede ejecutar ya: {auto_pending[0]['action'].replace('_', ' ')} {auto_pending[0]['target']}"
    elif waiting:
        nxt = waiting[0]["checks"][-1]["label"] if waiting[0]["checks"] else waiting[0]["name"]
    elif closed:
        nxt = "Nada: caso cerrado"
    else:
        nxt = current["name"] if current else "—"
    return {
        "ticket_id": ticket["ticket_id"], "title": ticket["title"], "kind": ticket["kind"], "severity": ticket["severity"],
        "verdict": ticket["verdict"], "n_alerts": len(ticket["alert_ids"]), "first_seen": first, "last_seen": ticket["last_seen"],
        "escalate": esc, "state": state, "waiting_for": who, "needs_human": state not in ("Cerrado", "En curso, automático"),
        "current": current["key"] if current else "cierre", "next_step": nxt, "triage_seconds": triage_s, "phases": ph,
        "progress": round(sum(1 for p in ph if p["status"] in ("done", "skipped")) / len(ph), 2),
        "pending_approvals": len(appr_pending), "auto_pending": len(auto_pending),
    }
