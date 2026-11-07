"""Checklist N1: las 10 comprobaciones que haría un analista, derivadas del triaje real (traza, hechos y hallazgos).

No decide nada: traduce lo que el motor ya ha consultado y concluido a los pasos que un N1 reconoce, con su estado
(ok, sospechoso, crítico o no aplica), una línea de resultado y el dato consultado. También estima cuánto tardaría
un N1 a mano: minutos típicos por comprobación (solo las que aplican). Es una estimación declarada, no una medida.
"""
from __future__ import annotations

import re

# (título, qué hace la IA en este paso, minutos típicos de un N1 a mano: si sale limpio / si hay que profundizar)
CHECKS = [
    ("Verificar el origen", "Quién y qué aparece en la alerta: usuario, equipo e IP.", (1, 2)),
    ("Reputación de los indicadores", "Comprueba si las IPs, dominios o ficheros son conocidos como maliciosos.", (1, 3)),
    ("Histórico en los logs", "Busca en los logs qué más hicieron esas entidades antes y después.", (2, 6)),
    ("Activo y su criticidad", "Qué sistema es y cuánto le importa al negocio (CMDB).", (0.5, 1)),
    ("Cambios aprobados y excepciones", "Mira si un cambio, una ventana o un flujo aprobado lo explica.", (1, 3)),
    ("Correlación con otras alertas", "Busca otras alertas con las mismas entidades o IOCs.", (1, 4)),
    ("Evidencia de éxito", "Comprueba si el ataque consiguió algo: acceso, ejecución, datos o dinero.", (1, 5)),
    ("Técnica MITRE ATT&CK", "Identifica la técnica de ataque.", (0.5, 1)),
    ("Severidad y veredicto", "Aplica la matriz de la política: regla × criticidad, con un nivel de ajuste como mucho.", (1, 2)),
    ("Acción y documentación", "Propone qué hacer, quién lo aprueba y deja el ticket escrito.", (2, 5)),
]
SUCCESS = [("executed", "ejecución de código"), ("malicious_code", "código malicioso"), ("access_confirmed", "acceso correcto"),
           ("credential_theft", "robo de credenciales"), ("persistence", "persistencia"), ("personal_data_exfil", "datos personales fuera"),
           ("fraud", "fraude económico")]
VERD_ES = {"true_positive": "verdadero positivo", "benign_true_positive": "actividad autorizada (benigno)", "false_positive": "falso positivo", "needs_more_info": "falta información"}
SEV_ES = {"critical": "crítica", "high": "alta", "medium": "media", "low": "baja", "informational": "informativa"}
ACTION_ES = {"block_ioc": "Bloquear", "purge_email": "Purgar", "revoke_sessions": "Revocar las sesiones de", "reset_password": "Resetear la contraseña de",
             "isolate_host": "Aislar el equipo", "isolate_server": "Aislar el servidor", "isolate_pos_web": "Aislar", "disable_user": "Deshabilitar la cuenta",
             "disable_access_key": "Desactivar la clave cloud", "notify": "Avisar a", "monitor": "Vigilar", "manual": "Tarea manual:",
             "tune_rule": "Ajustar la regla", "escalate": "Escalar", "close": "Cerrar"}


def _steps(r, pred):
    return [s for s in r.get("trace") or [] if pred(s["tool"])]


def es(text: str) -> str:
    """Pasa a castellano los términos internos del motor (true_positive, critical…) en los textos que ve el jurado."""
    t = str(text or "")
    for k, v in {**VERD_ES, **SEV_ES}.items():
        t = re.sub(rf"\b{k}\b", v, t)
    return t


def _pl(n, one, many):
    return f"{n:,}".replace(",", ".") + " " + (one if n == 1 else many)


def _clip(s, n=150):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def build(r: dict, alert: dict, ticket: dict | None = None, related: list | None = None, escalated_known: set | None = None) -> dict:
    facts = r.get("facts") or {}
    ent = alert.get("entities") or {}
    out = []

    def add(state, line, datum="", reduces=False):
        i = len(out)
        title, guide, mins = CHECKS[i]
        out.append({"n": i + 1, "title": title, "guide": guide, "state": state, "line": _clip(line, 170), "datum": _clip(datum, 190),
                    "reduces": reduces, "n1_min": 0 if state == "na" else mins[0] if state == "ok" else mins[1]})

    # 1. origen
    users = [u.get("upn") or u.get("user") for u in ent.get("users") or [] if isinstance(u, dict)]
    hosts = [h.get("hostname") for h in ent.get("hosts") or [] if isinstance(h, dict)]
    ips = [x.get("ip") if isinstance(x, dict) else x for x in ent.get("ips") or []]
    parts = [p for p in [", ".join(filter(None, users[:2])), ", ".join(filter(None, hosts[:2])), ", ".join(filter(None, ips[:3]))] if p]
    who = _steps(r, lambda t: t in ("GET /users/{upn}", "GET /assets/{host}"))
    odd = [s for s in who if not s["n"]]
    flag = facts.get("privileged_identity") or facts.get("vip_identity")
    if not parts and not who:
        add("na", "La alerta no trae usuario, equipo ni IP")
    else:
        line = " · ".join(parts) or "Entidades de la alerta"
        if flag:
            line += f" · identidad {'privilegiada' if facts.get('privileged_identity') else 'VIP'}"
        if odd:
            line += " · " + odd[0]["summary"]
        add("warn" if flag or odd else "ok", line, who[0]["summary"] if who else "")

    # 2. reputación
    enr = r.get("enrichment") or []
    intel = _steps(r, lambda t: t.startswith("GET /intel") or t.startswith("GET /sandbox") or t.startswith("prevalencia"))
    bad = [e for e in enr if "malicious" in str(e.get("result", "")).lower()]
    sus = [e for e in enr if e not in bad and any(k in str(e.get("result", "")).lower() for k in ("suspicious", "tor", "vpn", "hosting", "proxy"))]
    sb_bad = [s for s in intel if s["tool"].startswith("GET /sandbox") and "malicious" in s["summary"].lower()]
    if not enr and not intel:
        add("na", "No hay IPs, dominios ni ficheros externos que consultar")
    else:
        n = max(len(enr), len(intel))
        state = "crit" if bad or sb_bad else "warn" if sus else "ok"
        line = _pl(n, "indicador consultado", "indicadores consultados") + ": " + (
            _pl(min(n, len(bad) or len(sb_bad)), "malicioso", "maliciosos") if state == "crit" else _pl(len(sus), "sospechoso", "sospechosos") + " (anonimizador, hosting…)" if sus else "ninguno marcado como malicioso")
        e0 = (bad or sus or enr or [None])[0]
        datum = f"{e0['indicator']} → {e0['result']}" if e0 else (sb_bad or intel)[0]["summary"]
        add(state, line, datum)

    # 3. histórico
    logs = _steps(r, lambda t: t.startswith("GET /logs") and "related_events" not in t)
    rel = _steps(r, lambda t: "related_events" in t)
    mal = [f for f in r.get("findings") or [] if f.get("kind") == "malicious"]
    if not logs and not rel:
        add("na", "No hay logs que revisar")
    else:
        nev = sum(s["n"] for s in logs + rel)
        top = max(logs or rel, key=lambda s: s["n"])
        add("warn" if mal else "ok", _pl(len(logs) + len(rel), "consulta", "consultas") + " a los logs, " + _pl(nev, "evento revisado", "eventos revisados")
            + (" · " + _pl(len(mal), "hallazgo sospechoso", "hallazgos sospechosos") if mal else " · nada fuera de lo normal"), top["summary"])

    # 4. activo
    crit, basis = r.get("asset_criticality"), r.get("crit_basis")
    if not crit:
        add("na", "Sin activo identificable en la CMDB")
    else:
        add({"Crítica": "crit", "Alta": "warn"}.get(crit, "ok"), f"Criticidad {crit}" + (f": {basis}" if basis else ""))

    # 5. cambios y excepciones
    chg = _steps(r, lambda t: t == "GET /changes")
    auth = facts.get("authorized_by")
    if auth:
        add("ok", f"Autorizado: {auth}", chg[0]["summary"] if chg else "", reduces=True)
    elif chg:
        add("warn" if r["verdict"] == "true_positive" else "ok", "Ningún cambio aprobado lo explica" if not any(s["n"] for s in chg) else chg[0]["summary"], chg[0]["summary"])
    else:
        add("na", "No aplica a este tipo de alerta")

    # 6. correlación
    cor = _steps(r, lambda t: t.startswith("GET /alerts (correlación)"))
    nt = len((ticket or {}).get("alert_ids") or [])
    rel_k = related or []
    bits = []
    twin = r.get("dataset_twin") or {}
    if nt > 1:
        bits.append(f"Agrupada con {_pl(nt - 1, 'alerta más', 'alertas más')} de esta carga en {ticket['ticket_id']}")
    others = [x["ticket_id"] for x in rel_k if x["ticket_id"] != twin.get("ticket_id")]
    if others:
        bits.append("Comparte entidades con " + ", ".join(others) + ", ya conocido")
    if twin:
        bits.append(f"Es la misma alerta que {twin['alert_id']} del dataset, que la IA ya había llevado a {twin.get('ticket_id')}")
    n_other = (cor[0]["n"] if cor else 0) - (1 if twin else 0)
    if not bits and n_other > 0:
        bits.append(_pl(n_other, "alerta más con las mismas entidades", "alertas más con las mismas entidades"))
    twin_esc = bool(twin and twin.get("ticket_id") in (escalated_known or ()))
    if others or twin_esc or (nt > 1 and (ticket or {}).get("escalation", {}).get("escalate")):
        state = "crit"
    elif nt > 1 or n_other > 0:
        state = "warn"
    else:
        state = "ok"
    add(state, ". ".join(bits) if bits else "Ninguna otra alerta relacionada", cor[0]["summary"] if cor else "")

    # 7. evidencia de éxito
    succ = [label for k, label in SUCCESS if facts.get(k)]
    if succ:
        add("crit", "Confirmado: " + ", ".join(succ), f"{mal[0]['event_id']}: {mal[0]['finding']}" if mal else "")
    elif facts.get("blocked_no_effect"):
        add("ok", "Lo bloqueó un control de seguridad, sin efecto ni actividad posterior", f"{mal[0]['event_id']}: {mal[0]['finding']}" if mal else "", reduces=True)
    elif r["verdict"] == "true_positive":
        add("warn", "Sin evidencia de éxito por ahora: queda en seguimiento", f"{mal[0]['event_id']}: {mal[0]['finding']}" if mal else "")
    else:
        add("ok", "No hay actividad maliciosa que pudiera tener éxito")

    # 8. MITRE
    mitre = r.get("mitre") or alert.get("mitre") or []
    if not mitre:
        add("na", "Sin técnica asociada")
    else:
        tp = r["verdict"] == "true_positive"
        add(("crit" if r["severity"] in ("high", "critical") else "warn") if tp else "ok",
            ", ".join(mitre[:4]) + ("" if tp else " (técnica detectada, pero la actividad es legítima)"))

    # 9. severidad y veredicto
    add({"critical": "crit", "high": "crit", "medium": "warn"}.get(r["severity"], "ok"),
        f"Veredicto: {VERD_ES.get(r['verdict'], r['verdict'])}. Severidad {SEV_ES.get(r['severity'], r['severity'])}, con la matriz de la política (cálculo abajo)")

    # 10. acción
    acts = [a for a in r.get("recommended_actions") or [] if a.get("action") not in ("close",)]
    esc = r["escalation"]
    names = [f"{ACTION_ES.get(a['action'], a['action'])} {a.get('target', '')}".strip() + (f" ({a['approver']})" if a.get("requires_approval") and a.get("approver") else "") for a in acts]
    if esc.get("escalate"):
        add("crit", f"Sube a {esc.get('to') or 'N2'}: {es(esc.get('reason', ''))}", " · ".join(names[:3]))
    elif r["verdict"] == "needs_more_info":
        add("warn", "Falta información: decide una persona", " · ".join(names[:3]))
    else:
        add("ok", "Lo cierra la IA y queda documentado en el ticket" + (f": {names[0]}" if names else ""), " · ".join(names[1:3]))

    return {"checks": out, "n1_min": sum(c["n1_min"] for c in out),
            "actions": [{"label": ACTION_ES.get(a["action"], a["action"]), "target": a.get("target", ""), "approver": a.get("approver") if a.get("requires_approval") else "",
                         "why": a.get("justification", "")} for a in acts][:6]}
