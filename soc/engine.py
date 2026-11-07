"""Motor de triaje N1: para cada alerta ejecuta el investigador de su regla (runbook en código), documenta la
evidencia, aplica la matriz de severidad de la política y decide cerrar o escalar.

La IA aquí es un sistema experto auditable: cada decisión sale de comprobaciones explícitas sobre los datos, con su
traza. La capa LLM opcional (soc/llm.py) redacta y revisa, pero no puede saltarse las reglas duras de la política.
"""
from __future__ import annotations

import re
import time

from . import injection as INJ
from . import policy as P
from . import timeutil as T
from .model import Ctx, Assessment
from .tools import Toolkit

REGISTRY = {}


def investigator(*rule_ids):
    def deco(fn):
        for r in rule_ids:
            REGISTRY[r] = fn
        return fn
    return deco


# Campos que escribe el atacante y que revisamos en busca de manipulación del triaje.
_UNTRUSTED_SOURCES = {"email", "edr_events", "cicd_builds", "idp_audit", "dlp"}


def triage(alert: dict, tk: Toolkit) -> Assessment:
    t_start = time.perf_counter()
    tk.reset()
    alert = normalize(alert, tk.ds)
    ctx = Ctx(alert, tk)
    r = ctx.r
    ent_txt = ", ".join(f"{k}: {len(v) if isinstance(v, list) else 1}" for k, v in (alert.get("entities") or {}).items())
    tk._log("GET /alerts/{id}", {"alert_id": alert["alert_id"]},
            f"{alert.get('rule_id')} «{r.rule_name}» · severidad de la regla {r.rule_severity} · {T.human_local(ctx.t)} · entidades {ent_txt}", 1)

    # 1) Eventos relacionados de la alerta
    ctx.rel = tk.events(alert.get("related_events") or [])
    if alert.get("related_events") and not ctx.rel:
        ctx.question("Los related_events de la alerta no existen en los logs disponibles: la evidencia de la alerta no se ha podido verificar.")
    missing = [i for i in alert.get("related_events") or [] if not tk.ds.event(i)]
    if missing and ctx.rel:
        ctx.question(f"{len(missing)} related_events no están en los logs ({', '.join(missing[:3])}…).")

    # 2) Defensa contra manipulación: texto del atacante que da órdenes al sistema
    if alert.get("rule_id") not in ("UC-AI-001", "UC-AI-002"):
        hits = INJ.scan_obj(alert.get("evidence") or {}, "evidence")
        for e in ctx.rel:
            if e.get("_src") in _UNTRUSTED_SOURCES:
                hits += INJ.scan_obj({k: v for k, v in e.items() if not k.startswith("_")}, f"{e['_src']}:{e.get('event_id')}")
        if hits:
            r.injection = hits
            ctx.fact("triage_manipulation", True)
            why = sorted({w for h in hits for w in h["reasons"]})
            ctx.reason("⚠ Texto en los datos que intenta dar órdenes al triaje (" + "; ".join(why) + "). "
                       "Se trata como dato, no se obedece, y cuenta como indicio de intención maliciosa.")
            ctx.find(hits[0]["field"].split(":")[0] if ":" in hits[0]["field"] else "alerta",
                     hits[0]["field"].split(":")[1].split(".")[0] if ":" in hits[0]["field"] else "",
                     "Intento de manipulación del sistema de triaje: «" + hits[0]["excerpt"][:160] + "»", "malicious")

    # 3) Investigador de la regla
    fn = REGISTRY.get(alert.get("rule_id"), generic)
    try:
        fn(ctx)
    except Exception as ex:  # robustez: nunca perder una alerta por un fallo del investigador
        import traceback
        traceback.print_exc()
        ctx.question(f"El investigador automático falló ({type(ex).__name__}: {ex}); revisar a mano.")
        ctx.verdict("needs_more_info", 0.3)

    # 4) Manipulación detectada: nunca puede acabar cerrada como benigna
    if r.facts.get("triage_manipulation") and r.verdict in ("false_positive", "benign_true_positive"):
        ctx.reason("La alerta contiene un intento de manipulación: se anula el cierre como benigna y se marca true_positive.")
        ctx.verdict("true_positive", max(r.confidence, 0.85))

    # 5) Puerta de evidencia: lo que no se puede respaldar con datos no se afirma
    evidence_gate(ctx)

    finalize(ctx)
    r.trace = [s.to_dict() for s in tk.trace]
    r.triage_ms = round((time.perf_counter() - t_start) * 1000, 1)
    return r


SUCCESS_FACTS = ("executed", "malicious_code", "access_confirmed", "credential_theft", "persistence", "personal_data_exfil", "fraud")
FACT_ES = {"executed": "ejecución", "malicious_code": "código malicioso", "access_confirmed": "acceso confirmado", "credential_theft": "robo de credenciales",
           "persistence": "persistencia", "personal_data_exfil": "datos personales fuera", "fraud": "fraude"}
_HOLE = re.compile(r"\bNone\b|\bnan\b|«\s*»|\(\s*\)")  # un campo que no venía en la alerta
_HOLE_TITLE = re.compile(_HOLE.pattern + r"|\S\s{2,}\S|\s[,:;]")  # en un título, dos espacios = un valor vacío


def _fill(text: str, title: bool = False) -> str:
    t = re.sub(r"\bNone\b|\bnan\b", "(no consta)", str(text or ""))
    t = re.sub(r"«\s*»", "«(sin dato)»", t)
    t = re.sub(r"\s*\(\s*\)", "", t)
    if title:
        t = re.sub(r"(\S)\s{2,}(\S)", r"\1 (no consta) \2", t)
        t = re.sub(r"\s+([,:;])", r" (no consta)\1", t)
    return re.sub(r"\s{2,}", " ", t).strip()


def evidence_gate(ctx: Ctx):
    """Un investigador no puede afirmar lo que los datos no respaldan.

    - Sin evidencia en la alerta y sin ningún evento que la respalde: «falta información» y decide una persona.
    - Hechos graves (ejecución, acceso, robo de credenciales…) sin ningún evento que los respalde: se retiran y quedan
      como «afirmado por el SIEM, sin verificar».
    - Textos con huecos (un campo que no venía en la alerta): se dice «no consta» y se pide completarlo.
    """
    r, a = ctx.r, ctx.a
    # Solo cuenta como respaldo un evento que exista en los logs (no un texto copiado de la propia alerta)
    verified = bool(ctx.rel) or any(f.get("event_id") and ctx.tk.ds.event(f["event_id"]) for f in r.findings)
    if not a.get("evidence") and not verified and r.verdict != "needs_more_info":
        claimed = r.title or r.rule_name
        for k in SUCCESS_FACTS:
            r.facts.pop(k, None)
        r.facts.pop("blocked_no_effect", None); r.facts.pop("noise_floor", None)
        ctx.reason(f"Puerta de evidencia: la alerta no trae evidencia y ningún evento de los logs la respalda, así que no se puede sostener «{_fill(claimed)}».")
        ctx.verdict("needs_more_info", min(r.confidence or 0.4, 0.4), f"{r.rule_name}: sin evidencia en la alerta ni eventos que la respalden")
        r.summary = (f"El SIEM disparó «{r.rule_name}», pero la alerta llega sin evidencia ni eventos relacionados y las consultas no encuentran nada que la confirme. "
                     "Sin datos, la IA no decide: lo revisa una persona.")
        r.recommended_actions = [x for x in r.recommended_actions if not x["requires_approval"] and x["action"] not in ("close", "tune_rule")]
        ctx.question("Pedir al SIEM los eventos de la alerta o revisarla a mano: sin evidencia no hay veredicto.")
        r.pattern = r.pattern_label = ""
        r.reasoning = [_fill(x) for x in r.reasoning]
        return
    if not verified:
        unv = [k for k in SUCCESS_FACTS if r.facts.get(k)]
        if unv:
            for k in unv:
                r.facts.pop(k)
            r.facts["unverified_claims"] = [FACT_ES[k] for k in unv]
            ctx.reason("Afirmado por la alerta y no verificado en los logs (no cuenta para la severidad): " + ", ".join(FACT_ES[k] for k in unv) + ".")
            ctx.question("Verificar en los logs " + ", ".join(FACT_ES[k] for k in unv) + ": la alerta lo afirma, pero ningún evento lo respalda.")
            if r.verdict == "true_positive":
                r.confidence = min(r.confidence, 0.7)
    holes = ([1] if _HOLE_TITLE.search(r.title or "") else []) + [x for x in [r.summary] + r.reasoning if _HOLE.search(x or "")]
    if holes:
        r.title, r.summary = _fill(r.title, title=True), _fill(r.summary)
        r.reasoning = [_fill(x) for x in r.reasoning]
        ctx.question("Faltan datos en la alerta (aparecen como «no consta»): completarlos antes de cerrar el caso.")
        r.confidence = min(r.confidence, 0.75)


def normalize(alert: dict, ds) -> dict:
    """Alertas incompletas o rotas (textura de SOC real): rellena lo mínimo sin inventar evidencia."""
    for k, default in (("entities", {}), ("evidence", {}), ("related_events", [])):
        if not isinstance(alert.get(k), type(default)):
            alert[k] = default
    if not T.parse(alert.get("created_at") or ""):
        evs = [ds.event(i) for i in alert["related_events"]]
        ts = [e["timestamp"] for e in evs if e and e.get("timestamp")]
        alert["created_at"] = max(ts) if ts else T.iso(T.dt.datetime.now(T.UTC))
        alert.setdefault("_notes", []).append("sin created_at: se usa la hora del último evento relacionado o la actual")
    cat = ds.catalog.get(alert.get("rule_id") or "", {})
    alert.setdefault("rule_id", "UC-DESCONOCIDA")
    if not alert.get("severity"):
        alert["severity"] = cat.get("severidad_base", "medium")
    if not alert.get("rule_name"):
        alert["rule_name"] = cat.get("nombre", alert["rule_id"])
    if not alert.get("runbook"):
        alert["runbook"] = cat.get("runbook", "")
    return alert


# --------------------------------------------------------------------------------------- severidad y escalado
def finalize(ctx: Ctx):
    r = ctx.r
    crit, why = ctx.criticality()
    r.asset_criticality, r.crit_basis = crit, why
    base = P.matrix(r.rule_severity, crit)
    steps = [f"Regla {r.rule_severity} × criticidad {crit} ({why}) = {base}"]
    f = r.facts
    if r.verdict == "false_positive":
        sev = "informational"
        steps.append("falso positivo → informational (revisión en lote)")
    elif r.verdict == "benign_true_positive":
        sev = "low" if f.get("benign_with_deviation") else "informational"
        steps.append("actividad autorizada (" + (f.get("authorized_by") or "flujo/cambio aprobado") + ") → benign_true_positive "
                     + ("con desviación menor → low" if sev == "low" else "→ informational"))
    else:
        ups = []
        if f.get("executed") or f.get("access_confirmed"):
            ups.append("ejecución/acceso confirmado")
        if f.get("vip_identity") or f.get("privileged_identity"):
            ups.append("identidad " + ("VIP" if f.get("vip_identity") else "privilegiada"))
        if f.get("personal_data") or f.get("payments"):
            ups.append("datos personales" if f.get("personal_data") else "pagos/fraude")
        down = bool(f.get("blocked_no_effect"))
        n = (1 if ups else 0) - (1 if down else 0)
        sev = P.bump(base, n)
        if ups:
            steps.append("+1 por " + ", ".join(ups))
        if down:
            steps.append("−1: un control lo bloqueó antes de producir efecto y no hay actividad posterior")
        if ups and down:
            steps.append("(los ajustes se compensan)")
        if f.get("noise_floor") and not ups:
            sev = "informational"
            steps.append("ruta inexistente (nunca ha respondido a un cliente en los logs del WAF) → informational: la única excepción al máximo de un nivel, la del ticket de ejemplo de la organización")
        if r.verdict == "needs_more_info":
            steps.append("veredicto pendiente: se mantiene la severidad calculada hasta que un analista lo confirme")
    r.severity = sev
    r.severity_rationale = "; ".join(steps) + f" ⇒ {sev}."

    # Escalado (política, apartado 5)
    reasons, to = [], []
    if r.verdict == "true_positive":
        if sev in ("high", "critical"):
            reasons.append(f"true_positive de severidad {sev}")
        if f.get("executed") and f.get("malicious_code"):
            reasons.append("ejecución confirmada de código malicioso")
        if f.get("credential_theft"):
            reasons.append("robo de credenciales")
        if f.get("persistence"):
            reasons.append("persistencia")
        if f.get("personal_data_exfil"):
            reasons.append("datos personales que han podido salir de la organización (implica DPO)")
            to.append("DPO")
        elif f.get("personal_data") and (f.get("access_confirmed") or f.get("credential_theft")):
            reasons.append("datos personales al alcance del atacante con acceso confirmado: han podido salir (implica DPO)")
            to.append("DPO")
        if f.get("fraud"):
            reasons.append("fraude económico")
        if sev == "medium" and (f.get("access_confirmed") or f.get("executed")):
            reasons.append("medium con indicios de compromiso tras el triaje")
        if f.get("ot"):
            reasons.append("afecta a la red OT: solo escalar")
            to.append("Responsable de Operaciones")
    elif r.verdict == "needs_more_info" and sev in ("medium", "high", "critical"):
        reasons.append(f"no se pudo concluir y la severidad es {sev}: decide un humano")
    for extra in f.get("notify", []) or []:
        if extra not in to:
            to.append(extra)
    if reasons:
        dest = "N2 de guardia por teléfono" if sev == "critical" else "N2"
        sla = P.SLA[sev]
        notif = [x for x in [sla["notify"]] if x]
        r.escalation = {"escalate": True, "to": ", ".join([dest] + to + notif), "reason": "; ".join(reasons) + f" (SLA {sla['triage']})"}
    else:
        r.escalation = {"escalate": False, "to": ", ".join(to), "reason": ""}
    if not any(a["action"] in ("close",) for a in r.recommended_actions) and not r.escalation["escalate"] and r.verdict in ("false_positive", "benign_true_positive"):
        ctx.action("close", "ticket", "Sin indicios de compromiso tras la investigación")
    if not r.title:
        r.title = r.rule_name
    if not r.category:
        r.category = (ctx.ds.catalog.get(r.rule_id, {}) or {}).get("tactica", "")


# --------------------------------------------------------------------------------------- genérico
def generic(ctx: Ctx):
    """Investigador por defecto para reglas sin runbook en código: enriquece todo y deja la decisión al humano."""
    ctx.reason("Regla sin investigador específico: se enriquecen las entidades y se deja la decisión a un analista.")
    for h in ctx.hosts():
        ctx.crit_asset(h)
        ctx.link("host:" + h.upper())
    for u in ctx.users():
        ctx.crit_user(u)
    for ip in ctx.ips():
        tip, geo = ctx.tk.intel(ip)
        ctx.link("ip:" + ip)
        if tip and tip.get("reputation") == "malicious":
            ctx.find("ti_feed", "", f"{ip}: {tip.get('malware_family') or tip.get('tags')} (conf. {tip['confidence']})", "malicious")
    for d in ctx.domains():
        ctx.tk.intel(d)
    for f in ctx.files():
        if f.get("sha256"):
            ctx.tk.sandbox(f["sha256"])
    ctx.question("Regla desconocida para el motor: validar veredicto y severidad manualmente.")
    ctx.verdict("needs_more_info", 0.4, f"{ctx.r.rule_name}: pendiente de revisión humana")
    ctx.r.summary = "El motor no tiene runbook para esta regla; se adjunta el enriquecimiento de entidades para el analista."


# Importa los investigadores para registrarlos
from .investigators import email, endpoint, identity, network, web, cloud, data_ai_ot  # noqa: E402,F401
