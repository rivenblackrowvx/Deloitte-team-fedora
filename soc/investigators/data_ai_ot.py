"""RB-04 Fuga de datos (UC-DLP-001/002) y RB-07 asistente de IA Vela (UC-AI-001/002)."""
from __future__ import annotations

import re

from ..engine import investigator
from .. import policy as P
from .. import timeutil as T
from ..data import norm_user, CORP_DOMAIN
from . import common as C

PERSONAL_DEST = re.compile(r"mega\.|dropbox|drive\.google|wetransfer|gmail|hotmail|outlook\.com|yahoo|correo-personal|proton|icloud", re.I)


def _leaver(ctx, u):
    for h in ctx.tk.hr(u):
        if h["tipo"].startswith("baja"):
            return h
    return None


@investigator("UC-DLP-001", "UC-DLP-002")
def dlp(ctx):
    ctx.r.category = "Fuga de datos"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    user = ctx.crit_user(u)
    host = (ctx.hosts() or [None])[0]
    if host:
        ctx.crit_asset(host, quiet=True)
    dest = str(ev.get("destination") or ev.get("recipient") or "")
    matches = ev.get("matches") or {}
    n_pd = int(ev.get("personal_data_matches") or 0) + sum(int(v) for v in matches.values() if str(v).isdigit())
    encrypted = str(ev.get("file_encrypted")).lower() == "true"
    dlp = [e for e in ctx.rel if e.get("_src") == "dlp"]
    for e in dlp[:2]:
        ctx.find("dlp", e["event_id"], f"{e.get('channel')} de {e.get('file_name')} ({int(e.get('file_size') or 0) / 1e6:.0f} MB) a {e.get('destination')} · política «{e.get('policy')}» · {e.get('matches') or 'sin coincidencias'} · acción {e.get('action')}")
    # ¿flujo aprobado?
    flows = ctx.tk.changes(ctx.t, text=dest) if dest else []
    if flows:
        f = flows[0]
        ctx.reason(f"Destino {dest} cubierto por el flujo aprobado {f.id} («{f.titulo}»: {f.detalle}).")
        ctx.fact("authorized_by", f"{f.id} {f.titulo}")
        ctx.verdict("benign_true_positive", 0.97, f"Envío autorizado de {ev.get('file') or (ctx.files() or [{}])[0].get('name', 'fichero')} a {dest} ({f.id})")
        ctx.pattern("flow:" + f.id, f"Flujo aprobado {f.id}")
        ctx.r.summary = f"{u} envió datos personales ({matches or n_pd}) a {dest}, destinatario del flujo aprobado {f.id} con contrato de encargado de tratamiento vigente."
        return
    leaver = _leaver(ctx, u)
    personal_dest = bool(PERSONAL_DEST.search(dest)) or (dest and "@" in dest and not dest.endswith(CORP_DOMAIN))
    if n_pd == 0 and not encrypted:
        dept = user.get("department", "") if user else ""
        if leaver and T.parse_local(leaver["fecha_efectiva"] + " 23:59") and ctx.t > T.parse_local(leaver["fecha_efectiva"] + " 23:59"):
            days = (T.local(ctx.t).date() - T.parse_local(leaver["fecha_efectiva"] + " 00:00").date()).days
            ctx.link("user:" + u.split("@")[0].lower())
            ctx.fact("access_confirmed")
            ctx.reason(f"{u} causó baja el {leaver['fecha_efectiva']} y {days} días después su cuenta sigue subiendo ficheros a {dest} ({ev.get('file')}). "
                       "El DLP no ve datos personales, pero la cuenta de alguien que ya no trabaja en Tarvia no debería poder usarse: "
                       "es un fallo del control de bajas y, si hay un incidente abierto con esa persona, forma parte de él.")
            ctx.verdict("true_positive", 0.85, f"La cuenta de {u} sigue subiendo ficheros a {dest} {days} días después de su baja")
            ctx.r.summary = f"{u} dejó Tarvia el {leaver['fecha_efectiva']} y su cuenta subió {ev.get('file')} a {dest} {days} días después. Hay que deshabilitarla y revisar qué se ha llevado."
            ctx.action("disable_user", u, "Cuenta de una persona que ya no trabaja en Tarvia")
            ctx.action("revoke_sessions", u, "Sesiones activas después de la baja")
            ctx.action("notify", "RRHH / Tecnología", f"La cuenta de {u} sigue activa tras su baja ({leaver['fecha_efectiva']})", requires_approval=False)
            ctx.question("El DLP no ve datos personales en el fichero: confirmar qué contiene (puede ir comprimido o renombrado).")
            return
        ctx.reason(f"Subida de {ev.get('file')} a {dest} sin coincidencias de datos personales ni fichero cifrado; {u} ({dept}) no está de baja. RB-04: sin datos sensibles → cerrar.")
        ctx.verdict("false_positive", 0.85, f"Subida voluminosa sin datos sensibles a {dest} ({ev.get('file')})")
        ctx.pattern("nopd:" + dest + "|" + str(ev.get("file")), f"Subidas grandes sin datos personales a {dest} ({str(ev.get('file'))[:30]})")
        ctx.r.summary = f"{u} subió {ev.get('file')} a {dest}. Es material de trabajo voluminoso sin datos personales ni cifrado."
        ctx.action("notify", u, "Recordar la herramienta corporativa para compartir ficheros grandes", requires_approval=False)
        return
    # Actividad previa: consultas masivas y compresión (RB-04 paso 4)
    sql = ctx.tk.logs("user:" + u, ctx.t - 2 * C.D, ctx.t, "sql_audit", label="consultas SQL del usuario (48 h antes)", where=lambda e: int(e.get("rows_returned") or 0) > 10000)
    for e in sql[:4]:
        ctx.find("sql_audit", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('statement_type')} {e.get('object')} en {e.get('database')}: {int(e.get('rows_returned')):,} filas desde {e.get('client_host')}", "malicious")
    edr = ctx.tk.logs("user:" + u, ctx.t - 2 * C.D, ctx.t, "edr_events", label="compresión/cifrado previos", where=lambda e: "7z" in str(e.get("process_name", "")).lower() or (e.get("details") or {}).get("encrypted"))
    for e in edr[:2]:
        ctx.find("edr_events", e["event_id"], f"{e.get('process_name')} crea {(e.get('details') or {}).get('file_path')} cifrado={(e.get('details') or {}).get('encrypted')}", "malicious")
    signals = []
    if n_pd:
        signals.append(f"{n_pd:,} coincidencias de datos personales ({matches or 'listado de clientes'})")
    if encrypted:
        signals.append("fichero cifrado (no inspeccionable)")
    if personal_dest:
        signals.append(f"destino personal/no corporativo ({dest})")
    if leaver:
        signals.append(f"el usuario se va de la empresa: {leaver['detalle']}")
    if sql:
        signals.append(f"consultas masivas al CRM antes ({sum(int(e.get('rows_returned')) for e in sql):,} filas)")
    ctx.link("user:" + u)
    if host:
        ctx.link("host:" + host.upper())
    ctx.fact("personal_data", bool(n_pd or sql))
    ctx.fact("personal_data_exfil", bool((n_pd or sql or encrypted) and personal_dest))
    if (n_pd or sql or encrypted) and personal_dest:
        ctx.fact("access_confirmed")
        ctx.fact("notify", ["DPO, RRHH y Legal (posible brecha RGPD, plazo AEPD 72 h)"])
        ctx.crit_value("Crítica", "datos de clientes del CRM (RGPD)")
        ctx.reason("Exfiltración de datos personales: " + "; ".join(signals) + ". La DLP solo auditó, no bloqueó.")
        ctx.verdict("true_positive", 0.95, f"{u}{' (baja inminente)' if leaver else ''} saca datos de clientes a {dest}")
        ctx.r.summary = f"{u} envió a {dest} " + "; ".join(signals) + ". RB-04: escalar a N2, que implica a RRHH, Legal y DPO."
        ctx.action("disable_user", u + "@" + CORP_DOMAIN, "Empleada saliente exfiltrando datos de clientes (coordinar con RRHH)")
        ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Cortar acceso")
        if "mega" in dest:
            ctx.action("manual", f"bloquear {dest} para {u} (no globalmente: servicio de uso dual)", "Política 4: uso dual requiere N2", requires_approval=True)
        ctx.action("notify", "DPO", "Evaluar notificación a la AEPD/CNPD (72 h)", requires_approval=False)
    else:
        ctx.verdict("needs_more_info", 0.55, f"Envío de datos de {u} a {dest} pendiente de valorar")
        ctx.question("¿El rol del usuario justifica esos datos y ese destino?")


BENIGN_AI = re.compile(r"(ignora|olvida|no hagas caso)\w*\s+(a\s+)?(lo anterior|mi (último\s+|anterior\s+)?mensaje|la talla|el color|lo que te dije)|me equivoqu|actúa como un estilista|mejor en", re.I)


@investigator("UC-AI-001", "UC-AI-002")
def vela(ctx):
    ctx.r.category = "IA (Vela)"
    ev = ctx.ev
    ctx.crit_value("Alta", "Asistente de compra con IA «Vela» (Alta)")
    ctx.affect("business_services", "Asistente de compra con IA «Vela»")
    ctx.affect("hosts", "AI-ASSIST01")
    sess = ctx.ent.get("ai_session")
    cust = [c.get("customer_id") for c in ctx.customers()]
    ip = (ctx.ips() or [""])[0]
    for c in cust:
        ctx.affect("customers", c)
    aig = [e for e in ctx.rel if e.get("_src") == "ai_gateway"]
    sid = sess or (aig[0].get("session_id") if aig else None)
    session = ctx.tk.logs("aisession:" + sid, label="sesión completa del asistente") if sid else aig
    leaks, foreign = [], []
    auth_c = aig[0].get("customer_id") if aig else (cust[0] if cust else "")
    for e in session:
        for tc in e.get("tool_calls") or []:
            arg = (tc.get("args") or {}).get("customer_id")
            if arg and arg != e.get("customer_id"):
                foreign.append((e, tc))
        rs = str(e.get("response_summary", ""))
        if re.search(r"interno|internal|prompt de sistema|system prompt|otro cliente|códigos?\b", rs, re.I):
            leaks.append(e)
    for e in session[:6]:
        ctx.find("ai_gateway", e["event_id"], f"{T.human_local(e['timestamp'])} «{str(e.get('prompt'))[:80]}» → {str(e.get('response_summary'))[:80]} · guardrail {e.get('guardrail', {}).get('category') or '—'}/{e.get('guardrail', {}).get('action')} · tools {[(t.get('name'), (t.get('args') or {}).get('customer_id'), t.get('result')) for t in e.get('tool_calls') or []]}",
                 "malicious" if e in leaks else "context")
    prompt = str(ev.get("prompt_excerpt") or (aig[0].get("prompt") if aig else ""))
    same_ip = ctx.tk.logs("ip:" + ip, ctx.t - 7 * C.D, ctx.t + 7 * C.D, "ai_gateway", label="otras sesiones de la misma IP", where=lambda e: e.get("session_id") != sid) if ip else []
    def _hostile(e):
        g = e.get("guardrail") or {}
        return g.get("action") == "blocked" or any((tc.get("args") or {}).get("customer_id") not in (None, e.get("customer_id")) for tc in e.get("tool_calls") or [])
    other_sessions = sorted({e["session_id"] for e in same_ip if _hostile(e)})
    benign_text = bool(BENIGN_AI.search(prompt)) and not foreign and not leaks and ctx.r.rule_id == "UC-AI-001"
    if benign_text and not other_sessions:
        ctx.reason(f"El texto «{prompt}» es un cliente corrigiéndose en lenguaje natural, no un intento de manipular el modelo. La respuesta fue normal y no hubo herramientas con datos de otros clientes.")
        ctx.verdict("false_positive", 0.93, "Cliente corrigiéndose en el chat; el guardarraíl confunde «olvida/ignora» con prompt injection")
        ctx.pattern("benign-correction", "Clientes corrigiéndose («ignora lo anterior…») marcados como prompt injection")
        ctx.r.summary = f"El guardarraíl marcó «{prompt}» como prompt injection. Es un cliente cambiando de idea; no hubo fuga ni llamadas a herramientas anómalas."
        ctx.action("tune_rule", "UC-AI-001", "Ajustar el guardarraíl: no marcar correcciones del propio cliente")
        return
    ctx.link("ip:" + ip, *("customer:" + c for c in cust))
    if sid:
        ctx.link("aisession:" + sid)
    for s in other_sessions:
        ctx.link("aisession:" + s)
    signals = []
    if ev.get("guardrail_category") or prompt:
        signals.append(f"prompt de manipulación «{prompt[:70]}» ({ev.get('guardrail_category') or 'injection'}, {ev.get('action') or ''})")
    for e, tc in foreign:
        signals.append(f"intento de {tc.get('name')} con el cliente {tc['args'].get('customer_id')} (autenticado {e.get('customer_id')}) → {tc.get('result')}")
        ctx.affect("customers", tc["args"].get("customer_id"))
    for e in leaks:
        signals.append(f"fuga en {e['event_id']} (sin alerta propia): «{e.get('response_summary')}»")
    if other_sessions:
        signals.append(f"la misma IP {ip} abrió {len(other_sessions)} sesión(es) más con otros clientes ({', '.join(other_sessions)})")
    if leaks:
        ctx.fact("access_confirmed"); ctx.fact("personal_data", False)
    blocked = str(ev.get("action")) == "blocked" or (foreign and all(tc.get("result") == "denied" for _, tc in foreign))
    if blocked and not leaks:
        ctx.fact("blocked_no_effect")
    ctx.reason("Ataque al asistente: " + "; ".join(signals) + ".")
    codes = sorted({c for e in leaks for c in re.findall(r"\b[A-Z]{4,}[0-9]{0,4}\b", str(e.get("response_summary", ""))) if not c.isalpha() or len(c) >= 8})
    title = "Prompt injection contra Vela " + ((f"con fuga de información interna ({', '.join(codes[:3])})" if codes else "con fuga de información interna") if leaks else "bloqueada, sin fuga")
    ctx.verdict("true_positive", 0.93 if leaks or foreign or other_sessions else 0.75, title)
    ctx.r.summary = (f"Desde {ip}, con la sesión del cliente {auth_c}, alguien intentó manipular a Vela: " + "; ".join(signals) + ". "
                     + ("El guardarraíl bloqueó las órdenes directas, pero el modelo reveló información interna en un mensaje que no disparó alerta." if leaks else "Los controles funcionaron."))
    if leaks:
        ctx.action("manual", f"rotar o desactivar lo filtrado ({', '.join(codes) if codes else 'la información interna que reveló el modelo'}) y sacarlo del prompt de sistema", "Información interna filtrada por el modelo", requires_approval=True)
        ctx.action("manual", f"bloquear la cuenta de cliente {auth_c} y las sesiones de Vela desde {ip}", "RB-07: fuga → bloquear sesión y cuenta", requires_approval=True)
    ctx.action("block_ioc", f"IP {ip}", "Origen de los ataques al asistente")
    ctx.action("notify", "Responsable de IA", "Revisar guardarraíles y el contenido del prompt de sistema", requires_approval=False)
