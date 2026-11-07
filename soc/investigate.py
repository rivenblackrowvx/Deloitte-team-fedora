"""Nivel 3: investigación de lo escalado. Reconstruye la cadena de ataque juntando los eventos de las alertas con
los que NO salen en ninguna alerta (barrido de IOCs del incidente + caza en sus equipos), y redacta el informe con el
formato de informe_incidente.schema.json."""
from __future__ import annotations

import datetime as dt
from collections import defaultdict

from . import policy as P
from . import timeutil as T
from .data import is_internal_ip, norm_user
from .investigators import hunt as Hn

SWEEP_TYPES = ("ip", "domain", "sha", "akid", "iam", "session", "aisession", "device", "sender")
SRC_MITRE = {"email": "T1566", "email_clicks": "T1204.001", "waf": "T1190", "vpn": "T1133", "cloudtrail": "T1078.004",
             "ecom_account": "T1657", "dlp": "T1567", "sql_audit": "T1213", "ai_gateway": "AML.T0051", "cicd_builds": "T1195.002"}
OPS_MITRE = {"New-InboxRule": "T1114.003", "Add-MfaMethod": "T1098.005", "MailItemsAccessed": "T1114.002", "FileDownloaded": "T1530",
             "Consent to application": "T1550.001", "CreateUser": "T1136.003", "AttachUserPolicy": "T1098.003",
             "CreateAccessKey": "T1098.001", "GetObject": "T1530", "ListBuckets": "T1580", "GetCallerIdentity": "T1087.004"}


def describe(e) -> str:
    s = e["_src"]
    g = e.get
    if s == "edr_events":
        det = g("details") or {}
        if g("event_type") == "service_install":
            return f"{g('hostname')}: servicio «{det.get('service_name')}» instalado ({det.get('image') or ''} {det.get('description') or ''}) por {g('user')}" + (f" desde {det.get('remote_host')}" if det.get("remote_host") else "")
        if g("event_type") == "agent_status":
            return f"{g('hostname')}: agente EDR {det.get('status')} {det.get('reason') or ''}"
        if g("event_type") == "registry_set":
            return f"{g('hostname')}: persistencia {det.get('key') or det.get('persistence')}"
        if g("event_type") == "process_access":
            return f"{g('hostname')}: {g('process_name')} lee memoria de {det.get('target_process')}"
        return f"{g('hostname')}: {g('parent_name') or ''} → {g('process_name')} «{str(g('command_line') or '')[:110]}» ({g('user')})"
    if s == "firewall":
        return f"{g('src_ip')} → {g('dst_ip')}:{g('dst_port')} {g('action')} ({g('rule')}, {g('bytes')} B)"
    if s == "proxy":
        return f"{g('hostname') or g('src_ip')} {g('method')} {str(g('url'))[:90]} → {g('status')} ({g('bytes_out')} B salida)"
    if s == "dns":
        return f"{g('hostname') or g('src_ip')} consulta {g('qtype')} {str(g('query'))[:70]}"
    if s == "email":
        return f"Correo {g('direction')} de {g('sender')} a {', '.join(g('recipients') or [])[:80]}: «{g('subject')}» ({g('verdict')}, {g('action')})"
    if s == "email_clicks":
        return f"{g('user')} hace clic en {str(g('url'))[:80]}"
    if s == "idp_signins":
        return f"Login {g('result')} de {g('user_upn')} en {g('app')} desde {g('src_ip')} ({g('country')}) MFA {g('mfa_result')} UA «{str(g('user_agent'))[:35]}»"
    if s == "idp_audit":
        return f"{g('actor_upn')}: {g('operation')} {str(g('details') or '')[:110]} desde {g('src_ip')}"
    if s == "vpn":
        return f"VPN {g('action')} de {g('user')} desde {g('src_ip')} ({g('country')}) → {g('assigned_ip') or ''} {int(g('bytes') or 0) // 1_000_000} MB MFA {g('mfa_result')}"
    if s == "cloudtrail":
        return f"AWS {g('eventName')} {str(g('requestParameters') or '')[:80]} por {(g('userIdentity') or {}).get('userName')} desde {g('sourceIPAddress')} ({str(g('userAgent'))[:25]})"
    if s == "waf":
        return f"{g('src_ip')} {g('method')} {g('host')}{str(g('uri'))[:70]} → {g('status')} {g('action')} {g('rule_msg') or ''}"
    if s == "ecom_auth":
        return f"Login cliente {g('customer_id')} {g('result')} desde {g('src_ip')} huella {g('device_fp')}"
    if s == "ecom_account":
        return f"Cliente {g('customer_id')}: {g('event')} {g('details')} desde {g('src_ip')}"
    if s == "ai_gateway":
        return f"Vela sesión {g('session_id')} cliente {g('customer_id')}: «{str(g('prompt'))[:70]}» → {str(g('response_summary'))[:70]}"
    if s == "dlp":
        return f"DLP {g('channel')} {g('file_name')} → {g('destination')} ({g('action')})"
    if s == "sql_audit":
        return f"SQL {g('user')} {g('statement_type')} {g('object')} ({g('rows_returned')} filas) desde {g('client_host')}"
    if s == "cicd_builds":
        return f"CI {g('build_id')} {g('step')} {g('status')} {str(g('details') or '')[:100]}"
    if s == "ad_events":
        return f"AD {g('event')}: {g('subject')} → {g('target')} {g('details') or ''} desde {g('src_host')}"
    return str({k: v for k, v in e.items() if not k.startswith("_")})[:150]


def _series_key(e):
    """Clave para colapsar series repetitivas (beacons, consultas de túnel, descargas masivas)."""
    s = e["_src"]
    if s == "firewall":
        if e.get("action") == "deny":
            return (s, e.get("src_ip"), "deny")
        return (s, e.get("src_ip"), e.get("dst_ip"), e.get("dst_port"))
    if s == "vpn" and e.get("action") == "auth_fail":
        return (s, "auth_fail", e.get("src_ip"))
    if s == "idp_audit" and e.get("operation") in ("MailItemsAccessed", "FileDownloaded"):
        return (s, e.get("actor_upn"), e.get("operation"), e.get("src_ip"))
    if s == "idp_signins" and e.get("result") != "success":
        return (s, e.get("user_upn"), e.get("src_ip"), "fail")
    if s == "ai_gateway":
        return None
    if s == "dns":
        from .data import reg_domain
        return (s, e.get("hostname"), reg_domain(e.get("query") or ""))
    if s == "cloudtrail" and e.get("eventName") in ("GetObject", "ListObjects"):
        return (s, e.get("eventName"), (e.get("userIdentity") or {}).get("userName"))
    if s == "waf":
        return (s, e.get("src_ip"), e.get("status"), (e.get("uri") or "")[:20])
    if s == "ecom_auth":
        return (s, e.get("device_fp"), e.get("result"))
    if s == "proxy":
        return (s, e.get("hostname"), e.get("domain"), e.get("method"))
    return None



USER_ACTIONS = ("revoke_sessions", "reset_password", "disable_user")


def impact_for(ds, a: dict) -> tuple[str, str]:
    """Impacto de negocio de una acción y quién la aprueba, con el responsable de servicios_negocio.csv cuando lo hay."""
    act, tgt = a["action"], str(a.get("target") or "")
    appr = a.get("approver") or "N1 (ejecución directa)"
    h = ds.asset(tgt) if tgt and act in ("isolate_host", "isolate_server", "isolate_pos_web") else None
    if h:
        svc = ds.service_by_asset.get(h["hostname"].upper())
        if svc:
            appr = appr.replace("responsable del servicio", f"{svc['responsable']} (responsable de {svc['servicio']})").replace("negocio", f"{svc['responsable']} ({svc['servicio']})")
            return f"{svc['servicio']} ({svc['criticidad']}): {svc['impacto']}. Sin servicio mientras {h['hostname']} esté aislado.", appr
        if h["type"] in ("Portátil", "Sobremesa"):
            who = (h.get("owner_upn") or "su usuario").split("@")[0]
            return f"{who} se queda sin su equipo mientras dure el aislamiento.", appr
        appr = appr.replace("responsable del servicio", f"responsable de {h['business_service']} (no figura en servicios_negocio.csv)")
        return f"{h['business_service']} ({h['criticality']}): sin servicio mientras {h['hostname']} esté aislado.", appr
    if act in USER_ACTIONS:
        u = ds.user(tgt)
        if u:
            name = f"{u['display_name']} ({u['title']}, {u['department']})"
            if u.get("account_type") == "service":
                return f"Cuenta de servicio de {u['department']}: el proceso que la usa se para ({u.get('notes') or 'revisar qué depende de ella'}).", appr
            if u.get("account_type") == "external":
                return f"{name}: corta el acceso del proveedor (y su soporte) hasta que se reactive.", appr
            return {"revoke_sessions": f"{name} tendrá que volver a iniciar sesión en todo.", "reset_password": f"{name} tendrá que cambiar la contraseña para volver a entrar.",
                    "disable_user": f"{name} pierde el acceso hasta que se reactive la cuenta."}[act], appr
        return "La persona o el proceso que usa la cuenta pierde el acceso.", appr
    if act == "disable_access_key":
        return f"Lo que usa la clave {tgt} (p. ej. despliegues) deja de funcionar hasta rotarla.", appr
    if act == "block_ioc":
        return ("Servicio de uso dual: el bloqueo afecta también a usos legítimos." if "uso dual" in (a.get("justification") or "") else "Ninguno para el negocio: indicador externo."), appr
    if act == "purge_email":
        return "Se elimina el correo de los buzones que lo recibieron.", appr
    if act == "escalate_ot":
        return "Ninguno desde el SOC: Operaciones decide sobre la red OT.", appr
    return "", appr

def build_report(ticket: dict, results: dict[str, dict], ds) -> dict:
    rs = [results[a] for a in ticket["alert_ids"]]
    alerted = set()
    for a in ticket["alert_ids"]:
        alerted |= set(ds.alerts[a].get("related_events") or [])
    t0 = T.parse(ticket["first_seen"]) - dt.timedelta(days=3)
    t1 = T.parse(ticket["last_seen"]) + dt.timedelta(days=7)
    keys = defaultdict(set)
    for r in rs:
        for k in r.get("links") or []:
            typ = k.split(":", 1)[0]
            keys[typ].add(k)
    events = {}
    sweep_log = []

    def add(e, why, mitre=None, score=0):
        if e["event_id"] not in events:
            events[e["event_id"]] = (e, why, mitre, score)

    # 1) Barrido de IOCs del incidente en TODAS las fuentes
    for typ in SWEEP_TYPES:
        for k in sorted(keys.get(typ, [])):
            if typ == "ip" and is_internal_ip(k.split(":", 1)[1]):
                continue
            evs = ds.query(k, t0, t1)
            if len(evs) > 4000:
                continue
            sweep_log.append({"key": k, "events": len(evs)})
            for e in evs:
                add(e, f"contiene el IOC {k}")
    # 2) Caza en los equipos del incidente (EDR sospechoso + conexiones a IOCs del TIP)
    for k in sorted(keys.get("host", [])):
        host = k.split(":", 1)[1]
        if host in ("JUMP01",):
            continue
        for e in ds.query(k, t0, t1, "edr_events"):
            s, why, mitre = Hn.edr_suspicion(ds, e)
            if s >= 5:
                add(e, "; ".join(why), mitre[0] if mitre else None, s)
        a = ds.asset(host)
        if a:
            for e in ds.query("ip:" + a["ip"], t0, t1, "firewall"):
                tip = ds.ti.get(str(e.get("dst_ip")))
                if e.get("src_ip") == a["ip"] and tip and tip.get("reputation") == "malicious":
                    add(e, f"conexión a {tip.get('malware_family') or 'IOC'} del TIP", "T1071.001", 6)
                elif e.get("src_ip") == a["ip"] and e.get("dst_port") in ("445", "3389", "5985") and ds.asset(e.get("dst_ip", "")) and \
                        (ds.asset(e["dst_ip"])["hostname"].upper() in {x.split(":", 1)[1] for x in keys.get("host", [])} or ds.asset(e["dst_ip"])["type"] == "TPV"):
                    add(e, "conexión administrativa entre equipos del incidente", "T1021", 5)
    # 3) Acciones sospechosas de las identidades del incidente
    for k in sorted(keys.get("user", [])):
        for e in ds.query(k, t0, t1, "idp_audit"):
            if e.get("operation") in ("New-InboxRule", "Add-MfaMethod", "MailItemsAccessed", "Consent to application") and \
                    (e.get("src_ip") and not str(e.get("src_ip")).startswith("198.18.200.")):
                add(e, f"{e.get('operation')} desde IP externa", OPS_MITRE.get(e.get("operation")), 6)
        for e in ds.query(k, t0, t1, "ad_events"):
            if e.get("event_code") in (4720, 4728, 4732, 4756):
                add(e, "cambio de cuentas/grupos privilegiados", "T1098", 6)
        for e in ds.query(k, t0, t1, "sql_audit"):
            if int(e.get("rows_returned") or 0) > 10000:
                add(e, "consulta masiva", "T1213", 6)
    # 4) Eventos de las propias alertas
    for a in ticket["alert_ids"]:
        for eid in ds.alerts[a].get("related_events") or []:
            e = ds.event(eid)
            if e:
                add(e, f"evidencia de la alerta {a}")

    # Ruido: el barrido por IP de destino puede traer tráfico legítimo de otros equipos; nos quedamos con lo relevante
    rows = []
    series = defaultdict(list)
    for eid, (e, why, mitre, score) in events.items():
        # tráfico legítimo de la propia infraestructura (p. ej. el runner de CI usando su clave) no entra salvo que esté en una alerta
        if e["_src"] == "cloudtrail" and is_internal_ip(str(e.get("sourceIPAddress"))) and eid not in alerted:
            continue
        sk = _series_key(e)
        if sk:
            series[sk].append((e, why, mitre, eid in alerted))
            continue
        rows.append((e, why, mitre, eid in alerted))
    for sk, items in series.items():
        items.sort(key=lambda x: x[0]["_ts"])
        e, why, mitre, _ = items[0]
        any_alerted = any(x[3] for x in items)
        if len(items) <= 2:
            rows += [(x[0], x[1], x[2], x[3]) for x in items]
        else:
            last = items[-1][0]
            rows.append(({**e, "_series": len(items), "_last": last["timestamp"]}, why, mitre, any_alerted))
    rows.sort(key=lambda x: x[0]["_ts"])
    timeline = []
    unalerted = []
    for e, why, mitre, is_alerted in rows:
        desc = describe(e)
        if e.get("_series"):
            desc = f"{desc} — ×{e['_series']} hasta {T.human_local(e['_last'])}"
        m = mitre or SRC_MITRE.get(e["_src"]) or OPS_MITRE.get(e.get("operation") or e.get("eventName"))
        item = {"timestamp": e.get("timestamp"), "local": T.human_local(e.get("timestamp")), "event_id": e["event_id"], "source": e["_src"],
                "description": desc, "mitre": m or "", "alerted": is_alerted, "why": why, "until": e.get("_last")}
        timeline.append(item)
        if not is_alerted and e["_src"] in ("edr_events", "firewall", "idp_audit", "cloudtrail", "dns", "vpn", "sql_audit", "ad_events", "ecom_auth", "ai_gateway"):
            unalerted.append(item)
    if len(timeline) > 160:
        keep = [x for x in timeline if x["alerted"] or x["source"] in ("edr_events", "idp_audit", "ad_events", "cloudtrail", "vpn", "email", "email_clicks", "sql_audit", "dlp", "ecom_account")]
        timeline = keep[:160]

    first_mal = timeline[0] if timeline else None
    chrono = sorted(rs, key=lambda r: r["created_at"])
    entry = next((r for r in chrono if r["facts"].get("access_confirmed") or r["facts"].get("executed")), chrono[0])
    pz_host = next((h for h in entry["affected"]["hosts"]), None)
    pz_user = next((u for u in entry["affected"]["users"]), None)
    patient_zero = " / ".join(x for x in [pz_user, pz_host] if x) or (entry["affected"]["customers"][:1] or ["desconocido"])[0]
    initial = f"{entry['title']} ({T.human_local(entry['created_at'])}, {entry['rule_id']})"
    if first_mal and first_mal["timestamp"] < entry["created_at"]:
        initial += f". Primer evento relacionado: {first_mal['local']} — {first_mal['description'][:140]} ({first_mal['event_id']})"
    data = []
    f = {k: any(r["facts"].get(k) for r in rs) for k in ("personal_data", "personal_data_exfil", "payments", "fraud", "credential_theft", "access_confirmed")}
    if f["personal_data_exfil"]:
        data.append("datos personales que han salido de la organización")
    elif f["personal_data"]:
        data.append("datos personales expuestos")
    if f["payments"] or f["fraud"]:
        data.append("pagos / fraude económico")
    if f["credential_theft"]:
        data.append("credenciales")
    services = ticket["affected"]["business_services"]
    impact = "; ".join(f"{s['servicio']}: {s['impacto']}" for s in ds.services if s["servicio"] in services) or ", ".join(services)
    containment = []
    for a in ticket["recommended_actions"]:
        if a["action"] in ("close", "tune_rule"):
            continue
        bi, appr = impact_for(ds, a)
        containment.append({"action": a["action"], "target": a["target"], "approver": appr,
                            "business_impact": bi, "justification": a.get("justification", "")})
    gaps = []
    by_src = defaultdict(list)
    for u in unalerted:
        by_src[u["source"]].append(u)
    for src, items in by_src.items():
        ex = items[0]
        gaps.append(f"{len(items)} evento(s) de {src} relacionados con el incidente sin ninguna alerta (p. ej. {ex['event_id']}: {ex['description'][:120]})")
    notif = list(ticket.get("notify") or [])
    if ticket["severity"] == "critical":
        notif.append("Responsable SOC y CISO (severidad critical, política 3)")
    elif ticket["severity"] == "high":
        notif.append("Responsable SOC (severidad high)")
    if (f["personal_data_exfil"] or (f["personal_data"] and (f["access_confirmed"] or f["credential_theft"]))) and not any("DPO" in n for n in notif):
        notif.append("DPO: evaluar notificación a la AEPD y a la CNPD en 72 h")
    erad = _eradication(ticket, rs)
    report = {
        "incident_id": "INC-" + ticket["ticket_id"].split("-")[-1],
        "ticket_id": ticket["ticket_id"],
        "title": ticket["title"],
        "alert_ids": ticket["alert_ids"],
        "related_incidents": [],
        "patient_zero": patient_zero,
        "initial_access": initial,
        "timeline": timeline,
        "scope": {"users": ticket["affected"]["users"], "hosts": ticket["affected"]["hosts"], "customers": ticket["affected"]["customers"][:50],
                  "data": ", ".join(data) or "sin evidencia de datos afectados", "business_impact": impact},
        "root_cause": _root_cause(rs, ds),
        "containment_plan": containment,
        "eradication_and_recovery": erad,
        "notifications": notif,
        "detection_gaps": gaps,
        "confidence": ticket["confidence"],
        "open_questions": ticket["open_questions"],
        "ioc_sweep": sweep_log,
        "stats": {"timeline_events": len(timeline), "unalerted_events": len(unalerted), "alerted_events": sum(1 for x in timeline if x["alerted"])},
    }
    return report


def _root_cause(rs, ds):
    """Causa raíz a partir de lo comprobado en cada alerta del incidente: ninguna frase se afirma sin el hecho que la respalda."""
    parts = []
    for r in sorted(rs, key=lambda r: r["created_at"]):
        rid, f, tp = r["rule_id"], r["facts"], r["verdict"] == "true_positive"
        if not tp:
            continue
        fnd = " ".join(x["finding"] for x in r.get("findings") or []).lower()
        if rid in ("UC-EML-002", "UC-EML-003"):
            parts.append("Correo con adjunto o enlace malicioso entregado: la pasarela de correo no lo bloqueó")
        if rid == "UC-EDR-001" and f.get("executed") and not f.get("blocked_no_effect"):
            parts.append("El EDR detectó la ejecución del malware pero no la bloqueó")
        if rid == "UC-EDR-006":
            cves = [x["event_id"] for x in r.get("findings") or [] if x.get("source") == "vulnerabilidades"]
            parts.append(f"Servidor con {', '.join(cves)} sin parchear" + (" y expuesto a Internet" if "expuesto a internet" in fnd else "") if cves else "Compromiso de servidor por un vector sin determinar")
        if rid == "UC-DEV-001":
            parts.append("Dependency confusion: el build resolvió un paquete interno desde el registro público" + (", con secretos accesibles en el entorno" if f.get("credential_theft") else ""))
        if rid == "UC-IDP-002" and f.get("access_confirmed"):
            weak = [u for u in (r.get("affected") or {}).get("users", []) if (ds.user(u) or {}).get("mfa_method") in ("", None, "none")]
            parts.append("Contraseña adivinada por password spraying" + (f" en una cuenta sin MFA ({', '.join(weak)})" if weak else ""))
        if rid == "UC-IDP-003" and f.get("access_confirmed"):
            parts.append("MFA por notificación push: el usuario aprobó tras el bombardeo")
        if rid == "UC-WEB-002" and f.get("access_confirmed"):
            parts.append("Contraseñas de clientes reutilizadas de otras filtraciones; el login no frenó a tiempo el credential stuffing")
        if rid == "UC-VPN-001":
            parts.append("Credenciales del proveedor usadas desde fuera de su red; la cuenta no está restringida a la IP corporativa del proveedor")
        if rid in ("UC-DLP-001", "UC-DLP-002") and (f.get("personal_data_exfil") or f.get("access_confirmed")):
            parts.append("Datos sacados de la organización sin que la DLP lo bloqueara" + (" (la DLP solo audita)" if "audit" in fnd else ""))
        if rid == "UC-EDR-005":
            parts.append("Herramienta de acceso remoto no autorizada en el equipo")
        if rid in ("UC-AI-001", "UC-AI-002") and f.get("access_confirmed"):
            parts.append("El modelo del asistente reveló información interna de su prompt de sistema")
    seen, out = set(), []
    for p in parts:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return ". ".join(out) + "." if out else "Pendiente de determinar por N2: ninguna alerta del incidente prueba por sí sola el vector de entrada."


def _eradication(ticket, rs):
    cats = set(ticket.get("categories") or [])
    out = []
    if cats & {"Malware / ejecución", "Ransomware", "Robo de credenciales", "Movimiento lateral", "Directorio activo", "Evasión de defensas"}:
        out += ["Reimagen de los equipos comprometidos tras la adquisición forense",
                "Reset de todas las credenciales expuestas (incluida krbtgt dos veces si hubo Domain Admins)",
                "Eliminar cuentas y servicios creados por el atacante; revisar GPO y tareas programadas",
                "Verificar copias offline/inmutables antes de restaurar"]
    if cats & {"Identidad", "Phishing", "Fraude (BEC)"}:
        out += ["Revocar tokens y eliminar reglas de buzón / métodos MFA del atacante", "Habilitar number matching o FIDO2 en las cuentas afectadas"]
    if cats & {"Cloud", "Exfiltración cloud", "Cadena de suministro"}:
        out += ["Rotar todas las claves de AWS y tokens de npm del entorno de CI", "Eliminar usuarios/políticas IAM creados por el atacante y revisar CloudTrail completo",
                "Configurar el scope @tarvia/ contra el registro interno y usar credenciales OIDC efímeras en CI"]
    if cats & {"Fraude de tarjetas (PCI)", "Acceso remoto no autorizado"}:
        out += ["Retirar el malware de los TPV y reinstalarlos desde imagen limpia", "Segmentar la red de tienda (TPV separados del portátil)", "Activar el procedimiento PCI DSS (PFI)"]
    if cats & {"Exfiltración", "Acceso de terceros"}:
        out += ["Retirar el servicio implantado en el servidor y bloquear el dominio del túnel en el resolver", "Rotar credenciales y semilla TOTP del proveedor; restringir su VPN por IP"]
    if cats & {"Fraude / tienda online"}:
        out += ["Forzar reset de contraseña de las cuentas de cliente comprometidas", "Anular tarjetas regalo fraudulentas; activar captcha y rate limit en la API de la app"]
    if cats & {"Fuga de datos"}:
        out += ["Deshabilitar la cuenta y revocar accesos; solicitar retirada de los datos del servicio externo (Legal)"]
    if cats & {"IA (Vela)"}:
        out += ["Sacar secretos y códigos internos del prompt de sistema de Vela; reforzar guardarraíles de salida"]
    if cats & {"Compromiso de servidor"}:
        out += ["Parchear la vulnerabilidad, eliminar la persistencia (crontab) y reconstruir el servidor"]
    return out or ["Definir con N2 tras la contención"]


def related(reports: list[dict], tickets: dict[str, dict]):
    """Incidentes relacionados: comparten equipos o usuarios aunque no IOCs (posible misma historia)."""
    idx = defaultdict(set)
    for rep in reports:
        t = tickets[rep["ticket_id"]]
        for h in t["affected"]["hosts"]:
            idx["h:" + h].add(rep["incident_id"])
        for u in t["affected"]["users"]:
            idx["u:" + u].add(rep["incident_id"])
    for rep in reports:
        rel = defaultdict(list)
        t = tickets[rep["ticket_id"]]
        for h in t["affected"]["hosts"]:
            for o in idx["h:" + h] - {rep["incident_id"]}:
                rel[o].append(h)
        for u in t["affected"]["users"]:
            for o in idx["u:" + u] - {rep["incident_id"]}:
                rel[o].append(u)
        rep["related_incidents"] = [f"{o} (comparten {', '.join(sorted(set(v))[:3])})" for o, v in rel.items()]
