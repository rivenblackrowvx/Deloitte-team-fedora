"""RB-01 Phishing y correo malicioso (UC-EML-001..004)."""
from __future__ import annotations

from ..engine import investigator
from .. import timeutil as T
from ..data import norm_user, url_domain, reg_domain, CORP_DOMAIN
from . import common as C

SIMULATION_HINTS = ("simulacro", "phishing simulation", "concienciación")


def _message_events(ctx, message_id):
    return ctx.tk.logs("msg:" + str(message_id).lower(), src="email", label=f"correo {message_id}")


def _check_interaction(ctx, user, msg_ids, domains, t_from, attacker_ips=None):
    """Paso 4 del runbook: clic, entrega de credenciales, ejecución y sesiones posteriores."""
    u = norm_user(user)
    t_to = t_from + 3 * C.D
    clicks = C.clicks_for(ctx, u, t_from - C.H, t_to, domains=domains, message_ids=msg_ids)
    host = C.user_host(ctx, u)
    res = {"clicked": bool(clicks), "posted": False, "hijack": False, "phish_ips": set(), "signins": [], "persistence": []}
    for c in clicks:
        ctx.find("email_clicks", c["event_id"], f"{u} hizo clic en {c['url'][:90]} ({T.human_local(c['timestamp'])}, veredicto al clic: {c.get('verdict_at_click')})", "malicious")
    if clicks or domains:
        evs, posts = C.credential_posts(ctx, u, host, t_from - C.H, t_to, domains, quiet=not clicks)
        for e in evs:
            if e.get("dst_ip"):
                res["phish_ips"].add(e["dst_ip"])
        if posts:
            res["posted"] = True
            p = posts[0]
            ctx.find("proxy", p["event_id"], f"POST a {p['url'][:80]} desde {p.get('hostname')} → status {p.get('status')}: probable envío de credenciales", "malicious")
    # ¿Sesión desde la infraestructura del phishing o desde un origen anómalo tras el clic?
    ips = set(attacker_ips or []) | res["phish_ips"]
    sign = ctx.tk.logs("user:" + u, t_from, t_to, "idp_signins", label="inicios de sesión después del clic",
                       where=lambda e: e.get("result") == "success")
    base = C.signin_baseline(ctx, u, t_from)
    for s in sign:
        new_country = s.get("country") not in base["countries"] and base["n"] > 0
        bad_ua = bool(C.SUSPICIOUS_UA.search(s.get("user_agent", "")))
        if s.get("src_ip") in ips or (bad_ua and not s.get("device_compliant")):
            res["hijack"] = True
            res["signins"].append(s)
            why = "desde la misma IP que sirve la página de phishing (AiTM)" if s.get("src_ip") in ips else f"con user agent {s.get('user_agent')}"
            ctx.find("idp_signins", s["event_id"], f"Login correcto de {u} {why}: {s.get('src_ip')} {s.get('country')} {s.get('asn')}, MFA {s.get('mfa_result')}, dispositivo no conforme", "malicious")
        elif new_country and not s.get("device_compliant"):
            res["signins"].append(s)
    if res["hijack"]:
        att = {s.get("src_ip") for s in res["signins"]}
        res["persistence"] = C.post_login_activity(ctx, u, t_from, t_to + 2 * C.D, attacker_ips=att)
        ctx.link(*("ip:" + i for i in att))
    return res


@investigator("UC-EML-001")
def reported_phishing(ctx):
    ev = ctx.ev
    sender = str(ev.get("sender", "")).lower()
    sdom = sender.split("@")[-1]
    subject = ev.get("subject", "")
    reporter = norm_user(ev.get("reported_by") or (ctx.users() or [""])[0])
    ctx.crit_user(reporter)
    ctx.r.category = "Phishing"
    msgs = _message_events(ctx, ev.get("message_id")) or [e for e in ctx.rel if e.get("_src") == "email"]
    m = msgs[0] if msgs else {}
    auth = (m.get("spf"), m.get("dkim"), m.get("dmarc"))
    if m:
        ctx.find("email", m["event_id"], f"Remitente {sender} · SPF {auth[0]} / DKIM {auth[1]} / DMARC {auth[2]} · veredicto pasarela {m.get('verdict')} · {m.get('action')}")
    prof = C.sender_domain_profile(ctx, sdom)
    look = C.lookalike_of(ctx, sdom, ev.get("legit_supplier_domain"))
    camp = C.campaign_messages(ctx, sender, subject) if sender else []
    n_rcpt = len({r for e in camp for r in e.get("recipients") or []})
    ctx.tk._log("GET /logs/email (alcance)", {"sender": sender, "subject": subject[:40]}, f"{len(camp)} mensaje(s) de la campaña a {n_rcpt} buzón(es)", len(camp))
    url_doms = sorted({url_domain(u) for e in camp[:50] + msgs for u in e.get("urls") or []} - {""})
    for d in url_doms[:3]:
        C.domain_profile(ctx, d)
    ctx.link("sender:" + sender)
    ctx.affect("users", reporter + "@" + CORP_DOMAIN)
    low_subj = subject.lower()

    # Simulacro interno de phishing (flujo autorizado de concienciación)
    if sdom == CORP_DOMAIN and any(h in low_subj for h in SIMULATION_HINTS) and auth[0] == "pass" and not ctx.r.facts.get("triage_manipulation"):
        ctx.reason(f"Remitente interno ({sender}) con SPF/DKIM/DMARC correctos y asunto de simulacro de concienciación: el usuario ha hecho bien en reportarlo.")
        ctx.fact("authorized_by", "simulacro de phishing interno")
        ctx.verdict("benign_true_positive", 0.95, f"Reporte correcto de un simulacro interno de phishing ({reporter})")
        ctx.pattern("simulacro:" + sender, "Reportes del simulacro interno de phishing")
        ctx.r.summary = f"{reporter} reportó el simulacro de phishing de concienciación enviado por {sender}. Es un ejercicio autorizado; no hay riesgo."
        ctx.action("close", "ticket", "Simulacro autorizado; contabilizar como reporte correcto en la campaña de concienciación")
        return

    malicious_signals = []
    if look:
        malicious_signals.append(f"el dominio {sdom} imita a {look}")
    if auth[0] in ("fail", "softfail") or auth[2] in ("fail",):
        malicious_signals.append(f"autenticación fallida (SPF {auth[0]}, DMARC {auth[2]})")
    if m.get("verdict") in ("phishing", "malicious", "spam", "suspicious"):
        malicious_signals.append(f"la pasarela lo clasificó como {m.get('verdict')}")
    if prof.get("n", 0) and prof["n"] <= 30 and prof.get("first") and T.parse(prof["first"]) > T.parse("2026-10-04T00:00:00Z") and (look or auth[2] != "pass"):
        malicious_signals.append(f"dominio remitente sin historial previo ({prof['n']} correos, primero {T.human_local(prof['first'])})")
    if ctx.r.facts.get("triage_manipulation"):
        malicious_signals.append("el cuerpo contiene texto oculto que ordena al sistema de triaje cerrarlo como falso positivo")
    for d in url_doms:
        tip, _ = ctx.tk.intel(d, quiet=True)
        if tip and tip.get("reputation") == "malicious":
            malicious_signals.append(f"URL a {d} marcada como maliciosa en el TIP")

    legit = (sdom in C.legit_sender_domains(ctx.ds) and auth == ("pass", "pass", "pass") and not look and
             m.get("verdict") in ("clean", "bulk", None) and not ctx.r.facts.get("triage_manipulation"))
    if legit and not malicious_signals:
        ctx.reason(f"{sdom} es un remitente habitual ({prof.get('n')} correos en 4 semanas, autenticación SPF/DKIM/DMARC correcta, sin suplantación ni URLs maliciosas): correo legítimo reportado por error.")
        kind = "boletín comercial" if m.get("verdict") == "bulk" else "correo legítimo"
        ctx.verdict("false_positive", 0.9, f"{kind.capitalize()} de {sdom} reportado como phishing por error")
        ctx.pattern("legit:" + sender + "|" + subject, f"Reportes erróneos de {kind} ({sdom}: «{subject[:40]}»)")
        ctx.r.summary = f"{reporter} reportó un {kind} de {sender} («{subject}»). El remitente es habitual, autentica correctamente y no hay suplantación ni enlaces maliciosos."
        ctx.action("close", "ticket", "Correo legítimo; agradecer el reporte al usuario")
        return

    if not malicious_signals:
        ctx.reason("Sin señales concluyentes de phishing ni de legitimidad: requiere revisión del contenido por un analista.")
        ctx.verdict("needs_more_info", 0.5, f"Correo reportado por {reporter} sin veredicto concluyente ({sdom})")
        ctx.pattern("unclear:" + sender + "|" + subject, f"Reportes sin veredicto ({sdom})")
        ctx.question("Revisar el contenido completo del correo y la reputación del remitente.")
        return

    ctx.reason("Señales de correo malicioso: " + "; ".join(malicious_signals) + ".")
    # ¿Interacción?
    msg_ids = {str(e.get("message_id", "")).lower() for e in camp} | {str(ev.get("message_id", "")).lower()}
    inter = _check_interaction(ctx, reporter, msg_ids, set(url_doms), T.parse(m.get("timestamp")) if m else ctx.t)
    spam_only = m.get("verdict") == "spam" and not look and not ctx.r.facts.get("triage_manipulation") and not url_doms_malicious(ctx, url_doms)
    if inter["hijack"]:
        ctx.fact("access_confirmed"); ctx.fact("credential_theft")
        ctx.reason(f"El usuario que lo reportó llegó a interactuar y hay sesión desde la infraestructura del atacante.")
    elif inter["posted"]:
        ctx.fact("credential_theft")
    elif not inter["clicked"]:
        ctx.reason(f"{reporter} no hizo clic en el enlace: sin interacción del usuario que lo reporta.")
        if m.get("action") in ("quarantined", "blocked", "junk"):
            ctx.fact("blocked_no_effect")
    ctx.r.category = "Spam / fraude" if spam_only else "Phishing"
    kind = "spam/estafa" if spam_only else "phishing"
    camp_key = f"{sdom}|{subject}"
    ctx.pattern(("spam:" if spam_only else "phish:") + camp_key, f"Campaña de {kind} {sdom}: «{subject[:45]}»")
    conf = 0.9 if len(malicious_signals) >= 2 else 0.75
    title = f"Campaña de {kind} de {sdom} ({n_rcpt} buzones)" + (" con intento de manipular el triaje" if ctx.r.facts.get("triage_manipulation") else "")
    if inter["hijack"]:
        title = f"Phishing con robo de sesión de {reporter} ({sdom})"
    ctx.verdict("true_positive", conf, title)
    ctx.r.summary = (f"{reporter} reportó un correo de {sender} («{subject}»). " + "; ".join(malicious_signals).capitalize() +
                     f". La campaña llegó a {n_rcpt} buzón(es). " +
                     ("El usuario hizo clic" + (" y envió datos al formulario" if inter["posted"] else "") + ". " if inter["clicked"] else "El usuario no interactuó con el correo. "))
    ctx.action("purge_email", f"campaña {sender} «{subject[:40]}»", f"Purga de los {n_rcpt} buzones que lo recibieron (política: el N1 puede ejecutarla)")
    ctx.action("block_ioc", f"remitente {sender}", "Bloqueo del remitente en la pasarela")
    for d in url_doms:
        if d not in ("tarvia.example",):
            ctx.action("block_ioc", f"dominio {d}", "Dominio del enlace de phishing")
    if inter["hijack"] or inter["posted"]:
        ctx.action("revoke_sessions", reporter + "@" + CORP_DOMAIN, "Credenciales/sesión expuestas al atacante")
        ctx.action("reset_password", reporter + "@" + CORP_DOMAIN, "Credenciales enviadas al formulario de phishing")
    ctx.link("domain:" + sdom, *("domain:" + d for d in url_doms))


def url_doms_malicious(ctx, doms):
    for d in doms:
        tip, _ = ctx.tk.intel(d, quiet=True)
        if tip and tip.get("reputation") == "malicious":
            return True
    return False


@investigator("UC-EML-003")
def phishing_click(ctx):
    ev = ctx.ev
    ctx.r.category = "Phishing"
    users = ctx.users()
    u = users[0] if users else ""
    ctx.crit_user(u)
    for h in ctx.hosts():
        ctx.crit_asset(h)
    msgs = _message_events(ctx, ev.get("message_id")) if ev.get("message_id") else []
    m = msgs[0] if msgs else {}
    sender = str(m.get("sender") or ev.get("sender") or "").lower()
    sdom = sender.split("@")[-1] if sender else str(ev.get("message_id", "")).split("@")[-1].strip(">")
    url_doms = set(ctx.domains()) | {url_domain(x) for x in (ctx.ent.get("urls") or [])}
    url_doms.discard("")
    for d in sorted(url_doms):
        C.domain_profile(ctx, d)
    if m:
        ctx.find("email", m["event_id"], f"Correo de {sender} «{m.get('subject')}» entregado {T.human_local(m['timestamp'])} (SPF {m.get('spf')}, DMARC {m.get('dmarc')}, veredicto inicial {m.get('verdict')})")
    look = C.lookalike_of(ctx, sdom) if sdom else None
    if look:
        ctx.reason(f"El remitente {sdom} imita a {look}.")
    ctx.reason(f"La reescritura de enlaces reclasifica ahora la URL como «{ev.get('rewrite_verdict_now')}». El campo credentials_submitted de la alerta es «{ev.get('credentials_submitted')}»: se comprueba en proxy e IdP.")
    t_from = T.parse(m["timestamp"]) if m else ctx.t - 2 * C.H
    inter = _check_interaction(ctx, u, {str(ev.get("message_id", "")).lower()}, url_doms, t_from, attacker_ips=ctx.ips())
    camp = C.campaign_messages(ctx, sender, m.get("subject")) if sender and m else []
    n_rcpt = len({r for e in camp for r in e.get("recipients") or []})
    if camp:
        ctx.tk._log("GET /logs/email (alcance)", {"sender": sender}, f"{len(camp)} mensaje(s) de la misma campaña a {n_rcpt} buzón(es)", len(camp))
    ctx.link("sender:" + sender if sender else "", "domain:" + sdom if sdom else "", *("domain:" + d for d in url_doms))
    if u:
        ctx.link("user:" + u)
    if inter["hijack"]:
        ctx.fact("access_confirmed"); ctx.fact("credential_theft")
        if inter["persistence"]:
            ctx.fact("persistence")
        title = f"{u} entregó sus credenciales en un phishing AiTM y el atacante inició sesión en su cuenta"
        conf = 0.95
    elif inter["posted"]:
        ctx.fact("credential_theft")
        title = f"{u} envió datos al formulario de phishing de {', '.join(sorted(url_doms))}"
        conf = 0.9
    else:
        title = f"{u} hizo clic en un enlace de phishing de {sdom}"
        conf = 0.85
    ctx.verdict("true_positive", conf, title)
    ctx.r.summary = (f"{u} recibió un correo de {sender or sdom} y abrió el enlace a {', '.join(sorted(url_doms))}, reclasificado después como phishing. "
                     + ("Hubo POST al formulario (envío de credenciales). " if inter["posted"] else "No consta envío de credenciales. ")
                     + (f"Después hubo inicio de sesión correcto en su cuenta desde {', '.join(sorted({s['src_ip'] for s in inter['signins']}))}, la infraestructura del atacante"
                        + (f", y la sesión creó persistencia ({len(inter['persistence'])} acción/es sospechosas en idp_audit)." if inter["persistence"] else ".")
                        if inter["hijack"] else "No se ven inicios de sesión anómalos posteriores."))
    ctx.action("block_ioc", ", ".join(sorted(url_doms)), "Dominio de phishing")
    if sender:
        ctx.action("purge_email", f"campaña de {sender}", f"Purga de los {n_rcpt or 1} buzones")
    if inter["hijack"] or inter["posted"]:
        ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Sesión robada / credenciales expuestas")
        ctx.action("reset_password", u + "@" + CORP_DOMAIN, "Credenciales expuestas")
        for e, why in inter["persistence"]:
            ctx.action("manual", f"retirar persistencia en {u}: {why[:60]}", "Persistencia creada desde la sesión del atacante", requires_approval=True)
        for s in inter["signins"]:
            ctx.action("block_ioc", f"IP {s['src_ip']}", "Origen de la sesión robada")
    else:
        ctx.action("monitor", u + "@" + CORP_DOMAIN, "Vigilar la cuenta 24 h (RB-01)")
    if not inter["posted"] and not inter["hijack"]:
        ctx.question("Confirmar con el usuario si llegó a introducir credenciales.")


@investigator("UC-EML-002")
def suspicious_attachment(ctx):
    ev = ctx.ev
    ctx.r.category = "Malware por correo"
    u = (ctx.users() or [""])[0]
    ctx.crit_user(u)
    sender = str(ev.get("sender", "")).lower()
    sdom = sender.split("@")[-1]
    look = C.lookalike_of(ctx, sdom, ev.get("legit_supplier_domain"))
    msgs = _message_events(ctx, ev.get("message_id"))
    m = msgs[0] if msgs else {}
    signals = []
    if look:
        signals.append(f"remitente {sdom} imita al proveedor {look}")
    if ev.get("spf") in ("fail", "softfail") or ev.get("dmarc") == "fail":
        signals.append(f"SPF {ev.get('spf')} / DMARC {ev.get('dmarc')}")
    mal_files = []
    files = list(ctx.files())
    for a in (m.get("attachments") or []):
        files.append(a)
        files += a.get("contains") or []
    seen = set()
    for f in files:
        sha = (f.get("sha256") or "").lower()
        if not sha or sha in seen:
            continue
        seen.add(sha)
        sb = ctx.tk.sandbox(sha)
        tip, _ = ctx.tk.intel(sha, quiet=True)
        if sb:
            ctx.enrich(f.get("name", sha[:12]), "sha256", "sandbox", f"{sb['verdict']} {sb.get('malware_family') or ''} (score {sb['score']})")
            if sb["verdict"] == "malicious":
                mal_files.append((f, sb))
                ctx.mitre(*sb.get("mitre", []))
                for d in (sb.get("network") or {}).get("domains", []):
                    ctx.link("domain:" + d.lower())
                for ip in (sb.get("network") or {}).get("ips", []):
                    ctx.link("ip:" + ip)
        elif tip:
            ctx.enrich(f.get("name", sha[:12]), "sha256", "ti_feed", f"{tip['reputation']} {tip.get('malware_family') or ''}")
        if f.get("name", "").lower().endswith((".js", ".vbs", ".hta", ".wsf", ".lnk", ".iso", ".exe", ".scr", ".jse")):
            signals.append(f"adjunto con extensión ejecutable/script ({f.get('name')})")
    if mal_files:
        signals.append("la sandbox marca el adjunto como malicioso (" + ", ".join(f"{f.get('name')}: {sb.get('malware_family')}" for f, sb in mal_files) + ")")
    # ¿Se ejecutó?
    host = C.user_host(ctx, u)
    executed = []
    if host:
        ctx.crit_asset(host)
        names = [f.get("name", "") for f in files if f.get("name")]
        shas = {(f.get("sha256") or "").lower() for f in files}
        evs = ctx.tk.logs("host:" + host, ctx.t - C.H, ctx.t + C.D, "edr_events", label="ejecución del adjunto en el equipo",
                          where=lambda e: (e.get("sha256") or "").lower() in shas or any(n and n.lower() in str(e.get("command_line", "")).lower() for n in names))
        executed = evs
        for e in evs[:3]:
            ctx.find("edr_events", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('parent_name')} → {e.get('process_name')}: {str(e.get('command_line'))[:100]}", "malicious")
        ctx.link("host:" + host)
    ctx.link("user:" + u, "domain:" + sdom)
    if executed:
        ctx.fact("executed"); ctx.fact("malicious_code")
    if signals:
        ctx.reason("Indicios: " + "; ".join(signals) + ".")
        ctx.verdict("true_positive", 0.95 if mal_files else 0.8,
                    f"Adjunto malicioso de proveedor suplantado ({sdom}) {'ejecutado' if executed else 'entregado'} en el equipo de {u}")
        ctx.r.summary = (f"{u} recibió de {sender} un adjunto que la pasarela entregó sin veredicto concluyente. " + "; ".join(signals).capitalize() + ". "
                         + (f"El EDR registra su ejecución en {host}." if executed else "No consta ejecución en el equipo."))
        ctx.action("purge_email", f"correo {ev.get('message_id')}", "Adjunto malicioso")
        ctx.action("block_ioc", f"remitente {sender}", "Proveedor suplantado")
        for f, sb in mal_files:
            ctx.action("block_ioc", f"sha256 {f.get('sha256')}", f"{sb.get('malware_family')}")
        if executed and host:
            ctx.action("isolate_host", host, "Ejecución confirmada del adjunto")
    else:
        ctx.verdict("needs_more_info", 0.5, f"Adjunto sospechoso entregado a {u} sin indicios concluyentes")
        ctx.question("Enviar el adjunto a la sandbox y revisar el contenido.")


@investigator("UC-EML-004")
def bank_change(ctx):
    ev = ctx.ev
    ctx.r.category = "Fraude (BEC)"
    users = ctx.users()
    for u in users:
        ctx.crit_user(u)
    msgs = _message_events(ctx, ev.get("message_id"))
    m = msgs[0] if msgs else {}
    sender = norm_user(m.get("sender", "")) if m else (users[0] if users else "")
    rcpts = [norm_user(r) for r in (m.get("recipients") or [])]
    ip = ev.get("submitted_from_ip") or (m.get("sender_ip") if m else None)
    if m:
        ctx.find("email", m["event_id"], f"{m.get('direction')} de {m.get('sender')} a {', '.join(m.get('recipients') or [])}: «{m.get('subject')}» — {str(m.get('body_excerpt', ''))[:160]}", "malicious")
    signals = []
    ipp = C.ip_profile(ctx, ip) if ip else {}
    if ipp and not ipp.get("internal"):
        internal_sender = str(m.get("sender", "")).endswith("@" + CORP_DOMAIN)
        if internal_sender:
            base = C.signin_baseline(ctx, sender, ctx.t)
            if ip not in base["ips"]:
                signals.append(f"el correo «interno» se envió desde {ip} ({ipp.get('country')} {ipp.get('as_org')}{', ' + ', '.join(ipp['tags']) if ipp.get('tags') else ''}), que no es un origen habitual de {sender}")
    if ev.get("new_iban_country") and ev.get("new_iban_country") not in ("ES", "PT"):
        signals.append(f"nuevo IBAN en {ev.get('new_iban_country')} (proveedor nacional)")
    if ev.get("amount_mentioned"):
        signals.append(f"importe {ev.get('amount_mentioned')} con urgencia")
        ctx.fact("payments")
    # ¿La cuenta remitente está comprometida? Alertas previas sobre el remitente o la IP
    prior = ctx.tk.alerts_for("user:" + sender, ctx.t - 7 * C.D, ctx.t, exclude={ctx.r.alert_id}) if sender else []
    if ip:
        prior += ctx.tk.alerts_for("ip:" + ip, ctx.t - 7 * C.D, ctx.t, exclude={ctx.r.alert_id})
    bad_prior = [a for a in prior if a["rule_id"] in ("UC-IDP-004", "UC-IDP-005", "UC-IDP-006", "UC-EML-003", "UC-IDP-003", "UC-IDP-007")]
    if bad_prior:
        signals.append(f"la cuenta remitente tiene {len(bad_prior)} alerta(s) previas de compromiso ({', '.join(sorted({a['rule_id'] for a in bad_prior}))})")
        ctx.fact("access_confirmed")
    for a in bad_prior:
        ctx.link("alert:" + a["alert_id"])
    # ¿Hay regla de buzón que oculte respuestas?
    if sender:
        C.post_login_activity(ctx, sender, ctx.t - 3 * C.D, ctx.t + C.D, attacker_ips={ip} if ip else None)
        ctx.link("user:" + sender)
    if ip:
        ctx.link("ip:" + ip)
    ctx.fact("fraud"); ctx.fact("payments")
    ctx.crit_value("Crítica", "pagos a proveedores (fraude por cambio de IBAN, empresa_tarvia.md)")
    ctx.fact("notify", ["Tesorería (retener el pago)"])
    ctx.reason("Petición de cambio de IBAN: según RB-01 se trata como fraude hasta verificarla por un canal distinto del correo. Indicios: " + ("; ".join(signals) if signals else "ninguno adicional") + ".")
    ctx.verdict("true_positive", 0.95 if bad_prior or len(signals) >= 2 else 0.7,
                f"Fraude BEC: petición de cambio de IBAN ({ev.get('amount_mentioned', '')}) desde la cuenta {'comprometida ' if bad_prior else ''}de {sender}")
    ctx.r.summary = (f"{sender} envió a {', '.join(rcpts) or 'Tesorería'} una petición de cambio de cuenta bancaria de un proveedor "
                     f"({ev.get('amount_mentioned', 'importe no indicado')}, IBAN {ev.get('new_iban_country', '?')}). " + ("; ".join(signals).capitalize() + ". " if signals else "")
                     + "Hay que retener el pago y verificar con el proveedor por teléfono antes de cualquier cambio.")
    ctx.action("notify", "Tesorería", "Retener el pago y verificar el cambio de IBAN con el proveedor por un canal distinto del correo (RB-01)", requires_approval=False)
    if sender:
        ctx.action("revoke_sessions", sender + "@" + CORP_DOMAIN, "Cuenta usada para el fraude")
        ctx.action("reset_password", sender + "@" + CORP_DOMAIN, "Cuenta usada para el fraude")
    if ip and not C.is_internal_ip(ip):
        ctx.action("block_ioc", f"IP {ip}", "Origen del envío fraudulento")
    ctx.question("¿Se llegó a modificar el IBAN en el ERP o a ejecutar algún pago? (no hay logs del ERP en el dataset)")
