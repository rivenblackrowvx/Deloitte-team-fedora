"""RB-05 Tienda online, fraude y ataques web (UC-WEB-001..003)."""
from __future__ import annotations

import ipaddress

from ..engine import investigator
from .. import timeutil as T
from ..data import url_domain
from . import common as C

ECOM = ["WEB-ECOM01", "WEB-ECOM02", "WEB-ECOM03", "WEB-ECOM04"]


def _pentest(ctx, ip, t):
    for c in ctx.tk.changes(t, text="pentest"):
        import re
        m = re.search(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", c.detalle)
        if m and ip.startswith(m.group(1)) and int(m.group(2)) <= int(ip.split(".")[-1]) <= int(m.group(3)):
            return c
    return None


@investigator("UC-WEB-001")
def web_injection(ctx):
    ctx.r.category = "Ataque web"
    ev = ctx.ev
    ip = (ctx.ips() or [""])[0]
    url = (ctx.ent.get("urls") or [""])[0]
    path = url.split(url_domain(url))[-1] if url else ""
    ctx.crit_value("Crítica", "frontales de la tienda online WEB-ECOM01..04 (Crítica)")
    ctx.affect("hosts", "WEB-ECOM01..04")
    ctx.affect("business_services", "Tienda online y app")
    waf = [e for e in ctx.rel if e.get("_src") == "waf"]
    statuses = sorted({str(e.get("status")) for e in waf})
    if waf:
        e = waf[0]
        ctx.find("waf", e["event_id"], f"{e.get('method')} {e.get('uri')[:70]} → {e.get('status')} {e.get('action')} (regla {e.get('rule_id')} {e.get('rule_msg')})")
    ipp = C.ip_profile(ctx, ip)
    pt = _pentest(ctx, ip, ctx.t)
    blocked = ev.get("action") == "blocked" and all(s in ("403", "406", "429") for s in statuses or ["403"])
    # ¿la ruta es una vulnerabilidad conocida?
    vulns = [v for h in ECOM for v in ctx.tk.asset_vulns(h) if v["estado"] == "abierta"]
    vuln_hit = [v for v in vulns if any(p in path for p in v["notas"].split() if "/" in p)]
    if pt:
        ctx.reason(f"El origen {ip} está dentro del rango del pentest autorizado {pt.id} ({pt.detalle}) y en su ventana.")
        ctx.fact("authorized_by", f"{pt.id} {pt.titulo}")
        ctx.verdict("benign_true_positive", 0.97, f"Prueba del pentest autorizado ({pt.id}) bloqueada por el WAF")
        ctx.pattern("pentest:" + pt.id, f"Pruebas del pentest autorizado {pt.id}")
        ctx.r.summary = f"Petición {ev.get('rule_msg')} contra {path} desde {ip}, IP de la auditora del pentest {pt.id}. El WAF devolvió {', '.join(statuses) or '403'}."
        return
    # Actividad posterior de la IP: ¿alguna respuesta 2xx en rutas sensibles o login correcto?
    later = ctx.tk.logs("ip:" + ip, ctx.t - C.H, ctx.t + 24 * C.H, "waf", label="otras peticiones de la IP (±24 h)",
                        where=lambda e: str(e.get("status")).startswith("2") and e.get("rule_id"))
    p0 = path.split("?")[0]
    real = p0 in C.served_paths(ctx)
    if blocked and not later and not vuln_hit and real:
        ctx.fact("blocked_no_effect")
        ctx.reason(f"Ataque automatizado ({ev.get('rule_msg')}, {ev.get('hits')} peticiones) contra {p0}, un endpoint real de la tienda (responde con normalidad a clientes); "
                   f"el WAF bloqueó todo ({', '.join(statuses) or '403'}) y la IP no consiguió ninguna respuesta válida. Como la ruta existe, no se aplica el criterio de ruta inexistente: solo −1 por el bloqueo.")
        ctx.verdict("true_positive", 0.9, f"{ev.get('rule_msg')} bloqueado por el WAF contra el endpoint real {p0}")
        ctx.pattern("scan-real:" + str(ev.get("rule_id")) + "|" + p0[:40], f"Ataque bloqueado contra el endpoint real {p0[:40]}")
        ctx.r.summary = f"{ip} ({ipp.get('as_org') or 'origen externo'}) lanzó {ev.get('hits')} peticiones {ev.get('rule_msg')} contra {p0}, que existe. El WAF las bloqueó todas y no hay actividad posterior."
        ctx.action("notify", "Equipo de e-commerce", f"Comprobar que {p0} no es vulnerable a {ev.get('rule_msg')}: hoy lo para el WAF", requires_approval=False)
        return
    if blocked and not later and not vuln_hit:
        ctx.fact("blocked_no_effect"); ctx.fact("noise_floor")
        ctx.reason(f"Escaneo automatizado ({ev.get('rule_msg')}, {ev.get('hits')} peticiones) contra {path}, ruta que no existe en la tienda (en los logs del WAF nunca ha respondido a un cliente); el WAF bloqueó todo ({', '.join(statuses) or '403'}) y la IP no consiguió ninguna respuesta válida.")
        ctx.verdict("true_positive", 0.9, f"Escaneo oportunista de Internet ({ev.get('rule_msg')}) bloqueado por el WAF")
        ctx.pattern("scan:" + str(ev.get("rule_id")) + "|" + path[:40], f"Escaneo bloqueado: {ev.get('rule_msg')} en {path[:40]}")
        ctx.r.summary = f"{ip} ({ipp.get('as_org') or 'origen externo'}) lanzó {ev.get('hits')} peticiones {ev.get('rule_msg')} a {path}. El WAF devolvió 403 a todas y no hay actividad posterior. Ruido de Internet sin impacto."
        ctx.action("close", "ticket", "Bloqueado, sin impacto")
        return
    ctx.link("ip:" + ip)
    if vuln_hit:
        ctx.reason(f"La ruta atacada corresponde a una vulnerabilidad abierta: {vuln_hit[0]['id']} ({vuln_hit[0]['producto']}).")
    if later:
        ctx.fact("access_confirmed")
        for e in later[:3]:
            ctx.find("waf", e["event_id"], f"Respuesta {e.get('status')} a {e.get('method')} {e.get('uri')[:70]} (regla {e.get('rule_msg')}, {e.get('action')})", "malicious")
    ctx.verdict("true_positive", 0.8, f"Ataque web contra {path} {'con respuestas válidas' if later else 'sobre una vulnerabilidad abierta'}")
    ctx.action("block_ioc", f"IP {ip}", "Origen del ataque web")
    ctx.action("manual", "revisar en WEB-ECOM0x si hay ficheros subidos o procesos lanzados por el servidor web", "Descartar web shell (RB-05)", requires_approval=False)


@investigator("UC-WEB-002")
def stuffing(ctx):
    ctx.r.category = "Fraude / tienda online"
    ev = ctx.ev
    ips = ctx.ips()
    succ = int(ev.get("success_count") or 0)
    ctx.crit_value("Crítica", "Tienda online y app (Crítica)")
    ctx.affect("business_services", "Tienda online y app")
    fp = ev.get("device_fingerprint")
    t0, t1 = ctx.t - 30 * 60 * T.dt.timedelta(seconds=1), ctx.t + 10 * 60 * T.dt.timedelta(seconds=1)
    # Logins correctos del ataque: mismas IPs o misma huella
    oks = []
    if fp:
        oks = ctx.tk.logs("device:" + fp, ctx.t - 2 * C.H, ctx.t + C.H, "ecom_auth", label=f"logins con la huella {fp}", where=lambda e: e.get("result") == "success")
    if not oks:
        for ip in ips[:10]:
            oks += ctx.tk.logs("ip:" + ip, ctx.t - 30 * T.dt.timedelta(minutes=1), ctx.t + 5 * T.dt.timedelta(minutes=1), "ecom_auth", quiet=True, where=lambda e: e.get("result") == "success")
    custs = sorted({e["customer_id"] for e in oks})
    ato = []
    for c in custs:
        acts = ctx.tk.logs("customer:" + c, ctx.t - 2 * C.H, ctx.t + 6 * C.H, "ecom_account", quiet=True,
                           where=lambda e: e.get("event") in ("email_change", "giftcard_purchase", "address_change"))
        if any(a["event"] in ("email_change", "giftcard_purchase") for a in acts):
            ato.append((c, acts))
    if custs:
        ctx.tk._log("GET /logs/ecom_account", {"q": f"{len(custs)} cuentas con login correcto"}, f"{len(ato)} con cambio de email / tarjeta regalo después", len(ato))
    for c in custs:
        ctx.affect("customers", c)
        ctx.link("customer:" + c)
    for ip in ips:
        ctx.link("ip:" + ip)
    if fp:
        ctx.link("device:" + fp)
    if succ == 0 and not oks:
        rl = ev.get("rate_limit")
        if rl:
            ctx.fact("blocked_no_effect"); ctx.fact("noise_floor_low")
        ctx.reason(f"{ev.get('failed_logins_15min')} fallos desde {ev.get('distinct_src_ips')} IP(s), 0 accesos correctos; rate limit {rl or '—'}. Sin cuentas comprometidas.")
        ctx.verdict("true_positive", 0.8, f"Intento de credential stuffing contra la tienda sin éxito ({ips[0] if ips else ''})")
        ctx.pattern("stuffing-noeffect", "Credential stuffing frenado por el rate limit, sin éxitos")
        ctx.r.summary = f"{ips[0] if ips else 'Una IP'} probó {ev.get('failed_logins_15min')} contraseñas en 15 min. El rate limit lo frenó y no hubo ningún login correcto."
        for ip in ips:
            ctx.action("block_ioc", f"IP {ip}", "Origen del stuffing")
        return
    ctx.fact("access_confirmed"); ctx.fact("fraud"); ctx.fact("payments")
    ctx.fact("notify", ["Equipo de Fraude"])
    ctx.reason(f"Credential stuffing distribuido: {ev.get('failed_logins_15min')} fallos (línea base {ev.get('baseline_failed_15min')}), {ev.get('distinct_src_ips')} IPs de proxy residencial, huella headless {fp}, sin captcha en la API de la app. {len(custs)} login(s) correcto(s); {len(ato)} cuenta(s) con toma de control (cambio de email + tarjeta regalo).")
    ctx.verdict("true_positive", 0.95, f"Credential stuffing con {len(custs) or succ} cuentas de cliente comprometidas" + (f" y {len(ato)} tomas de control con fraude" if ato else ""))
    ctx.r.summary = (f"Oleada de stuffing ({fp}) contra /api/v1/auth/login: {ev.get('failed_logins_15min')} intentos en 15 min desde {ev.get('distinct_src_ips')} IPs residenciales. "
                     f"Acertó en {len(custs) or succ} cuentas ({', '.join(custs[:8])}{'…' if len(custs) > 8 else ''}). " + (f"{len(ato)} ya sufrieron cambio de email y compra de tarjeta regalo." if ato else "Ninguna muestra aún fraude posterior, pero sus credenciales están expuestas."))
    for ip in ips:
        ctx.action("block_ioc", f"IP {ip}", "Proxy residencial del stuffing")
    ctx.action("manual", "activar captcha y rate limit en /api/v1/auth/login de la app", "RB-05", requires_approval=True)
    for c in custs:
        ctx.action("reset_password", f"cliente {c}", "Credenciales del cliente validadas por el atacante")
    ctx.action("notify", "Equipo de Fraude", "Revisar y anular tarjetas regalo emitidas a cuentas comprometidas", requires_approval=False)


@investigator("UC-WEB-003")
def ato(ctx):
    ctx.r.category = "Fraude / tienda online"
    ev = ctx.ev
    cust = (ctx.customers() or [{}])[0].get("customer_id", "")
    ip = (ctx.ips() or [""])[0]
    ctx.crit_value("Crítica", "Tienda online y app (Crítica)")
    ctx.affect("customers", cust)
    ctx.affect("business_services", "Tienda online y app")
    eco = [e for e in ctx.rel if e.get("_src") == "ecom_account"]
    total = 0.0
    for e in eco:
        d = e.get("details") or {}
        if e.get("event") == "giftcard_purchase":
            total += float(e.get("amount") or d.get("giftcard_amount") or 0)
        ctx.find("ecom_account", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('event')} {d} desde {e.get('src_ip')}", "malicious")
    login = ctx.tk.logs("customer:" + cust, ctx.t - 3 * C.H, ctx.t, "ecom_auth", label="login previo de la cuenta", where=lambda e: e.get("result") == "success")
    if login:
        l = login[-1]
        ctx.find("ecom_auth", l["event_id"], f"Login correcto desde {l.get('src_ip')} huella {l.get('device_fp')} UA «{str(l.get('user_agent'))[:40]}»", "malicious")
        if l.get("device_fp"):
            ctx.link("device:" + l["device_fp"])
    ipp = C.ip_profile(ctx, ip)
    ctx.link("customer:" + cust, "ip:" + ip)
    ctx.fact("access_confirmed"); ctx.fact("fraud"); ctx.fact("payments"); ctx.fact("personal_data")
    ctx.fact("notify", ["Equipo de Fraude"])
    ctx.reason(f"Secuencia de toma de control: {ev.get('sequence')} en {ev.get('minutes_between')} min; nuevo email en {ev.get('new_email_domain')} (desechable); IP {ip} {', '.join(ipp.get('tags') or [])}.")
    ctx.verdict("true_positive", 0.96, f"Toma de control de la cuenta de cliente {cust} y compra de tarjeta regalo{f' ({total:.0f} €)' if total else ''}")
    ctx.r.summary = f"Tras un login con huella headless desde {ip}, el atacante cambió el email de {cust} a {ev.get('new_email_domain')} y compró una tarjeta regalo con la tarjeta guardada del cliente."
    ctx.action("manual", f"bloquear la cuenta {cust}, revertir el email y anular la tarjeta regalo", "Fraude en curso", requires_approval=True)
    ctx.action("notify", "Equipo de Fraude y cliente", "Anular la tarjeta regalo y avisar al cliente", requires_approval=False)
    ctx.action("block_ioc", f"IP {ip}", "Proxy residencial del atacante")
