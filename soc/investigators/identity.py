"""RB-03 Identidad: inicios de sesión y cuentas (UC-IDP-001..008, UC-VPN-001)."""
from __future__ import annotations

import datetime as dt
import re

from ..engine import investigator
from .. import policy as P
from .. import timeutil as T
from ..data import norm_user, CORP_DOMAIN, is_internal_ip
from . import common as C


def _signins(ctx):
    return [e for e in ctx.rel if e.get("_src") == "idp_signins"]


def _hr_covers(ctx, user, t, place=None):
    """¿Hay un viaje / teletrabajo notificado en RRHH que cubra ese momento (y lugar)?"""
    for h in ctx.tk.hr(user):
        if h["tipo"] not in ("viaje", "teletrabajo_temporal"):
            continue
        det = h["detalle"]
        start = T.parse_local(h["fecha_efectiva"] + " 00:00")
        end = None
        m = re.search(r"del (\d{1,2})/(\d{1,2}) al (\d{1,2})/(\d{1,2})", det)
        if m:
            start = T.parse_local(f"2026-{int(m.group(2)):02d}-{int(m.group(1)):02d} 00:00")
            end = T.parse_local(f"2026-{int(m.group(4)):02d}-{int(m.group(3)):02d} 23:59")
        elif "dos semanas" in det:
            end = start + dt.timedelta(days=14)
        elif "semana" in det:
            end = start + dt.timedelta(days=7)
        else:
            end = start + dt.timedelta(days=5)
        start = start - dt.timedelta(days=1)
        if start <= t <= end and (not place or place.lower().split()[0] in det.lower() or h["tipo"] == "viaje"):
            return h
    return None


@investigator("UC-IDP-001")
def impossible_travel(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    user = ctx.crit_user(u)
    cur = ev.get("current_login") or {}
    prev = ev.get("previous_login") or {}
    sig = _signins(ctx)
    cur_e = sig[-1] if sig else None
    ip = cur.get("ip") or (cur_e or {}).get("src_ip") or (ctx.ips()[-1] if ctx.ips() else None)
    ipp = C.ip_profile(ctx, ip) if ip else {}
    base = C.signin_baseline(ctx, u, ctx.t - dt.timedelta(minutes=30))
    dev = (cur_e or {}).get("device_id")
    known_dev = bool(dev and dev in base["devices"])
    compliant = bool((cur_e or {}).get("device_compliant"))
    t_cur = T.parse(cur_e["timestamp"]) if cur_e else ctx.t
    trip = _hr_covers(ctx, u, t_cur, cur.get("city"))
    acts = C.post_login_activity(ctx, u, t_cur - dt.timedelta(minutes=5), t_cur + 12 * C.H, attacker_ips={ip} if ip else None)
    if cur_e:
        ctx.find("idp_signins", cur_e["event_id"], f"Login en {cur.get('city') or cur_e.get('city')} desde {ip} ({ipp.get('as_org', '')}) · dispositivo {dev or 'desconocido'} {'conforme' if compliant else 'NO conforme'} · MFA {cur_e.get('mfa_method')}/{cur_e.get('mfa_result')} · UA {str(cur_e.get('user_agent'))[:40]}")
    ctx.link("user:" + u)
    note = str(ev.get("note", ""))
    if ev.get("post_login_actions"):
        ctx.reason("La propia alerta menciona acciones tras el login: " + ", ".join(ev["post_login_actions"]) + ".")
    if acts or ev.get("post_login_actions") or (ipp.get("malicious")):
        ctx.fact("access_confirmed")
        if any("MFA" in w or "OAuth" in w or "regla" in w for _, w in acts):
            ctx.fact("persistence")
        if ip:
            ctx.link("ip:" + ip)
        ctx.reason("Aunque el desplazamiento pueda ser posible, la sesión hizo acciones de atacante (persistencia o descarga de datos sensibles) desde un origen " + (", ".join(ipp.get("tags") or []) or "anómalo") + ".")
        if "distancia alcanzable" in note:
            ctx.reason("La regla de viaje imposible salta por el ASN de VPN comercial, no por la distancia: la detección es ruidosa pero la sesión es maliciosa.")
        ctx.verdict("true_positive", 0.9, f"Cuenta de {u} usada desde {cur.get('city', '?')} ({', '.join(ipp.get('tags') or []) or ip}) con acciones post-compromiso")
        ctx.r.summary = (f"Inicio de sesión de {u} desde {cur.get('city')} ({ip}) {ev.get('minutes_between')} min después de {prev.get('city')}. "
                         f"Tras el acceso: {', '.join(ev.get('post_login_actions') or [w for _, w in acts][:3])}. Hay que tratarlo como cuenta comprometida.")
        ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Sesión del atacante activa")
        ctx.action("reset_password", u + "@" + CORP_DOMAIN, "Credenciales comprometidas")
        ctx.action("manual", f"retirar métodos MFA / reglas creados en la sesión de {u}", "Persistencia", requires_approval=True)
        return
    if trip:
        ctx.reason(f"RRHH tiene registrado: {trip['tipo']} — {trip['detalle']}. " + ("Dispositivo conocido y conforme. " if known_dev or compliant else ""))
        ctx.fact("authorized_by", f"viaje notificado a RRHH ({trip['detalle'][:60]})")
        ctx.verdict("benign_true_positive", 0.93, f"Inicio de sesión de {u} durante un viaje notificado ({cur.get('city', '')})")
        ctx.pattern("travel", "Inicios de sesión durante viajes notificados")
        ctx.r.summary = f"{u} inició sesión desde {cur.get('city')} durante un viaje registrado en RRHH, con {'su dispositivo habitual' if known_dev else 'dispositivo conforme' if compliant else 'dispositivo no verificado'}. Sin acciones sospechosas posteriores."
        return
    benign_infra = ipp and not ipp.get("anonymous") and not ipp.get("malicious")
    mobile_egress = "private relay" in (ipp.get("as_org", "") or "").lower() or "microsoft" in (ipp.get("as_org", "") or "").lower()
    if (known_dev or compliant) and benign_infra:
        why = "salida de red del móvil corporativo (Private Relay/VPN del operador)" if mobile_egress else "dispositivo corporativo conocido y conforme"
        ctx.reason(f"El segundo login viene de {why}: {ipp.get('as_org')} {ipp.get('country')}, dispositivo {dev}{' (visto antes)' if known_dev else ''} conforme, sin acciones posteriores. La geolocalización de la IP de salida no es la ubicación real del usuario.")
        ctx.verdict("false_positive", 0.9, f"Falso viaje imposible de {u}: {('salida de red del móvil corporativo en ' + str(ipp.get('country'))) if mobile_egress else 'dispositivo conocido'}")
        ctx.pattern("egress:" + (ipp.get("asn") or "") + ("|known" if known_dev else ""), f"Viaje imposible por la IP de salida del móvil corporativo ({ipp.get('as_org', '')[:40]})" if mobile_egress else "Viaje imposible con dispositivo conocido y conforme")
        ctx.r.summary = f"Login de {u} desde {prev.get('city')} y, minutos después, desde {cur.get('city')} con el mismo dispositivo corporativo conforme ({dev}). La segunda IP es {ipp.get('as_org')}: es la salida de red del móvil, no un desplazamiento."
        ctx.action("tune_rule", "UC-IDP-001", f"Excluir el ASN {ipp.get('asn')} ({ipp.get('as_org')}) cuando el dispositivo es conforme y conocido")
        return
    if ipp.get("anonymous") or ipp.get("malicious") or (not compliant and not known_dev and ipp.get("hosting")):
        ctx.reason(f"Login desde infraestructura {', '.join(ipp.get('tags') or ['sospechosa'])} con dispositivo no conocido: posible uso de credenciales robadas, aunque no hay acciones posteriores.")
        ctx.verdict("needs_more_info", 0.6, f"Inicio de sesión de {u} desde {', '.join(ipp.get('tags') or [str(ip)])} sin dispositivo conocido")
        ctx.question(f"Confirmar con {u} si reconoce el acceso desde {cur.get('city')} ({ip}).")
        ctx.action("monitor", u + "@" + CORP_DOMAIN, "Vigilar la cuenta 24 h")
        return
    ctx.verdict("needs_more_info", 0.5, f"Viaje imposible de {u} sin explicación ({prev.get('city')} → {cur.get('city')})")
    ctx.question(f"Confirmar con {u} el acceso desde {cur.get('city')}.")


@investigator("UC-IDP-002")
def password_spraying(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    ips = ctx.ips()
    proto = str(ev.get("protocol", ""))
    succ = int(ev.get("successes") or 0)
    profs = [C.ip_profile(ctx, ip) for ip in ips[:6]]
    tags = sorted({t for p in profs for t in p.get("tags", [])})
    app = ev.get("app") or ""
    src = "vpn" if app.upper() == "VPN" else "idp_signins"
    t0, t1 = ctx.t - 2 * C.H, ctx.t + 2 * C.H
    successes = []
    for ip in ips:
        evs = ctx.tk.logs("ip:" + ip, t0, t1, src, quiet=len(ips) > 2,
                          where=lambda e: (e.get("result") == "success") or (e.get("action") == "connect"))
        successes += evs
    if len(ips) > 2:
        ctx.tk._log(f"GET /logs/{src}", {"q": f"{len(ips)} IPs del spraying", "ventana": "±2 h"}, f"{len(successes)} autenticación(es) correcta(s) desde esas IPs", len(successes), [e['event_id'] for e in successes])
    for e in successes[:5]:
        who = norm_user(e.get("user_upn") or e.get("user"))
        ctx.find(src, e["event_id"], f"Autenticación CORRECTA de {who} desde {e.get('src_ip')} ({T.human_local(e['timestamp'])}) MFA {e.get('mfa_result')}", "malicious")
        ctx.crit_user(who)
        ctx.link("user:" + who, "ip:" + e.get("src_ip"))
    for ip in ips:
        ctx.link("ip:" + ip)
    ctx.crit_value("Crítica" if app.upper() == "VPN" else "Alta", "VPN corporativa (Crítica)" if app.upper() == "VPN" else "IdP en la nube")
    if successes:
        ctx.fact("access_confirmed"); ctx.fact("credential_theft")
        ctx.reason(f"Spraying desde {len(ips)} IP(s) {', '.join(tags)} contra {ev.get('distinct_accounts') or ev.get('failed_attempts')} cuentas con patrón «{ev.get('password_pattern', '?')}»: {len(successes)} acceso(s) correcto(s).")
        whos = sorted({norm_user(e.get('user_upn') or e.get('user')) for e in successes})
        ctx.verdict("true_positive", 0.95, f"Password spraying {'desde Tor ' if 'Tor' in tags else ''}contra la {app or 'IdP'} con acceso correcto a {', '.join(whos)}")
        ctx.r.summary = (f"Entre {T.human_local(ctx.t - dt.timedelta(minutes=int(ev.get('window_min') or 15)))} y {T.human_local(ctx.t)} hubo {ev.get('failed_attempts')} fallos contra {ev.get('distinct_accounts')} cuentas desde {len(ips)} IPs ({', '.join(tags) or 'externas'}), "
                         + (f"con el patrón de contraseña «{ev.get('password_pattern')}». " if ev.get("password_pattern") else "") + f"{len(successes)} intento(s) acertaron: {', '.join(whos)}.")
        for w in whos:
            ctx.action("disable_user" if w.startswith("svc_") else "reset_password", w, "Contraseña adivinada en el spraying")
            ctx.action("revoke_sessions", w, "Sesión abierta por el atacante")
        for ip in ips:
            ctx.action("block_ioc", f"IP {ip}", "Origen del spraying")
        ctx.action("manual", f"forzar el cambio de las contraseñas que sigan el patrón «{ev.get('password_pattern')}»" if ev.get("password_pattern") else "forzar el cambio de las contraseñas de las cuentas atacadas", "Prevención", requires_approval=True)
        return
    blocked = "bloquead" in proto.lower() or "legacy" in proto.lower() or "lockout" in proto.lower()
    ctx.reason(f"{ev.get('failed_attempts')} fallos desde {', '.join(ips)} ({proto or 'protocolo no indicado'}) y 0 éxitos" + ("; la política bloquea la autenticación heredada" if blocked else "") + ".")
    if blocked:
        ctx.fact("blocked_no_effect"); ctx.fact("noise_floor_low")
    ctx.verdict("true_positive", 0.85, f"Password spraying {'por autenticación heredada ' if 'legacy' in proto.lower() else ''}bloqueado, sin accesos ({ips[0] if ips else ''})")
    ctx.pattern("blocked:" + ("legacy" if "legacy" in proto.lower() else "other"), "Password spraying bloqueado por la política, sin éxitos")
    ctx.r.summary = f"Intentos de password spraying desde {', '.join(ips)} contra {ev.get('failed_attempts')} cuentas. Todos fallaron ({proto}). No hay accesos correctos."
    for ip in ips:
        ctx.action("block_ioc", f"IP {ip}", "Origen de spraying")
    ctx.action("close", "ticket", "Bloqueado por política sin accesos")


@investigator("UC-IDP-003")
def mfa_fatigue(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    ctx.crit_user(u)
    ip = (ctx.ips() or [None])[0]
    ipp = C.ip_profile(ctx, ip) if ip else {}
    sig = _signins(ctx)
    fails = [e for e in sig if e.get("result") != "success"]
    ok = [e for e in sig if e.get("result") == "success"]
    ctx.reason(f"{ev.get('push_requests')} notificaciones push en {ev.get('window_min')} min ({ev.get('local_time')}), resultado final {ev.get('final_result')}; el usuario está en {ev.get('user_location')} y el origen es {ev.get('src_city')}.")
    if ok:
        ctx.find("idp_signins", ok[-1]["event_id"], f"Push APROBADO tras {len(fails)} rechazos/timeout desde {ip} ({', '.join(ipp.get('tags') or [])}) en {ok[-1].get('app')}", "malicious")
    t_ok = T.parse(ok[-1]["timestamp"]) if ok else ctx.t
    acts = C.post_login_activity(ctx, u, t_ok, t_ok + 24 * C.H, attacker_ips={ip} if ip else None)
    ctx.link("user:" + u)
    if ip:
        ctx.link("ip:" + ip)
    approved = str(ev.get("final_result", "")).lower() == "approved" or bool(ok)
    if approved:
        ctx.fact("access_confirmed"); ctx.fact("credential_theft")
        if any("MFA" in w for _, w in acts):
            ctx.fact("persistence")
        if any("descarga" in w.lower() or "Nómina" in w or "nomina" in w.lower() for _, w in acts):
            ctx.fact("personal_data")
        ctx.verdict("true_positive", 0.95, f"Fatiga MFA: {u} aprobó el push {ev.get('push_requests')}ª vez y el atacante entró desde {ipp.get('city') or ip}")
        ctx.r.summary = (f"El atacante, con la contraseña de {u}, lanzó {ev.get('push_requests')} notificaciones MFA en {ev.get('window_min')} min un {ev.get('local_time')} hasta que el usuario aprobó. "
                         f"Entró desde {ip} ({', '.join(ipp.get('tags') or [])}) mientras el usuario estaba en {ev.get('user_location')}. "
                         + (f"Después: {'; '.join(w for _, w in acts)}." if acts else ""))
        ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Sesión del atacante")
        ctx.action("reset_password", u + "@" + CORP_DOMAIN, "La contraseña está en manos del atacante")
        ctx.action("manual", f"eliminar el método MFA registrado por el atacante en {u}", "Persistencia", requires_approval=True)
        if ip:
            ctx.action("block_ioc", f"IP {ip}", "Origen del ataque")
        ctx.action("manual", f"activar number matching / FIDO2 para {u}", "Evitar nueva fatiga MFA", requires_approval=True)
    else:
        ctx.verdict("true_positive", 0.8, f"Intento de fatiga MFA contra {u} (no aprobado)")
        ctx.fact("blocked_no_effect")
        ctx.action("reset_password", u + "@" + CORP_DOMAIN, "La contraseña es conocida por el atacante")


@investigator("UC-IDP-004")
def anon_login(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    user = ctx.crit_user(u)
    ip = ev.get("src_ip") or (ctx.ips() or [None])[0]
    ipp = C.ip_profile(ctx, ip)
    sig = _signins(ctx)
    vpn = [e for e in ctx.rel if e.get("_src") == "vpn"]
    ctx.link("user:" + str(u or ""), "ip:" + str(ip or ""))
    is_service = bool(user and user.get("account_type") == "service")
    if is_service:
        ctx.reason(f"{u} es una cuenta de servicio" + (" excluida de MFA (riesgo aceptado)" if u in P.MFA_EXCLUDED else "") + f"; no debería iniciar sesión interactiva desde {', '.join(ipp.get('tags') or [ip])}.")
    base = C.signin_baseline(ctx, u, ctx.t)
    seen_before = ip in base["ips"]
    # Actividad posterior desde la IP asignada en la VPN
    post = []
    for v in vpn:
        aip = v.get("assigned_ip")
        if aip:
            post += ctx.tk.logs("ip:" + aip, T.parse(v["timestamp"]), T.parse(v["timestamp"]) + 12 * C.H, "firewall", label=f"tráfico interno desde la IP VPN asignada {aip}")
    hosts = sorted({ctx.ds.asset(e["dst_ip"])["hostname"] for e in post if ctx.ds.asset(e.get("dst_ip", ""))})
    for e in post[:4]:
        a = ctx.ds.asset(e.get("dst_ip", ""))
        ctx.find("firewall", e["event_id"], f"{e['src_ip']} → {a['hostname'] if a else e['dst_ip']}:{e['dst_port']} {e['action']} ({e.get('bytes')} bytes)", "malicious")
    for h in hosts:
        ctx.crit_asset(h, quiet=True)
        ctx.link("host:" + h)
    if sig:
        s = sig[0]
        ctx.find("idp_signins", s["event_id"], f"Login correcto en {s.get('app')} desde {ip} ({ipp.get('as_org')}) MFA {s.get('mfa_result')}, dispositivo {'conforme' if s.get('device_compliant') else 'no conforme'}, UA {str(s.get('user_agent'))[:40]}", "malicious")
        ctx.link(*(("session:" + s["session_id"]),) if s.get("session_id") else ())
    acts = C.post_login_activity(ctx, u, ctx.t - C.H, ctx.t + 24 * C.H, attacker_ips={ip}) if not is_service else []
    ctx.fact("access_confirmed")
    if is_service or ipp.get("malicious") or "Tor" in ipp.get("tags", []) or acts or (ipp.get("hosting") and not seen_before):
        if acts:
            ctx.fact("persistence")
        ctx.verdict("true_positive", 0.9 if (is_service or "Tor" in ipp.get("tags", [])) else 0.8,
                    f"Acceso correcto de {u} desde {', '.join(ipp.get('tags') or ['infraestructura anónima'])} ({ipp.get('country')})" + (f": la sesión llegó a {', '.join(hosts)}" if hosts else ""))
        ctx.r.summary = (f"{u} se autenticó correctamente en {ev.get('app')} desde {ip} ({ipp.get('as_org')}, {', '.join(ipp.get('tags') or [])}). "
                         + ("Es una cuenta de servicio sin MFA: con su contraseña basta para entrar. " if is_service else "")
                         + (f"Desde la IP asignada hubo tráfico hacia {', '.join(hosts)}. " if hosts else "")
                         + ("No es un origen habitual de la cuenta." if not seen_before else ""))
        if is_service:
            ctx.action("disable_user", u, "Cuenta de servicio usada desde Tor/anonimizador. Aviso: puede parar el proceso de copias de seguridad (avisar al responsable de Copias)")
        else:
            ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Sesión desde infraestructura del atacante")
            ctx.action("reset_password", u + "@" + CORP_DOMAIN, "Credenciales comprometidas")
        ctx.action("block_ioc", f"IP {ip}", "Origen anónimo del acceso")
    else:
        ctx.verdict("needs_more_info", 0.55, f"Acceso de {u} desde hosting/VPN sin otros indicios")
        ctx.question(f"Confirmar con {u} si usa una VPN comercial.")


@investigator("UC-IDP-005")
def inbox_rule(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    ctx.crit_user(u)
    ip = ev.get("created_from_ip") or (ctx.ips() or [None])[0]
    ipp = C.ip_profile(ctx, ip) if ip else {}
    base = C.signin_baseline(ctx, u, ctx.t - 2 * C.H)
    kw = ev.get("keywords") or []
    ctx.find("idp_audit", (ctx.a.get("related_events") or [""])[0], f"Regla «{ev.get('rule_name')}» sobre {', '.join(kw)} → {ev.get('action')} creada desde {ip}", "malicious")
    sus_name = len(str(ev.get("rule_name", "")).strip(" .")) == 0
    fin = any(C.FIN_WORDS.search(k) for k in kw)
    hide = any(x in str(ev.get("action", "")).lower() for x in ("rss", "leído", "eliminar", "delete", "archivo", "reenviar", "forward"))
    from_ext = ipp and not ipp.get("internal") and ip not in base["ips"]
    ctx.link("user:" + u)
    if ip:
        ctx.link("ip:" + ip)
    signals = [s for s, ok in [("nombre de regla vacío o «.» (típico de atacante)", sus_name), ("palabras clave financieras", fin),
                               ("oculta los correos (los mueve a RSS / los marca como leídos)", hide),
                               (f"creada desde {ip} ({', '.join(ipp.get('tags') or [ipp.get('as_org', '')])}), no habitual del usuario", from_ext)] if ok]
    ctx.reason("Regla de buzón: " + "; ".join(signals) + ".")
    if len(signals) >= 2:
        ctx.fact("persistence"); ctx.fact("access_confirmed"); ctx.fact("fraud")
        ctx.verdict("true_positive", 0.95, f"Regla de buzón del atacante en la cuenta de {u} para ocultar correos de pagos (preparación de fraude BEC)")
        ctx.r.summary = f"Desde {ip} se creó en el buzón de {u} una regla que mueve a RSS y marca como leídos los correos con {', '.join(kw)}. Es la técnica habitual para que la víctima no vea las respuestas del proveedor durante un fraude de cambio de IBAN."
        ctx.action("manual", f"eliminar la regla «{ev.get('rule_name')}» del buzón de {u}", "Persistencia del atacante", requires_approval=True)
        ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Sesión del atacante")
        ctx.action("reset_password", u + "@" + CORP_DOMAIN, "Cuenta comprometida")
        ctx.action("notify", "Tesorería", "Posible fraude de pagos en curso: no aceptar cambios de IBAN por correo", requires_approval=False)
        ctx.fact("notify", ["Tesorería"])
    else:
        ctx.verdict("needs_more_info", 0.5, f"Regla de buzón de {u} con palabras clave financieras")
        ctx.question(f"Preguntar a {u} si creó la regla.")


@investigator("UC-IDP-006")
def token_reuse(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    ctx.crit_user(u)
    sid = ev.get("session_id")
    sess = ctx.tk.logs("session:" + sid, ctx.t - 12 * C.H, ctx.t + 12 * C.H, "idp_signins", label="todos los usos de la sesión") if sid else _signins(ctx)
    ips = sorted({e.get("src_ip") for e in sess if e.get("src_ip")})
    uas = sorted({str(e.get("user_agent")) for e in sess})
    profs = {ip: C.ip_profile(ctx, ip) for ip in ips}
    bad_ua = [x for x in uas if C.SUSPICIOUS_UA.search(x)] or ([ev.get("new_user_agent") or ev.get("user_agent")] if C.SUSPICIOUS_UA.search(str(ev.get("new_user_agent") or ev.get("user_agent") or "")) else [])
    for e in sess:
        ctx.find("idp_signins", e["event_id"], f"{T.human_local(e['timestamp'])} sesión {sid} desde {e.get('src_ip')} UA «{str(e.get('user_agent'))[:45]}» MFA {e.get('mfa_result')}", "malicious" if C.SUSPICIOUS_UA.search(str(e.get("user_agent"))) else "context")
    # ¿Viene de un phishing? Buscar clics del usuario poco antes y la IP del servidor de phishing
    clicks = C.clicks_for(ctx, u, ctx.t - 6 * C.H, ctx.t + C.H)
    phish_ip_match = False
    for c in clicks:
        px = ctx.tk.logs("user:" + u, T.parse(c["timestamp"]) - dt.timedelta(minutes=2), T.parse(c["timestamp"]) + dt.timedelta(minutes=10), "proxy", quiet=True)
        if any(p.get("dst_ip") in ips for p in px):
            phish_ip_match = True
            ctx.find("proxy", px[0]["event_id"], f"El servidor de la web de phishing que visitó {u} ({px[0].get('domain')}) es la misma IP que reutiliza la sesión: AiTM", "malicious")
            ctx.link("domain:" + str(px[0].get("domain")).lower())
    acts = C.post_login_activity(ctx, u, ctx.t - C.H, ctx.t + 48 * C.H, attacker_ips=set(ips))
    ctx.link("user:" + u, *("ip:" + i for i in ips))
    if sid:
        ctx.link("session:" + sid)
    ctx.fact("access_confirmed"); ctx.fact("credential_theft")
    if acts:
        ctx.fact("persistence")
    ctx.reason(f"La sesión {sid} se usa con un cliente de scripting ({', '.join(bad_ua) or 'UA distinto'}) desde {', '.join(f'{i} ({p.get('as_org')})' for i, p in profs.items())} en un dispositivo no conforme"
               + ("; la IP coincide con el servidor del phishing en el que hizo clic" if phish_ip_match else "") + ".")
    ctx.verdict("true_positive", 0.95, f"Robo de sesión (AiTM) de {u}: el atacante reutiliza su token desde {', '.join(ips)}")
    ctx.r.summary = (f"La sesión autenticada de {u} se está usando desde {', '.join(ips)} con {', '.join(bad_ua) or 'otro user agent'}, típico de un kit AiTM que roba la cookie tras el MFA. "
                     + (f"Desde esa sesión: {'; '.join(w for _, w in acts)}." if acts else "No se ven aún acciones de persistencia."))
    ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Invalidar el token robado")
    ctx.action("reset_password", u + "@" + CORP_DOMAIN, "Credenciales capturadas por el proxy AiTM")
    for i in ips:
        if not is_internal_ip(i):
            ctx.action("block_ioc", f"IP {i}", "Infraestructura AiTM")


@investigator("UC-IDP-007")
def oauth_consent(ctx):
    ctx.r.category = "Identidad"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    ctx.crit_user(u)
    app = ev.get("app") or ev.get("application")
    perms = ev.get("permissions") or []
    ctx.link("user:" + u)
    risky = any(p for p in perms if "Mail" in str(p) or "Files" in str(p) or "offline" in str(p))
    ctx.reason(f"Consentimiento a «{app}» ({ev.get('publisher', 'no verificada')}) con permisos {perms}.")
    ctx.fact("persistence")
    ctx.verdict("true_positive" if risky else "needs_more_info", 0.8 if risky else 0.5, f"{u} concedió acceso a su correo a la app no verificada «{app}»")
    ctx.action("manual", f"revocar el consentimiento OAuth de «{app}» para {u}", "Persistencia por token de aplicación", requires_approval=True)
    ctx.action("revoke_sessions", u + "@" + CORP_DOMAIN, "Tokens emitidos a la app")


@investigator("UC-IDP-008")
def priv_group(ctx):
    ctx.r.category = "Directorio activo"
    ev = ctx.ev
    by = norm_user(ev.get("by"))
    from_host = ev.get("from_host")
    group = ev.get("group")
    ad = [e for e in ctx.rel if e.get("_src") == "ad_events"]
    members = sorted({norm_user(e.get("target")) for e in ad if e.get("event_code") == 4728})
    created = [e for e in ad if e.get("event_code") == 4720]
    for e in ad:
        ctx.find("ad_events", e["event_id"], f"{T.human_local(e['timestamp'])} {e['event']}: {e.get('subject')} → {e.get('target')} {e.get('details') or ''} desde {e.get('src_host')}")
    ctx.crit_value("Crítica", "Identidad y directorio activo (Crítica)")
    ctx.crit_user(by)
    if from_host:
        ctx.crit_asset(from_host)
        ctx.link("host:" + from_host.upper())
    for m in members:
        ctx.tk.directory(m)
        ctx.link("user:" + m)
    ctx.link("user:" + by)
    chg_id = ev.get("change_ticket")
    chg = ctx.tk.change_by_id(chg_id) if chg_id and chg_id.lower() not in ("ninguno", "none", "") else None
    in_window = bool(chg and chg.covers(ctx.t)) or bool(chg and any(c.covers(ctx.t) for c in ctx.ds.changes if c.id.split("+")[0] == chg.id))
    if not chg:
        cands = ctx.tk.changes(ctx.t, text=str(group or "").split()[0] if group else "")
        chg = cands[0] if cands else None
        in_window = bool(chg)
    from_jump = str(from_host).upper() == P.ADMIN_JUMP_HOST
    signals = []
    if not from_jump:
        signals.append(f"la cuenta privilegiada {by} se usó desde {from_host} (las adm.* solo pueden usarse desde JUMP01)")
    if created:
        signals.append(f"la cuenta añadida se creó justo antes ({', '.join(norm_user(e.get('target')) for e in created)})")
    if not chg:
        signals.append("no hay cambio aprobado")
    if ev.get("local_time") and T.is_night_or_weekend(ctx.t):
        signals.append(f"de madrugada/fin de semana ({ev.get('local_time')})")
    for m in members:
        u = ctx.ds.user(m)
        if u and "sin propietario" in (u.get("notes") or "").lower():
            signals.append(f"{m} no tiene propietario registrado")
    if chg and in_window and from_jump and not created:
        ctx.reason(f"Alta en {group} hecha por {by} desde JUMP01 dentro de {chg.id} («{chg.titulo}»).")
        ctx.fact("authorized_by", f"{chg.id} {chg.titulo}")
        ctx.verdict("benign_true_positive", 0.9, f"Alta autorizada en {group} ({chg.id})")
        ctx.r.summary = f"{by} añadió {', '.join(members)} a {group} desde JUMP01 dentro de la ventana del cambio {chg.id} ({chg.detalle})."
        ctx.question(f"Verificar que {', '.join(members)} es el nuevo miembro del equipo de sistemas indicado en {chg.id}.")
        return
    ctx.fact("persistence"); ctx.fact("privileged_identity", by)
    ctx.reason("Alta en grupo privilegiado sospechosa: " + "; ".join(signals) + ".")
    ctx.verdict("true_positive", 0.95, f"Persistencia con privilegios de dominio: {by} crea {', '.join(members)} y la mete en {group} desde {from_host}")
    ctx.r.summary = (f"{T.human_local(ctx.t)}: {by} añadió {', '.join(members)} a {group} desde {from_host}. " + "; ".join(signals).capitalize() + ". "
                     "Es una cuenta de puerta trasera con control total del dominio.")
    for m in members:
        ctx.action("disable_user", m, "Cuenta de puerta trasera en Domain Admins (no tiene proceso de negocio asociado)")
    ctx.action("disable_user", by, f"Cuenta privilegiada usada fuera de JUMP01. Aviso: es la cuenta de un administrador; coordinar con su titular")
    ctx.action("reset_password", by, "Credenciales probablemente robadas (LSASS)")
    if from_host:
        ctx.action("isolate_server", from_host, f"Origen de la acción privilegiada ({from_host})")


@investigator("UC-VPN-001")
def vendor_vpn(ctx):
    ctx.r.category = "Acceso de terceros"
    ev = ctx.ev
    u = (ctx.users() or [""])[0]
    user = ctx.crit_user(u)
    ip = (ctx.ips() or [None])[0]
    ipp = C.ip_profile(ctx, ip) if ip else {}
    rule = P.VENDOR_ACCOUNTS.get(u, {})
    vpn = [e for e in ctx.rel if e.get("_src") == "vpn"] or ctx.tk.logs("user:" + u, ctx.t - C.H, ctx.t + C.H, "vpn")
    conn = next((e for e in vpn if e.get("action") == "connect"), None)
    t_conn = T.parse(conn["timestamp"]) if conn else ctx.t
    # Historial de orígenes de la cuenta
    hist = ctx.tk.logs("user:" + u, ctx.t - 21 * C.D, ctx.t - C.H, "vpn", label="orígenes VPN previos de la cuenta", where=lambda e: e.get("action") == "connect")
    usual = {e.get("src_ip") for e in hist}
    known_origin = ip in usual and ipp.get("as_org") and rule.get("corp_asn_hint", "~").lower() not in "x"
    vendor_asn = rule and rule.get("corp_asn_hint", "").lower() in str(ev.get("src_asn", "")).lower()
    # ¿Qué hizo la sesión?
    aip = conn.get("assigned_ip") if conn else None
    fw = ctx.tk.logs("ip:" + aip, t_conn, t_conn + 8 * C.H, "firewall", label=f"tráfico de la sesión VPN ({aip})") if aip else []
    dsts = sorted({(ctx.ds.asset(e["dst_ip"]) or {}).get("hostname", e["dst_ip"]) for e in fw})
    disc = next((e for e in ctx.tk.logs("user:" + u, t_conn, t_conn + 12 * C.H, "vpn", quiet=True) if e.get("action") == "disconnect"), None)
    for d in dsts:
        a = ctx.ds.asset(d)
        if a:
            ctx.crit_asset(d, quiet=True)
            ctx.link("host:" + d)
    if fw:
        ctx.find("firewall", fw[0]["event_id"], f"Sesión VPN {aip} → {', '.join(dsts)} ({', '.join(sorted({e['dst_port'] for e in fw}))})")
    if disc:
        ctx.find("vpn", disc["event_id"], f"Desconexión {T.human_local(disc['timestamp'])}: {int(disc.get('bytes') or 0) / 1e6:.0f} MB transferidos")
    out_of_window = True
    lt = T.local(t_conn)
    if rule:
        out_of_window = not (lt.weekday() in rule["days"] and rule["hours"][0] <= lt.hour < rule["hours"][1])
    minutes_out = 0
    if rule and lt.weekday() in rule["days"] and lt.hour >= rule["hours"][1]:
        minutes_out = (lt.hour - rule["hours"][1]) * 60 + lt.minute
    chg_id = ev.get("change_ticket")
    chg = ctx.tk.change_by_id(chg_id) if chg_id else None
    if not chg:
        cs = ctx.tk.changes(t_conn, text=u.replace("ext.", ""))
        chg = cs[0] if cs else None
    only_allowed = not dsts or set(dsts) <= (rule.get("allowed_dst") or set(dsts))
    ctx.link("user:" + u)
    if ip:
        ctx.link("ip:" + ip)
    if chg and chg.covers(t_conn) and vendor_asn and only_allowed:
        ctx.reason(f"Acceso fuera de horario cubierto por {chg.id} («{chg.titulo}»), desde la IP corporativa del proveedor y solo hacia {', '.join(dsts) or 'WMS01'}.")
        ctx.fact("authorized_by", f"{chg.id} {chg.titulo}")
        ctx.verdict("benign_true_positive", 0.95, f"Acceso VPN de {u} autorizado por {chg.id}")
        ctx.r.summary = f"{u} conectó {ev.get('local_time')} desde {ipp.get('as_org') or ev.get('src_asn')} ({ip}) para el cambio aprobado {chg.id} ({chg.detalle})."
        return
    if vendor_asn and (ip in usual or not usual) and only_allowed and minutes_out <= 60 and lt.weekday() < 5:
        ctx.reason(f"Conexión {ev.get('local_time')} desde el origen corporativo habitual del proveedor ({ip}, {ev.get('src_asn')}), {minutes_out} min después del fin de la ventana contractual, solo hacia {', '.join(dsts) or 'WMS01'}.")
        ctx.fact("authorized_by", "proveedor con contrato, desde su red corporativa habitual")
        ctx.fact("benign_with_deviation", True)
        ctx.verdict("benign_true_positive", 0.85, f"{u} conecta {minutes_out} min fuera de su ventana contractual desde su origen habitual")
        ctx.pattern("vendor-overtime", "Proveedor conectando poco después de su ventana contractual desde su IP corporativa")
        ctx.r.summary = f"Logisoft conectó por VPN a las {lt:%H:%M} (ventana L-V 8-18 h) desde su IP corporativa habitual {ip} y solo accedió a {', '.join(dsts) or 'WMS01'}. Actividad legítima con desviación menor del contrato."
        ctx.action("notify", "Responsable de Logística", "Recordar al proveedor su ventana contractual o tramitar un cambio para trabajos fuera de horario", requires_approval=False)
        return
    signals = []
    if not vendor_asn:
        signals.append(f"origen {ip} ({ev.get('src_asn') or ipp.get('as_org')}, {ipp.get('country')}{', ' + ', '.join(ipp.get('tags')) if ipp.get('tags') else ''}) distinto del habitual ({ev.get('usual_src') or 'oficinas del proveedor'})")
    if ip not in usual:
        signals.append("IP nunca vista antes para esta cuenta" if usual else "sin historial previo")
    if out_of_window:
        signals.append(f"fuera de la ventana contractual ({ev.get('local_time')})")
    if not only_allowed:
        signals.append(f"accede a {', '.join(dsts)} además de lo permitido")
    if disc and int(disc.get("bytes") or 0) > 10e6:
        signals.append(f"{int(disc.get('bytes')) / 1e6:.0f} MB transferidos")
    # Correlación: alertas en el destino durante la sesión (p. ej. túnel DNS desde WMS01)
    co = []
    for d in dsts:
        co += [a for a in ctx.tk.alerts_for("host:" + d, t_conn - C.H, t_conn + 8 * C.H) if a["rule_id"] not in ("UC-VPN-001",)]
    if co:
        signals.append(f"durante la sesión saltan en {', '.join(dsts)}: {', '.join(sorted({a['rule_id'] + ' ' + a['rule_name'] for a in co}))}")
        for a in co:
            ctx.link("alert:" + a["alert_id"])
    vendor = rule.get("corp_asn_hint") or u
    anon = [t for t in (ipp.get("tags") or []) if t.lower() in ("tor", "vpn comercial", "hosting", "proxy residencial")]
    night = 0 <= lt.hour < 7
    when_txt = "de madrugada" if night else "fuera de su ventana contractual" if out_of_window else "en horario"
    dst_txt = f"contra {', '.join(dsts)}" if dsts else "sin tráfico de la sesión en el firewall"
    if conn:
        ctx.fact("access_confirmed")  # la conexión VPN consta en los logs
    strong = bool(co) or not only_allowed or (out_of_window and not vendor_asn) or bool(anon) or bool(disc and int(disc.get("bytes") or 0) > 10e6)
    if not strong:
        # Solo un origen nuevo, en horario, sin nada más: no se puede afirmar un compromiso. Lo confirma una persona con el proveedor.
        ctx.reason(f"Acceso de {u} {when_txt} desde un origen que no es el habitual ({'; '.join(signals) or 'sin más señales'}), sin alertas en el destino, "
                   f"sin destinos fuera de lo permitido y sin transferencias grandes. No hay base para afirmar un compromiso.")
        ctx.verdict("needs_more_info", 0.55, f"Acceso VPN de {u} {when_txt} desde un origen nuevo ({ip}), sin otra señal: confirmar con {vendor}")
        ctx.r.summary = (f"{u} conectó por VPN {T.human_local(t_conn)} desde {ip} ({ev.get('src_asn') or ipp.get('as_org') or 'ASN desconocido'}), un origen que no es el habitual. "
                         f"No hay nada más sospechoso en la sesión ({dst_txt}). Hay que confirmar con {vendor} si fue su personal.")
        ctx.action("notify", f"{vendor} (proveedor) y Responsable de Logística", "Confirmar por teléfono si el acceso es suyo", requires_approval=False)
        ctx.question(f"¿Ha reconocido {vendor} esta conexión desde {ip}?")
        return
    ctx.reason("Acceso del proveedor sospechoso: " + "; ".join(signals) + ". El MFA TOTP aprobado no lo descarta: el atacante puede tener el secreto TOTP o la sesión del proveedor.")
    # Seguridad según la evidencia: con alertas en el destino durante la sesión es un ataque; sin ellas, queda pendiente de
    # que el proveedor confirme si fue su personal.
    ctx.verdict("true_positive", 0.9 if co else 0.8 if not vendor_asn and out_of_window else 0.7,
                f"Credenciales del proveedor {u} usadas desde {ipp.get('country') or ip} ({ev.get('src_asn') or ipp.get('as_org') or 'ASN desconocido'}) {when_txt} {dst_txt}")
    ctx.r.summary = (f"{u} conectó por VPN {T.human_local(t_conn)} desde {ip} ({ev.get('src_asn') or ipp.get('as_org') or 'ASN desconocido'}, {ipp.get('country') or '?'}), un origen distinto del habitual de {vendor}, "
                     + (f"y abrió sesión contra {', '.join(dsts)}. " if dsts else "sin tráfico de la sesión en el firewall. ") + (f"Movió ~{int(disc.get('bytes')) / 1e6:.0f} MB. " if disc else "") +
                     f"Hay que confirmar con {vendor} por teléfono si fue su personal.")
    ctx.action("disable_user", u, f"Cuenta de proveedor usada desde un origen no habitual. Aviso: corta el soporte de {vendor}; coordinar con su responsable")
    ctx.action("revoke_sessions", u, "Sesión VPN activa del atacante")
    if ip:
        ctx.action("block_ioc", f"IP {ip}", "Origen no habitual del proveedor")
    ctx.action("notify", f"{vendor} (proveedor) y Responsable de Logística", "Verificar por teléfono si los accesos son suyos; rotar credenciales y TOTP", requires_approval=False)
    ctx.question(f"¿Ha reconocido {vendor} estas conexiones? Restringir la cuenta a la IP corporativa del proveedor.")
