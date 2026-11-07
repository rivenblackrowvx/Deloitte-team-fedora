"""RB-09 Red: C2, escaneos y movimiento lateral (UC-NET-001..006) y RB-08 OT (UC-OT-001)."""
from __future__ import annotations

import statistics

from ..engine import investigator
from .. import policy as P
from .. import timeutil as T
from ..data import reg_domain
from . import common as C
from . import hunt as Hn


def _host(ctx):
    return (ctx.hosts() or [None])[0]


def _proc_behind(ctx, host, t):
    """Proceso del equipo activo cerca del momento (EDR) — RB-09: 'proceso origen'."""
    sus = Hn.suspicious_host_activity(ctx, host, t - 48 * C.H, t + 6 * C.H, label="proceso sospechoso detrás de la conexión")
    return sus


@investigator("UC-NET-001")
def beaconing(ctx):
    ctx.r.category = "Comando y control"
    ev = ctx.ev
    dom = (ev.get("domain") or (ctx.domains() or [""])[0]).lower()
    hosts = ctx.hosts()
    for h in hosts:
        ctx.crit_asset(h)
    dp = C.domain_profile(ctx, dom)
    px = [e for e in ctx.rel if e.get("_src") == "proxy"]
    if not px and hosts:
        px = ctx.tk.logs("domain:" + dom, ctx.t - 2 * C.H, ctx.t + C.H, "proxy", label="peticiones al dominio")
    ts = sorted(e["_ts"] for e in px)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    jitter = statistics.pstdev(gaps) if len(gaps) > 1 else None
    uas = {e.get("user_agent") for e in px}
    age = ev.get("domain_age_days")
    real_prev = dp["reg_prevalence"]
    if px:
        e0 = px[0]
        ctx.find("proxy", e0["event_id"], f"{e0.get('method')} {e0.get('url', '')[:70]} UA «{str(e0.get('user_agent'))[:40]}» {e0.get('bytes_out')} B salida, categoría {e0.get('category')}")
    known = (real_prev >= 50 and (age or 9999) > 365 and not dp["malicious"])
    if known:
        ctx.reason(f"{dom}: dominio de {age} días contactado por {real_prev} equipos en el proxy (la regla cuenta {ev.get('distinct_hosts_seen')}). Intervalo fijo de {ev.get('mean_interval_s')} s = heartbeat de software instalado en toda la flota.")
        ctx.verdict("false_positive", 0.93, f"Heartbeat de software corporativo a {dom}, no beaconing de C2")
        ctx.pattern("known:" + reg_domain(dom) + "|" + dom, f"Telemetría/heartbeat legítimo a {dom}")
        ctx.r.summary = f"El equipo contacta {dom} cada {ev.get('mean_interval_s')} s. Es un servicio conocido (dominio de {age} días usado por {real_prev} equipos), sin indicios de C2."
        ctx.action("tune_rule", "UC-NET-001", f"Añadir {dom} a la lista de dominios de telemetría conocidos; corregir el cálculo de distinct_hosts")
        return
    signals = []
    if dp["malicious"]:
        signals.append(f"{dom} está en el TIP ({dp['tip'].get('malware_family')})")
    if age is not None and age < 30:
        signals.append(f"dominio de {age} días")
    if real_prev <= 3:
        signals.append(f"solo {real_prev} equipo(s) lo contactan")
    if ev.get("stddev_interval_s") is not None and float(ev.get("stddev_interval_s")) < 0.2 * float(ev.get("mean_interval_s") or 1):
        signals.append(f"intervalo {ev.get('mean_interval_s')} s ± {ev.get('stddev_interval_s')} s (baja varianza)")
    if ev.get("user_agent") and ("sin IE" in str(ev.get("user_agent")) or "Trident" in str(ev.get("user_agent"))):
        signals.append(f"user agent incoherente ({ev.get('user_agent')})")
    if ev.get("hosts_type"):
        signals.append(f"los equipos son {ev.get('hosts_type')} (no navegan)")
    sus = []
    for h in hosts[:3]:
        sus += _proc_behind(ctx, h, ctx.t)
    if sus:
        signals.append(f"proceso sospechoso en el equipo ({'; '.join(sorted({w for _, _, ws, _ in sus for w in ws}))[:120]})")
        for e, s, w, m in sus[:3]:
            ctx.find("edr_events", e["event_id"], f"{e.get('hostname')}: {e.get('parent_name') or ''}→{e.get('process_name')} ({'; '.join(w)})", "malicious")
    ctx.link("domain:" + dom, *("host:" + h.upper() for h in hosts))
    for ip in ctx.ips():
        ctx.link("ip:" + ip)
        C.ip_profile(ctx, ip)
    if hosts and ctx.ds.store_of_ip(ctx.host_ips()[0] if ctx.host_ips() else ""):
        st = ctx.ds.store_of_ip(ctx.host_ips()[0])
        ctx.link("store:" + st["tienda"])
    if len(signals) >= 2:
        ctx.fact("access_confirmed")
        if sus:
            ctx.fact("executed"); ctx.fact("malicious_code")
        ctx.reason("Beaconing de C2: " + "; ".join(signals) + ".")
        ctx.verdict("true_positive", 0.9, f"Beaconing de C2 desde {', '.join(hosts)} a {dom}")
        ctx.r.summary = f"{', '.join(hosts)} contacta {dom} con periodicidad regular. " + "; ".join(signals).capitalize() + "."
        ctx.action("block_ioc", f"dominio {dom}", "C2")
        for ip in ctx.ips():
            ctx.action("block_ioc", f"IP {ip}", "C2")
        for h in hosts:
            a = ctx.ds.asset(h)
            ctx.action("isolate_pos_web" if a and a["type"] in ("TPV", "Frontal web") else "isolate_server" if a and a["type"] != "Portátil" else "isolate_host", h, "Equipo con C2 activo")
    else:
        ctx.verdict("needs_more_info", 0.5, f"Conexiones periódicas a {dom} sin explicación")
        ctx.question(f"Identificar el proceso que contacta {dom}.")


DGA_SAFE_PARENTS = ("amazonaws.com", "windows.net", "akamaized.net", "azureedge.net", "cloudfront.net", "cdn77", "googleusercontent.com", "fastly.net")


@investigator("UC-NET-005")
def dga(ctx):
    ctx.r.category = "Comando y control"
    ev = ctx.ev
    q = str(ev.get("query") or (ctx.domains() or [""])[0]).lower()
    parent = str(ev.get("parent_domain") or reg_domain(q)).lower()
    h = _host(ctx)
    if h:
        ctx.crit_asset(h, quiet=True)
    n_hosts = len({e.get("hostname") for e in ctx.ds.query("domain:" + q, src="dns")})
    ctx.tk._log("GET /logs/dns", {"q": q}, f"{n_hosts} equipo(s) consultan exactamente este nombre", n_hosts)
    tip, _ = ctx.tk.intel(parent)
    dns = [e for e in ctx.rel if e.get("_src") == "dns"]
    rcode = dns[0].get("rcode") if dns else None
    safe_parent = any(s in parent for s in DGA_SAFE_PARENTS)
    if safe_parent and n_hosts >= 10 and not (tip and tip.get("reputation") == "malicious"):
        ctx.reason(f"«{q}» es un subdominio aleatorio de {parent} (CDN/nube pública), consultado por {n_hosts} equipos con respuesta {rcode}. La entropía alta es propia de los identificadores de CDN, no de un DGA.")
        ctx.verdict("false_positive", 0.93, f"Subdominio de CDN/nube ({parent}) confundido con DGA")
        ctx.pattern("cdn:" + parent, f"Subdominios aleatorios de {parent}")
        ctx.r.summary = f"Consulta DNS a {q}: identificador de recurso en {parent}, compartido por {n_hosts} equipos. No es un DGA."
        ctx.action("tune_rule", "UC-NET-005", f"Excluir subdominios de {parent}")
        return
    ctx.link("domain:" + parent)
    if h:
        ctx.link("host:" + h.upper())
    if tip and tip.get("reputation") == "malicious":
        ctx.verdict("true_positive", 0.85, f"Consulta a dominio DGA/malicioso {q} desde {h}")
        ctx.action("block_ioc", f"dominio {parent}", "DGA/C2")
        ctx.action("isolate_host", h, "Posible malware con DGA")
    else:
        ctx.verdict("needs_more_info", 0.5, f"Consulta DNS de alta entropía a {q} desde {h}")
        ctx.question("Revisar el proceso que hace la consulta y si hay más dominios similares (NXDOMAIN).")


REPUTATION_DNS = ("spamhaus.org", "sophosxl.net", "e5.sk", "mcafee.com", "surbl.org", "barracudacentral.org", "uribl.com")


@investigator("UC-NET-006")
def dns_tunnel(ctx):
    ctx.r.category = "Exfiltración"
    ev = ctx.ev
    parent = str(ev.get("parent_domain") or (ctx.domains() or [""])[0]).lower()
    h = _host(ctx)
    if h:
        ctx.crit_asset(h)
    clients = int(ev.get("distinct_clients") or 0)
    age = ev.get("domain_age_days")
    qtype = ev.get("qtype")
    if any(parent.endswith(r) for r in REPUTATION_DNS) and clients >= 10 and qtype in ("A", "AAAA"):
        ctx.reason(f"{parent} es un servicio de reputación de antivirus/antispam que codifica hashes o IPs en subdominios largos. {clients} clientes, dominio de {age} días, consultas tipo {qtype}: comportamiento normal del producto de seguridad.")
        ctx.verdict("false_positive", 0.93, f"Consultas de reputación del antivirus/antispam a {parent}, no un túnel DNS")
        ctx.pattern("reputation:" + parent, f"Consultas de reputación AV/antispam ({parent})")
        ctx.r.summary = f"Ráfaga de consultas a {parent} desde {h}: son las búsquedas de reputación del producto de seguridad, presentes en {clients} equipos."
        ctx.action("tune_rule", "UC-NET-006", f"Excluir {parent} (servicio de reputación)")
        return
    dp = C.domain_profile(ctx, parent)
    signals = [f"{ev.get('queries_1h')} consultas/h tipo {qtype} con etiquetas de {ev.get('avg_label_len')} caracteres"]
    if clients <= 2:
        signals.append(f"solo {clients} cliente(s) en toda la red")
    if age is not None and age < 60:
        signals.append(f"dominio de {age} días")
    if T.is_night_or_weekend(ctx.t):
        signals.append(f"de madrugada o en fin de semana ({ev.get('local_time') or T.human_local(ctx.t)})")
    sus = Hn.suspicious_host_activity(ctx, h, ctx.t - 6 * C.D, ctx.t + 6 * C.H, label="implante en el equipo origen") if h else []
    for e, s, w, m in sus[:4]:
        ctx.find("edr_events", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('process_name')}: {'; '.join(w)} — {str(e.get('command_line') or (e.get('details') or {}).get('description') or '')[:90]}", "malicious")
        ctx.mitre(*m)
        if e.get("sha256"):
            sb = ctx.tk.sandbox(e["sha256"], quiet=True)
            if sb:
                ctx.enrich(e.get("process_name"), "sha256", "sandbox", f"{sb['verdict']} {sb.get('malware_family') or ''}: " + "; ".join(sb.get("behaviors", [])[:3]))
                if any("dns" in b.lower() for b in sb.get("behaviors", [])):
                    signals.append(f"la sandbox confirma que {e.get('process_name')} exfiltra por DNS TXT")
            ctx.link("sha:" + e["sha256"].lower())
        if "personales" in " ".join(w) or "customer" in str(e.get("command_line", "")).lower():
            ctx.fact("personal_data"); ctx.fact("personal_data_exfil")
    if sus:
        ctx.fact("executed"); ctx.fact("malicious_code")
    # Accesos remotos al host justo antes (p. ej. VPN de proveedor)
    remote = ctx.tk.alerts_for("host:" + (h or "").upper(), ctx.t - 8 * C.H, ctx.t + C.H, exclude={ctx.r.alert_id})
    for a in remote:
        if a["rule_id"] != "UC-NET-006":
            ctx.link("alert:" + a["alert_id"])
    ctx.link("domain:" + parent, "host:" + (h or "").upper())
    a = ctx.ds.asset(h) if h else None
    if a and a["hostname"] in P.OT_ALLOWED_SOURCES:
        ctx.fact("notify", ["Responsable de Operaciones (el equipo tiene acceso a la red OT)"])
    if len(signals) >= 3:
        ctx.fact("access_confirmed")
        ctx.reason("Túnel DNS: " + "; ".join(signals) + ".")
        ctx.verdict("true_positive", 0.93, f"Exfiltración por túnel DNS desde {h} a {parent}" + (" (datos de clientes)" if ctx.r.facts.get("personal_data") else ""))
        ctx.r.summary = (f"{h} envía cada noche cientos de consultas TXT con subdominios largos a {parent}, un dominio reciente que solo usa este equipo. "
                         + ("En el equipo hay un servicio sin firma que vuelca datos de clientes con sqlcmd y los codifica en DNS. " if ctx.r.facts.get("personal_data") else ""))
        ctx.action("block_ioc", f"dominio {parent}", "Destino del túnel DNS (bloquear en el resolver)")
        ctx.action("isolate_server", h, "Servidor con implante exfiltrando. Aprobación N2 + responsable del servicio (WMS: impacto en salida de pedidos)")
        if ctx.r.facts.get("personal_data"):
            ctx.fact("notify", ["DPO (datos personales de clientes, plazo AEPD 72 h)"])
    else:
        ctx.verdict("needs_more_info", 0.55, f"Posible túnel DNS desde {h} a {parent}")


@investigator("UC-NET-002")
def ti_ip(ctx):
    ctx.r.category = "Comando y control"
    ev = ctx.ev
    h = _host(ctx)
    if h:
        ctx.crit_asset(h)
    ip = ev.get("dst_ip") or (ctx.ips() or [None])[0]
    ipp = C.ip_profile(ctx, ip)
    tip = ipp.get("tip") or {}
    sus = _proc_behind(ctx, h, ctx.t) if h else []
    for e, s, w, m in sus[:4]:
        ctx.find("edr_events", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('parent_name') or ''}→{e.get('process_name')}: {'; '.join(w)}", "malicious")
    fw = [e for e in ctx.rel if e.get("_src") == "firewall"]
    allowed = any(e.get("action") == "allow" for e in fw) or ev.get("action") == "allow"
    ctx.link("ip:" + str(ip or ""), "host:" + (h or "").upper())
    if tip.get("reputation") == "malicious" and allowed:
        ctx.fact("access_confirmed")
        if sus:
            ctx.fact("executed"); ctx.fact("malicious_code")
        ctx.reason(f"Tráfico permitido de {h} a {ip}:{ev.get('dst_port')}, indicador del TIP «{tip.get('malware_family') or ev.get('ti_match')}» (confianza {tip.get('confidence')}, último visto {tip.get('last_seen')}).")
        ctx.verdict("true_positive", 0.93, f"{h} se comunica con {ev.get('ti_match') or tip.get('malware_family')} ({ip})")
        ctx.r.summary = f"El cortafuegos permitió una conexión de {h} a {ip}:{ev.get('dst_port')}, que el TIP identifica como {tip.get('malware_family') or ev.get('ti_match')}." + (" Hay un proceso sospechoso detrás." if sus else "")
        ctx.action("block_ioc", f"IP {ip}", ev.get("ti_match") or "IOC")
        a = ctx.ds.asset(h)
        ctx.action("isolate_host" if a and a["type"] == "Portátil" else "isolate_server", h, "Comunicación con C2")
    elif not allowed:
        ctx.fact("blocked_no_effect")
        ctx.verdict("true_positive", 0.7, f"Conexión bloqueada de {h} a IOC {ip}")
    else:
        ctx.verdict("needs_more_info", 0.5, f"{h} contacta una IP del TIP de baja confianza ({ip})")
        ctx.question(f"Revisar la antigüedad y confianza del indicador {ip}.")


@investigator("UC-NET-003")
def portscan(ctx):
    ctx.r.category = "Descubrimiento"
    ev = ctx.ev
    h = _host(ctx)
    a = ctx.crit_asset(h) if h else None
    fw = [e for e in ctx.rel if e.get("_src") == "firewall"]
    zones = sorted({e.get("zone_dst") for e in fw})
    if str(h).upper() == P.SCANNER_HOST:
        chg = ctx.tk.changes(ctx.t, text=P.SCANNER_HOST)
        if chg and "LOGISTICS-OT" not in zones:
            ctx.reason(f"Origen {h} (escáner autorizado) dentro de la ventana de {chg[0].id} ({chg[0].as_dict()['inicio_local']}–{chg[0].as_dict()['fin_local']} local), sin tocar la red OT.")
            ctx.fact("authorized_by", f"{chg[0].id} {chg[0].titulo}")
            ctx.verdict("benign_true_positive", 0.97, "Escaneo semanal autorizado de NESSUS01")
            ctx.pattern("nessus-window", "Escaneo semanal de NESSUS01 en su ventana")
            ctx.r.summary = f"NESSUS01 escaneó {ev.get('distinct_dst_hosts')} equipos en {ev.get('window_s')} s dentro de la ventana semanal aprobada {chg[0].id}."
            ctx.action("tune_rule", "UC-NET-003", "Excluir NESSUS01 en la ventana de los miércoles 01:00-05:00 local")
            return
        ctx.reason(f"{h} escanea fuera de su ventana aprobada o hacia OT ({', '.join(zones)}).")
    sus = Hn.suspicious_host_activity(ctx, h, ctx.t - 24 * C.H, ctx.t + 2 * C.H, label="actividad previa del origen") if h else []
    ctx.link("host:" + (h or "").upper())
    ctx.fact("access_confirmed", bool(sus))
    ctx.reason(f"Escaneo interno desde {h} ({a['type'] if a else '?'}) contra {ev.get('distinct_dst_hosts')} equipos y puertos {ev.get('ports') or ev.get('distinct_ports')} en {ev.get('window_s')} s; no es el escáner autorizado." + (f" El equipo tiene {len(sus)} evento(s) de malware previos." if sus else ""))
    ctx.verdict("true_positive", 0.9 if sus else 0.75, f"Escaneo interno desde {h} (equipo comprometido buscando objetivos)" if sus else f"Escaneo interno no autorizado desde {h}")
    ctx.r.summary = f"{h} contactó {ev.get('distinct_dst_hosts')} equipos en puertos de administración ({ev.get('ports')}) en {ev.get('window_s')} s." + (" Forma parte de la misma intrusión del equipo." if sus else "")
    ctx.action("isolate_host" if a and a["type"] == "Portátil" else "isolate_server", h, "Origen de escaneo interno")


@investigator("UC-NET-004")
def lateral(ctx):
    ctx.r.category = "Movimiento lateral"
    ev = ctx.ev
    src, dst = ev.get("src"), ev.get("dst")
    acct = str(ev.get("account", ""))
    for h in ctx.hosts():
        ctx.crit_asset(h)
    for u in ctx.users():
        ctx.crit_user(u)
    edr = [e for e in ctx.rel if e.get("_src") == "edr_events"]
    for e in edr:
        det = e.get("details") or {}
        ctx.find("edr_events", e["event_id"], f"{e.get('hostname')}: {e.get('event_type')} {det.get('service_name') or e.get('process_name')} desde {det.get('remote_host') or ''} {('«' + det.get('payload') + '»') if det.get('payload') else ''}")
    chg_txt = str(ev.get("change_ticket", ""))
    chg = ctx.tk.change_by_id(chg_txt) if chg_txt.startswith("CHG") else None
    if not chg:
        cs = ctx.tk.changes(ctx.t, text="PsExec", hosts=[dst] if dst else None)
        chg = cs[0] if cs else None
    from_jump = str(src).upper() == P.ADMIN_JUMP_HOST
    adm = acct.startswith("adm.")
    if chg and from_jump and (not chg.hosts or dst in chg.hosts):
        ctx.reason(f"PsExec de {acct} desde JUMP01 a {dst} dentro de {chg.id} («{chg.titulo}»: {chg.detalle}).")
        ctx.fact("authorized_by", f"{chg.id} {chg.titulo}")
        ctx.verdict("benign_true_positive", 0.95, f"Despliegue autorizado con PsExec desde JUMP01 a {dst} ({chg.id})")
        ctx.pattern("chg:" + chg.id, f"Despliegue con PsExec del cambio {chg.id}")
        ctx.r.summary = f"{acct} usó PsExec desde JUMP01 para instalar en {dst} dentro de la ventana de {chg.id}. Cumple la regla de uso de cuentas adm.* desde JUMP01."
        ctx.action("tune_rule", "UC-NET-004", f"Asociar automáticamente PsExec desde JUMP01 a cambios aprobados")
        return
    signals = []
    if adm and not from_jump:
        signals.append(f"la cuenta {acct} se usó desde {src} (solo puede usarse desde JUMP01)")
    if not chg:
        signals.append("sin cambio aprobado")
    for f in ctx.files():
        if f.get("sha256"):
            ctx.link("sha:" + f["sha256"].lower())
            ctx.tk.sandbox(f["sha256"])
    sus = Hn.suspicious_host_activity(ctx, src, ctx.t - 24 * C.H, ctx.t, label=f"actividad previa en el origen {src}") if src else []
    if sus:
        signals.append(f"el origen {src} tiene actividad de malware previa (" + "; ".join(sorted({w for _, _, ws, _ in sus for w in ws}))[:120] + ")")
    ctx.fact("access_confirmed"); ctx.fact("executed")
    if adm:
        ctx.fact("credential_theft")
    ctx.link("host:" + str(src).upper(), "host:" + str(dst).upper(), "user:" + acct)
    ctx.reason("Movimiento lateral no autorizado: " + "; ".join(signals) + ".")
    ctx.verdict("true_positive", 0.95, f"Movimiento lateral de {src} a {dst} con la cuenta privilegiada robada {acct}")
    ctx.r.summary = f"{src} desplegó {', '.join(f.get('name') for f in ctx.files()) or 'un binario'} en {dst} por PsExec con {acct}. " + "; ".join(signals).capitalize() + "."
    ctx.action("disable_user", acct, "Credencial privilegiada en manos del atacante. Aviso: es la cuenta de un administrador")
    ctx.action("isolate_server", dst, f"Destino del movimiento lateral ({dst})")
    ctx.action("isolate_host", src, "Origen del movimiento lateral")


@investigator("UC-OT-001")
def ot_access(ctx):
    ctx.r.category = "OT / logística"
    ev = ctx.ev
    src = str(ev.get("src") or _host(ctx) or "")
    ctx.crit_asset(src)
    ctx.crit_value("Alta", "Clasificación automática de pedidos (OT)")
    fw = [e for e in ctx.rel if e.get("_src") == "firewall"]
    for e in fw[:3]:
        a = ctx.ds.asset(e.get("dst_ip", ""))
        ctx.find("firewall", e["event_id"], f"{e['src_ip']} → {a['hostname'] if a else e['dst_ip']}:{e['dst_port']} {e['action']} regla {e.get('rule')}")
    ports = [int(p) for p in (ev.get("ports") or []) if str(p).isdigit()]
    odd = [p for p in ports if p not in P.OT_INDUSTRIAL_PORTS]
    near = [a for a in ctx.tk.alerts_for("host:" + src.upper(), ctx.t - 72 * C.H, ctx.t + C.H, quiet=True)
            if a["rule_id"] != "UC-OT-001" and a["rule_id"].split("-")[1] in ("EDR", "NET")] if src else []
    sus = Hn.suspicious_host_activity(ctx, src, ctx.t - 48 * C.H, ctx.t + 2 * C.H, label=f"actividad sospechosa en {src}") if src else []
    if src.upper() in P.OT_ALLOWED_SOURCES and (odd or near or sus):
        probs = ([f"usa puertos que no son industriales ({', '.join(map(str, odd))})"] if odd else []) + \
                ([f"{src} tiene {len(near)} alerta(s) en las 72 h previas ({', '.join(sorted({a['rule_id'] for a in near}))})"] if near else []) + \
                ([f"hay {len(sus)} proceso(s) sospechoso(s) en {src}"] if sus else [])
        for a in near:
            ctx.link("alert:" + a["alert_id"])
        ctx.fact("ot"); ctx.fact("access_confirmed")
        ctx.link("host:" + src.upper())
        ctx.reason(f"{src} está autorizado a hablar con OT, pero " + "; ".join(probs) + ". El nombre del origen no basta: puede ser un equipo comprometido. RB-08: nunca actuar sobre OT desde el SOC; escalar a N2 y Operaciones.")
        ctx.verdict("true_positive", 0.85, f"Tráfico OT anómalo desde {src}, que está autorizado pero " + probs[0])
        ctx.action("escalate_ot", "Responsable de Operaciones", "Decidir sobre el tráfico OT (el SOC no aísla ni bloquea nada en OT)")
        return
    if src.upper() in P.OT_ALLOWED_SOURCES:
        ctx.reason(f"{src} es uno de los dos orígenes autorizados a hablar con OT (ENG-WS01, WMS01), usa solo puertos industriales ({', '.join(map(str, ports)) or '—'}) "
                   f"y no tiene alertas ni procesos sospechosos en las 72 h previas.")
        ctx.fact("authorized_by", "origen autorizado a la red OT (empresa_tarvia.md)")
        ctx.verdict("benign_true_positive", 0.93, f"Tráfico OT desde {src}, origen autorizado")
        ctx.pattern("ot-allowed:" + src.upper(), f"Tráfico OT desde el origen autorizado {src}")
        ctx.r.summary = f"{src} se conectó a la red OT por {ev.get('ports')}. Es un origen autorizado: la regla no tiene en cuenta la lista blanca."
        ctx.action("tune_rule", "UC-OT-001", "Excluir ENG-WS01 y WMS01 de la regla")
        return
    chg = ctx.tk.changes(ctx.t, text=ev.get("firewall_rule") or "OT")
    chg = [c for c in chg if src.upper() in (c.detalle + c.alcance).upper() or (ev.get("firewall_rule") or "~") in c.detalle]
    if chg:
        c = chg[0]
        ctx.reason(f"Acceso desde {src} con la regla temporal {ev.get('firewall_rule')} dentro de {c.id} «{c.titulo}» ({c.as_dict()['inicio_local']}–{c.as_dict()['fin_local']} local).")
        ctx.fact("authorized_by", f"{c.id} {c.titulo}")
        ctx.verdict("benign_true_positive", 0.93, f"Mantenimiento OT autorizado desde {src} ({c.id})")
        ctx.r.summary = f"{src} accedió a la red OT durante el mantenimiento aprobado {c.id} («{c.titulo}»: {c.detalle})."
        ctx.action("notify", "Responsable de Operaciones", "Confirmar el fin del mantenimiento y retirar la regla temporal OT-MAINT-TEMP", requires_approval=False)
        return
    ctx.fact("ot"); ctx.fact("access_confirmed")
    ctx.link("host:" + src.upper())
    ctx.reason(f"{src} no está autorizado a la red OT y no hay cambio aprobado. RB-08: nunca actuar sobre OT desde el SOC; escalar a N2 y Operaciones.")
    ctx.verdict("true_positive", 0.85, f"Acceso no autorizado a la red OT desde {src}")
    ctx.action("escalate_ot", "Responsable de Operaciones", "Decidir sobre el tráfico OT (el SOC no aísla ni bloquea nada en OT)")
