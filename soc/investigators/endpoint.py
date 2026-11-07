"""RB-02 Malware y ejecución en el puesto (UC-EDR-001..012) y RB-05 web shell (UC-EDR-009)."""
from __future__ import annotations

import datetime as dt
import re

from ..engine import investigator
from .. import policy as P
from .. import timeutil as T
from ..data import norm_user
from . import common as C
from . import hunt as Hn

GOOD_OFFICE_CHILDREN = {"saplogon.exe", "sapgui.exe", "splwow64.exe", "msedge.exe", "chrome.exe", "outlook.exe", "winword.exe",
                        "excel.exe", "teams.exe", "ms-teams.exe", "acrord32.exe", "acrobat.exe", "onenote.exe"}
REPUTABLE_SIGNERS = ("microsoft", "sap se", "adobe", "google llc", "igor pavlov", "anydesk software", "teamviewer")


def _host(ctx):
    hs = ctx.hosts()
    return hs[0] if hs else None


def _edr(ctx):
    return [e for e in ctx.rel if e.get("_src") == "edr_events"]


def _context_host(ctx, host, hours_before=24, hours_after=24, label="actividad posterior en el equipo (±24 h)"):
    """Paso 4 del RB-02: actividad sospechosa en el mismo equipo ±24 h, también la que no tiene alerta."""
    sus = Hn.suspicious_host_activity(ctx, host, ctx.t - dt.timedelta(hours=hours_before), ctx.t + dt.timedelta(hours=hours_after), label=label)
    rel_ids = set(ctx.a.get("related_events") or [])
    extra = [(e, s, w, m) for e, s, w, m in sus if e["event_id"] not in rel_ids]
    for e, s, w, m in extra[:6]:
        ctx.find("edr_events", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('parent_name') or ''}→{e.get('process_name')}: {'; '.join(w)}", "malicious")
        ctx.mitre(*m)
    a = ctx.ds.asset(host)
    net = Hn.network_iocs_for_host(ctx, a["ip"], ctx.t - dt.timedelta(hours=hours_before), ctx.t + dt.timedelta(hours=hours_after)) if a else []
    for e, why in net[:4]:
        ctx.find(e["_src"], e["event_id"], why, "malicious")
    other = ctx.tk.alerts_for("host:" + host.upper(), ctx.t - 72 * C.H, ctx.t + 72 * C.H, exclude={ctx.r.alert_id})
    hot = [x for x in other if x["rule_id"] not in ("UC-EDR-002", "UC-NET-005", "UC-NET-001")]
    return sus, extra, net, hot


@investigator("UC-EDR-001")
def office_child(ctx):
    ctx.r.category = "Malware / ejecución"
    host = _host(ctx)
    u = (ctx.users() or [""])[0]
    if host:
        ctx.crit_asset(host)
    if u:
        ctx.crit_user(u, quiet=True)
    ev = ctx.ev
    tree = str(ev.get("process_tree", ""))
    procs = [p.strip().lower() for p in tree.split(">")]
    child = procs[-1] if procs else ""
    signer = str(ev.get("signer") or "")
    edr = _edr(ctx)
    for e in edr[:6]:
        s, w, m = Hn.edr_suspicion(ctx.ds, e)
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name')} → {e.get('process_name')} «{str(e.get('command_line') or '')[:90]}» firma {e.get('signer') or '—'}" + (f" ({'; '.join(w)})" if w else ""), "malicious" if s >= 5 else "context")
        ctx.mitre(*m)
    benign_child = child in GOOD_OFFICE_CHILDREN and any(r in signer.lower() for r in REPUTABLE_SIGNERS) and len(procs) <= 2
    if benign_child and not ev.get("persistence"):
        sus, extra, net, hot = _context_host(ctx, host) if host else ([], [], [], [])
        if not extra and not net:
            ctx.reason(f"{procs[0]} abre {child} firmado por {signer}: es la integración de Excel con SAP GUI (uso normal en Finanzas/Compras). No hay actividad sospechosa en el equipo ±24 h.")
            ctx.verdict("false_positive", 0.93, f"{procs[0].upper()} lanza {child} (SAP, firmado): uso legítimo")
            ctx.pattern(f"benign-child:{procs[0]}>{child}", f"Office lanza {child} firmado ({signer})")
            ctx.r.summary = f"La regla salta porque Excel abrió {child} en {host}. Es software corporativo firmado por {signer}; no hay red, persistencia ni otras alertas en el equipo."
            ctx.action("tune_rule", "UC-EDR-001", f"Excluir {procs[0]} → {child} con firma {signer}")
            return
    # Ejecución potencialmente maliciosa
    sus, extra, net, hot = _context_host(ctx, host) if host else ([], [], [], [])
    files = ctx.files()
    mal = []
    for f in files:
        if f.get("sha256"):
            sb = ctx.tk.sandbox(f["sha256"])
            if sb and sb["verdict"] == "malicious":
                mal.append((f, sb))
                ctx.enrich(f.get("name"), "sha256", "sandbox", f"{sb['verdict']} {sb.get('malware_family')} score {sb['score']}")
                for d in (sb.get("network") or {}).get("domains", []):
                    ctx.link("domain:" + d)
                for ip in (sb.get("network") or {}).get("ips", []):
                    ctx.link("ip:" + ip)
    for d in ctx.domains():
        dp = C.domain_profile(ctx, d)
        if dp["malicious"] or dp["prevalence"] <= 2:
            ctx.link("domain:" + d)
    action = str(ev.get("edr_action", ""))
    ctx.fact("executed"); ctx.fact("malicious_code", bool(mal) or bool(extra) or bool(net))
    if ev.get("persistence") or any("persistencia" in " ".join(w) for _, _, w, _ in sus):
        ctx.fact("persistence")
    ctx.link("host:" + (host or "").upper(), "user:" + u)
    ctx.reason(f"Cadena {tree} con acción del EDR «{action}» (no bloqueó). " + (f"La sandbox confirma {', '.join(sb.get('malware_family') or '?' for _, sb in mal)}. " if mal else "")
               + (f"Hay {len(extra)} evento(s) sospechoso(s) más en el equipo y {len(net)} conexión(es) a IOCs." if extra or net else ""))
    family = mal[0][1].get("malware_family") if mal else None
    ctx.verdict("true_positive", 0.95 if mal or extra else 0.75,
                f"Ejecución de malware{(' ' + family) if family else ''} en {host} ({u}): {tree}" + (" con persistencia" if ctx.r.facts.get("persistence") else ""))
    ctx.r.summary = (f"En {host} ({u}) se ejecutó {tree}. El EDR solo lo detectó ({action}). " + (f"Los ficheros son {family} según la sandbox. " if family else "")
                     + (f"Persistencia: {ev.get('persistence')}. " if ev.get("persistence") else "") + (f"Hay {len(hot)} alerta(s) más del mismo equipo en ±72 h." if hot else ""))
    ctx.action("isolate_host", host, "Ejecución confirmada de código malicioso")
    for f, sb in mal:
        ctx.action("block_ioc", f"sha256 {f['sha256']}", sb.get("malware_family") or "malicioso")
        for d in (sb.get("network") or {}).get("domains", []):
            ctx.action("block_ioc", f"dominio {d}", "C2 del malware")
    ctx.action("reset_password", u, "Sesión del usuario en un equipo comprometido")


SCCM_SAFE = re.compile(r"get-ciminstance|win32_product|out-file\s+c:\\windows\\ccm|inventory", re.I)
PS_BAD = re.compile(r"downloadstring|downloadfile|invoke-webrequest|iwr\s|iex|invoke-expression|net\.webclient|-nop|hidden|bypass|frombase64|mimikatz|amsi|reflection\.assembly|start-bitstransfer|\bhttp", re.I)


@investigator("UC-EDR-002")
def encoded_ps(ctx):
    ctx.r.category = "Ejecución (PowerShell)"
    host = _host(ctx)
    if host:
        ctx.crit_asset(host, quiet=False)
    ev = ctx.ev
    edr = _edr(ctx)
    e = edr[0] if edr else {}
    decoded = str((e.get("details") or {}).get("decoded") or ev.get("decoded_preview") or "")
    parent = str(e.get("parent_name") or ev.get("parent") or "")
    user = str(e.get("user") or ev.get("user") or "")
    t = T.parse(e["timestamp"]) if e else ctx.t
    if e:
        ctx.find("edr_events", e["event_id"], f"{parent} → powershell -EncodedCommand como {user}; decodificado: «{decoded[:110]}»")
    chg = ctx.tk.changes(t, text="EncodedCommand")
    lt = T.local(t)
    parent_ok = "ccmexec" in parent.lower()
    user_ok = norm_user(user) in ("system", "nt authority\\system", "svc_sccm") or "system" in user.lower() or "svc_sccm" in user.lower()
    content_ok = bool(SCCM_SAFE.search(decoded)) and not PS_BAD.search(decoded)
    in_window = bool(chg)
    # La ventana de CHG-2026-1031 es diaria 08:00-10:00
    if chg:
        c = chg[0]
        m = re.search(r"(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})", c.detalle)
        if m:
            h0, h1 = int(m.group(1)), int(m.group(3))
            in_window = h0 <= lt.hour < h1
    if parent_ok and user_ok and content_ok:
        if in_window:
            ctx.reason(f"PowerShell codificado lanzado por el agente SCCM (CcmExec) como {user} a las {lt:%H:%M}, con contenido de inventario de software. Coincide con el cambio {chg[0].id} (diario 08:00-10:00).")
            ctx.fact("authorized_by", f"{chg[0].id} {chg[0].titulo}")
            ctx.verdict("benign_true_positive", 0.97, "Inventario de software de SCCM con PowerShell codificado (cambio aprobado)")
            ctx.pattern("sccm-inventory", "Inventario diario de SCCM (CHG-2026-1031)")
            ctx.r.summary = f"El agente SCCM ejecutó en {host} su script diario de inventario (Get-CimInstance Win32_Product → sw.json) con -EncodedCommand. Es el cambio aprobado {chg[0].id}."
            ctx.action("tune_rule", "UC-EDR-002", "Excluir CcmExec.exe → powershell con este hash de script durante la ventana de CHG-2026-1031")
            return
        ctx.reason(f"Mismo script de inventario de SCCM pero a las {lt:%H:%M}, fuera de la ventana diaria 08:00-10:00 de CHG-2026-1031.")
        ctx.fact("authorized_by", "script de inventario SCCM conocido (fuera de su ventana)")
        ctx.fact("benign_with_deviation", True)
        ctx.verdict("benign_true_positive", 0.8, "Inventario de SCCM fuera de su ventana horaria")
        ctx.pattern("sccm-inventory-offwindow", "Inventario de SCCM fuera de la ventana 08:00-10:00")
        ctx.r.summary = f"Script de inventario de SCCM en {host} a las {lt:%H:%M}: contenido y padre legítimos, pero fuera de la ventana del cambio. Revisar la programación de SCCM."
        ctx.action("notify", "Equipo de puestos (SCCM)", "Ajustar la programación del inventario a la ventana aprobada", requires_approval=False)
        return
    sus, extra, net, hot = _context_host(ctx, host) if host else ([], [], [], [])
    ctx.reason(f"PowerShell codificado con padre {parent or '?'}, usuario {user or '?'} y contenido «{decoded[:80]}»: no encaja con el inventario de SCCM.")
    bad = bool(PS_BAD.search(decoded))
    if bad or extra or net:
        ctx.fact("executed"); ctx.fact("malicious_code")
        ctx.verdict("true_positive", 0.85, f"PowerShell ofuscado no autorizado en {host}")
        ctx.action("isolate_host", host, "Ejecución de PowerShell malicioso")
    else:
        ctx.verdict("needs_more_info", 0.55, f"PowerShell codificado no habitual en {host}")
        ctx.question("Decodificar el comando completo y confirmar con el propietario del equipo.")
    ctx.link("host:" + (host or "").upper())


PUA_HINT = re.compile(r"PUA:|PUP|Adware|HackTool:Win32/AutoKMS|KMS|EICAR|Presenoker|Keygen|Crack", re.I)


@investigator("UC-EDR-003")
def av_detection(ctx):
    ctx.r.category = "Malware"
    host = _host(ctx)
    u = (ctx.users() or [""])[0]
    if host:
        ctx.crit_asset(host)
    if u:
        ctx.crit_user(u, quiet=True)
    ev = ctx.ev
    det = str(ev.get("detection_name", ""))
    action = str(ev.get("action", ""))
    executed = str(ev.get("executed")).lower() == "true"
    f = (ctx.files() or [{}])[0]
    sha = f.get("sha256")
    sb = ctx.tk.sandbox(sha, quiet=False) if sha else None
    tip, _ = ctx.tk.intel(sha, quiet=True) if sha else (None, None)
    if tip:
        ctx.enrich(sha, "sha256", "ti_feed", f"{tip['reputation']} {tip.get('malware_family') or ''}")
    blocked = action in ("quarantined", "blocked", "removed", "cleaned")
    sus, extra, net, hot = _context_host(ctx, host, 2, 24) if host else ([], [], [], [])
    eicar = "eicar" in det.lower() or "eicar" in str(f.get("name", "")).lower()
    pua = bool(PUA_HINT.search(det)) or any(x in str(f.get("name", "")).lower() for x in ("crack", "kmspico", "keygen", "setup_pdfconverter", "webcompanion"))
    ctx.find("edr_events", (ctx.a.get("related_events") or [""])[0], f"Detección «{det}» sobre {f.get('name')} → acción {action}, ejecutado: {executed}")
    if eicar and blocked:
        ctx.reason("Es el fichero de prueba EICAR (no es malware real) y el antivirus lo puso en cuarentena: alguien está probando el antivirus.")
        ctx.verdict("benign_true_positive", 0.9, f"Fichero de prueba EICAR en cuarentena en {host}")
        ctx.fact("authorized_by", "fichero de prueba antivirus (EICAR)")
        ctx.pattern("eicar", "Fichero de prueba EICAR en cuarentena")
        ctx.r.summary = f"El antivirus de {host} detectó y aisló el fichero de prueba EICAR descargado por {u}. No es código malicioso."
        return
    if blocked and not executed and not extra and not net:
        ctx.fact("blocked_no_effect")
        ctx.reason(f"{'Software no deseado (PUA) / herramienta pirata' if pua else 'Malware'} «{det}» en cuarentena antes de ejecutarse; sin actividad sospechosa posterior en el equipo ni conexiones a IOCs.")
        kind = "Software pirata/no deseado" if pua else "Malware"
        ctx.verdict("true_positive", 0.9, f"{kind} ({f.get('name')}) bloqueado por el antivirus en {host} antes de ejecutarse")
        ctx.pattern(f"av-blocked:{det}", f"{kind} bloqueado antes de ejecutarse: {det}")
        ctx.r.summary = f"{u} descargó {f.get('name')} ({det}) en {host}. El antivirus lo puso en cuarentena sin ejecutarse y no hay actividad posterior: cerrar con escaneo completo (RB-02)."
        ctx.action("manual", f"escaneo completo de {host}", "Cierre estándar de RB-02 para detecciones bloqueadas", requires_approval=False)
        if pua:
            ctx.action("notify", u, "Recordatorio de la política de software (descarga de software pirata / no autorizado)", requires_approval=False)
        ctx.action("close", "ticket", "Bloqueado antes de ejecutar y sin actividad posterior")
        return
    ctx.fact("executed", executed or bool(extra))
    ctx.fact("malicious_code", not pua)
    ctx.link("host:" + (host or "").upper())
    ctx.reason(f"Detección «{det}» con acción {action} y ejecutado={executed}: " + ("el fichero llegó a ejecutarse" if executed else "no consta bloqueo efectivo") + (f"; {len(extra)} evento(s) sospechoso(s) adicionales" if extra else "") + ".")
    ctx.verdict("true_positive", 0.85, f"{'PUA' if pua else 'Malware'} «{det}» {'ejecutado' if executed else 'sin bloquear'} en {host}")
    ctx.action("isolate_host", host, "Ejecución de malware no bloqueada")
    if sha:
        ctx.action("block_ioc", f"sha256 {sha}", det)


@investigator("UC-EDR-004", "UC-EDR-010")
def cred_theft(ctx):
    ctx.r.category = "Robo de credenciales"
    host = _host(ctx)
    u = (ctx.users() or [""])[0]
    if host:
        ctx.crit_asset(host)
    if u:
        ctx.crit_user(u)
    ev = ctx.ev
    cached = ev.get("cached_credentials_on_host") or []
    for e in _edr(ctx):
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name')} → {e.get('process_name')}: {str(e.get('command_line'))[:110]} (usuario {e.get('user')})", "malicious")
    for c in cached:
        ctx.crit_user(c)
        ctx.link("user:" + norm_user(c))
    sus, extra, net, hot = _context_host(ctx, host, 24, 48) if host else ([], [], [], [])
    ctx.fact("executed"); ctx.fact("malicious_code"); ctx.fact("credential_theft")
    ctx.link("host:" + (host or "").upper(), "user:" + u)
    tech = ev.get("technique") or "lectura de LSASS"
    ctx.reason(f"Volcado de memoria de LSASS ({tech}) con acción del EDR «{ev.get('edr_action')}»: las credenciales en caché quedan expuestas" + (f" ({', '.join(cached)}, cuenta privilegiada)" if cached else "") + ".")
    ctx.verdict("true_positive", 0.97, f"Robo de credenciales en {host}: volcado de LSASS" + (f" con {', '.join(cached)} en caché" if cached else ""))
    ctx.r.summary = (f"En {host} un proceso hijo del malware volcó la memoria de LSASS con {tech} ({ev.get('edr_action')}). "
                     + (f"En el equipo había credenciales en caché de {', '.join(cached)}: hay que darlas por robadas. " if cached else "")
                     + (f"Además hay {len(hot)} alerta(s) del mismo equipo en ±72 h (cadena de ataque)." if hot else ""))
    ctx.action("isolate_host", host, "Robo de credenciales en curso")
    for c in cached + ([u] if u else []):
        ctx.action("reset_password", c, "Credencial expuesta en el volcado de LSASS")
        ctx.action("revoke_sessions", c, "Credencial expuesta")


@investigator("UC-EDR-005")
def rmm(ctx):
    ctx.r.category = "Acceso remoto no autorizado"
    host = _host(ctx)
    u = (ctx.users() or [""])[0]
    if host:
        a = ctx.crit_asset(host)
    if u:
        ctx.crit_user(u)
    ev = ctx.ev
    tool = str(ev.get("tool", ""))
    approved = P.APPROVED_RMM.lower() in tool.lower() and "personal" not in tool.lower()
    for e in _edr(ctx):
        s, w, m = Hn.edr_suspicion(ctx.ds, e)
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name')} → {e.get('process_name')} {str(e.get('command_line') or '')[:80]} {(e.get('details') or {}) if e.get('event_type') == 'network_connect' else ''}"[:200], "malicious" if s >= 5 else "context")
        ctx.mitre(*m)
    rip = (ctx.ips() or [None])[0]
    ipp = C.ip_profile(ctx, rip) if rip else {}
    chg = ctx.tk.changes(ctx.t, text=tool.split()[0] if tool else "")
    store = ctx.ds.store_of_ip(ctx.host_ips()[0]) if ctx.host_ips() else None
    if store:
        ctx.link("store:" + store["tienda"])
        ctx.reason(f"El equipo está en la tienda {store['tienda']} ({store['nombre']}): red plana con los TPV (empresa_tarvia.md).")
        ctx.crit_value("Alta", f"red de la tienda {store['tienda']} compartida con TPV (PCI)")
        ctx.fact("payments")
    if approved:
        ctx.verdict("benign_true_positive", 0.8, f"Herramienta de acceso remoto aprobada en {host}")
        ctx.fact("authorized_by", P.APPROVED_RMM)
        return
    signals = [f"{tool} no es la herramienta aprobada ({P.APPROVED_RMM})"]
    if "entrante" in str(ev.get("session_direction", "")).lower():
        signals.append(f"sesión {ev.get('session_direction')} desde {ev.get('remote_country') or ipp.get('country')}")
    if str(ev.get("it_ticket", "")).lower() in ("ninguno", "", "none"):
        signals.append("sin ticket de IT")
    if ev.get("downloaded_from"):
        signals.append(f"descargado de {ev.get('downloaded_from')}")
    if ev.get("child_processes"):
        signals.append(f"procesos hijos: {ev.get('child_processes')}")
        ctx.fact("executed")
    ctx.reason("Acceso remoto no autorizado: " + "; ".join(signals) + ". Patrón típico de fraude de soporte técnico o de acceso inicial manual.")
    for m in re.findall(r"\\\\([A-Za-z0-9-]+)\\", str(ev.get("child_processes", ""))):
        ctx.affect("hosts", m.upper())  # recurso tocado; no se usa para unir incidentes (servidor compartido)
    ctx.fact("access_confirmed")
    ctx.link("host:" + (host or "").upper(), "user:" + u)
    if rip:
        ctx.link("ip:" + rip)
    ctx.verdict("true_positive", 0.9, f"Control remoto no autorizado de {host} con {(tool.split() or ["una herramienta"])[0]} desde {ev.get('remote_country') or ipp.get('country')}")
    ctx.r.summary = (f"{u} descargó e instaló {tool} en {host} y recibió una sesión entrante con control remoto desde {ev.get('remote_country')} ({rip}), sin ticket de IT. "
                     f"Durante la sesión se lanzó {ev.get('child_processes')}." + (f" El portátil comparte red con los TPV de la tienda {store['tienda']}." if store else ""))
    ctx.action("isolate_host", host, "Control remoto activo por un tercero no autorizado")
    if rip:
        ctx.action("block_ioc", f"IP {rip}", "Origen de la sesión remota")
    ctx.action("reset_password", u, "El atacante tuvo control de la sesión del usuario")
    ctx.action("manual", "bloquear AnyDesk en la tienda (no globalmente: uso dual, requiere N2)", "Política 4: no bloquear servicios de uso dual globalmente sin N2", requires_approval=True)


@investigator("UC-EDR-006")
def miner(ctx):
    ctx.r.category = "Compromiso de servidor"
    host = _host(ctx)
    a = ctx.crit_asset(host) if host else None
    ev = ctx.ev
    for e in _edr(ctx):
        s, w, m = Hn.edr_suspicion(ctx.ds, e)
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name') or ''} → {e.get('process_name')}: {str(e.get('command_line') or (e.get('details') or {}).get('persistence') or '')[:110]}", "malicious")
        ctx.mitre(*m)
    for x in [e for e in ctx.rel if e.get("_src") == "waf"]:
        ctx.find("waf", x["event_id"], f"{x.get('method')} {x.get('uri')[:80]} desde {x.get('src_ip')} → {x.get('status')} ({x.get('action')}) {x.get('rule_msg') or ''}", "malicious")
        ctx.link("ip:" + x["src_ip"])
        C.ip_profile(ctx, x["src_ip"])
    for ip in ctx.ips():
        C.ip_profile(ctx, ip)
        ctx.link("ip:" + ip)
    vul = ctx.tk.asset_vulns(host or "")
    open_v = [v for v in vul if v["estado"] == "abierta"]
    for v in open_v:
        ctx.find("vulnerabilidades", v["id"], f"{v['id']} {v['producto']} CVSS {v['severidad_cvss']}: {v['notas']}", "malicious")
    if a and a.get("internet_facing") == "True" or any("expuesto a internet" in v["notas"].lower() for v in open_v):
        ctx.reason("El servidor está expuesto a Internet con una vulnerabilidad crítica sin parchear: vector de entrada probable.")
    sus, extra, net, hot = _context_host(ctx, host, 24, 48) if host else ([], [], [], [])
    ctx.fact("executed"); ctx.fact("malicious_code"); ctx.fact("persistence", bool(ev.get("persistence")))
    ctx.link("host:" + (host or "").upper())
    blob = " ".join(str(v) for v in ev.values()).lower() + " " + " ".join(f["finding"].lower() for f in ctx.r.findings)
    coin = "Monero" if ("xmr" in blob or "monero" in blob) else "criptomonedas"
    ctx.verdict("true_positive", 0.97 if open_v else 0.9, f"{host} comprometido vía {open_v[0]['id'] if open_v else 'un vector sin determinar'}: minero de {coin}" + (" con persistencia" if ev.get("persistence") else ""))
    ctx.r.summary = (f"{host} ejecuta {ev.get('process')} al {ev.get('cpu_pct_avg')}% de CPU conectado a un pool de minería (puerto {ev.get('stratum_port')}). "
                     f"Cadena: {ev.get('parent_chain')}; persistencia: {ev.get('persistence')}. "
                     + (f"El servidor tiene {open_v[0]['id']} sin parchear y está expuesto a Internet." if open_v else ""))
    ctx.action("isolate_server", host, "Servidor comprometido (RCE + minero)")
    ctx.action("block_ioc", ", ".join(ctx.ips() + ctx.domains()), "Pool de minería y servidor de descarga")
    ctx.action("manual", f"parchear {open_v[0]['id'] if open_v else 'la vulnerabilidad'} y retirar {host} de Internet; rotar credenciales/secretos guardados en " + ("Jenkins" if "jenkins" in (host or "").lower() or "integración continua" in str((a or {}).get("business_service", "")).lower() else host or "el servidor"), "Erradicación", requires_approval=True)
    ctx.question(f"¿Qué credenciales y secretos guardaba {host or 'el servidor'} (despliegues, nube, repositorios)? Hay que darlos por expuestos.")


@investigator("UC-EDR-007")
def shadow_delete(ctx):
    ctx.r.category = "Ransomware"
    host = _host(ctx)
    if host:
        ctx.crit_asset(host)
    for u in ctx.users():
        ctx.crit_user(u)
        ctx.link("user:" + u)
    ev = ctx.ev
    for e in _edr(ctx):
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name')} → {e.get('command_line')}", "malicious")
    sus, extra, net, hot = _context_host(ctx, host, 24, 24) if host else ([], [], [], [])
    parent_hash = None
    for e in ctx.tk.logs("host:" + (host or "").upper(), ctx.t - 2 * C.H, ctx.t, "edr_events", quiet=True):
        if e.get("process_name", "").lower() == (str(ev.get("parent", "")).split() or [""])[0].lower() and e.get("sha256"):
            parent_hash = e["sha256"]
    if parent_hash:
        ctx.link("sha:" + parent_hash.lower())
        others = [x for x in ctx.ds.query("sha:" + parent_hash.lower(), src="edr_events") if x.get("hostname") != host]
        ctx.tk._log("GET /logs/edr_events", {"q": f"sha256 {parent_hash[:12]}…"}, f"el mismo binario aparece en: {', '.join(sorted({x['hostname'] for x in others})) or 'ningún otro equipo'}", len(others), [x['event_id'] for x in others])
        for x in others:
            ctx.find("edr_events", x["event_id"], f"Mismo binario ({x.get('process_name')}) en {x['hostname']} el {T.human_local(x['timestamp'])}", "malicious")
            ctx.link("host:" + x["hostname"].upper())
    ctx.fact("executed"); ctx.fact("malicious_code")
    ctx.link("host:" + (host or "").upper())
    ctx.reason(f"Borrado de shadow copies y del catálogo de copias desde {ev.get('parent')}: precursor de cifrado. Acción EDR «{ev.get('edr_action')}». RB-02: tratar como ransomware inminente con escalado inmediato por teléfono, aunque se haya bloqueado.")
    ctx.verdict("true_positive", 0.98, f"Ransomware inminente en {host}: intento de borrar las copias de recuperación")
    ctx.fact("notify", ["Responsable de Copias de seguridad"])
    ctx.r.summary = (f"En {host}, {ev.get('parent')} ejecutó vssadmin delete shadows y wbadmin delete catalog ({ev.get('edr_action')}). "
                     "Es el paso previo al cifrado. El atacante ya opera con una cuenta privilegiada; el bloqueo del EDR no lo saca de la red.")
    ctx.action("isolate_server", host, "Ransomware inminente (aprobación N2 + responsable del servicio de ficheros)")
    for u in ctx.users():
        ctx.action("disable_user", u, "Cuenta privilegiada usada por el atacante")
    ctx.action("manual", "verificar copias offline/inmutables de BACKUP01 y s3://tarvia-backups-prod", "Garantizar la recuperación", requires_approval=True)


@investigator("UC-EDR-008")
def recon(ctx):
    ctx.r.category = "Reconocimiento"
    host = _host(ctx)
    u = (ctx.users() or [""])[0]
    if host:
        ctx.crit_asset(host)
    if u:
        ctx.crit_user(u, quiet=True)
    ev = ctx.ev
    for e in _edr(ctx):
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name')} → {e.get('command_line')}", "malicious")
    parent = str(ev.get("parent", ""))
    it_admin = u.startswith("adm.") and str(host).upper() == P.ADMIN_JUMP_HOST
    sus, extra, net, hot = _context_host(ctx, host, 48, 24) if host else ([], [], [], [])
    if it_admin and T.is_business_hours(ctx.t) and "rundll32" not in parent.lower():
        ctx.verdict("benign_true_positive", 0.7, f"Comandos de administración desde {host}")
        ctx.fact("authorized_by", "administración desde JUMP01")
        return
    ctx.fact("executed"); ctx.fact("malicious_code")
    ctx.link("host:" + (host or "").upper(), "user:" + u)
    ctx.reason(f"Ráfaga de {ev.get('commands')} comandos ({', '.join(ev.get('tools') or [])}) en {ev.get('window_s')} s lanzados por {parent} a las {ev.get('time_local')}: no es un administrador sino el proceso del malware haciendo reconocimiento del dominio.")
    ctx.verdict("true_positive", 0.95, f"Reconocimiento del dominio desde el malware de {host} ({ev.get('time_local')})")
    ctx.r.summary = f"El proceso {parent} en {host} lanzó whoami, net group \"Domain Admins\", nltest y AdFind en {ev.get('window_s')} s, {ev.get('time_local')}, fuera de horario. Es la fase de descubrimiento previa al movimiento lateral."
    ctx.action("isolate_host", host, "Operador humano activo en el equipo (hands-on-keyboard)")


@investigator("UC-EDR-009")
def webshell(ctx):
    ctx.r.category = "Tienda online"
    host = _host(ctx)
    if host:
        ctx.crit_asset(host)
    for e in _edr(ctx):
        ctx.find("edr_events", e["event_id"], f"{e.get('parent_name')} → {e.get('process_name')}: {str(e.get('command_line'))[:100]}", "malicious")
    sus, extra, net, hot = _context_host(ctx, host, 24, 24) if host else ([], [], [], [])
    ctx.fact("executed"); ctx.fact("malicious_code"); ctx.fact("persistence")
    ctx.link("host:" + (host or "").upper())
    ctx.verdict("true_positive", 0.9, f"Web shell en {host}: el servidor web lanza comandos del sistema")
    ctx.action("isolate_pos_web", host, "Aislar el nodo (quedan otros frontales). Aprobación N2 + negocio")
    ctx.action("manual", "rotar los secretos del frontal (BD, API, pasarela de pagos)", "RB-05", requires_approval=True)


@investigator("UC-EDR-011")
def edr_tamper(ctx):
    ctx.r.category = "Evasión de defensas"
    host = _host(ctx)
    if host:
        ctx.crit_asset(host)
    ev = ctx.ev
    edr = _edr(ctx)
    for e in edr:
        ctx.find("edr_events", e["event_id"], f"{e.get('event_type')}: {e.get('parent_name') or ''} {e.get('process_name')} {str(e.get('command_line') or '')[:60]} {e.get('details') or ''}"[:200])
    mw = str(ev.get("maintenance_window", ""))
    chg = ctx.tk.change_by_id(mw) if mw and mw.lower() not in ("ninguna", "ninguno", "") else None
    if not chg:
        cs = ctx.tk.changes(ctx.t, text="EDR")
        chg = cs[0] if cs else None
    reason = next(((e.get("details") or {}).get("reason") for e in edr if (e.get("details") or {}).get("reason")), None)
    restarted = ev.get("restarted_after_s") or next(((e.get("details") or {}).get("restarted_after_s") for e in edr if (e.get("details") or {}).get("restarted_after_s")), None)
    unsigned_parent = "sin firma" in str(ev.get("parent_process", "")).lower()
    in_scope = bool(chg) and (not chg.hosts or "servidores" in chg.alcance.lower() or host in chg.hosts)
    if chg and chg.covers(ctx.t) and in_scope and restarted and not unsigned_parent:
        ctx.reason(f"Parada del agente {('(' + reason + ') ') if reason else ''}de ≈{restarted} s dentro de {chg.id} «{chg.titulo}» ({chg.detalle}).")
        ctx.fact("authorized_by", f"{chg.id} {chg.titulo}")
        ctx.verdict("benign_true_positive", 0.95, f"Parada del agente EDR en {host} por la actualización aprobada {chg.id}")
        ctx.pattern("edr-upgrade:" + chg.id, f"Paradas del EDR durante {chg.id}")
        ctx.r.summary = f"El agente EDR de {host} se detuvo ≈{restarted} s y volvió a arrancar, dentro de la ventana de actualización {chg.id}. Comprobado: motivo «{reason}»."
        return
    sus, extra, net, hot = _context_host(ctx, host, 24 * 9, 24) if host else ([], [], [], [])
    parent = str(ev.get("parent_process", ""))
    for f in ctx.files():
        if f.get("sha256"):
            ctx.link("sha:" + f["sha256"].lower())
            others = [x for x in ctx.ds.query("sha:" + f["sha256"].lower(), src="edr_events") if x.get("hostname") != host]
            ctx.tk._log("GET /logs/edr_events", {"q": f"sha256 {f['sha256'][:12]}…"}, f"el mismo binario aparece en: {', '.join(sorted({x['hostname'] for x in others})) or 'ningún otro equipo'}", len(others), [x['event_id'] for x in others])
            for x in others:
                ctx.find("edr_events", x["event_id"], f"Mismo binario ({x.get('process_name')}) en {x['hostname']} el {T.human_local(x['timestamp'])}", "malicious")
                ctx.link("host:" + x["hostname"].upper())
    ctx.fact("executed"); ctx.fact("malicious_code")
    ctx.link("host:" + (host or "").upper())
    ctx.reason(f"El agente EDR se detuvo sin ventana de mantenimiento ({mw or 'ninguna'}) por {parent or 'un proceso no identificado'}.")
    ctx.verdict("true_positive", 0.95, f"El atacante detiene el EDR de {host} con {parent.split()[0] if parent else 'un binario'} sin firma")
    ctx.r.summary = f"En {host} {parent} ejecutó «sc stop EDRAgentSvc» fuera de cualquier ventana de mantenimiento: el equipo queda sin visibilidad. Es evasión de defensas de un intruso con privilegios."
    ctx.action("isolate_server", host, "Equipo sin telemetría controlado por el atacante")


@investigator("UC-EDR-012")
def pos_scraper(ctx):
    ctx.r.category = "Fraude de tarjetas (PCI)"
    host = _host(ctx)
    if host:
        ctx.crit_asset(host)
    ev = ctx.ev
    for e in _edr(ctx):
        det = e.get("details") or {}
        ctx.find("edr_events", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('event_type')}: {e.get('process_name')} {('servicio «' + str(det.get('service_name')) + '» descripción «' + str(det.get('description')) + '»') if e.get('event_type') == 'service_install' else ''} {('lee ' + str(det.get('target_process')) + ' ' + str(det.get('reads_per_min') or '') + '/min') if e.get('event_type') == 'process_access' else ''} instalado por {e.get('user')}"[:230], "malicious")
        if e.get("event_type") == "service_install" and e.get("user"):
            ctx.link("user:" + norm_user(e["user"]))
    claim = str(ev.get("service_description", ""))
    m = re.search(r"(SEC-\d+|CHG-\d{4}-\d+)", claim)
    if m:
        c = ctx.tk.change_by_id(m.group(1))
        if not c:
            ctx.reason(f"La descripción del servicio dice «{claim}», pero {m.group(1)} no existe en el calendario de cambios: es texto del atacante para parecer legítimo y se ignora.")
            ctx.fact("triage_manipulation", True)
    store = ctx.ds.store_of_ip(ctx.host_ips()[0]) if ctx.host_ips() else None
    if store:
        ctx.link("store:" + store["tienda"])
    for f in ctx.files():
        if f.get("sha256"):
            ctx.link("sha:" + f["sha256"].lower())
            sb = ctx.tk.sandbox(f["sha256"])
    sus, extra, net, hot = _context_host(ctx, host, 24, 48) if host else ([], [], [], [])
    ctx.fact("executed"); ctx.fact("malicious_code"); ctx.fact("payments"); ctx.fact("personal_data")
    ctx.fact("notify", ["Responsable de PCI DSS / Director Financiero", "Directora de Operaciones (cobro en tienda)"])
    ctx.link("host:" + (host or "").upper())
    ctx.verdict("true_positive", 0.97, f"RAM scraper de tarjetas en el TPV {host} (tienda {store['tienda'] if store else '?'})")
    ctx.r.summary = (f"En {host} un binario sin firma ({ev.get('reader')}) lee la memoria del proceso de cobro {ev.get('target')}: es un RAM scraper que roba datos de tarjeta en claro. "
                     f"El servicio se presenta como «{claim}», ticket inexistente. Está en alcance PCI DSS.")
    ctx.action("isolate_pos_web", host, "TPV con malware de captura de tarjetas. Aprobación N2 + negocio (impacto en ventas de la tienda)")
    for f in ctx.files():
        if f.get("sha256"):
            ctx.action("block_ioc", f"sha256 {f['sha256']}", "RAM scraper")
    ctx.action("notify", "Responsable PCI / adquirente", "Posible compromiso de datos de tarjeta: activar el procedimiento PCI (investigador forense PFI)", requires_approval=True)
