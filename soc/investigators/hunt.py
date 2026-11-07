"""Heurísticas genéricas de caza sobre eventos crudos: sirven para que el triaje vea 'lo que no sale en la alerta'
y para reconstruir la cadena de ataque en la investigación (nivel 3)."""
from __future__ import annotations

import re
from collections import Counter

from .. import timeutil as T
from ..data import reg_domain, is_internal_ip

_PAIR = None
_SHA = None

CMD_PATTERNS = [
    (r"comsvcs\.dll.*minidump|procdump.*lsass|sekurlsa|mimikatz", "volcado de credenciales (LSASS)", "T1003.001", 10),
    (r"vssadmin.*delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled|wmic\s+shadowcopy\s+delete", "borrado de copias / recuperación", "T1490", 10),
    (r"sc(\.exe)?\s+stop\s+\S*(edr|defend|sense|falcon|sentinel|agent)", "parada del agente de seguridad", "T1562.001", 10),
    (r"net\s+group\s+\"?(domain|enterprise)\s+admins|nltest\s+/(dclist|domain_trusts)|adfind|adf\.exe|net\s+view\s+/all", "reconocimiento del dominio", "T1087.002", 6),
    (r"whoami\s*/all|net\s+localgroup\s+administrators|net\s+share", "reconocimiento local", "T1033", 3),
    (r"curl\s+[^|]*\|\s*(ba)?sh|wget\s+[^|]*\|\s*(ba)?sh", "descarga y ejecución remota (curl|bash)", "T1059.004", 9),
    (r"msiexec(\.exe)?\s+/q\s+/i\s+https?://", "instalación MSI silenciosa desde URL", "T1218.007", 8),
    (r"rundll32(\.exe)?\s+\"?[a-z]:\\users\\[^\\]+\\appdata", "rundll32 cargando DLL de AppData", "T1218.011", 8),
    (r"-enc(odedcommand)?\s|frombase64string|iex\s*\(|downloadstring|invoke-expression", "PowerShell ofuscado / descarga", "T1059.001", 5),
    (r"stratum\+tcp|xmrig|pool\.\S+:3333|supportxmr|--cpu-max-threads", "minería de criptomonedas", "T1496", 9),
    (r"get-childitem\s+\\\\[^\\]+\\|dir\s+\\\\[^\\]+\\", "recorrido de recursos compartidos", "T1135", 4),
    (r"select\s+.*(customer|cliente|address|phone|email).*from", "consulta masiva de datos personales", "T1005", 7),
    (r"7z(g)?\.exe|rar\.exe\s+a\s|-p\S+\s", "compresión (posible preparación de exfiltración)", "T1560.001", 3),
]
_CMD = [(re.compile(p, re.I), why, mitre, w) for p, why, mitre, w in CMD_PATTERNS]
ODD_PATHS = re.compile(r"\\temp\\|\\programdata\\(?!microsoft\\windows defender)|\\appdata\\|\\users\\public\\|^/tmp/|^/dev/shm/|\\downloads\\", re.I)
LOLBINS = {"wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "powershell.exe", "cmd.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrobat.exe"}


def _prevalence(ds):
    global _PAIR, _SHA
    if _PAIR is None:
        _PAIR, _SHA = Counter(), Counter()
        for i in ds.by_src.get("edr_events", []):
            e = ds.ev[i]
            _PAIR[(str(e.get("parent_name", "")).lower(), str(e.get("process_name", "")).lower())] += 1
            if e.get("sha256"):
                _SHA[e["sha256"].lower()] += 1
    return _PAIR, _SHA


def edr_suspicion(ds, e) -> tuple[int, list[str], list[str]]:
    """Puntúa un evento EDR: (score, motivos, técnicas MITRE). 0 = normal."""
    pair, sha = _prevalence(ds)
    score, why, mitre = 0, [], []
    et = e.get("event_type")
    cmd = str(e.get("command_line") or "")
    det = e.get("details") or {}
    blob = cmd + " " + " ".join(str(v) for v in det.values())
    for rx, w, m, pts in _CMD:
        if rx.search(blob):
            score += pts; why.append(w); mitre.append(m)
    proc = str(e.get("process_name", "")).lower()
    parent = str(e.get("parent_name", "")).lower()
    # Línea base de la flota: misma cadena y mismo binario en decenas de equipos = software gestionado
    if et == "process_start" and pair.get((parent, proc), 0) >= 50 and sha.get(str(e.get("sha256", "")).lower(), 0) >= 50 and score < 9:
        return 0, [], []
    signer = str(e.get("signer") or "")
    path = str(e.get("process_path") or "")
    if et == "process_start" and pair.get((parent, proc), 0) <= 3 and parent:
        score += 3; why.append(f"cadena de procesos rara ({parent} → {proc})")
    if parent in OFFICE and proc in LOLBINS:
        score += 6; why.append(f"Office/lector lanza {proc}"); mitre.append("T1204.002")
    if parent in {"java", "nginx", "php-fpm", "w3wp.exe", "httpd", "tomcat"} and proc in {"sh", "bash", "cmd.exe", "powershell.exe", "python", "perl"}:
        score += 9; why.append(f"servicio web/aplicación ({parent}) lanza una shell"); mitre.append("T1505.003")
    if signer in ("(sin firma)", "") and ODD_PATHS.search(path) and et in ("process_start", "service_install", "process_access", "file_create"):
        score += 4; why.append(f"binario sin firma en ruta inusual ({path[:60]})")
    if et == "service_install":
        if signer == "(sin firma)" or det.get("service_name") not in ("PSEXESVC",):
            score += 5; why.append(f"servicio instalado «{det.get('service_name')}» ({det.get('description') or det.get('image') or ''})"[:120]); mitre.append("T1543.003")
        else:
            score += 3; why.append(f"PsExec desde {det.get('remote_host')}"); mitre.append("T1569.002")
    if et == "process_access":
        score += 8; why.append(f"lectura de memoria de {det.get('target_process')} ({det.get('access')})"); mitre.append("T1005")
    if et == "registry_set" and ("\\run" in str(det.get("key", "")).lower() or det.get("persistence")):
        score += 6; why.append(f"persistencia ({det.get('key') or det.get('persistence')})"[:110]); mitre.append("T1547.001")
    if et == "agent_status" and str(det.get("status")) == "stopped" and not det.get("reason"):
        score += 8; why.append("agente EDR detenido sin motivo de mantenimiento"); mitre.append("T1562.001")
    if et == "network_connect" and det.get("session"):
        score += 5; why.append(f"sesión remota {det.get('session')} desde {det.get('remote_ip')}"); mitre.append("T1219")
    if "remoteinteractive" in str(det.get("logon_type", "")).lower():
        score += 2; why.append(f"sesión interactiva remota ({det.get('logon_type')})")
    if e.get("sha256") and sha.get(e["sha256"].lower(), 0) <= 2 and signer in ("(sin firma)", ""):
        score += 2; why.append("hash único en la flota")
    return score, why, sorted(set(mitre))


def suspicious_host_activity(ctx, host, t0, t1, min_score=5, label=None, quiet=False):
    """Eventos EDR sospechosos de un equipo en una ventana (incluidos los que no generaron alerta)."""
    evs = ctx.tk.logs("host:" + host.upper(), t0, t1, "edr_events", quiet=True)
    out = []
    for e in evs:
        s, why, mitre = edr_suspicion(ctx.ds, e)
        if s >= min_score:
            out.append((e, s, why, mitre))
    if not quiet:
        ctx.tk._log("GET /logs/edr_events (caza)", {"host": host, "ventana": f"{T.human_local(t0)} → {T.human_local(t1)}"},
                    (label + " → " if label else "") + (f"{len(out)} evento(s) sospechoso(s) de {len(evs)}: " + "; ".join(sorted({w for _, _, ws, _ in out for w in ws}))[:220] if out else f"nada sospechoso en {len(evs)} eventos"),
                    len(out), [e["event_id"] for e, *_ in out])
    return out


def network_iocs_for_host(ctx, host_ip, t0, t1, quiet=False):
    """Conexiones de un equipo a destinos en el TIP o a dominios de muy baja prevalencia."""
    out = []
    for src in ("proxy", "firewall", "dns"):
        evs = ctx.tk.logs("ip:" + host_ip, t0, t1, src, quiet=True)
        for e in evs:
            dst = e.get("dst_ip") if src != "dns" else e.get("response")
            dom = (e.get("domain") or e.get("query") or "").lower()
            if src == "firewall" and e.get("src_ip") != host_ip:
                continue
            tip_ip = ctx.ds.ti.get(str(dst).lower()) if dst else None
            tip_d = ctx.ds.ti.get(dom) or ctx.ds.ti.get(reg_domain(dom)) if dom else None
            if (tip_ip and tip_ip.get("reputation") == "malicious") or (tip_d and tip_d.get("reputation") == "malicious"):
                out.append((e, f"{src}: {dom or dst} en el TIP ({(tip_d or tip_ip).get('malware_family') or (tip_d or tip_ip).get('tags')})"))
    if not quiet:
        ctx.tk._log("GET /logs/proxy+firewall+dns (IOCs)", {"ip": host_ip}, f"{len(out)} conexión(es) a indicadores del TIP" if out else "sin conexiones a indicadores conocidos", len(out), [e["event_id"] for e, _ in out[:25]])
    return out
