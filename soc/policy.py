"""La política del SOC de Tarvia (politica_soc.md + empresa_tarvia.md) traducida a código.

Todo lo que aquí aparece es una regla escrita por la organización; el motor nunca la relaja.
"""
from __future__ import annotations

SEVS = ["informational", "low", "medium", "high", "critical"]
CRITS = ["Baja", "Media", "Alta", "Crítica"]

# Matriz del apartado 2: severidad de la regla x criticidad del activo/identidad más crítica
MATRIX = {
    "informational": ["informational", "informational", "low", "low"],
    "low":           ["informational", "low", "low", "medium"],
    "medium":        ["low", "medium", "medium", "high"],
    "high":          ["medium", "high", "high", "critical"],
    "critical":      ["high", "critical", "critical", "critical"],
}

SLA = {
    "critical": {"triage": "15 min", "escalation": "Inmediato a N2 de guardia por teléfono", "notify": "Responsable SOC y CISO"},
    "high": {"triage": "30 min", "escalation": "A N2 en la misma jornada", "notify": "Responsable SOC"},
    "medium": {"triage": "4 h", "escalation": "Si tras el triaje hay indicios de compromiso", "notify": ""},
    "low": {"triage": "24 h", "escalation": "No", "notify": ""},
    "informational": {"triage": "Revisión en lote diaria", "escalation": "No", "notify": ""},
}

# Apartado 4: quién aprueba cada acción. 'auto' = el N1 (o el sistema) puede ejecutarla.
ACTIONS = {
    "purge_email":        {"label": "Purgar el correo de todos los buzones", "approver": None, "api": "purge_email"},
    "block_ioc":          {"label": "Bloquear IOC en proxy, correo y EDR", "approver": None, "api": "block_ioc"},
    "revoke_sessions":    {"label": "Revocar sesiones", "approver": "N2", "api": "revoke_sessions"},
    "reset_password":     {"label": "Forzar cambio de contraseña", "approver": "N2", "api": "reset_password"},
    "isolate_host":       {"label": "Aislar puesto de trabajo", "approver": "N2", "api": "isolate_host"},
    "isolate_server":     {"label": "Aislar servidor", "approver": "N2 + responsable del servicio", "api": "isolate_host"},
    "isolate_pos_web":    {"label": "Aislar TPV o frontal web", "approver": "N2 + negocio", "api": "isolate_host"},
    "disable_user":       {"label": "Deshabilitar cuenta", "approver": "N2", "api": "disable_user"},
    "disable_access_key": {"label": "Desactivar clave cloud", "approver": "N2", "api": "disable_access_key"},
    "escalate_ot":        {"label": "Escalar a Operaciones (nunca actuar sobre OT)", "approver": "Responsable de Operaciones", "api": None},
    "notify":             {"label": "Notificar", "approver": None, "api": None},
    "close":              {"label": "Cerrar", "approver": None, "api": None},
    "monitor":            {"label": "Vigilar", "approver": None, "api": None},
    "tune_rule":          {"label": "Proponer exclusión / ajuste de la regla", "approver": "Responsable SOC", "api": None},
    "manual":             {"label": "Acción manual", "approver": "N2", "api": None},
}

# Servicios legítimos de uso dual: no se bloquean globalmente sin N2 (política 4)
OT_INDUSTRIAL_PORTS = {502, 102, 44818, 2222, 4840, 20000, 47808, 1911, 789, 9600}  # Modbus, S7, EtherNet/IP, OPC UA, DNP3, BACnet…
DUAL_USE = {"mega.nz", "mega.io", "anydesk.com", "download.anydesk.com", "wetransfer.com", "dropbox.com",
            "drive.google.com", "teamviewer.com", "github.com", "pastebin.com", "transfer.sh", "ngrok.io",
            "storage.googleapis.com", "amazonaws.com", "cloudfront.net", "akamaized.net", "googleapis.com"}

# Reglas internas (empresa_tarvia.md)
ADMIN_JUMP_HOST = "JUMP01"
OT_ALLOWED_SOURCES = {"ENG-WS01", "WMS01"}
APPROVED_RMM = "TeamViewer Corporate"
MFA_EXCLUDED = {"svc_backup"}
SCANNER_HOST = "NESSUS01"
PAYROLL_FLOW_DEST = "asesoria@gestoria-pons.example"
VENDOR_ACCOUNTS = {"ext.logisoft": {"window": "L-V 8-18 h", "days": range(0, 5), "hours": (8, 18), "allowed_dst": {"WMS01"},
                                     "corp_asn_hint": "Logisoft"}}
CI_RUNNER = "CI-RUNNER01"
INTERNAL_PKG_SCOPE = "@tarvia/"


def sev_idx(s: str) -> int:
    return SEVS.index(s) if s in SEVS else 1


def crit_idx(c: str) -> int:
    return CRITS.index(c) if c in CRITS else 1


def matrix(rule_sev: str, crit: str) -> str:
    return MATRIX.get(rule_sev, MATRIX["low"])[crit_idx(crit)]


def bump(sev: str, n: int) -> str:
    return SEVS[max(0, min(len(SEVS) - 1, sev_idx(sev) + n))]


def max_crit(*cs) -> str:
    cs = [c for c in cs if c in CRITS]
    return max(cs, key=crit_idx) if cs else "Media"
