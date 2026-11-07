"""Estructura de una evaluación de alerta y el contexto que usan los investigadores para construirla."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import policy as P
from . import timeutil as T
from .data import norm_user
from .tools import Toolkit

VERDICTS = ["true_positive", "benign_true_positive", "false_positive", "needs_more_info"]


@dataclass
class Assessment:
    alert_id: str
    rule_id: str
    rule_name: str
    runbook: str
    created_at: str
    source_product: str
    rule_severity: str
    verdict: str = "needs_more_info"
    confidence: float = 0.5
    title: str = ""
    summary: str = ""
    facts: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)       # {source, event_id, finding, kind}
    enrichment: list = field(default_factory=list)     # {indicator, type, source, result}
    reasoning: list = field(default_factory=list)      # pasos de decisión legibles
    asset_criticality: str = "Media"
    crit_basis: str = ""
    severity: str = "low"
    severity_rationale: str = ""
    affected: dict = field(default_factory=lambda: {"users": [], "hosts": [], "business_services": [], "customers": []})
    mitre: list = field(default_factory=list)
    recommended_actions: list = field(default_factory=list)
    escalation: dict = field(default_factory=lambda: {"escalate": False, "to": "", "reason": ""})
    open_questions: list = field(default_factory=list)
    links: list = field(default_factory=list)          # claves de correlación fuertes (p. ej. 'user:laura.ferrer2')
    pattern: str = ""                                  # clave de agrupación del ruido (lotes)
    pattern_label: str = ""
    category: str = ""                                 # familia (phishing, identidad, malware…)
    injection: list = field(default_factory=list)      # textos de manipulación detectados
    trace: list = field(default_factory=list)
    triage_ms: float = 0.0

    def to_dict(self, with_trace=True):
        d = dict(self.__dict__)
        if not with_trace:
            d.pop("trace", None)
        return d


class Ctx:
    """Lo que recibe cada investigador: la alerta, las herramientas y helpers para documentar el razonamiento."""

    def __init__(self, alert: dict, tk: Toolkit):
        self.a = alert
        self.tk = tk
        self.ds = tk.ds
        cat = self.ds.catalog.get(alert.get("rule_id"), {})
        self.t = T.parse(alert.get("created_at"))
        self.ev = alert.get("evidence") or {}
        self.ent = alert.get("entities") or {}
        self.r = Assessment(
            alert_id=alert["alert_id"], rule_id=alert.get("rule_id", ""), rule_name=alert.get("rule_name") or cat.get("nombre", ""),
            runbook=alert.get("runbook") or cat.get("runbook", ""), created_at=alert.get("created_at", ""),
            source_product=alert.get("source_product", ""), rule_severity=alert.get("severity") or cat.get("severidad_base", "low"),
        )
        tech = (alert.get("mitre") or {}).get("technique_id") or cat.get("tecnica_id")
        if tech:
            self.r.mitre.append(tech)
        self._crit = []  # (criticidad, motivo)

    # ---------------------------------------------------------------- entidades de la alerta
    def hosts(self):
        return [h.get("hostname") for h in self.ent.get("hosts") or [] if isinstance(h, dict) and h.get("hostname")]

    def host_ips(self):
        return [h.get("ip") for h in self.ent.get("hosts") or [] if isinstance(h, dict) and h.get("ip")]

    def users(self):
        return [norm_user(u.get("upn")) for u in self.ent.get("users") or [] if isinstance(u, dict) and u.get("upn") and "@" in u.get("upn", "")]

    def ips(self):
        return [str(x) for x in self.ent.get("ips") or []]

    def domains(self):
        return [str(d).lower() for d in self.ent.get("domains") or []]

    def files(self):
        return [f for f in self.ent.get("files") or [] if isinstance(f, dict)]

    def customers(self):
        return [c for c in self.ent.get("customers") or [] if isinstance(c, dict)]

    # ---------------------------------------------------------------- documentar
    def find(self, source, event_id, finding, kind="context"):
        self.r.findings.append({"source": source, "event_id": event_id or "", "finding": finding, "kind": kind})

    def enrich(self, indicator, typ, source, result):
        self.r.enrichment.append({"indicator": indicator, "type": typ, "source": source, "result": result})

    def reason(self, text):
        self.r.reasoning.append(text)
        self.tk.note(text)

    def fact(self, k, v=True):
        self.r.facts[k] = v

    def link(self, *keys):
        for k in keys:
            if k and not k.endswith(":") and not k.endswith(":NONE") and not k.endswith(":None") and k not in self.r.links:
                self.r.links.append(k)

    def question(self, q):
        if q not in self.r.open_questions:
            self.r.open_questions.append(q)

    def mitre(self, *ts):
        for t in ts:
            if t and t not in self.r.mitre:
                self.r.mitre.append(t)

    def affect(self, kind, *vals):
        for v in vals:
            if v and v not in self.r.affected[kind]:
                self.r.affected[kind].append(v)

    def action(self, action, target, justification="", requires_approval=None):
        if action in ("isolate_host", "isolate_server", "isolate_pos_web") and target:
            a = self.ds.asset(target)
            if a and (a.get("zone") == "LOGISTICS-OT" or a.get("type") in ("PLC", "HMI")):  # política: sobre OT nunca, solo escalar
                action, justification = "escalate_ot", f"{target} está en la red OT: el SOC no lo aísla, decide Operaciones. {justification}".strip()
                target = f"Responsable de Operaciones ({target})"
        meta = P.ACTIONS.get(action, P.ACTIONS["manual"])
        appr = meta["approver"]
        if action == "block_ioc" and any(d in str(target).lower() for d in P.DUAL_USE):
            appr, requires_approval = "N2", True  # política, apartado 4: servicios de uso dual, no bloquearlos globalmente sin N2
            justification = (justification + " · Servicio de uso dual: bloquearlo globalmente requiere N2.").strip(" ·")
        if requires_approval is None:
            requires_approval = appr is not None
        for x in self.r.recommended_actions:
            if x["action"] == action and x["target"] == target:
                return
        self.r.recommended_actions.append({
            "action": action, "target": target, "requires_approval": bool(requires_approval),
            "approver": appr or "", "justification": justification, "api": meta["api"],
        })

    def verdict(self, v, conf, title=None):
        assert v in VERDICTS, v
        self.r.verdict = v
        self.r.confidence = round(float(conf), 2)
        if title:
            self.r.title = title

    def pattern(self, key, label):
        self.r.pattern = f"{self.r.rule_id}|{key}"
        self.r.pattern_label = label

    # ---------------------------------------------------------------- criticidad
    def crit_asset(self, host_or_ip, why=None, quiet=False):
        a = self.tk.cmdb(host_or_ip, quiet=quiet)
        if a:
            self._crit.append((a["criticality"], why or f"{a['hostname']} ({a['criticality']})"))
            self.affect("hosts", a["hostname"])
            svc = self.ds.service_by_asset.get(a["hostname"].upper())
            if svc:
                self.affect("business_services", svc["servicio"])
                if P.crit_idx(svc["criticidad"]) > P.crit_idx(a["criticality"]):
                    self._crit.append((svc["criticidad"], f"servicio «{svc['servicio']}» ({svc['criticidad']})"))
            elif a.get("business_service"):
                self.affect("business_services", a["business_service"])
        return a

    def crit_value(self, crit, why):
        self._crit.append((crit, why))

    def crit_user(self, key, quiet=False):
        """Criticidad de una identidad: servicio que soporta (cuentas de servicio), o su puesto, y flags VIP/privilegiada."""
        u = self.tk.directory(key, quiet=quiet)
        if not u:
            return None
        self.affect("users", u["upn"])
        if u.get("vip") == "True":
            self.fact("vip_identity", u["upn"])
        if u.get("privileged") == "True" or u["username"].startswith("adm."):
            self.fact("privileged_identity", u["upn"])
        if u.get("account_type") == "service":
            # cuenta de servicio: criticidad del servicio que mueve
            name = u["username"]
            svc_map = {"svc_backup": ("Alta", "Copias de seguridad"), "svc_sql": ("Crítica", "CRM y datos de clientes"),
                       "svc_ecom_deploy": ("Crítica", "Tienda online y app"), "svc_sccm": ("Alta", "Gestión de puestos"),
                       "svc_scanner": ("Media", "Escáner de vulnerabilidades")}
            c, s = svc_map.get(name, ("Alta", "cuenta de servicio"))
            self._crit.append((c, f"cuenta de servicio {name} → {s} ({c})"))
        elif u.get("workstation"):
            a = self.ds.asset(u["workstation"])
            if a:
                self._crit.append((a["criticality"], f"identidad {u['username']} (puesto {a['hostname']}: {a['criticality']})"))
        return u

    def criticality(self):
        if not self._crit:
            return "Media", "sin activo identificado en la CMDB: se asume Media"
        c, why = max(self._crit, key=lambda x: P.crit_idx(x[0]))
        return c, why
