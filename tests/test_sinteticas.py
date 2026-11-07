"""Alertas que el motor no ha visto nunca: no puede inventar datos ni afirmar lo que la evidencia no respalda.

Comprueba, para cada regla del catálogo, una alerta con solo el ID y la regla, y una con sus entidades pero sin evidencia
ni eventos. Además, los casos concretos que señaló la revisión del equipo (clave AWS desde macOS, VPN del proveedor
en horario, EDR-003 vacía…). Un fallo aquí significa que el motor se inventa algo con datos nuevos.

Uso:  python -m tests.test_sinteticas      (sale con código 1 si algo falla)
"""
from __future__ import annotations

import copy
import re
import sys
from collections import defaultdict

from soc import engine
from soc.data import Dataset
from soc.tools import Toolkit

HOLES = re.compile(r"\bNone\b|\bnan\b|«\s*»|\(\s*\)")
SUCCESS = ("executed", "malicious_code", "access_confirmed", "credential_theft", "persistence", "personal_data_exfil", "fraud")
# Literales del escenario del dataset que no pueden aparecer si la alerta nueva no los trae
SCENARIO = re.compile(r"\bKali\b|de madrugada|EMPLEADO30|STAFFXMAS|Otono2026|backup-sync|svc_print_upd|Latrodectus|CVE-2024-23897", re.I)


def triage(ds, a):
    return engine.triage(copy.deepcopy(a), Toolkit(ds)).to_dict()


def main():
    ds = Dataset.load(verbose=False)
    by_rule = defaultdict(list)
    for a in ds.alerts.values():
        by_rule[a["rule_id"]].append(a)
    fails, n = [], 0
    for rid in sorted(ds.catalog):
        if rid not in by_rule:
            continue
        src = by_rule[rid][0]
        mini = {"alert_id": f"ALR-SINT-{rid}-MIN", "rule_id": rid, "created_at": "2026-10-20T13:00:00Z"}
        empty = copy.deepcopy(src)
        empty.update(alert_id=f"ALR-SINT-{rid}-VACIA", evidence={}, related_events=[])
        for kind, a in (("solo id y regla", mini), ("sin evidencia", empty)):
            r = triage(ds, a)
            n += 1
            txt = " ".join([r["title"], r["summary"]] + r["reasoning"])
            if HOLES.search(txt):
                fails.append(f"{rid} ({kind}): texto con huecos: {HOLES.search(txt).group(0)!r} en «{r['title'][:80]}»")
            if kind == "solo id y regla" and r["verdict"] != "needs_more_info":
                fails.append(f"{rid} ({kind}): sin ningún dato debería ser «falta información», sale {r['verdict']} {r['severity']}")
            if kind == "solo id y regla" and SCENARIO.search(txt):
                fails.append(f"{rid} ({kind}): usa un literal del escenario del dataset: {SCENARIO.search(txt).group(0)!r}")
            real = [f for f in r["findings"] if f.get("event_id") and ds.event(f["event_id"])]
            if any(r["facts"].get(k) for k in SUCCESS) and not real and not a.get("related_events"):
                fails.append(f"{rid} ({kind}): afirma {', '.join(k for k in SUCCESS if r['facts'].get(k))} sin ningún evento que lo respalde")

    def case(name, base_id, changes, check):
        a = copy.deepcopy(ds.alerts[base_id])
        for k, v in changes.items():
            a[k] = v
        r = triage(ds, a)
        msg = check(r)
        if msg:
            fails.append(f"{name}: {msg} · «{r['title'][:100]}» ({r['verdict']} {r['severity']} {r['confidence']})")

    # Clave AWS usada desde un Mac, sin llamadas sospechosas: no puede salir «robada con Kali»
    case("clave AWS desde macOS", "ALR-20261015-011819",
         {"alert_id": "ALR-SINT-CLD-MAC", "created_at": "2026-10-20T09:00:00Z", "related_events": [], "entities": {**ds.alerts["ALR-20261015-011819"]["entities"], "ips": ["88.12.34.56"]},
          "evidence": {"first_seen_ip_for_identity": True, "user_agent": "aws-cli/2.15.0 Python/3.11.6 Darwin/23.4.0 source/arm64", "calls": ["DescribeInstances"]}},
         lambda r: "dice Kali sin que el user agent lo diga" if "kali" in (r["title"] + r["summary"]).lower() else
         ("no puede afirmar una clave robada sin señales" if r["verdict"] == "true_positive" and r["confidence"] > 0.85 else None))
    # VPN del proveedor un martes a las 15:00, sin firewall: ni «de madrugada» ni «contra WMS01»
    case("VPN del proveedor en horario", "ALR-20261011-011877",
         {"alert_id": "ALR-SINT-VPN-TARDE", "created_at": "2026-10-20T13:00:00Z", "related_events": [], "entities": {**ds.alerts["ALR-20261011-011877"]["entities"], "ips": ["88.12.34.56"]},
          "evidence": {**ds.alerts["ALR-20261011-011877"]["evidence"], "local_time": "Tue 15:00", "src_asn": "Movistar"}},
         lambda r: "dice «de madrugada» a las 15:00" if "madrugada" in r["title"].lower() else
         ("dice «contra WMS01» sin tráfico en el firewall" if "contra wms01" in r["title"].lower() else None))
    # EDR-003 con solo el ID y la regla
    case("EDR-003 vacía", "ALR-20261005-000130", {"alert_id": "ALR-SINT-EDR3", "evidence": {}, "related_events": [], "entities": {}},
         lambda r: None if r["verdict"] == "needs_more_info" else "sin datos debería ser «falta información»")
    # Reglas que antes daban verdadero positivo crítico sin evidencia
    for rid in ("UC-WEB-003", "UC-EDR-009", "UC-CLD-004", "UC-IDP-006", "UC-EML-004"):
        if rid in by_rule:
            case(f"{rid} sin nada", by_rule[rid][0]["alert_id"], {"alert_id": f"ALR-SINT-{rid}-NADA", "evidence": {}, "related_events": [], "entities": {}},
                 lambda r: "verdadero positivo crítico sin ninguna evidencia" if r["verdict"] == "true_positive" and r["severity"] == "critical" else None)
    print(f"{n} alertas sintéticas (todas las reglas) y 9 casos de la revisión comprobados")
    if fails:
        print("FALLOS:\n  " + "\n  ".join(fails))
        sys.exit(1)
    print("OK: con datos nuevos o incompletos el motor no se inventa nada")


if __name__ == "__main__":
    main()
