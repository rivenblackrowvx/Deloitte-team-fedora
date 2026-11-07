"""Regresión del criterio: veredictos y agrupaciones esperados en los escenarios del dataset (nuestra 'verdad' revisada a mano).

Uso:  python -m tests.test_scenarios      (sale con código 1 si algo falla)
"""
from __future__ import annotations

import sys

from soc import pipeline
from soc.data import Dataset

TP, BTP, FP = "true_positive", "benign_true_positive", "false_positive"

EXPECTED = {
    # Escenario: Latrodectus → Cobalt Strike → ransomware (marta.puig / adm.aortega / FS01 / PRINT01)
    "ALR-20261009-011790": (TP, None), "ALR-20261009-011791": (TP, "critical"), "ALR-20261010-011795": (TP, "critical"),
    "ALR-20261010-011797": (TP, "critical"), "ALR-20261010-011798": (TP, "critical"), "ALR-20261018-011895": (TP, "critical"),
    "ALR-20261018-011896": (TP, "critical"),
    # BEC laura.ferrer2
    "ALR-20261007-011785": (TP, None), "ALR-20261007-011787": (TP, None), "ALR-20261007-011788": (TP, None), "ALR-20261008-011789": (TP, "critical"),
    # Campaña Packaging Iberia con inyección
    "ALR-20261020-011910": (TP, None), "ALR-20261020-011911": (TP, None), "ALR-20261020-011914": (TP, None),
    # Cloud / CI
    "ALR-20261013-011901": (TP, None), "ALR-20261015-011819": (TP, "critical"), "ALR-20261015-011820": (TP, "critical"), "ALR-20261016-011821": (TP, "critical"),
    # Insider, TPV, proveedor, spraying, stuffing, MFA, Vela, Jenkins
    "ALR-20261014-011817": (TP, None), "ALR-20261015-011818": (TP, None), "ALR-20261020-011897": (TP, "critical"),
    "ALR-20261012-011829": (TP, None), "ALR-20261011-011877": (TP, None), "ALR-20261011-011883": (TP, None),
    "ALR-20261013-011815": (TP, None), "ALR-20261013-011816": (TP, None), "ALR-20261011-011799": (TP, None),
    "ALR-20261011-011803": (TP, None), "ALR-20261010-011827": (TP, None), "ALR-20261010-011828": (TP, None),
    "ALR-20261008-011823": (TP, None), "ALR-20261006-011825": (TP, None),
    # Benignos autorizados y falsos positivos
    "ALR-20261011-011873": (BTP, "informational"), "ALR-20261013-011869": (BTP, "informational"), "ALR-20261023-011915": (BTP, None),
    "ALR-20261024-011916": (BTP, "informational"), "ALR-20261017-011876": (BTP, None), "ALR-20261009-002231": (BTP, None),
    "ALR-20261007-011874": (BTP, "informational"), "ALR-20261016-011922": (BTP, None), "ALR-20261007-011850": (BTP, None),
    "ALR-20261012-003200": (FP, "informational"), "ALR-20261005-000301": (BTP, "informational"), "ALR-20261005-000099": (FP, "informational"),
    "ALR-20261005-000059": (FP, "informational"), "ALR-20261005-000400": (FP, "informational"),
    # La cuenta de nuria.vidal sigue subiendo ficheros 6 días después de su baja: no es un falso positivo
    "ALR-20261022-007094": (TP, None),
}
SAME_TICKET = [
    ["ALR-20261009-011790", "ALR-20261010-011798", "ALR-20261018-011895", "ALR-20261018-011896"],  # misma intrusión en 9 días
    ["ALR-20261007-011785", "ALR-20261007-011788", "ALR-20261008-011789"],
    ["ALR-20261020-011910", "ALR-20261020-011911", "ALR-20261020-011914"],
    ["ALR-20261013-011901", "ALR-20261015-011819", "ALR-20261016-011821"],
    ["ALR-20261011-011877", "ALR-20261029-011894"],
    ["ALR-20261012-011829", "ALR-20261020-011897", "ALR-20261021-011900"],
    ["ALR-20261011-011799", "ALR-20261011-011814"],
    ["ALR-20261008-011822", "ALR-20261012-011824"],
    ["ALR-20261014-011817", "ALR-20261022-007094"],  # la subida tras la baja va con su incidente de fuga de datos
]
DIFFERENT_TICKET = [("ALR-20261010-011798", "ALR-20261020-011897"), ("ALR-20261006-011825", "ALR-20261013-011901")]
BY_RULE_NOISE = {  # proporción mínima del ruido masivo que debe quedar cerrada (FP/BTP) o en lote sin escalar
    "UC-EDR-002": 1.0, "UC-NET-005": 1.0, "UC-AI-001": 0.98, "UC-IDP-001": 0.99, "UC-EML-001": 0.5, "UC-NET-001": 0.99,
}


def main():
    ds = Dataset.load(verbose=False)
    results, tickets, reports, metrics = pipeline.run(ds, verbose=False, write=False)
    fails = []
    for aid, (v, sev) in EXPECTED.items():
        r = results[aid]
        if r["verdict"] != v:
            fails.append(f"{aid} {r['rule_id']}: veredicto {r['verdict']} (esperado {v})")
        if sev and r["severity"] != sev:
            fails.append(f"{aid} {r['rule_id']}: severidad {r['severity']} (esperada {sev})")
    tk_of = {a: t["ticket_id"] for t in tickets for a in t["alert_ids"]}
    esc = {t["ticket_id"] for t in tickets if t["escalation"]["escalate"]}
    for group in SAME_TICKET:
        ids = {tk_of[a] for a in group}
        if len(ids) != 1:
            fails.append(f"deberían ir en el mismo ticket: {group} → {ids}")
        elif not ids <= esc:
            fails.append(f"el ticket de {group[0]} debería estar escalado")
    for a, b in DIFFERENT_TICKET:
        if tk_of[a] == tk_of[b]:
            fails.append(f"no deberían ir juntas: {a} y {b}")
    for rule, minfrac in BY_RULE_NOISE.items():
        rs = [r for r in results.values() if r["rule_id"] == rule]
        ok = sum(1 for r in rs if r["verdict"] in (FP, BTP) or tk_of[r["alert_id"]] not in esc)
        if ok / len(rs) < minfrac:
            fails.append(f"{rule}: solo {ok}/{len(rs)} del ruido cerrado")
    # Tiempo real: la IA solo ve el pasado. El adjunto de Marta, al llegar, aún no se ha ejecutado (media);
    # con todo el periodo, ya consta la ejecución (alta y escalado).
    from soc import replay
    from soc import timeutil as TU
    al = ds.alerts["ALR-20261009-011790"]
    arr = replay.triage_at(ds, al, TU.parse(al["created_at"]))
    fin = results["ALR-20261009-011790"]
    if not (arr["severity"] == "medium" and not arr["escalation"]["escalate"] and fin["severity"] == "high" and fin["escalation"]["escalate"]):
        fails.append(f"tiempo real: el adjunto de Marta debería ser medium al llegar y high escalado al final ({arr['severity']} → {fin['severity']})")
    # Política, apartado 2: como mucho un nivel de ajuste en un verdadero positivo. Única excepción: la ruta inexistente del
    # ticket de ejemplo de la organización (comprobada contra los logs del WAF).
    from soc import policy as P
    L = ["informational", "low", "medium", "high", "critical"]
    over = [r for r in results.values() if r["verdict"] == TP and not r["facts"].get("noise_floor")
            and abs(L.index(r["severity"]) - L.index(P.matrix(r["rule_severity"], r["asset_criticality"]))) > 1]
    if over:
        fails.append(f"{len(over)} verdaderos positivos con más de un nivel de ajuste (p. ej. {over[0]['alert_id']} {over[0]['rule_id']})")
    real = [r for r in results.values() if r["rule_id"] == "UC-WEB-001" and "/api/v1/products" in (r["reasoning"] or [""])[0]]
    if not real or any(r["severity"] == "informational" or "no existe" in r["reasoning"][0] for r in real):
        fails.append("los ataques contra /api/v1/products (endpoint real) no pueden tratarse como ruta inexistente")
    # Datos personales al alcance del atacante: DPO
    for frag in ("Fatiga MFA", "Credential stuffing con"):
        t = next((t for t in tickets if frag in t["title"] and t["escalation"]["escalate"]), None)
        if not t or "DPO" not in t["escalation"]["to"]:
            fails.append(f"el ticket «{frag}…» debería implicar al DPO")
    # Plan de contención: cada acción disruptiva con su impacto y el responsable con nombre
    D = {"isolate_host", "isolate_server", "isolate_pos_web", "disable_user", "disable_access_key", "revoke_sessions", "reset_password"}
    cp = [x for r in reports for x in r["containment_plan"] if x["action"] in D]
    if any(not x["business_impact"] or "responsable del servicio" in x["approver"] for x in cp):
        fails.append("hay acciones disruptivas sin impacto de negocio o sin responsable con nombre")
    if any(x["action"].startswith("isolate") and (ds.asset(x["target"]) or {}).get("zone") == "LOGISTICS-OT" for x in cp):
        fails.append("el plan propone aislar un equipo de la red OT")
    # OT: el nombre del origen no basta. WMS01 está comprometido y usa RDP: no puede salir benigno.
    import copy
    from soc import engine
    from soc.tools import Toolkit
    a = copy.deepcopy(ds.alerts["ALR-20261009-002231"])
    a.update(alert_id="ALR-TEST-OT", created_at="2026-10-11T01:30:00Z", related_events=[], entities={"hosts": [{"hostname": "WMS01", "ip": "10.40.2.10"}]})
    a["evidence"] = {**(a.get("evidence") or {}), "src": "WMS01", "ports": [502, 3389]}
    r = engine.triage(a, Toolkit(ds)).to_dict()
    if r["verdict"] != TP or not r["escalation"]["escalate"]:
        fails.append(f"una OT-001 desde WMS01 comprometido con RDP sale {r['verdict']}")
    # Si Vigía discrepa del motor, el caso pasa a una persona (aunque la IA lo hubiera cerrado)
    from soc import workflow as WF
    closed = next(t for t in tickets if t["kind"] == "batch" and not t["escalation"]["escalate"])
    w0 = WF.build(closed, results, None)
    w1 = WF.build({**closed, "vigia_disagrees": {"timestamp": "2026-11-08T00:00:00Z", "why": "no, prueba"}}, results, None)
    if w0["needs_human"] or not w1["needs_human"] or "Vigía discrepa" not in w1["next_step"]:
        fails.append("una discrepancia de Vigía debería pasar el caso a una persona")
    h = metrics["headline"]
    print(f"{len(EXPECTED)} veredictos, {len(SAME_TICKET)} agrupaciones, {len(BY_RULE_NOISE)} reglas de ruido y 7 criterios de política comprobados · "
          f"{h['alertas']} alertas → {h['tickets']} tickets ({h['tickets_escalados']} escalados) en {h['segundos_total']} s")
    if fails:
        print("FALLOS:\n  " + "\n  ".join(fails))
        sys.exit(1)
    print("OK: todo el criterio esperado se cumple")


if __name__ == "__main__":
    main()
