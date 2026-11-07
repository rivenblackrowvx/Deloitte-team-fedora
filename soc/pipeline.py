"""Ejecuta todo el flujo: triaje N1 de cada alerta → agrupación en tickets → informes de incidente → ficheros de salida.

Uso:  python -m soc.pipeline [--alerts fichero.jsonl] [--out out/]
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter

from . import engine
from . import correlate as CO
from . import investigate as INV
from . import timeutil as T
from .data import Dataset
from .tools import Toolkit

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "out"))


def run(ds: Dataset, alert_ids=None, out_dir=OUT, verbose=True, write=True):
    tk = Toolkit(ds)
    ids = alert_ids or ds.alert_order
    t0 = time.time()
    results = {}
    for i, aid in enumerate(ids):
        results[aid] = engine.triage(ds.alerts[aid], tk).to_dict()
    t_triage = time.time() - t0
    groups = CO.group(results)
    sev_rank = {s: i for i, s in enumerate(["informational", "low", "medium", "high", "critical"])}
    groups.sort(key=lambda g: (-max(sev_rank[results[a]["severity"]] for a in g["alert_ids"]), results[g["alert_ids"][0]]["created_at"]))
    tickets = []
    counters = Counter()
    for g in groups:
        counters[g["kind"]] += 1
        prefix = {"incident": "TKT-INC", "batch": "TKT-LOTE", "single": "TKT"}[g["kind"]]
        tid = f"{prefix}-{counters[g['kind']]:04d}"
        tickets.append(CO.build_ticket(tid, g, results))
    alert_ticket = {a: t["ticket_id"] for t in tickets for a in t["alert_ids"]}
    for aid, r in results.items():
        r["ticket_id"] = alert_ticket.get(aid)
    reports = []
    for t in tickets:
        if t["kind"] == "incident" and t["escalation"]["escalate"] and (len(t["alert_ids"]) > 1 or t["severity"] in ("high", "critical")):
            reports.append(INV.build_report(t, results, ds))
    INV.related(reports, {t["ticket_id"]: t for t in tickets})
    elapsed = time.time() - t0
    metrics = summarize(results, tickets, reports, t_triage, elapsed)
    if write:
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "triage_results.jsonl"), "w", encoding="utf-8") as f:
            for aid in ids:
                f.write(json.dumps(results[aid], ensure_ascii=False) + "\n")
        with open(os.path.join(out_dir, "tickets.jsonl"), "w", encoding="utf-8") as f:
            for t in tickets:
                f.write(json.dumps(t, ensure_ascii=False) + "\n")
        with open(os.path.join(out_dir, "incidents.json"), "w", encoding="utf-8") as f:
            json.dump(reports, f, ensure_ascii=False, indent=1)
        with open(os.path.join(out_dir, "metrics.json"), "w", encoding="utf-8") as f:
            json.dump(metrics, f, ensure_ascii=False, indent=1)
    if verbose:
        print(json.dumps(metrics["headline"], ensure_ascii=False, indent=1))
    return results, tickets, reports, metrics


def summarize(results, tickets, reports, t_triage, elapsed):
    v = Counter(r["verdict"] for r in results.values())
    s = Counter(r["severity"] for r in results.values())
    ts = Counter(t["severity"] for t in tickets)
    esc = [t for t in tickets if t["escalation"]["escalate"]]
    in_esc = {a for t in esc for a in t["alert_ids"]}
    n_esc = len(in_esc)
    n_closed = sum(1 for r in results.values() if r["verdict"] in ("false_positive", "benign_true_positive"))
    n_doc = sum(1 for aid, r in results.items() if r["verdict"] in ("true_positive", "needs_more_info") and aid not in in_esc)
    return {
        "headline": {
            "alertas": len(results), "tickets": len(tickets),
            "incidentes": sum(1 for t in tickets if t["kind"] == "incident"),
            "lotes_de_ruido": sum(1 for t in tickets if t["kind"] == "batch"),
            "tickets_individuales": sum(1 for t in tickets if t["kind"] == "single"),
            "tickets_escalados": len(esc), "informes_de_incidente": len(reports),
            # Tres cifras distintas, cada una con su nombre (no confundir «no llega al N2» con «nadie lo mira»):
            "alertas_cerradas_sin_humano": n_closed,  # falso positivo o actividad autorizada, cerradas con su argumento
            "pct_alertas_cerradas_sin_humano": round(100 * n_closed / max(1, len(results)), 1),
            "alertas_documentadas_sin_escalar": n_doc,  # verdaderos positivos sin escalar: ataques bloqueados o campañas; van a revisión en lote o a un clic
            "pct_alertas_documentadas_sin_escalar": round(100 * n_doc / max(1, len(results)), 1),
            "alertas_en_tickets_escalados": n_esc,
            "alertas_sin_escalar": len(results) - n_esc,
            "pct_alertas_sin_escalar": round(100 * (1 - n_esc / max(1, len(results))), 1),
            "alertas_needs_more_info": v.get("needs_more_info", 0),
            "segundos_triaje": round(t_triage, 1), "segundos_total": round(elapsed, 1),
        },
        "verdicts": dict(v), "alert_severity": dict(s), "ticket_severity": dict(ts),
        "by_rule": {rid: dict(Counter(r["verdict"] for r in results.values() if r["rule_id"] == rid)) for rid in sorted({r["rule_id"] for r in results.values()})},
        "escalated": [{"ticket_id": t["ticket_id"], "severity": t["severity"], "title": t["title"], "alerts": len(t["alert_ids"]), "to": t["escalation"]["to"]} for t in esc],
        "generated_at": T.iso(T.dt.datetime.now(T.UTC)),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", help="JSONL de alertas adicionales (p. ej. el set de la defensa)")
    ap.add_argument("--only-new", action="store_true", help="triar solo las alertas del fichero --alerts")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args()
    ds = Dataset.load()
    ids = None
    if a.alerts:
        new = ds.add_alerts_file(a.alerts)
        print(f"[pipeline] {len(new)} alertas nuevas cargadas de {a.alerts}")
        if a.only_new:
            ids = new
    run(ds, ids, a.out)
