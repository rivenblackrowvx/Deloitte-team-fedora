"""Alertas de la defensa: cargar el set que dé la organización, triarlo, agruparlo y relacionarlo con lo conocido.

Acepta JSON (lista, objeto suelto o {"alerts": [...]}) y JSONL. Se guarda en out/defensa/ para que sobreviva a un
reinicio. Si traen logs nuevos, se añaden en memoria (los ficheros del dataset no se tocan).
Uso por terminal (plan B):  python -m soc.defensa alertas.jsonl [edr_events.jsonl proxy.csv …]
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import time

from . import correlate as CO, engine, investigate as INV, timeutil as T
from .tools import Toolkit

DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "out", "defensa"))
FILE = os.path.join(DIR, "alertas.jsonl")


def parse(text: str) -> list[dict]:
    text = (text or "").strip().lstrip("﻿")
    if not text:
        raise ValueError("El fichero está vacío")
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            obj = obj.get("alerts") or obj.get("alertas") or obj.get("items") or [obj]
        if not isinstance(obj, list):
            raise ValueError("Formato no reconocido")
        alerts = obj
    except json.JSONDecodeError:
        alerts = []
        for i, line in enumerate(text.splitlines(), 1):
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError as ex:
                raise ValueError(f"La línea {i} no es JSON válido: {ex}") from None
    alerts = [a for a in alerts if isinstance(a, dict)]
    if not alerts:
        raise ValueError("No hay ninguna alerta en el fichero")
    return alerts


def run(ds, raw_alerts: list[dict], known_results: dict | None = None) -> dict:
    """Tría las alertas, las agrupa entre sí y busca relación con los incidentes ya conocidos."""
    t0 = time.time()
    tk = Toolkit(ds)
    alerts, ids = [], []
    for i, a in enumerate(raw_alerts, 1):
        a = json.loads(json.dumps(a))
        orig = str(a.get("alert_id") or f"DEF-{i:02d}")
        aid, twin = orig, None
        if aid in ds.alerts and not ds.alerts[aid].get("_defensa_order"):
            base = {k: v for k, v in ds.alerts[aid].items() if not k.startswith("_")}
            twin = orig if json.dumps(base, sort_keys=True, default=str) == json.dumps(a, sort_keys=True, default=str) else None
            aid = orig + "-DEF"  # nunca pisar la alerta del dataset: la de la defensa va aparte
        a["alert_id"] = aid
        a["_original_id"] = orig
        a["_twin"] = twin
        a["_defensa_order"] = i
        alerts.append(a)
        ids.append(aid)
    res = {}
    for a in alerts:
        if a["alert_id"] not in ds.alerts:
            ds.alerts[a["alert_id"]] = a
            for k in ds.alert_keys(a):
                ds.alert_idx[k].append(a["alert_id"])
        r = engine.triage(a, tk).to_dict()
        r["defensa"] = True
        r["original_id"] = a["_original_id"]
        r["order"] = a["_defensa_order"]
        if a["_twin"] and known_results and a["_twin"] in known_results:
            k = known_results[a["_twin"]]
            r["dataset_twin"] = {"alert_id": a["_twin"], "ticket_id": k.get("ticket_id"), "verdict": k["verdict"], "severity": k["severity"]}
        res[a["alert_id"]] = r
    groups = CO.group(res)
    tickets = []
    for i, g in enumerate(groups, 1):
        t = CO.build_ticket(f"TKT-DEF-{i:02d}", g, res)
        t["defensa"] = True
        tickets.append(t)
    for t in tickets:
        for a in t["alert_ids"]:
            res[a]["ticket_id"] = t["ticket_id"]
    reports = {}
    for t in tickets:
        if t["kind"] == "incident" and t["escalation"]["escalate"]:
            reports[t["ticket_id"]] = INV.build_report(t, res, ds)
    # Relación con lo que ya conocemos del dataset (mismas entidades o IOCs que un incidente)
    related = {}
    if known_results:
        idx = {}
        for aid, r in known_results.items():
            if r.get("defensa") or r["verdict"] not in ("true_positive", "needs_more_info"):
                continue
            for k in r.get("links") or []:
                if not k.startswith("alert:"):
                    idx.setdefault(k, set()).add(r.get("ticket_id"))
        for aid, r in res.items():
            hits = {}
            for k in r.get("links") or []:
                for tid in idx.get(k, ()):
                    if tid:
                        hits.setdefault(tid, []).append(k)
            related[aid] = [{"ticket_id": tid, "keys": sorted(set(ks))[:4]} for tid, ks in sorted(hits.items(), key=lambda x: -len(x[1]))[:3]]
    from . import priority as PR
    PR.annotate(res, tickets)
    out = {"loaded_at": T.iso(dt.datetime.now(T.UTC)), "ids": ids, "results": res, "tickets": tickets, "reports": reports,
           "related": related, "seconds": round(time.time() - t0, 3)}
    return out


LOGDIR = os.path.join(DIR, "logs")
REVIEWS = os.path.join(DIR, "revisiones.json")
ENSAYO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "demo", "ensayo_10.jsonl"))


ARCHIVE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "out", "archivo"))


def archive():
    """Antes de sustituir o quitar una carga, se guarda una copia con fecha: las revisiones humanas no se borran nunca."""
    import shutil
    if not (os.path.exists(FILE) or os.path.exists(REVIEWS)):
        return None
    dst = os.path.join(ARCHIVE, "defensa_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    os.makedirs(dst, exist_ok=True)
    for p in (FILE, REVIEWS):
        if os.path.exists(p):
            shutil.copy2(p, dst)
    return dst


def save_reviews(rv: dict):
    os.makedirs(DIR, exist_ok=True)
    with open(REVIEWS, "w", encoding="utf-8") as f:
        json.dump(rv, f, ensure_ascii=False, indent=1)


def load_reviews() -> dict:
    if os.path.exists(REVIEWS):
        with open(REVIEWS, encoding="utf-8") as f:
            return json.load(f)
    return {}


def log_source(name: str) -> str | None:
    """Fuente de log a partir del nombre del fichero (edr_events.jsonl, proxy_dia3.csv…); None si no lo parece."""
    from .data import LOG_SOURCES
    stem = os.path.basename(name or "").lower()
    if stem.startswith("alert"):
        return None
    hits = [s for s in LOG_SOURCES if stem == s or stem.startswith(s + ".") or stem.startswith(s + "_") or stem.startswith(s + "-")]
    return max(hits, key=len) if hits else None


def parse_logs(text: str) -> list[dict]:
    text = (text or "").strip().lstrip("\ufeff")
    if not text:
        return []
    if text[0] in "[{":
        return parse(text)
    import csv
    import io
    return [dict(r) for r in csv.DictReader(io.StringIO(text))]


def add_logs(ds, src: str, text: str, name: str = "", persist: bool = True) -> dict:
    """Añade eventos nuevos a los logs en memoria (sin tocar los ficheros del dataset) e indexa solo lo necesario."""
    from .data import LOG_SOURCES
    if src not in LOG_SOURCES:
        raise ValueError(f"Fuente de log desconocida: {src}. Válidas: {', '.join(LOG_SOURCES)}")
    rows = parse_logs(text)
    n0 = len(ds.ev)
    ds.add_events(src, rows, rebuild=False)
    new = range(n0, len(ds.ev))
    touched = set()
    for i in new:
        touched |= set(ds._entities(src, ds.ev[i]))
    ds._sort_src(src)
    for k in touched:
        ds.idx[k].sort(key=lambda j: ds.ev[j]["_ts"])
    if src in ("proxy", "dns") and len(new):
        ds._build_profiles()
    if persist and len(new):
        os.makedirs(LOGDIR, exist_ok=True)
        ext = "csv" if text.lstrip()[:1] not in "[{" else "jsonl"
        k = len([f for f in os.listdir(LOGDIR) if f.startswith(src + "__")]) + 1
        with open(os.path.join(LOGDIR, f"{src}__{k:02d}.{ext}"), "w", encoding="utf-8") as f:
            f.write(text)
    return {"src": src, "name": name or src, "rows": len(rows), "added": len(new), "duplicated": len(rows) - len(new)}


def load_saved_logs(ds) -> list[dict]:
    out = []
    if os.path.isdir(LOGDIR):
        for f in sorted(os.listdir(LOGDIR)):
            src = f.split("__")[0]
            with open(os.path.join(LOGDIR, f), encoding="utf-8") as fh:
                out.append(add_logs(ds, src, fh.read(), f, persist=False))
    return out


def save(raw_alerts: list[dict]):
    os.makedirs(DIR, exist_ok=True)
    with open(FILE, "w", encoding="utf-8") as f:
        for a in raw_alerts:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")


def load_saved():
    if not os.path.exists(FILE):
        return None
    with open(FILE, encoding="utf-8") as f:
        return parse(f.read())


def clear():
    import shutil
    archive()
    for p in (FILE, REVIEWS):
        if os.path.exists(p):
            os.remove(p)
    shutil.rmtree(LOGDIR, ignore_errors=True)  # los eventos ya cargados siguen en memoria hasta reiniciar


def summary_lines(d: dict) -> list[str]:
    lines = []
    for aid in d["ids"]:
        r = d["results"][aid]
        rel = d["related"].get(aid) or []
        lines.append(f"{r['order']:>2}. {r['original_id']:<24} {r['rule_id']:<11} {r['verdict']:<21} {r['severity']:<13} "
                     f"{'ESCALA' if r['escalation']['escalate'] else '      '} {r.get('ticket_id', ''):<11} {r['title'][:70]}"
                     + (f"  ↔ {', '.join(x['ticket_id'] for x in rel)}" if rel else ""))
    return lines


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Uso: python -m soc.defensa alertas.jsonl [edr_events.jsonl proxy.csv …]")
    from .data import Dataset
    from . import pipeline
    alert_files = [p for p in sys.argv[1:] if not log_source(p)]
    log_files = [p for p in sys.argv[1:] if log_source(p)]
    if len(alert_files) != 1:
        sys.exit("Pasa un solo fichero de alertas (y, si los hay, los de logs: edr_events.jsonl, proxy.csv…)")
    with open(alert_files[0], encoding="utf-8") as f:
        raw = parse(f.read())
    ds = Dataset.load()
    known, *_ = pipeline.run(ds, verbose=False, write=False)
    for p in log_files:
        with open(p, encoding="utf-8") as f:
            r = add_logs(ds, log_source(p), f.read(), os.path.basename(p))
        print(f"logs {r['src']}: {r['added']} eventos nuevos ({r['duplicated']} ya existían)")
    d = run(ds, raw, known)
    save(raw)
    print(f"{len(raw)} alertas triadas en {d['seconds']} s → {len(d['tickets'])} tickets "
          f"({sum(1 for t in d['tickets'] if t['escalation']['escalate'])} escalados)\n")
    print("\n".join(summary_lines(d)))
    print(f"\nGuardadas en {DIR}: la web las carga al arrancar (pestaña «Defensa»).")
