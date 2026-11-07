"""Nivel 2: agrupación de alertas en tickets.

1. Núcleo: alertas true_positive / needs_more_info sin marca de ruido se unen si comparten una clave de correlación
   (host, usuario, IOC, sesión, clave cloud, tienda…) dentro de una ventana temporal → un incidente = un ticket.
2. Satélites: alertas positivas pero sin efecto (bloqueadas) se adjuntan a un incidente si comparten una clave con él.
3. Ruido: el resto se agrupa por patrón (misma explicación) en tickets de lote; lo que no tiene patrón va en ticket propio.
"""
from __future__ import annotations

import datetime as dt
from collections import defaultdict

from . import policy as P
from . import timeutil as T

# Ventana máxima entre alertas para unir por tipo de clave
WINDOWS = {"host": 10, "user": 10, "store": 21, "customer": 3, "device": 2}
DEFAULT_WINDOW_DAYS = 30
HUB_LIMIT = 400  # una clave compartida por más alertas que esto no se usa para unir (salvo campañas por remitente)
NOISE_FACTS = ("blocked_no_effect", "noise_floor", "noise_floor_low")


class UF:
    def __init__(self):
        self.p = {}

    def f(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def u(self, a, b):
        ra, rb = self.f(a), self.f(b)
        if ra != rb:
            self.p[rb] = ra


def _is_core(r):
    return r["verdict"] in ("true_positive", "needs_more_info") and not any(r["facts"].get(k) for k in NOISE_FACTS)


def _keys(r):
    return [k for k in r.get("links") or [] if k and ":" in k and not k.endswith(":")]


def group(results: dict[str, dict]):
    """results: alert_id -> assessment dict. Devuelve lista de grupos {kind, alert_ids}."""
    core = [aid for aid, r in results.items() if _is_core(r)]
    t = {aid: T.parse(results[aid]["created_at"]) for aid in results}
    uf = UF()
    by_key = defaultdict(list)
    for aid in core:
        uf.f(aid)
        for k in _keys(results[aid]):
            if k.startswith("alert:"):
                other = k.split(":", 1)[1]
                if other in results and _is_core(results[other]):
                    uf.u(aid, other)
                continue
            by_key[k].append(aid)
    for k, ids in by_key.items():
        typ = k.split(":", 1)[0]
        if len(ids) > HUB_LIMIT and typ != "sender":
            continue
        win = dt.timedelta(days=WINDOWS.get(typ, DEFAULT_WINDOW_DAYS))
        ids = sorted(ids, key=lambda a: t[a])
        for a, b in zip(ids, ids[1:]):
            if t[b] - t[a] <= win:
                uf.u(a, b)
    comps = defaultdict(list)
    for aid in core:
        comps[uf.f(aid)].append(aid)
    # índice clave -> componente para adjuntar satélites
    key_comp = defaultdict(set)
    for root, ids in comps.items():
        for aid in ids:
            for k in _keys(results[aid]):
                key_comp[k].add(root)
    groups = {root: {"kind": "incident", "alert_ids": list(ids)} for root, ids in comps.items()}
    batches = defaultdict(list)
    singles = []
    for aid, r in results.items():
        if aid in uf.p:
            continue
        attached = False
        if r["verdict"] == "true_positive":
            cands = set()
            for k in _keys(r):
                cands |= key_comp.get(k, set())
            if len(cands) == 1:
                root = next(iter(cands))
                groups[root]["alert_ids"].append(aid)
                attached = True
        if attached:
            continue
        if r.get("pattern"):
            batches[r["pattern"]].append(aid)
        else:
            singles.append(aid)
    out = []
    for g in groups.values():
        g["alert_ids"].sort(key=lambda a: t[a])
        out.append(g)
    for p, ids in batches.items():
        out.append({"kind": "batch", "pattern": p, "alert_ids": sorted(ids, key=lambda a: t[a])})
    for aid in singles:
        out.append({"kind": "single", "alert_ids": [aid]})
    return out


# --------------------------------------------------------------------------------------- tickets
SEV_ORDER = {s: i for i, s in enumerate(P.SEVS)}
IMPACT_ORDER = ["Ransomware", "Exfiltración cloud", "Fuga de datos", "Exfiltración", "Fraude de tarjetas (PCI)", "Fraude (BEC)",
                "Fraude / tienda online", "Directorio activo", "Robo de credenciales", "Cloud", "Compromiso de servidor",
                "Cadena de suministro", "Identidad", "Acceso de terceros", "IA (Vela)", "Movimiento lateral", "Comando y control",
                "Malware / ejecución", "Malware por correo", "Phishing", "Acceso remoto no autorizado", "Evasión de defensas"]


def _dedupe(items, key):
    seen, out = set(), []
    for x in items:
        k = key(x)
        if k in seen:
            continue
        seen.add(k)
        out.append(x)
    return out


def build_ticket(tid: str, g: dict, results: dict[str, dict]) -> dict:
    rs = [results[a] for a in g["alert_ids"]]
    rs_sorted = sorted(rs, key=lambda r: (-SEV_ORDER[r["severity"]], -r["confidence"], r["created_at"]))
    top = rs_sorted[0]
    n = len(rs)
    first, last = min(r["created_at"] for r in rs), max(r["created_at"] for r in rs)
    verdicts = {r["verdict"] for r in rs}
    if g["kind"] == "incident":
        verdict = "true_positive" if "true_positive" in verdicts else "needs_more_info"
    else:
        verdict = top["verdict"]
    sev = top["severity"]
    conf = round(max(r["confidence"] for r in rs) if verdict == "true_positive" else sum(r["confidence"] for r in rs) / n, 2)
    # título
    if g["kind"] == "batch":
        title = f"{top.get('pattern_label') or top['title']} — {n} alerta{'s' if n > 1 else ''} ({T.human_local(first)[:-6]} → {T.human_local(last)[:-6]})" if n > 1 else top["title"]
    elif g["kind"] == "incident" and n > 1:
        cats = [r.get("category") for r in rs]
        worst = min((c for c in cats if c in IMPACT_ORDER), key=IMPACT_ORDER.index, default=None)
        chrono = sorted(rs, key=lambda r: r["created_at"])
        entry = chrono[0]["title"]
        title = top["title"] if entry == top["title"] or chrono[0] is top else f"{entry} ⟶ {top['title']}"
        if len(title) > 240:
            title = top["title"]
    else:
        title = top["title"]
    affected = {"users": [], "hosts": [], "business_services": [], "customers": []}
    for r in rs:
        for k in affected:
            for v in r["affected"].get(k, []):
                if v and v not in affected[k]:
                    affected[k].append(v)
    evidence = _dedupe([dict(f, alert_id=r["alert_id"]) for r in sorted(rs, key=lambda r: r["created_at"]) for f in r["findings"]],
                       key=lambda f: (f["source"], f["event_id"], f["finding"][:60]))
    evidence.sort(key=lambda f: 0 if f.get("kind") == "malicious" else 1)
    enrichment = _dedupe([e for r in rs for e in r["enrichment"]], key=lambda e: (e["indicator"], e["source"]))
    mitre = _dedupe([m for r in rs for m in r["mitre"]], key=lambda m: m)
    actions = _dedupe([dict(a, from_alert=r["alert_id"]) for r in rs_sorted for a in r["recommended_actions"]], key=lambda a: (a["action"], a["target"]))
    if g["kind"] == "incident" and any(a["action"] != "close" for a in actions):
        actions = [a for a in actions if a["action"] != "close"]
    actions.sort(key=lambda a: (a["requires_approval"], a["action"] == "close"))
    esc = max((r["escalation"] for r in rs), key=lambda e: (e["escalate"], len(e.get("to", ""))))
    escalation = dict(esc)
    if g["kind"] == "incident" and n > 1 and verdict == "true_positive":
        reasons = [escalation.get("reason", "")] if escalation.get("reason") else []
        tactics = {r.get("category") for r in rs}
        if len(tactics) >= 2:
            reasons.append(f"{n} alertas de {len(tactics)} fases distintas forman una cadena de ataque (política 5)")
            escalation = {"escalate": True, "to": escalation.get("to") or "N2", "reason": "; ".join(reasons)}
    questions = _dedupe([q for r in rs for q in r["open_questions"]], key=lambda q: q)
    notify = _dedupe([x for r in rs for x in (r["facts"].get("notify") or [])], key=lambda x: x)
    if g["kind"] == "incident" and n > 1:
        chrono = sorted(rs, key=lambda r: r["created_at"])
        steps, seen_t = [], set()
        for r in chrono:
            line = f"{T.human_local(r['created_at'])}: {r['title']}"
            if r["title"] not in seen_t:
                seen_t.add(r["title"])
                steps.append((line, r["title"]))
        if len(steps) > 8:
            steps = steps[:4] + [("…", "")] + steps[-3:]
        summary = top["summary"] + " Secuencia: " + " · ".join(s for s, _ in steps)
    elif g["kind"] == "batch" and n > 1:
        summary = f"{n} alertas con la misma explicación. Ejemplo ({top['alert_id']}): {top['summary']}"
    else:
        summary = top["summary"]
    rationale = top["severity_rationale"]
    if g["kind"] == "incident" and n > 1:
        rationale = f"Severidad del ticket = la de su alerta más grave ({top['alert_id']}, {top['rule_id']}): {rationale}"
    return {
        "ticket_id": tid,
        "kind": g["kind"],
        "alert_ids": g["alert_ids"],
        "title": title,
        "verdict": verdict,
        "confidence": conf,
        "severity": sev,
        "severity_rationale": rationale,
        "affected": affected,
        "summary": summary,
        "evidence": [{k: f[k] for k in ("source", "event_id", "finding")} | {"alert_id": f["alert_id"], "kind": f.get("kind", "context")} for f in evidence[:40]],
        "enrichment": enrichment[:30],
        "mitre": mitre,
        "recommended_actions": actions,
        "executed_actions": [],
        "escalation": escalation,
        "open_questions": questions,
        "triage_seconds": round(sum(r["triage_ms"] for r in rs) / 1000, 2),
        # extra (fuera del esquema mínimo, útil para la UI)
        "first_seen": first, "last_seen": last, "rules": sorted({r["rule_id"] for r in rs}),
        "categories": sorted({r.get("category") or "" for r in rs} - {""}), "notify": notify,
        "pattern": g.get("pattern", ""), "injection": [i for r in rs for i in r.get("injection") or []][:3],
        "verdict_counts": {v: sum(1 for r in rs if r["verdict"] == v) for v in verdicts},
    }
