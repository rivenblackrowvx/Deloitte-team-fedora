"""Prioridad de 0 a 100 para ordenar y filtrar la cola.

La franja la fija la severidad de la política, así que la puntuación nunca contradice el nivel:
    informativa 0–19 · baja 20–39 · media 40–59 · alta 60–79 · crítica 80–100.
Dentro de la franja ordenan, con pesos fijos y explicados: la confianza, la evidencia de éxito, la criticidad del activo,
si sube al N2 y el alcance. En un falso positivo o una actividad autorizada, cuanto más segura está la IA, más abajo va.
"""
from __future__ import annotations

LEVELS = [  # (severidad, nombre, desde, hasta, SLA de triaje, qué pasa)
    ("critical", "Crítica", 80, 100, "15 min", "Teléfono al N2 de guardia, responsable del SOC y CISO"),
    ("high", "Alta", 60, 79, "30 min", "Sube al N2"),
    ("medium", "Media", 40, 59, "4 h", "Sube al N2 si hay indicios de compromiso"),
    ("low", "Baja", 20, 39, "24 h", "La resuelve la IA y la documenta"),
    ("informational", "Informativa", 0, 19, "Lote diario", "Revisión diaria en lote"),
]
BAND = {k: (lo, hi) for k, _, lo, hi, *_ in LEVELS}
CRIT = {"Crítica": 1.0, "Alta": 0.66, "Media": 0.33, "Baja": 0.0}
SUCCESS = ("executed", "malicious_code", "access_confirmed", "credential_theft", "persistence", "personal_data_exfil", "fraud")
SUCCESS_ES = {"executed": "ejecución", "malicious_code": "código malicioso", "access_confirmed": "acceso", "credential_theft": "robo de credenciales",
              "persistence": "persistencia", "personal_data_exfil": "datos personales fuera", "fraud": "fraude"}


def score(r: dict, n_alerts: int = 1) -> dict:
    lo, hi = BAND.get(r.get("severity"), (0, 19))
    w = hi - lo
    conf = float(r.get("confidence") or 0)
    crit = CRIT.get(r.get("asset_criticality") or "", 0.0)
    facts = r.get("facts") or {}
    parts = []
    if r.get("verdict") in ("true_positive", "needs_more_info"):
        succ = [k for k in SUCCESS if facts.get(k)]
        esc = bool((r.get("escalation") or {}).get("escalate"))
        scope = min(1.0, max(0, n_alerts - 1) / 5)
        comp = [("Confianza de la IA", 0.30, conf, f"{round(conf * 100)} %"),
                ("Evidencia de éxito", 0.30, min(1.0, len(succ) / 2), ", ".join(SUCCESS_ES[k] for k in succ) or "ninguna"),
                ("Criticidad del activo", 0.20, crit, r.get("asset_criticality") or "—"),
                ("Sube al N2", 0.10, 1.0 if esc else 0.0, "sí" if esc else "no"),
                ("Alcance", 0.10, scope, f"{n_alerts} alerta{'s' if n_alerts != 1 else ''}")]
    else:  # descartada: arriba solo si hay dudas o el activo importa
        comp = [("Duda de la IA", 0.50, 1 - conf, f"confianza {round(conf * 100)} %"),
                ("Criticidad del activo", 0.20, crit, r.get("asset_criticality") or "—")]
    total = lo
    for label, weight, v, txt in comp:
        pts = round(weight * v * w)
        total += pts
        parts.append({"factor": label, "points": pts, "max": round(weight * w), "detail": txt})
    return {"score": min(hi, total), "band": [lo, hi], "factors": parts}


def annotate(results: dict, tickets: list[dict]):
    """Añade `priority` a cada resultado y a cada ticket (la del ticket es la de su alerta más prioritaria)."""
    size = {a: len(t["alert_ids"]) for t in tickets for a in t["alert_ids"]}
    for aid, r in results.items():
        r["priority"] = score(r, size.get(aid, 1))
    for t in tickets:
        best = max((results[a]["priority"] for a in t["alert_ids"] if a in results), key=lambda p: p["score"], default=None)
        t["priority"] = best or score(t, len(t["alert_ids"]))
