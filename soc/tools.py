"""Herramientas de investigación. Cada llamada queda registrada en la traza (qué consultó el sistema y qué obtuvo),
que es lo que la demo enseña paso a paso. Los nombres imitan los endpoints de la API simulada del SOC.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict

from . import timeutil as T
from .data import Dataset, norm_user, reg_domain


@dataclass
class Step:
    tool: str            # p. ej. "GET /assets/{host}"
    args: dict
    summary: str         # qué devolvió, en una línea legible
    n: int = 0           # nº de resultados
    refs: list = field(default_factory=list)  # event_ids relevantes
    ms: float = 0.0

    def to_dict(self):
        d = asdict(self)
        d["refs"] = d["refs"][:25]
        return d


class Toolkit:
    def __init__(self, ds: Dataset):
        self.ds = ds
        self.trace: list[Step] = []
        self._cache = {}

    def reset(self):
        self.trace = []
        self._cache = {}

    def _log(self, tool, args, summary, n=0, refs=None, t0=None):
        self.trace.append(Step(tool, args, summary, n, list(refs or []), round((time.perf_counter() - t0) * 1000, 2) if t0 else 0))

    # ------------------------------------------------------------------ inventario
    def cmdb(self, key: str, quiet: bool = False):
        t0 = time.perf_counter()
        a = self.ds.asset(key)
        if not quiet:
            if a:
                svc = self.ds.service_by_asset.get(a["hostname"].upper())
                vul = self.ds.vulns.get(a["hostname"].upper(), [])
                s = f"{a['hostname']} · {a['type']} · criticidad {a['criticality']} · zona {a['zone']} · {a['business_service']}"
                if svc:
                    s += f" · servicio «{svc['servicio']}» ({svc['criticidad']})"
                if vul:
                    s += f" · {len(vul)} vulnerabilidad(es): " + ", ".join(f"{v['id']} {v['estado']}" for v in vul)
                self._log("GET /assets/{host}", {"host": key}, s, 1, t0=t0)
            else:
                self._log("GET /assets/{host}", {"host": key}, "no está en la CMDB (¿equipo externo o no gestionado?)", 0, t0=t0)
        return a

    def asset_vulns(self, host: str):
        return self.ds.vulns.get(str(host).upper(), [])

    def directory(self, key: str, quiet: bool = False):
        t0 = time.perf_counter()
        u = self.ds.user(key)
        hr = self.ds.hr.get(norm_user(key), [])
        if not quiet:
            if u:
                flags = []
                if u.get("vip") == "True":
                    flags.append("VIP")
                if u.get("privileged") == "True":
                    flags.append("privilegiada")
                s = (f"{u['display_name']} · {u['title']} ({u['department']}) · cuenta {u['account_type']}"
                     f"{' · ' + ', '.join(flags) if flags else ''} · MFA {u['mfa_method'] or 'ninguno'} · estado {u['status']}")
                if u.get("notes"):
                    s += f" · nota: {u['notes']}"
                if hr:
                    s += " · RRHH: " + "; ".join(f"{h['tipo']} ({h['detalle']})" for h in hr)
                self._log("GET /users/{upn}", {"user": key}, s, 1, t0=t0)
            else:
                self._log("GET /users/{upn}", {"user": key}, "no existe en el directorio", 0, t0=t0)
        return u

    def hr(self, key: str):
        return self.ds.hr.get(norm_user(key), [])

    def changes(self, t, text: str = "", hosts=None, quiet=False):
        """Cambios aprobados que cubren el instante t (y opcionalmente el texto / alguno de los hosts)."""
        t0 = time.perf_counter()
        out = []
        for c in self.ds.changes:
            if not c.covers(t):
                continue
            blob = (c.detalle + " " + c.alcance + " " + c.titulo).lower()
            if text and text.lower() not in blob:
                continue
            if hosts:
                hs = {h.upper() for h in hosts}
                if not (hs & {x.upper() for x in c.hosts}) and not any(h.lower() in blob for h in hs):
                    continue
            out.append(c)
        if not quiet:
            what = f"«{text}»" if text else ""
            if hosts:
                what += " hosts=" + ",".join(hosts)
            s = ("; ".join(f"{c.id} {c.titulo} ({c.as_dict()['inicio_local']}→{c.as_dict()['fin_local']} local)" for c in out)
                 if out else "ningún cambio aprobado cubre ese momento")
            self._log("GET /changes", {"at_local": T.human_local(t), "q": what.strip()}, s, len(out), t0=t0)
        return out

    def change_by_id(self, cid: str, quiet=False):
        t0 = time.perf_counter()
        base = cid.split("+")[0]
        c = self.ds.change(base)
        if not quiet:
            self._log("GET /changes", {"q": cid}, f"{c.id}: {c.titulo} · {c.detalle}" if c else f"{cid} no existe en el calendario de cambios", 1 if c else 0, t0=t0)
        return c

    # ------------------------------------------------------------------ inteligencia
    def intel(self, ind: str, quiet=False):
        t0 = time.perf_counter()
        k = str(ind).lower()
        tip = self.ds.ti.get(k)
        if not tip and "." in k and not k.replace(".", "").isdigit():
            tip = self.ds.ti.get(reg_domain(k))
        geo = self.ds.geo.get(str(ind))
        if not quiet:
            parts = []
            if tip:
                parts.append(f"TIP: {tip['reputation']} (conf. {tip['confidence']}) {tip.get('malware_family') or ''} [{tip.get('tags')}]"
                             + (f" · nota: {tip['note']}" if tip.get("note") else ""))
            else:
                parts.append("TIP: sin coincidencias (desconocido ≠ limpio)")
            if geo:
                g = [geo["country"], geo["city"], geo["asn"], geo["as_org"]]
                tags = [n for n, f in [("TOR", "is_tor"), ("VPN comercial", "is_vpn_provider"), ("hosting", "is_hosting"),
                                       ("proxy residencial", "is_residential_proxy")] if geo.get(f) == "True"]
                parts.append("GeoIP: " + " ".join(x for x in g if x) + (" · " + ", ".join(tags) if tags else ""))
            self._log("GET /intel/{indicator}", {"indicator": ind}, " · ".join(parts), int(bool(tip)) + int(bool(geo)), t0=t0)
        return tip, geo

    def geo(self, ip: str):
        return self.ds.geo.get(str(ip))

    def sandbox(self, sha: str, quiet=False):
        t0 = time.perf_counter()
        r = self.ds.sandbox.get(str(sha).lower())
        if not quiet:
            self._log("GET /sandbox/{sha256}", {"sha256": sha[:16] + "…"},
                      f"{r['verdict']} (score {r['score']}) {r.get('malware_family') or ''}: " + "; ".join(r.get("behaviors", [])[:3])
                      if r else "sin informe: el fichero no se ha enviado a la sandbox", 1 if r else 0, t0=t0)
        return r

    def prevalence(self, domain: str, quiet=False):
        t0 = time.perf_counter()
        d = domain.lower()
        n = self.ds.dom_prevalence.get(d, 0)
        first = self.ds.dom_first.get(d)
        if not quiet:
            self._log("prevalencia de dominio (proxy+dns)", {"domain": d},
                      f"{n} equipo(s) lo han contactado en 4 semanas; primera vez {T.human_local(T.dt.datetime.fromtimestamp(first, T.UTC)) if first else '—'}",
                      n, t0=t0)
        return n, first

    # ------------------------------------------------------------------ logs
    def events(self, ids, quiet=False):
        t0 = time.perf_counter()
        out, missing = [], []
        for i in ids or []:
            e = self.ds.event(i)
            (out if e else missing).append(e or i)
        if not quiet:
            s = f"{len(out)} evento(s) recuperados"
            if missing:
                s += f"; {len(missing)} no existen en los logs ({', '.join(missing[:3])}{'…' if len(missing) > 3 else ''})"
            srcs = sorted({e['_src'] for e in out})
            if srcs:
                s += " · fuentes: " + ", ".join(srcs)
            self._log("GET /logs (related_events)", {"ids": len(ids or [])}, s, len(out), [e["event_id"] for e in out], t0=t0)
        return out

    def logs(self, key: str, t0=None, t1=None, src: str | None = None, where=None, label: str = "", quiet=False, limit=None):
        """Busca en los logs por entidad (host:, user:, ip:, domain:, sha:, msg:, customer:, iam:, akid:, …)."""
        tt = time.perf_counter()
        ck = (key, t0, t1, src)
        res = self._cache.get(ck)
        if res is None:
            res = self.ds.query(key, t0, t1, src)
            self._cache[ck] = res
        if where:
            res = [e for e in res if where(e)]
        if limit:
            res = res[:limit]
        if not quiet:
            win = ""
            if t0 and t1:
                win = f"{T.human_local(t0)} → {T.human_local(t1)}"
            by = {}
            for e in res:
                by[e["_src"]] = by.get(e["_src"], 0) + 1
            s = (", ".join(f"{k}: {v}" for k, v in sorted(by.items(), key=lambda x: -x[1])) if res else "sin resultados")
            if label:
                s = f"{label} → {s}"
            self._log(f"GET /logs/{src or '*'}", {"q": key, "ventana": win}, s, len(res), [e.get("event_id") for e in res[:25]], t0=tt)
        return res

    def alerts_for(self, key: str, t0=None, t1=None, exclude=None, quiet=False):
        tt = time.perf_counter()
        now = getattr(self.ds, "now", None)  # en la reproducción, las alertas futuras aún no existen
        if now is not None and (t1 is None or t1 > now):
            t1 = now
        ids = self.ds.alert_idx.get(key, [])
        out = []
        for aid in ids:
            if exclude and aid in exclude:
                continue
            a = self.ds.alerts[aid]
            d = T.parse(a["created_at"])
            if (t0 is None or d >= t0) and (t1 is None or d <= t1):
                out.append(a)
        if not quiet:
            from collections import Counter
            c = Counter(a["rule_id"] for a in out)
            self._log("GET /alerts (correlación)", {"q": key}, (", ".join(f"{k}×{v}" for k, v in c.most_common(6)) if out else "ninguna otra alerta"),
                      len(out), [a["alert_id"] for a in out[:25]], t0=tt)
        return out

    def note(self, text: str):
        """Paso de razonamiento sin consulta (aparece en la traza como 'análisis')."""
        self.trace.append(Step("análisis", {}, text, 0))
