"""Capa de datos: carga el dataset de Tarvia una vez y construye índices por entidad y por tiempo.

Es el equivalente local (y rápido) de la API simulada del SOC: los investigadores consultan a través de
`soc.tools.Toolkit`, que registra cada consulta en la traza que se enseña en la demo.
"""
from __future__ import annotations

import bisect
import csv
import ipaddress
import json
import os
import pickle
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field

from . import timeutil as T

DEFAULT_ROOT = os.environ.get(
    "TARVIA_DATA",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "DTT-UAB-The-Hack")),
)
CACHE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "out", "cache"))
CACHE_VERSION = 3

LOG_SOURCES = [
    "ad_events", "ai_gateway", "cicd_builds", "cloudtrail", "dlp", "dns", "ecom_account", "ecom_auth",
    "edr_events", "email", "email_clicks", "firewall", "idp_audit", "idp_signins", "proxy", "sql_audit",
    "vpn", "waf",
]
CORP_DOMAIN = "tarvia.example"
_URL_DOMAIN = re.compile(r"^[a-z]+://([^/:?#]+)", re.I)


# ----------------------------------------------------------------------------------------------- helpers
def jl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def cs(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def norm_user(u: str | None) -> str:
    """'TARVIA\\Marta.Puig' | 'marta.puig@tarvia.example' | 'marta.puig' -> 'marta.puig'."""
    if not u:
        return ""
    u = str(u).strip().lower()
    if "\\" in u:
        u = u.split("\\", 1)[1]
    if u.endswith("@" + CORP_DOMAIN):
        u = u[: -len(CORP_DOMAIN) - 1]
    return u


def url_domain(u: str) -> str:
    m = _URL_DOMAIN.match(u or "")
    return m.group(1).lower() if m else ""


def reg_domain(d: str) -> str:
    """Dominio registrable aproximado (últimas dos etiquetas; tres si es un sufijo compuesto)."""
    d = (d or "").lower().strip(".")
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    if parts[-2] in {"co", "com", "org", "net", "gov", "edu", "gob"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private and not ip.startswith(("198.18.", "198.19."))
    except ValueError:
        return False


def is_internal_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a in ipaddress.ip_network("10.0.0.0/8") or a in ipaddress.ip_network("172.16.0.0/12")


def expand_hosts(spec: str) -> list[str]:
    """'WEB-ECOM01..04, PAY-GW01' -> ['WEB-ECOM01', ..., 'WEB-ECOM04', 'PAY-GW01'] (y patrones 'POS-T*')."""
    out = []
    for part in re.split(r"[,;]", spec or ""):
        p = part.strip()
        if not p:
            continue
        m = re.match(r"^(.*?)(\d+)\.\.(\d+)$", p)
        if m:
            pre, a, b = m.group(1), m.group(2), m.group(3)
            for i in range(int(a), int(b) + 1):
                out.append(f"{pre}{str(i).zfill(len(a))}")
        else:
            out.append(p)
    return out


# ----------------------------------------------------------------------------------------------- modelo
@dataclass
class Change:
    id: str
    titulo: str
    start: object  # datetime UTC
    end: object
    solicitante: str
    detalle: str
    alcance: str
    hosts: list = field(default_factory=list)
    recurrent: bool = False

    def covers(self, t) -> bool:
        return t is not None and self.start <= t <= self.end

    def as_dict(self):
        return {
            "id": self.id, "titulo": self.titulo, "inicio_local": T.local(self.start).strftime("%Y-%m-%d %H:%M"),
            "fin_local": T.local(self.end).strftime("%Y-%m-%d %H:%M"), "detalle": self.detalle,
            "alcance": self.alcance, "recurrente": self.recurrent,
        }


class Dataset:
    """Todo el dataset en memoria con índices. Se crea con Dataset.load()."""

    def __init__(self, root: str = DEFAULT_ROOT):
        self.root = root
        self.ev: list[dict] = []            # todos los eventos de log (con _src y _ts)
        self.by_src: dict[str, list[int]] = {}
        self.src_ts: dict[str, list[float]] = {}
        self.by_id: dict[str, int] = {}
        self.idx: dict[str, list[int]] = defaultdict(list)
        self.alerts: dict[str, dict] = {}
        self.alert_order: list[str] = []
        self.alert_idx: dict[str, list[str]] = defaultdict(list)

    # ------------------------------------------------------------------ carga
    @classmethod
    def load(cls, root: str = DEFAULT_ROOT, use_cache: bool = True, verbose: bool = True) -> "Dataset":
        t0 = time.time()
        stamp = cls._stamp(root)
        cpath = os.path.join(CACHE_DIR, f"dataset_v{CACHE_VERSION}.pkl")
        if use_cache and os.path.exists(cpath):
            try:
                with open(cpath, "rb") as f:
                    obj = pickle.load(f)
                if getattr(obj, "_stamp", None) == stamp:
                    obj.root = root
                    if verbose:
                        print(f"[data] dataset desde caché en {time.time() - t0:.1f}s")
                    return obj
            except Exception:
                pass
        ds = cls(root)
        ds._load_all()
        ds._stamp = stamp
        if use_cache:
            os.makedirs(CACHE_DIR, exist_ok=True)
            with open(cpath, "wb") as f:
                pickle.dump(ds, f, protocol=pickle.HIGHEST_PROTOCOL)
        if verbose:
            print(f"[data] {len(ds.ev):,} eventos y {len(ds.alerts):,} alertas cargados en {time.time() - t0:.1f}s")
        return ds

    @staticmethod
    def _stamp(root):
        tot = []
        for d in ["02_inventario", "03_alertas", "04_logs", "05_inteligencia", "01_contexto"]:
            p = os.path.join(root, d)
            if os.path.isdir(p):
                for f in sorted(os.listdir(p)):
                    fp = os.path.join(p, f)
                    if os.path.isfile(fp):
                        st = os.stat(fp)
                        tot.append((f, st.st_size, int(st.st_mtime)))
        return (CACHE_VERSION, tuple(tot))

    def p(self, *x):
        return os.path.join(self.root, *x)

    def _load_all(self):
        self._load_context()
        self._load_inventory()
        self._load_intel()
        self._load_logs()
        self._load_alerts(self.p("03_alertas", "alertas.jsonl"))
        self._build_profiles()

    def _load_context(self):
        self.catalog = {r["rule_id"]: r for r in cs(self.p("01_contexto", "catalogo_casos_de_uso.csv"))}
        self.runbooks = {}
        rb = self.p("01_contexto", "runbooks")
        if os.path.isdir(rb):
            for f in sorted(os.listdir(rb)):
                with open(os.path.join(rb, f), encoding="utf-8") as fh:
                    self.runbooks[f.replace(".md", "")] = fh.read()

    def _load_inventory(self):
        inv = lambda f: cs(self.p("02_inventario", f))
        self.assets = inv("activos.csv")
        self.asset_by_host = {a["hostname"].upper(): a for a in self.assets}
        self.asset_by_ip = {a["ip"]: a for a in self.assets if a["ip"]}
        self.users = inv("usuarios.csv")
        self.user_by_key = {}
        for u in self.users:
            self.user_by_key[u["username"].lower()] = u
            self.user_by_key[norm_user(u["upn"])] = u
        self.vulns = defaultdict(list)
        for v in inv("vulnerabilidades.csv"):
            self.vulns[v["hostname"].upper()].append(v)
        self.hr = defaultdict(list)
        for h in inv("eventos_rrhh.csv"):
            self.hr[norm_user(h["usuario"])].append(h)
        self.services = inv("servicios_negocio.csv")
        self.stores = inv("tiendas.csv")
        self.zones = [(z["zona"], ipaddress.ip_network(z["cidr"]), z) for z in inv("zonas_red.csv")]
        self.changes: list[Change] = []
        for c in inv("calendario_cambios.csv"):
            start, end = T.parse_local(c["inicio"]), T.parse_local(c["fin"])
            base = Change(c["id"], c["titulo"], start, end, c["solicitante"], c["detalle"], c["alcance"],
                          expand_hosts(c["alcance"]))
            self.changes.append(base)
            if "se repite cada" in c["detalle"].lower():
                # Recurrencia semanal (p. ej. escaneo de NESSUS01 cada miércoles): generamos 8 semanas.
                import datetime as dt
                for w in range(1, 9):
                    self.changes.append(Change(f"{c['id']}+{w}w", c["titulo"] + " (recurrente)",
                                               start + dt.timedelta(weeks=w), end + dt.timedelta(weeks=w),
                                               c["solicitante"], c["detalle"], c["alcance"], base.hosts, True))
        # servicio de negocio -> criticidad y activos
        self.service_by_asset = {}
        for s in self.services:
            for h in expand_hosts(s["activos"]):
                self.service_by_asset.setdefault(h.upper(), s)

    def _load_intel(self):
        self.ti = {}
        for r in jl(self.p("05_inteligencia", "ti_feed.jsonl")):
            self.ti[str(r["value"]).lower()] = r
        self.geo = {r["ip"]: r for r in cs(self.p("05_inteligencia", "geoip_asn.csv"))}
        self.sandbox = {r["sha256"].lower(): r for r in jl(self.p("05_inteligencia", "sandbox_informes.jsonl"))}

    def _load_logs(self):
        for src in LOG_SOURCES:
            pj, pc = self.p("04_logs", src + ".jsonl"), self.p("04_logs", src + ".csv")
            rows = jl(pj) if os.path.exists(pj) else (cs(pc) if os.path.exists(pc) else [])
            self.add_events(src, rows, rebuild=False)
        for src in self.by_src:
            self._sort_src(src)

    def add_events(self, src: str, rows: list[dict], rebuild: bool = True):
        """Añade eventos (sirve también para cargar logs nuevos el día de la defensa)."""
        lst = self.by_src.setdefault(src, [])
        for e in rows:
            eid = e.get("event_id")
            if eid and eid in self.by_id:
                continue  # duplicado exacto por ID
            ts = e.get("timestamp") or e.get("eventTime") or ""
            d = T.parse(ts)
            e["_src"] = src
            e["_ts"] = d.timestamp() if d else 0.0
            i = len(self.ev)
            self.ev.append(e)
            lst.append(i)
            if eid:
                self.by_id[eid] = i
            for k in self._entities(src, e):
                self.idx[k].append(i)
        if rebuild:
            self._sort_src(src)
            for k in list(self.idx):
                self.idx[k].sort(key=lambda j: self.ev[j]["_ts"])

    def _sort_src(self, src):
        self.by_src[src].sort(key=lambda j: self.ev[j]["_ts"])
        self.src_ts[src] = [self.ev[j]["_ts"] for j in self.by_src[src]]

    # ------------------------------------------------------------------ entidades
    def _entities(self, src: str, e: dict):
        ks = set()

        def host(h):
            if h:
                ks.add("host:" + str(h).upper())

        def ip(x):
            if x:
                ks.add("ip:" + str(x))
                a = self.asset_by_ip.get(str(x))
                if a:
                    ks.add("host:" + a["hostname"].upper())

        def user(u):
            n = norm_user(u)
            if n and n not in {"system", "-", "n/a"}:
                ks.add("user:" + n)

        def dom(d):
            d = (d or "").lower().strip(".")
            if d:
                ks.add("domain:" + d)
                r = reg_domain(d)
                if r != d:
                    ks.add("domain:" + r)

        def sha(s):
            if s:
                ks.add("sha:" + str(s).lower())

        if src == "edr_events":
            host(e.get("hostname")); user(e.get("user")); sha(e.get("sha256"))
            det = e.get("details") or {}
            for k in ("remote_ip",):
                ip(det.get(k))
            host(det.get("remote_host"))
        elif src == "proxy" or src == "dns":
            ip(e.get("src_ip")); host(e.get("hostname")); user(e.get("user"))
            dom(e.get("domain") or e.get("query"))
            if e.get("dst_ip"):
                ks.add("ip:" + e["dst_ip"])
            if src == "dns" and e.get("response"):
                ks.add("ip:" + e["response"])
        elif src == "firewall":
            ip(e.get("src_ip")); ip(e.get("dst_ip"))
        elif src == "email":
            ks.add("msg:" + str(e.get("message_id", "")).lower())
            snd = str(e.get("sender", "")).lower()
            if snd.endswith("@" + CORP_DOMAIN):
                user(snd)
            ks.add("sender:" + snd)
            dom(snd.split("@")[-1])
            for r in e.get("recipients") or []:
                if str(r).lower().endswith("@" + CORP_DOMAIN):
                    user(r)
                else:
                    ks.add("sender:" + str(r).lower()); dom(str(r).split("@")[-1])
            for u in e.get("urls") or []:
                dom(url_domain(u))
            for a in e.get("attachments") or []:
                if isinstance(a, dict):
                    sha(a.get("sha256"))
            if e.get("sender_ip"):
                ks.add("ip:" + e["sender_ip"])
        elif src == "email_clicks":
            user(e.get("user")); ks.add("msg:" + str(e.get("message_id", "")).lower())
            dom(url_domain(e.get("url", ""))); ip(e.get("src_ip"))
        elif src == "idp_signins":
            user(e.get("user_upn")); ip(e.get("src_ip"))
            if e.get("session_id"):
                ks.add("session:" + e["session_id"])
            if e.get("device_id"):
                ks.add("device:" + e["device_id"])
        elif src == "idp_audit":
            user(e.get("actor_upn")); ip(e.get("src_ip"))
            t = str(e.get("target", ""))
            if "@" in t:
                user(t)
        elif src == "vpn":
            user(e.get("user")); ip(e.get("src_ip"))
            if e.get("assigned_ip"):
                ks.add("ip:" + e["assigned_ip"])
        elif src == "waf":
            ip(e.get("src_ip"))
        elif src == "ecom_auth":
            ks.add("customer:" + str(e.get("customer_id", "")).upper()); ip(e.get("src_ip"))
            if e.get("device_fp"):
                ks.add("device:" + e["device_fp"])
        elif src == "ecom_account":
            ks.add("customer:" + str(e.get("customer_id", "")).upper()); ip(e.get("src_ip"))
        elif src == "ai_gateway":
            ks.add("customer:" + str(e.get("customer_id", "")).upper()); ip(e.get("src_ip"))
            ks.add("aisession:" + str(e.get("session_id", "")))
            for tc in e.get("tool_calls") or []:
                cid = (tc.get("args") or {}).get("customer_id")
                if cid:
                    ks.add("customer:" + str(cid).upper())
        elif src == "cloudtrail":
            ip(e.get("sourceIPAddress"))
            ui = e.get("userIdentity") or {}
            if ui.get("userName"):
                ks.add("iam:" + ui["userName"].lower())
            if ui.get("accessKeyId"):
                ks.add("akid:" + ui["accessKeyId"].upper())
            rp = e.get("requestParameters") or {}
            if rp.get("bucketName"):
                ks.add("bucket:" + rp["bucketName"].lower())
            if rp.get("userName"):
                ks.add("iam:" + rp["userName"].lower())
        elif src == "dlp":
            user(e.get("user")); host(e.get("hostname")); dom(e.get("destination"))
        elif src == "sql_audit":
            user(e.get("user")); host(e.get("client_host"))
        elif src == "ad_events":
            user(e.get("subject")); user(e.get("target")); host(e.get("src_host")); host(e.get("dc"))
        elif src == "cicd_builds":
            host(e.get("runner"))
            ks.add("pipeline:" + str(e.get("pipeline", "")))
            ks.add("build:" + str(e.get("build_id", "")))
        return ks

    # ------------------------------------------------------------------ alertas
    def _load_alerts(self, path, replace=False):
        if replace:
            self.alerts, self.alert_order = {}, []
            self.alert_idx = defaultdict(list)
        new = []
        for a in jl(path):
            if a["alert_id"] in self.alerts:
                continue
            self.alerts[a["alert_id"]] = a
            new.append(a["alert_id"])
            for k in self.alert_keys(a):
                self.alert_idx[k].append(a["alert_id"])
        self.alert_order = sorted(self.alerts, key=lambda x: (self.alerts[x].get("created_at", ""), x))
        return new

    def add_alerts_file(self, path):
        return self._load_alerts(path)

    def alert_keys(self, a):
        ks = set()
        ent = a.get("entities") or {}
        for h in ent.get("hosts") or []:
            if isinstance(h, dict):
                if h.get("hostname"):
                    ks.add("host:" + h["hostname"].upper())
                if h.get("ip"):
                    ks.add("ip:" + h["ip"])
        for u in ent.get("users") or []:
            if isinstance(u, dict) and u.get("upn") and "@" in u["upn"]:
                ks.add("user:" + norm_user(u["upn"]))
        for x in ent.get("ips") or []:
            ks.add("ip:" + str(x))
        for d in ent.get("domains") or []:
            ks.add("domain:" + str(d).lower())
        for f in ent.get("files") or []:
            if isinstance(f, dict) and f.get("sha256"):
                ks.add("sha:" + f["sha256"].lower())
        for c in ent.get("customers") or []:
            if isinstance(c, dict) and c.get("customer_id"):
                ks.add("customer:" + c["customer_id"].upper())
        cl = ent.get("cloud")
        if isinstance(cl, dict):
            for k in ("identity", "new_user"):
                if cl.get(k):
                    ks.add("iam:" + cl[k].lower())
            if cl.get("access_key"):
                ks.add("akid:" + cl["access_key"].upper())
            if cl.get("bucket"):
                ks.add("bucket:" + cl["bucket"].lower())
        if ent.get("ai_session"):
            ks.add("aisession:" + str(ent["ai_session"]))
        ev = a.get("evidence") or {}
        if ev.get("message_id"):
            ks.add("msg:" + str(ev["message_id"]).lower())
        if ev.get("session_id"):
            ks.add("session:" + str(ev["session_id"]))
        return ks

    # ------------------------------------------------------------------ perfiles (baselines)
    def _build_profiles(self):
        """Prevalencia de dominios (nº de equipos que los contactan y primera vez vistos)."""
        dom_hosts = defaultdict(set)
        dom_first = {}
        for src in ("proxy", "dns"):
            for i in self.by_src.get(src, []):
                e = self.ev[i]
                d = (e.get("domain") or e.get("query") or "").lower()
                if not d:
                    continue
                h = e.get("hostname") or e.get("src_ip")
                for dd in {d, reg_domain(d)}:
                    dom_hosts[dd].add(h)
                    if dd not in dom_first or e["_ts"] < dom_first[dd]:
                        dom_first[dd] = e["_ts"]
        self.dom_prevalence = {d: len(h) for d, h in dom_hosts.items()}
        self.dom_first = dom_first

    # ------------------------------------------------------------------ consultas básicas
    def event(self, eid):
        i = self.by_id.get(eid)
        return self.ev[i] if i is not None else None

    def query(self, key: str, t0=None, t1=None, src: str | None = None, limit: int | None = None):
        """Eventos que contienen la entidad `key` (p. ej. 'host:WS-BCN-1770'), opcionalmente en [t0, t1]."""
        lst = self.idx.get(key, [])
        a = t0.timestamp() if t0 else float("-inf")
        b = t1.timestamp() if t1 else float("inf")
        out = []
        for i in lst:
            e = self.ev[i]
            if a <= e["_ts"] <= b and (src is None or e["_src"] == src):
                out.append(e)
                if limit and len(out) >= limit:
                    break
        out.sort(key=lambda e: e["_ts"])
        return out

    def range(self, src: str, t0, t1):
        ts = self.src_ts.get(src, [])
        lo = bisect.bisect_left(ts, t0.timestamp())
        hi = bisect.bisect_right(ts, t1.timestamp())
        return [self.ev[j] for j in self.by_src[src][lo:hi]]

    def asset(self, key: str):
        if not key:
            return None
        return self.asset_by_host.get(str(key).upper()) or self.asset_by_ip.get(str(key))

    def user(self, key: str):
        return self.user_by_key.get(norm_user(key)) if key else None

    def zone_of(self, ip: str):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for name, net, _ in self.zones:
            if a in net:
                return name
        return None

    def store_of_ip(self, ip: str):
        for s in self.stores:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(s["red"]):
                    return s
            except ValueError:
                pass
        return None

    def changes_at(self, t, text: str = ""):
        out = []
        for c in self.changes:
            if c.covers(t) and (not text or text.lower() in (c.detalle + c.alcance + c.titulo).lower()):
                out.append(c)
        return out

    def change(self, cid: str):
        return next((c for c in self.changes if c.id == cid), None)
