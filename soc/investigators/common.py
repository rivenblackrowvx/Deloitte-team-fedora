"""Comprobaciones reutilizables por varios runbooks (origen de una IP, línea base de un usuario, actividad posterior…)."""
from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from difflib import SequenceMatcher

from .. import timeutil as T
from ..data import norm_user, reg_domain, url_domain, is_internal_ip, CORP_DOMAIN


def served_paths(ctx) -> set:
    """Rutas de la tienda que han respondido con normalidad a clientes (2xx/3xx sin regla del WAF) hasta ahora."""
    base = getattr(ctx.ds, "_ds", ctx.ds)
    first = base.__dict__.get("_served_first")
    if first is None:
        first = {}
        for i in base.by_src.get("waf", []):
            e = base.ev[i]
            if str(e.get("status", "")).startswith(("2", "3")) and not e.get("rule_id") and e.get("action") == "allowed":
                p = str(e.get("uri", "")).split("?")[0]
                if p not in first or e["_ts"] < first[p]:
                    first[p] = e["_ts"]
        base.__dict__["_served_first"] = first
    now = getattr(ctx.ds, "now", None)  # en el tiempo real, solo cuenta lo que ya había respondido
    lim = now.timestamp() if now is not None else float("inf")
    return {p for p, t in first.items() if t <= lim}

H = dt.timedelta(hours=1)
D = dt.timedelta(days=1)

SUSPICIOUS_UA = re.compile(r"python-requests|axios|curl/|wget|go-http-client|okhttp|httpx|aiohttp|headless|phantom|scrapy|kali|powershell/|libwww", re.I)
AUDIT_PERSISTENCE = {"New-InboxRule", "Set-InboxRule", "Add-MfaMethod", "Consent to application", "Add-MailboxPermission",
                     "Set-Mailbox", "Add app role assignment", "Register device"}
FIN_WORDS = re.compile(r"factura|iban|transferencia|pago|banco|bank|invoice|payment|remesa|swift|cuenta", re.I)


# ----------------------------------------------------------------------------------------------- IPs
def geo_tags(geo: dict | None) -> list[str]:
    if not geo:
        return []
    return [n for n, f in [("Tor", "is_tor"), ("VPN comercial", "is_vpn_provider"), ("hosting", "is_hosting"),
                           ("proxy residencial", "is_residential_proxy")] if geo.get(f) == "True"]


def ip_profile(ctx, ip: str, quiet=False) -> dict:
    """Reputación y tipo de infraestructura de una IP (TIP + GeoIP), con hallazgos documentados."""
    if not ip:
        return {}
    if is_internal_ip(ip):
        a = ctx.ds.asset(ip)
        z = ctx.ds.zone_of(ip)
        return {"ip": ip, "internal": True, "zone": z, "host": a["hostname"] if a else None, "tags": [], "malicious": False}
    tip, geo = ctx.tk.intel(ip, quiet=quiet)
    tags = geo_tags(geo)
    mal = bool(tip and tip.get("reputation") == "malicious")
    res = ("TIP " + tip["reputation"] + f" {tip.get('malware_family') or tip.get('tags') or ''} (conf. {tip['confidence']})") if tip else "TIP sin coincidencias"
    if geo:
        res += f" · {geo['country']} {geo['city']} {geo['asn']} {geo['as_org']}" + (" · " + ", ".join(tags) if tags else "")
    if not quiet:
        ctx.enrich(ip, "ip", "ti_feed + geoip_asn", res)
    return {"ip": ip, "internal": False, "tip": tip, "geo": geo, "tags": tags, "malicious": mal,
            "anonymous": any(t in tags for t in ("Tor", "VPN comercial", "proxy residencial")), "hosting": "hosting" in tags,
            "country": (geo or {}).get("country", ""), "asn": (geo or {}).get("asn", ""), "as_org": (geo or {}).get("as_org", "")}


def domain_profile(ctx, domain: str, quiet=False) -> dict:
    tip, _ = ctx.tk.intel(domain, quiet=quiet)
    n, first = ctx.tk.prevalence(domain, quiet=quiet)
    rd = reg_domain(domain)
    if rd != domain:
        n2, first2 = ctx.ds.dom_prevalence.get(rd, 0), ctx.ds.dom_first.get(rd)
    else:
        n2, first2 = n, first
    res = (f"TIP {tip['reputation']} {tip.get('malware_family') or ''} (conf. {tip['confidence']})" if tip else "TIP sin coincidencias") + \
          f" · {n} equipo(s) en 4 semanas"
    if not quiet:
        ctx.enrich(domain, "domain", "ti_feed + prevalencia proxy/dns", res)
    return {"domain": domain, "tip": tip, "malicious": bool(tip and tip.get("reputation") == "malicious"),
            "benign_tip": bool(tip and tip.get("reputation") in ("benign", "clean", "legitimate")),
            "prevalence": n, "first": first, "reg_prevalence": n2, "reg_first": first2}


# ----------------------------------------------------------------------------------------------- usuario
def signin_baseline(ctx, user: str, before, days=21, quiet=True):
    """Países, ASNs, IPs y dispositivos habituales del usuario en los inicios de sesión correctos previos."""
    evs = ctx.tk.logs("user:" + norm_user(user), before - days * D, before - dt.timedelta(minutes=1), "idp_signins", quiet=quiet,
                      where=lambda e: e.get("result") == "success", label="línea base de inicios de sesión")
    return {
        "n": len(evs),
        "countries": Counter(e.get("country") for e in evs),
        "asns": Counter(e.get("asn") for e in evs),
        "ips": Counter(e.get("src_ip") for e in evs),
        "devices": Counter(e.get("device_id") for e in evs if e.get("device_id")),
        "uas": Counter(e.get("user_agent") for e in evs),
    }


def post_login_activity(ctx, user: str, t0, t1, attacker_ips=None):
    """Acciones en idp_audit tras un acceso sospechoso: reglas de buzón, MFA nuevo, OAuth, descargas masivas."""
    evs = ctx.tk.logs("user:" + norm_user(user), t0, t1, "idp_audit", label="acciones de la cuenta (idp_audit)")
    hits = []
    for e in evs:
        op = e.get("operation", "")
        det = e.get("details") or {}
        from_attacker = attacker_ips and e.get("src_ip") in attacker_ips
        sus = False
        why = ""
        if op in ("New-InboxRule", "Set-InboxRule"):
            blob = str(det)
            if FIN_WORDS.search(blob) or "delete" in blob.lower() or "rss" in blob.lower() or "forward" in blob.lower() or from_attacker:
                sus, why = True, f"regla de buzón «{det.get('rule_name')}» {det.get('conditions')} → {det.get('actions')}"
        elif op == "Add-MfaMethod":
            if from_attacker or str(det.get("registered_from_corp_network")) == "False":
                sus, why = True, f"nuevo método MFA {det.get('method')} ({det.get('device')}) desde fuera de la red corporativa"
        elif op == "Consent to application":
            if from_attacker or str(det.get("publisher", "")).lower() not in ("verificado", "verified"):
                sus, why = True, f"consentimiento OAuth a «{det.get('app')}» ({det.get('publisher')}) con {det.get('permissions')}"
        elif op == "MailItemsAccessed":
            if from_attacker or SUSPICIOUS_UA.search(str(det.get("client", ""))):
                sus, why = True, f"acceso a {det.get('items')} correos de {det.get('folder')} con cliente {det.get('client')}"
        elif op == "FileDownloaded":
            if from_attacker:
                sus, why = True, f"descarga de {det.get('files')}"
        elif from_attacker:
            sus, why = True, f"{op} desde IP del atacante"
        if sus:
            hits.append((e, why))
            ctx.find("idp_audit", e["event_id"], f"{T.human_local(e['timestamp'])}: {why} (IP {e.get('src_ip')})", "malicious")
    return hits


def user_host(ctx, user: str):
    u = ctx.ds.user(user)
    return u.get("workstation") if u else None


# ----------------------------------------------------------------------------------------------- correo
def sender_domain_profile(ctx, domain: str):
    """Historial del dominio remitente en la pasarela: volumen, autenticación y primera vez visto."""
    key = "domain:" + domain.lower()
    evs = [e for e in ctx.ds.query(key, src="email") if str(e.get("sender", "")).lower().endswith("@" + domain.lower())]
    if not evs:
        return {"n": 0}
    auth = Counter((e.get("spf"), e.get("dkim"), e.get("dmarc")) for e in evs)
    return {"n": len(evs), "first": evs[0]["timestamp"], "last": evs[-1]["timestamp"],
            "auth_pass_ratio": sum(v for k, v in auth.items() if k == ("pass", "pass", "pass")) / len(evs),
            "verdicts": Counter(e.get("verdict") for e in evs),
            "recipients": len({r for e in evs for r in e.get("recipients") or []})}


_LEGIT_SENDERS = None


def legit_sender_domains(ds):
    """Dominios remitentes 'conocidos': mucho volumen, SPF/DKIM/DMARC pass y veredicto limpio."""
    global _LEGIT_SENDERS
    if _LEGIT_SENDERS is None:
        c, ok = Counter(), Counter()
        for i in ds.by_src.get("email", []):
            e = ds.ev[i]
            if e.get("direction") != "inbound":
                continue
            d = str(e.get("sender", "")).split("@")[-1].lower()
            c[d] += 1
            if e.get("spf") == "pass" and e.get("dmarc") == "pass" and e.get("verdict") in ("clean", "bulk"):
                ok[d] += 1
        _LEGIT_SENDERS = {d for d, n in c.items() if n >= 20 and ok[d] / n > 0.9}
    return _LEGIT_SENDERS


def lookalike_of(ctx, domain: str, hint: str | None = None):
    """¿El dominio imita a un proveedor/marca legítimo? Devuelve el dominio imitado o None."""
    d = domain.lower()
    if hint and hint.lower() != d:
        return hint.lower()
    base = d.rsplit(".", 1)[0]
    best = None
    for legit in legit_sender_domains(ctx.ds) | {CORP_DOMAIN, "microsoft.com", "docusign.net", "linkedin.com"}:
        if legit == d:
            return None
        lb = legit.rsplit(".", 1)[0]
        if len(lb) >= 5 and lb in base and lb != base:
            return legit
        ratio = SequenceMatcher(None, base, lb).ratio()
        if ratio > 0.85 and base != lb:
            best = legit
    deleet = base.replace("0", "o").replace("1", "l").replace("3", "e").replace("4", "a").replace("5", "s")
    if deleet != base:
        for brand in ("microsoft", "office", "outlook", "docusign", "linkedin", "tarvia", "paypal", "amazon", "apple", "google"):
            if brand in deleet:
                return f"{brand} (suplantación por sustitución de caracteres)"
    return best


def campaign_messages(ctx, sender: str, subject: str | None = None):
    sender = sender.lower()
    evs = ctx.ds.query("sender:" + sender, src="email")
    if subject:
        evs = [e for e in evs if e.get("subject") == subject]
    return evs


def clicks_for(ctx, user: str, t0, t1, domains=None, message_ids=None, quiet=False):
    def ok(e):
        if message_ids and str(e.get("message_id", "")).lower() in message_ids:
            return True
        if domains and url_domain(e.get("url", "")) in domains:
            return True
        return not domains and not message_ids
    return ctx.tk.logs("user:" + norm_user(user), t0, t1, "email_clicks", where=ok, quiet=quiet, label="clics en enlaces del correo")


def credential_posts(ctx, user: str, host: str | None, t0, t1, domains, quiet=False):
    """Envío de datos (POST) al dominio de phishing desde el usuario/equipo: posible entrega de credenciales."""
    doms = {d.lower() for d in domains}
    key = ("host:" + host.upper()) if host else ("user:" + norm_user(user))
    evs = ctx.tk.logs(key, t0, t1, "proxy", quiet=quiet, label="navegación al dominio de phishing",
                      where=lambda e: (e.get("domain") or "").lower() in doms or reg_domain(e.get("domain") or "") in doms)
    posts = [e for e in evs if str(e.get("method", "")).upper() == "POST"]
    return evs, posts
