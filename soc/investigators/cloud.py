"""RB-06 Cloud (UC-CLD-001..004) y RB-10 cadena de suministro (UC-DEV-001)."""
from __future__ import annotations

import re

from ..engine import investigator
from .. import policy as P
from .. import timeutil as T
from . import common as C

CRITICAL_BUCKET = re.compile(r"backup|crm|cliente|customer|pii|prod", re.I)
POPULAR_PKGS = {"puppeteer", "sharp", "esbuild", "node-sass", "playwright", "cypress", "electron", "@swc/core", "canvas", "bcrypt", "sqlite3", "husky"}
SECRET_VARS = re.compile(r"AWS_|NPM_TOKEN|GITHUB_TOKEN|SECRET|PASSWORD|API_KEY|TOKEN", re.I)


def _cloud(ctx):
    c = ctx.ent.get("cloud")
    return c if isinstance(c, dict) else {}


def _key_baseline(ctx, akid, before):
    evs = ctx.tk.logs("akid:" + akid.upper(), before - 21 * C.D, before - 60 * T.dt.timedelta(seconds=1), "cloudtrail", label=f"uso previo de la clave {akid}")
    return {e.get("sourceIPAddress") for e in evs}, {e.get("userAgent") for e in evs}


@investigator("UC-CLD-001")
def key_new_asn(ctx):
    ctx.r.category = "Cloud"
    cl = _cloud(ctx)
    ev = ctx.ev
    akid, ident = cl.get("access_key", ""), cl.get("identity", "")
    ip = (ctx.ips() or [""])[0]
    ipp = C.ip_profile(ctx, ip)
    ips_before, uas_before = _key_baseline(ctx, akid, ctx.t) if akid else (set(), set())
    calls = ctx.tk.logs("ip:" + ip, ctx.t - C.H, ctx.t + 3 * C.D, "cloudtrail", label=f"toda la actividad de {ip} en CloudTrail")
    names = sorted({e.get("eventName") for e in calls})
    ctx.crit_value("Crítica", f"identidad {ident} de la cuenta tarvia-prod (despliegue de la tienda)")
    ctx.affect("business_services", "Tienda online y app")
    ctx.link("akid:" + akid.upper(), "iam:" + ident.lower(), "ip:" + ip)
    # La clave se usa normalmente desde el runner de CI: enlazarlo (secretos del build)
    for src in ips_before:
        a = ctx.ds.asset(src)
        if a:
            ctx.link("host:" + a["hostname"].upper())
            ctx.reason(f"Hasta ahora la clave solo se usaba desde {a['hostname']} ({src}).")
    ua = str(ev.get("user_agent", "") or next((e.get("userAgent") for e in calls if e.get("userAgent")), ""))
    new_src = bool(ip) and ip not in ips_before
    signals = [f"{'primer uso' if new_src else 'uso'} desde {ip} ({ipp.get('as_org') or 'ASN desconocido'} {ipp.get('country') or ''}{', ' + ', '.join(ipp.get('tags')) if ipp.get('tags') else ''})"]
    offensive = "kali" in ua.lower() or bool(C.SUSPICIOUS_UA.search(ua))
    if offensive:
        signals.append(f"user agent de herramienta ofensiva ({ua})")
    recon = [n for n in names if n in ("GetCallerIdentity", "ListBuckets", "ListUsers", "ListRoles", "ListAccessKeys")]
    if recon:
        signals.append("reconocimiento: " + ", ".join(recon))
    persist = [n for n in names if n in ("CreateUser", "CreateAccessKey", "AttachUserPolicy", "PutUserPolicy", "CreateLoginProfile")]
    if persist:
        signals.append("persistencia: " + ", ".join(persist)); ctx.fact("persistence")
    anon = [t for t in (ipp.get("tags") or []) if t.lower() in ("tor", "vpn comercial", "hosting", "proxy residencial")]
    tip_bad = (C.ip_profile(ctx, ip) or {}).get("malicious") if ip else False
    for e in calls[:2]:
        ctx.find("cloudtrail", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('eventName')} desde {e.get('sourceIPAddress')} ({str(e.get('userAgent'))[:40]})")
    where_before = ", ".join((ctx.ds.asset(x) or {}).get("hostname", x) for x in sorted(ips_before)) or "ningún origen previo registrado"
    if not (offensive or persist or (recon and (anon or tip_bad)) or tip_bad):
        # Solo un origen nuevo: puede ser un portátil o una VPN nueva. No se puede afirmar que la clave está robada.
        ctx.reason(f"La clave de {ident} se usó desde un origen nuevo ({signals[0]}), pero sin herramienta ofensiva, sin reconocimiento desde un origen anónimo y sin crear identidades. "
                   f"Hasta ahora se usaba desde: {where_before}.")
        ctx.verdict("needs_more_info", 0.5, f"Clave AWS de {ident} usada desde un origen nuevo ({ipp.get('country') or ip}) sin actividad sospechosa: confirmar con su responsable")
        ctx.r.summary = f"La access key {akid} de {ident} aparece desde {ip} ({ipp.get('as_org') or 'ASN desconocido'}), un origen nuevo, con {ua or 'un cliente sin identificar'}. No hace nada sospechoso. Hay que confirmar con quien gestiona {ident} si es un uso legítimo."
        ctx.action("notify", "Director de Tecnología (responsable de la identidad)", f"Confirmar si el uso de {akid} desde {ip} es legítimo", requires_approval=False)
        ctx.question(f"¿Es legítimo el uso de la clave {akid} desde {ip}?")
        return
    if calls:
        ctx.fact("access_confirmed")  # CloudTrail registra las llamadas con la clave
    ctx.fact("credential_theft")
    ctx.reason("Clave cloud usada desde fuera: " + "; ".join(signals) + f". Hasta ahora se usaba desde: {where_before}.")
    ctx.verdict("true_positive", 0.96 if (offensive and (persist or recon)) else 0.85,
                f"Clave AWS de {ident} usada desde {ipp.get('country') or ip}" + ((" con Kali Linux" if "kali" in ua.lower() else " con una herramienta ofensiva") if offensive else "") + (" para crear identidades persistentes" if persist else "") + (" haciendo reconocimiento" if recon and not persist else ""))
    ctx.r.summary = (f"La access key {akid} de {ident}, que hasta ahora se usaba desde {where_before}, aparece desde {ip} ({ipp.get('as_org') or 'ASN desconocido'})"
                     + (f" con {ua}" if ua else "") + f" haciendo {', '.join(ev.get('calls') or names[:5]) or 'llamadas sin detallar'}. " + ("Después crea identidades persistentes." if persist else ""))
    ctx.action("disable_access_key", akid, "Clave comprometida (avisar a Tecnología: rompe lo que la use, p. ej. los despliegues, hasta rotarla)")
    if ip:
        ctx.action("block_ioc", f"IP {ip}", "Origen del uso de la clave")
    ctx.question("¿Cómo salió la clave? Revisar dónde se usa (builds recientes, dependencias que lean AWS_*).")


@investigator("UC-CLD-002")
def priv_identity(ctx):
    ctx.r.category = "Cloud"
    cl = _cloud(ctx)
    ev = ctx.ev
    ident, new = cl.get("identity", ""), cl.get("new_user", "")
    ip = (ctx.ips() or [""])[0]
    ipp = C.ip_profile(ctx, ip)
    for e in [x for x in ctx.rel if x.get("_src") == "cloudtrail"]:
        ctx.find("cloudtrail", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('eventName')} {e.get('requestParameters') or ''} por {(e.get('userIdentity') or {}).get('userName')} desde {e.get('sourceIPAddress')} ({str(e.get('userAgent'))[:30]})", "malicious")
    chg = ctx.tk.changes(ctx.t, text=new) if new else []
    ctx.crit_value("Crítica", "cuenta AWS tarvia-prod")
    ctx.link("iam:" + ident.lower(), "iam:" + new.lower(), "ip:" + ip)
    if chg or (str(ev.get("change_ticket", "")).startswith("CHG") and ctx.tk.change_by_id(ev["change_ticket"])):
        ctx.verdict("benign_true_positive", 0.8, "Alta de identidad IAM con cambio aprobado")
        ctx.fact("authorized_by", "cambio aprobado")
        return
    ctx.fact("persistence"); ctx.fact("access_confirmed"); ctx.fact("privileged_identity", new)
    ctx.reason(f"{ident} creó {new} con AdministratorAccess y claves desde {ip} ({', '.join(ipp.get('tags') or [ipp.get('as_org', '')])}), sin cambio aprobado: puerta trasera con control total de la cuenta AWS.")
    ctx.verdict("true_positive", 0.97, f"Puerta trasera en AWS: el atacante crea el usuario administrador «{new}»")
    ctx.r.summary = f"Con la clave robada de {ident}, desde {ip}, el atacante ejecutó {', '.join(ev.get('actions') or [])}. «{new}» tiene AdministratorAccess y su propia access key."
    ctx.action("disable_access_key", f"claves de {new}", "Identidad creada por el atacante")
    ctx.action("disable_user", f"IAM {new}", "Retirar el usuario y la política de administrador")


@investigator("UC-CLD-003")
def public_bucket(ctx):
    ctx.r.category = "Cloud"
    cl = _cloud(ctx)
    ev = ctx.ev
    bucket, ident = cl.get("bucket", ""), cl.get("identity", "")
    ct = [e for e in ctx.rel if e.get("_src") == "cloudtrail"]
    e = ct[0] if ct else {}
    src_ip = e.get("sourceIPAddress", "")
    ua = str(e.get("userAgent", ""))
    a = ctx.ds.asset(src_ip) if src_ip else None
    pol = str((e.get("requestParameters") or {}).get("policy", ev.get("change", "")))
    if e:
        ctx.find("cloudtrail", e["event_id"], f"{e.get('eventName')} en {bucket} por {ident} desde {src_ip} ({ua[:30]}): {pol}")
    public_by_design = "public" in bucket.lower() and ("imágenes" in pol.lower() or "media" in bucket.lower())
    from_ci = bool(a and a["hostname"] == P.CI_RUNNER) and "terraform" in ua.lower()
    ctx.crit_value("Media" if public_by_design else "Crítica", f"bucket {bucket}" + (" (contenido público por diseño)" if public_by_design else ""))
    if from_ci and public_by_design:
        ctx.reason(f"Política de lectura pública aplicada por Terraform desde {P.CI_RUNNER} sobre {bucket}, bucket de imágenes de producto público por diseño. Se reaplica cada pocos días (estado deseado del IaC).")
        ctx.fact("authorized_by", "pipeline de Terraform conocido")
        ctx.verdict("benign_true_positive", 0.93, f"Terraform reaplica la política pública de {bucket} (imágenes de producto)")
        ctx.pattern("terraform:" + bucket, f"Terraform reaplica la política pública de {bucket}")
        ctx.r.summary = f"El pipeline de Terraform del runner de CI aplicó «{pol}» en {bucket}. Es el comportamiento esperado de un bucket de imágenes públicas."
        ctx.action("tune_rule", "UC-CLD-003", f"Excluir {bucket} cuando el origen es Terraform desde {P.CI_RUNNER}")
        ctx.question(f"Nota: la clave de {ident} está comprometida desde el 13/10; confirmar que estos cambios siguen saliendo del runner y no del atacante.")
        return
    ctx.link("bucket:" + bucket.lower(), "iam:" + ident.lower())
    ctx.verdict("true_positive" if not from_ci else "needs_more_info", 0.75, f"Bucket {bucket} expuesto públicamente por {ident}")
    ctx.action("manual", f"revertir la política pública de {bucket}", "Exposición de datos", requires_approval=True)


@investigator("UC-CLD-004")
def bulk_download(ctx):
    ctx.r.category = "Exfiltración cloud"
    cl = _cloud(ctx)
    ev = ctx.ev
    ident, bucket = cl.get("identity", ""), cl.get("bucket", "")
    ip = (ctx.ips() or [""])[0]
    ipp = C.ip_profile(ctx, ip)
    allget = ctx.tk.logs("iam:" + ident.lower(), ctx.t - 2 * C.D, ctx.t + 2 * C.D, "cloudtrail", label=f"toda la actividad de {ident}", where=lambda e: e.get("eventName") == "GetObject")
    created = ctx.tk.logs("iam:" + ident.lower(), ctx.t - 7 * C.D, ctx.t, "cloudtrail", label=f"origen de la identidad {ident}", where=lambda e: e.get("eventName") in ("CreateUser", "CreateAccessKey", "AttachUserPolicy"))
    for e in created[:3]:
        ctx.find("cloudtrail", e["event_id"], f"{T.human_local(e['timestamp'])} {e.get('eventName')} {e.get('requestParameters')} por {(e.get('userIdentity') or {}).get('userName')} desde {e.get('sourceIPAddress')}", "malicious")
        ctx.link("iam:" + str((e.get("userIdentity") or {}).get("userName", "")).lower())
    keys = sorted({str((e.get("requestParameters") or {}).get("key", "")).split("/")[1] if "/" in str((e.get("requestParameters") or {}).get("key", "")) else "" for e in allget} - {""})
    ctx.crit_value("Crítica", f"bucket {bucket} ({ev.get('bucket_classification')})")
    ctx.affect("business_services", "CRM y datos de clientes (1,3 M registros, RGPD)")
    ctx.link("iam:" + ident.lower(), "ip:" + ip, "bucket:" + bucket.lower())
    ctx.fact("access_confirmed"); ctx.fact("personal_data"); ctx.fact("personal_data_exfil")
    ctx.fact("notify", ["DPO (copias del CRM con 1,3 M clientes: notificación AEPD/CNPD en 72 h)"])
    ctx.reason(f"{len(allget)} GetObject ({ev.get('bytes_estimated')}) de {ev.get('objects_prefix')} en el bucket crítico {bucket}, por {ident} desde {ip} ({ipp.get('as_org')}). {ident} " + ("fue creada por el atacante días antes." if created else "no es una identidad habitual."))
    ctx.verdict("true_positive", 0.98, f"Robo de las copias de la base de datos de clientes (CRM) desde {bucket}: {ev.get('bytes_estimated')}")
    ctx.r.summary = (f"La identidad {ident} descargó {ev.get('get_object_count_10min')} objetos en 10 min ({ev.get('bytes_estimated')}) de {bucket}/{ev.get('objects_prefix')}, las copias del CRM. "
                     f"Origen {ip} ({ipp.get('as_org')}). Es una brecha de datos personales de clientes: hay que implicar al DPO ya (72 h).")
    ctx.action("disable_access_key", f"claves de {ident}", "Detener la descarga")
    ctx.action("disable_user", f"IAM {ident}", "Identidad del atacante")
    ctx.action("block_ioc", f"IP {ip}", "Origen de la exfiltración")


@investigator("UC-DEV-001")
def supply_chain(ctx):
    ctx.r.category = "Cadena de suministro"
    ev = ctx.ev
    host = (ctx.hosts() or [P.CI_RUNNER])[0]
    ctx.crit_asset(host)
    pkg = str(ev.get("package", ""))
    name = pkg.split("@")[0] if not pkg.startswith("@") else "@" + pkg[1:].split("@")[0]
    envs = ev.get("env_vars_read") or []
    secrets = [v for v in envs if SECRET_VARS.search(str(v))]
    registry = str(ev.get("registry", ""))
    expected = str(ev.get("expected_package", ""))
    ci = [e for e in ctx.rel if e.get("_src") == "cicd_builds"]
    for e in ci:
        ctx.find("cicd_builds", e["event_id"], f"{e.get('build_id')} paso {e.get('step')}: {e.get('details') or ''}"[:200], "malicious" if secrets else "context")
    bare = name.split(" ")[0]
    popular = bare in POPULAR_PKGS
    confusion = (P.INTERNAL_PKG_SCOPE.strip("@/") in bare and not bare.startswith(P.INTERNAL_PKG_SCOPE)) or ("interno" in expected and "público" in pkg + registry)
    if popular and not secrets and not confusion:
        ctx.reason(f"{bare} es un paquete conocido que descarga su binario de plataforma en postinstall ({ev.get('postinstall')}, red {ev.get('network')}) sin leer secretos ({', '.join(envs)}).")
        ctx.verdict("false_positive", 0.93, f"Postinstall esperado del paquete conocido {bare}")
        ctx.pattern("pkg:" + bare, f"Postinstall de paquete conocido ({bare})")
        ctx.r.summary = f"El build de {ev.get('pipeline')} instaló {pkg}, que por diseño descarga un binario de {ev.get('network')}. No accede a secretos. Cerrar y excluir (RB-10)."
        ctx.action("tune_rule", "UC-DEV-001", f"Excluir {bare} con su dominio de descarga {ev.get('network')}")
        return
    fw = [e for e in ctx.rel if e.get("_src") == "firewall"]
    for e in fw:
        ctx.find("firewall", e["event_id"], f"{e['src_ip']} → {e['dst_ip']}:{e['dst_port']} {e['action']} ({e.get('bytes')} B): exfiltración de las variables", "malicious")
        ctx.link("ip:" + e["dst_ip"])
    for d in ctx.domains():
        C.domain_profile(ctx, d)
        ctx.link("domain:" + d)
    # ¿Se usaron después las credenciales del entorno? (RB-10: buscar en cloudtrail)
    later = []
    if any("AWS" in s for s in secrets):
        a = ctx.ds.asset(host)
        runner_ip = a["ip"] if a else ""
        keys = {(e.get("userIdentity") or {}).get("accessKeyId") for e in ctx.ds.query("ip:" + runner_ip, ctx.t - 7 * C.D, ctx.t, "cloudtrail")}
        for k in sorted(x for x in keys if x):
            uses = ctx.tk.logs("akid:" + k, ctx.t, ctx.t + 7 * C.D, "cloudtrail", label=f"uso posterior de la clave {k} del runner", where=lambda e: e.get("sourceIPAddress") != runner_ip)
            if uses:
                later += uses
                ctx.link("akid:" + k)
                ctx.find("cloudtrail", uses[0]["event_id"], f"La clave {k} del runner se usa {T.human_local(uses[0]['timestamp'])} desde {uses[0].get('sourceIPAddress')} ({str(uses[0].get('userAgent'))[:30]})", "malicious")
    ctx.link("host:" + host.upper(), "pipeline:" + str(ev.get("pipeline")))
    ctx.fact("executed"); ctx.fact("malicious_code"); ctx.fact("credential_theft")
    if later:
        ctx.fact("access_confirmed")
    ctx.reason(f"{pkg} se descargó del registro público en lugar de {expected or 'el interno'} (dependency confusion), su postinstall leyó {', '.join(secrets)} y conectó a {ev.get('network')}. Resultado del build: {ev.get('build_result')}." + (f" Las claves se usaron después desde fuera ({len(later)} llamadas)." if later else ""))
    ctx.verdict("true_positive", 0.97, f"Dependency confusion en {ev.get('pipeline')}: {pkg} roba los secretos del build (AWS, NPM)")
    ctx.r.summary = (f"El build {ev.get('build') or ''} de {ev.get('pipeline')} instaló {pkg} desde el registro público, suplantando al paquete interno {expected}. "
                     f"Su script de instalación leyó {', '.join(secrets)} y los envió por POST a {ev.get('network')}. " + ("Esas claves se usan después desde Internet." if later else "Hay que rotar todo el entorno del build."))
    ctx.action("manual", "rotar TODAS las credenciales del entorno del build (AWS_*, NPM_TOKEN)", "RB-10", requires_approval=True)
    ctx.action("block_ioc", ", ".join(ctx.domains()) or "dominio de exfiltración", "Destino de los secretos")
    ctx.action("manual", f"retirar {pkg} y fijar el scope {P.INTERNAL_PKG_SCOPE} al registro interno (.npmrc)", "Evitar dependency confusion", requires_approval=True)
    ctx.action("manual", f"revisar y revertir el despliegue {ev.get('build') or ''} si llegó a producción", "El paquete pudo inyectar código en la tienda", requires_approval=True)
