"""Hace las capturas de pantalla de images/interfaz/ y images/resultados/ con la aplicación funcionando.

Requisitos: la aplicación arrancada (./run.sh, en http://localhost:8080) y Playwright con Chrome:
    pip install playwright        # en un entorno aparte; no es una dependencia del proyecto
Uso (desde la raíz del repositorio):
    python images/capturas.py                 # todas
    python images/capturas.py panel cola      # solo algunas

Ojo: la captura de la defensa carga el ensayo de 10 alertas (POST /api/defensa/ensayo) y la de «En directo» tría una alerta
de ejemplo, que abre un ticket TKT-LIVE. Al terminar se deshacen ambas cosas (DELETE /api/defensa y POST /api/demo/reset).
No se ejecuta ninguna acción de contención.
"""
import os
import sys
import urllib.request

from playwright.sync_api import sync_playwright

B = "http://localhost:8080"
HERE = os.path.dirname(os.path.abspath(__file__))
UI, RES = os.path.join(HERE, "interfaz"), os.path.join(HERE, "resultados")


def call(method, path):
    urllib.request.urlopen(urllib.request.Request(B + path, method=method, data=b"" if method == "POST" else None), timeout=30).read()


def shot(pg, folder, name, url, wait=3000, before=None):
    pg.goto(B + url, wait_until="networkidle")
    pg.wait_for_timeout(wait)
    if before:
        before(pg)
    pg.screenshot(path=os.path.join(folder, name + ".png"))
    print("ok", name)


def main(only):
    want = lambda n: not only or n in only
    with sync_playwright() as p:
        br = p.chromium.launch(channel="chrome", headless=True)
        pg = br.new_page(viewport={"width": 1600, "height": 900}, locale="es-ES", timezone_id="Europe/Madrid")
        try:
            # Vistas sin interacción (antes de cargar nada, para que las cifras sean las del dataset: 68 tickets)
            for name, url in [("panel", "/?v=overview"), ("ticket_incidente", "/?t=TKT-INC-0007"),
                              ("investigar", "/?r=TKT-INC-0007"), ("seguimiento", "/?v=tracking")]:
                if want(name):
                    shot(pg, UI, name, url)
            if want("tiempo_real"):
                shot(pg, UI, "tiempo_real", "/?v=realtime", 4000,
                     lambda pg: (pg.click("#rt-play"), pg.wait_for_timeout(5000)))
            if want("simulador"):
                shot(pg, UI, "simulador", "/?v=simulator", 2500,
                     lambda pg: (pg.click("#simsrc [data-sc] >> nth=0"), pg.wait_for_timeout(4000)))
            if want("validacion"):
                shot(pg, RES, "validacion", "/?v=simulator", 2500,
                     lambda pg: (pg.click("#simtabs >> text=Validar"), pg.wait_for_timeout(800),
                                 pg.click("#v1"), pg.wait_for_timeout(8000)))
            if want("en_directo"):
                shot(pg, UI, "en_directo", "/?v=live", 2500,
                     lambda pg: (pg.click("#samples .srow >> nth=1"), pg.wait_for_timeout(9000)))
            # Defensa: carga el ensayo de 10 alertas reales
            if any(want(n) for n in ("defensa", "informe_defensa", "modo_demo")):
                call("POST", "/api/defensa/ensayo")
                if want("defensa"):
                    shot(pg, UI, "defensa", "/?v=defensa")
                if want("informe_defensa"):
                    shot(pg, RES, "informe_defensa", "/?v=defensa", 2500,
                         lambda pg: (pg.click("#defrep"), pg.wait_for_timeout(3000)))
                if want("modo_demo"):
                    shot(pg, UI, "modo_demo", "/?demo", 8000)
        finally:
            br.close()
            call("DELETE", "/api/defensa")
            call("POST", "/api/demo/reset")


if __name__ == "__main__":
    main(set(sys.argv[1:]))
