"""Genera los diagramas y gráficos SVG de la documentación (images/).

Uso (desde la raíz del repositorio):  python images/generar_diagramas.py
No necesita librerías externas. Las cifras de los gráficos se leen de out/metrics.json, que genera el motor
(python -m soc.pipeline), así que no se escriben a mano.

Estilo: el mismo que la interfaz. Negro = «aquí tiene que mirar una persona»; gris = «lo ha resuelto la IA».
Para poner los nombres del equipo en el esquema de organización, cambia la lista EQUIPO.
"""
from __future__ import annotations

import json
import os
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Nombres de usuario de GitHub de los tres integrantes del equipo.
EQUIPO = ["rivenblackrowvx", "arturmoret", "alex60243"]

INK, GRAY, MUTED, FOG, PAPER = "#111111", "#8c8c8c", "#5f5f5f", "#f2f2f2", "#ffffff"
FONT = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace"


# ------------------------------------------------------------------------------------------------ primitivas SVG
class Svg:
    def __init__(self, w, h, title):
        self.w, self.h, self.title, self.parts = w, h, title, []

    def add(self, s):
        self.parts.append(s)

    def text(self, x, y, s, size=14, weight=400, fill=INK, anchor="start", mono=False, italic=False):
        style = ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x}" y="{y}" font-family="{MONO if mono else FONT}" font-size="{size}" font-weight="{weight}" '
                 f'fill="{fill}" text-anchor="{anchor}"{style}>{escape(s)}</text>')

    def rect(self, x, y, w, h, fill=PAPER, stroke=INK, sw=1.5, r=8, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def box(self, x, y, w, h, title, lines=(), dark=False, dash=None, code=None, size=15):
        """Caja con título (y una ruta de código opcional) y líneas de texto debajo."""
        self.rect(x, y, w, h, fill=INK if dark else PAPER, stroke=INK, dash=dash)
        fg, sub = (PAPER, "#d6d6d6") if dark else (INK, MUTED)
        ty = y + 24
        self.text(x + 14, ty, title, size=size, weight=650, fill=fg)
        first = ty + 21
        if code:
            self.text(x + 14, ty + 19, code, size=11.5, fill=sub, mono=True)
            first = ty + 41
        for i, ln in enumerate(lines):
            self.text(x + 14, first + i * 18, ln, size=12.5, fill=sub)

    def arrow(self, x1, y1, x2, y2, both=False, color=INK, dash=None, sw=1.6):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        start = ' marker-start="url(#ah-start)"' if both else ""
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d} marker-end="url(#ah)"{start}/>')

    def path(self, d, both=False, dash=None):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        start = ' marker-start="url(#ah-start)"' if both else ""
        self.add(f'<path d="{d}" fill="none" stroke="{INK}" stroke-width="1.6"{da} marker-end="url(#ah)"{start}/>')

    def save(self, rel):
        defs = (f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
                f'<path d="M0,0 L10,5 L0,10 z" fill="{INK}"/></marker>'
                f'<marker id="ah-start" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
                f'<path d="M10,0 L0,5 L10,10 z" fill="{INK}"/></marker>'
                f'<pattern id="dots" width="6" height="6" patternUnits="userSpaceOnUse"><rect width="6" height="6" fill="{PAPER}"/>'
                f'<circle cx="3" cy="3" r="1.1" fill="{INK}"/></pattern></defs>')
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}" '
               f'role="img" aria-label="{escape(self.title)}"><title>{escape(self.title)}</title>{defs}'
               f'<rect width="{self.w}" height="{self.h}" fill="{PAPER}"/>' + "".join(self.parts) + "</svg>\n")
        path = os.path.join(HERE, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(svg)
        print("escrito", os.path.relpath(path, ROOT))


def num(n):
    return f"{n:,}".replace(",", ".")


def pct(x):
    return f"{x:.1f}".replace(".", ",") + " %"


# ------------------------------------------------------------------------------------------------ arquitectura
def arquitectura():
    s = Svg(1240, 960, "Arquitectura de Tarvia SOC")
    s.text(40, 46, "Arquitectura de Tarvia SOC", size=24, weight=700)
    s.text(40, 72, "Qué módulo hace cada cosa y por dónde pasan los datos. Debajo de cada título, el fichero o la carpeta del repositorio.",
           size=14, fill=MUTED)

    # Fila 1: entradas
    s.text(40, 112, "ENTRADAS", size=12, weight=700, fill=MUTED)
    s.box(40, 122, 520, 118, "Dataset de la hackathon", ["Repositorio aparte, commit 5d75692: contexto, política,",
          "inventario, 11.061 alertas, 814.471 eventos de log", "e inteligencia (TIP, GeoIP, sandbox)"], code="../DTT-UAB-The-Hack/")
    s.box(580, 122, 300, 118, "Alertas nuevas", ["Las del día de la defensa (y sus", "logs) o pegadas en «En directo»"], code="soc/defensa.py")
    s.box(900, 122, 300, 118, "SIEM en directo (opcional)", ["Un SIEM escuchando en :8099;", "cada alerta nueva se tría al momento"],
          code="server/siem_link.py", dash="6 4")

    # Fila 2: motor
    s.text(40, 284, "MOTOR DE TRIAJE  ·  soc/", size=12, weight=700, fill=MUTED)
    s.rect(30, 294, 1180, 284, fill=FOG, stroke=FOG, r=12)
    top, low = 310, 448
    s.box(50, top, 200, 118, "Datos", ["Carga el dataset y lo", "indexa por entidad y tiempo"], code="data.py")
    s.box(280, top, 200, 118, "Herramientas", ["Cada consulta queda en", "la traza (se ve en la web)"], code="tools.py")
    s.box(510, top, 260, 118, "Motor de triaje", ["Orquesta cada alerta: veredicto,", "severidad y si escala al N2"], code="engine.py", dark=True)
    s.box(800, top, 190, 118, "Correlación", ["Incidentes, lotes", "de ruido y tickets"], code="correlate.py")
    s.box(1010, top, 185, 118, "Investigación", ["Cadena de ataque", "de lo escalado"], code="investigate.py")
    s.box(50, low, 250, 112, "Investigadores", ["Un runbook en código por regla", "(10 runbooks, 44 reglas)"], code="investigators/")
    s.box(320, low, 200, 112, "Política", ["Matriz de severidad y", "criterios de escalado"], code="policy.py")
    s.box(540, low, 230, 112, "Anti-manipulación", ["Detecta texto del atacante", "que da órdenes al triaje"], code="injection.py")
    s.box(790, low, 200, 112, "Prioridad", ["0–100 dentro de", "cada nivel"], code="priority.py")
    s.box(1010, low, 185, 112, "Pipeline", ["Ejecuta todo el flujo", "y escribe out/"], code="pipeline.py")
    mid = top + 59
    for x1, x2 in ((250, 278), (480, 508), (770, 798), (990, 1008)):
        s.arrow(x1, mid, x2, mid)
    s.arrow(560, top + 118, 300, low, both=True)
    s.arrow(610, top + 118, 430, low, both=True)
    s.arrow(655, top + 118, 655, low, both=True)
    s.arrow(895, top + 118, 895, low)

    # entradas -> motor
    s.arrow(300, 240, 150, top - 2)
    s.arrow(730, 240, 640, top - 2)
    s.arrow(1050, 240, 700, top - 2, dash="6 4")

    # Fila 3: servidor y servicios
    s.text(40, 620, "SERVIDOR Y SERVICIOS", size=12, weight=700, fill=MUTED)
    s.box(40, 630, 260, 122, "API simulada del SOC", ["Viene con el dataset. Ejecuta la", "contención solo con approval_token"],
          code="mock_soc_api.py  (puerto 8000)")
    s.box(330, 630, 580, 122, "API de la aplicación (FastAPI, puerto 8080)", [
        "server/app.py · live_desk.py (tickets en directo) · siem_link.py",
        "Usa además replay.py (tiempo real), simulate.py (simulador),",
        "workflow.py (seguimiento) y checklist.py (checklist N1 de la demo)"], dark=True)
    s.box(940, 630, 260, 122, "Salidas", ["tickets.jsonl · incidents.json", "metrics.json · triage_results.jsonl", "llm_cache.json (textos de Vigía)"], code="out/")
    s.arrow(620, 578, 620, 628)
    s.arrow(1100, 560, 1100, 628)
    s.arrow(328, 691, 302, 691, both=True)

    # Fila 4: Vigía + UI
    s.text(40, 796, "IA GENERATIVA E INTERFAZ", size=12, weight=700, fill=MUTED)
    s.box(40, 806, 420, 128, "Vigía, la IA generativa", ["Explica cada caso, redacta para el N2 y responde", "preguntas. No cambia el veredicto: si discrepa,",
          "el caso pasa a una persona"], code="soc/llm.py")
    s.box(490, 806, 360, 128, "Modelos de lenguaje", ["API del LLM de la UAB (ornith, clave en .env)", "o plan B local: Ollama con qwen2.5:1.5b.",
          "Sin ninguno, el triaje funciona igual"], dash="6 4")
    s.box(880, 806, 320, 128, "Interfaz web", ["Solo pinta lo que da la API JSON.", "Se abre en http://localhost:8080"], code="ui/index.html + ui/app.js")
    s.arrow(460, 868, 488, 868, both=True)
    s.arrow(470, 752, 300, 804, both=True)
    s.arrow(800, 752, 1000, 804, both=True)
    s.save("arquitectura/arquitectura.svg")


# ------------------------------------------------------------------------------------------------ flujo de una alerta
def flujo_triaje():
    s = Svg(1240, 690, "Recorrido de una alerta por el sistema")
    s.text(40, 46, "Recorrido de una alerta por el sistema", size=24, weight=700)
    s.text(40, 72, "Pasos 1–6: soc/engine.py, para cada alerta. Pasos 7–10: soc/pipeline.py y el servidor, sobre el conjunto.", size=14, fill=MUTED)
    steps = [
        ("Recibir la alerta", ["Se normaliza y se registra", "GET /alerts/{id} en la traza"]),
        ("Eventos relacionados", ["Se buscan sus related_events", "en los logs; si no están, se", "anota como pregunta abierta"]),
        ("¿Intenta manipular?", ["injection.py busca texto que", "da órdenes al triaje. Se trata", "como dato y sube la sospecha"]),
        ("Investigador de la regla", ["Runbook en código: activos,", "usuarios y RRHH, logs ±24 h,", "TIP, GeoIP, sandbox, cambios"]),
        ("Puerta de evidencia", ["Lo que ningún evento de los", "logs respalda no se afirma:", "queda «sin verificar»"]),
        ("Severidad y escalado", ["Matriz de la política:", "regla × criticidad, ±1 nivel.", "Decide si sube al N2"]),
        ("Correlación", ["Alertas con el mismo equipo,", "usuario, IP o IOC → 1 ticket.", "Ruido igual → 1 lote"]),
        ("Prioridad 0–100", ["Dentro de la franja de su", "severidad: confianza, éxito,", "activo, escalado, alcance"]),
        ("Investigación", ["Solo lo escalado: cadena de", "ataque, paciente cero, lo que", "no generó alerta"]),
        ("Respuesta", ["Plan de contención. Lo", "disruptivo, solo con una", "persona que lo aprueba"]),
    ]
    w, h, gx = 216, 150, 22
    for i, (t, lines) in enumerate(steps):
        row, col = divmod(i, 5)
        x = 40 + col * (w + gx)
        y = 110 + row * 220
        dark = i in (5, 9)
        s.box(x, y, w, h, "", lines=(), dark=dark)
        fg, sub = (PAPER, "#d6d6d6") if dark else (INK, MUTED)
        s.add(f'<circle cx="{x + 26}" cy="{y + 28}" r="14" fill="{PAPER if dark else INK}"/>')
        s.text(x + 26, y + 33, str(i + 1), size=13, weight=700, fill=INK if dark else PAPER, anchor="middle")
        s.text(x + 48, y + 33, t, size=14.5, weight=650, fill=fg)
        for k, ln in enumerate(lines):
            s.text(x + 16, y + 70 + k * 19, ln, size=12.5, fill=sub)
        if col < 4:
            s.arrow(x + w, y + h / 2, x + w + gx - 2, y + h / 2)
    # salto de fila
    s.path(f"M {40 + 4 * (w + gx) + w / 2} {110 + h} V {110 + h + 35} H {40 + w / 2} V {330 - 2}")
    # notas
    s.rect(40, 550, 560, 104, fill=FOG, stroke=FOG, r=10)
    s.text(60, 578, "Qué decide la IA", size=15, weight=700)
    s.text(60, 602, "Veredicto, confianza, severidad (con el cálculo a la vista), agrupación", size=12.5, fill=MUTED)
    s.text(60, 621, "y si escala. Cierra el ruido con su argumento. Como N1 solo puede", size=12.5, fill=MUTED)
    s.text(60, 640, "bloquear un IOC o purgar un correo.", size=12.5, fill=MUTED)
    s.rect(640, 550, 560, 104, fill=INK, stroke=INK, r=10)
    s.text(660, 578, "Qué decide la persona", size=15, weight=700, fill=PAPER)
    s.text(660, 602, "Todo lo disruptivo: aislar equipos, deshabilitar cuentas, revocar", size=12.5, fill="#d6d6d6")
    s.text(660, 621, "sesiones, desactivar claves cloud. Queda firmado con nombre. Puede", size=12.5, fill="#d6d6d6")
    s.text(660, 640, "confirmar o corregir cada veredicto. En la red OT nunca se actúa.", size=12.5, fill="#d6d6d6")
    s.save("arquitectura/flujo_triaje.svg")


# ------------------------------------------------------------------------------------------------ organización del equipo
def organizacion():
    s = Svg(1100, 760, "Organización del equipo: colaboración horizontal entre tres integrantes")
    s.text(40, 46, "Cómo nos organizamos", size=24, weight=700)
    s.text(40, 72, "Tres integrantes al mismo nivel, sin jefe ni subordinados. El proyecto está en el centro porque es el resultado de los tres.",
           size=14, fill=MUTED)
    cx, cy = 550, 390
    pts = [(550, 160), (270, 590), (830, 590)]
    # conexiones entre integrantes (bidireccionales)
    import math

    def edge(a, b, r=78):
        (x1, y1), (x2, y2) = a, b
        d = math.hypot(x2 - x1, y2 - y1)
        ux, uy = (x2 - x1) / d, (y2 - y1) / d
        s.arrow(x1 + ux * r, y1 + uy * r, x2 - ux * r, y2 - uy * r, both=True, sw=2)

    edge(pts[0], pts[1]); edge(pts[0], pts[2]); edge(pts[1], pts[2])
    labels = [((pts[0][0] + pts[1][0]) / 2 - 130, (pts[0][1] + pts[1][1]) / 2 - 6, ["ideas y propuestas"]),
              ((pts[0][0] + pts[2][0]) / 2 + 26, (pts[0][1] + pts[2][1]) / 2 - 6, ["revisión del código", "y del criterio"]),
              (550, 650, ["integración, pruebas y decisiones técnicas"])]
    for x, y, lines in labels:
        for k, ln in enumerate(lines):
            s.text(x, y + k * 18, ln, size=13.5, fill=MUTED, anchor="middle" if x == 550 else "start", italic=True)
    # conexiones con el proyecto
    for (x, y) in pts:
        d = math.hypot(cx - x, cy - y)
        ux, uy = (cx - x) / d, (cy - y) / d
        s.arrow(x + ux * 76, y + uy * 76, cx - ux * 104, cy - uy * 104, dash="5 5", sw=1.4)
    # integrantes
    for (x, y), name in zip(pts, EQUIPO):
        s.add(f'<circle cx="{x}" cy="{y}" r="72" fill="{PAPER}" stroke="{INK}" stroke-width="2"/>')
        s.text(x, y - 4, name, size=16, weight=700, anchor="middle")
        s.text(x, y + 18, "Ingeniería Informática", size=12, fill=MUTED, anchor="middle")
    # proyecto
    s.add(f'<circle cx="{cx}" cy="{cy}" r="100" fill="{INK}"/>')
    s.text(cx, cy - 18, "Tarvia SOC", size=19, weight=700, fill=PAPER, anchor="middle")
    s.text(cx, cy + 6, "triaje N1 con IA", size=14, fill="#d6d6d6", anchor="middle")
    s.text(cx, cy + 32, "hackathon DTT-UAB", size=12, fill="#d6d6d6", anchor="middle")
    # franja inferior
    s.rect(40, 690, 1020, 48, fill=FOG, stroke=FOG, r=10)
    s.text(550, 720, "Los tres en todas las fases: análisis del reto · diseño · implementación · integración · pruebas · demo y defensa",
           size=14, weight=600, anchor="middle")
    s.save("organizacion/organizacion_equipo.svg")


# ------------------------------------------------------------------------------------------------ flujo de trabajo (git)
def flujo_trabajo():
    s = Svg(1240, 720, "Flujo de trabajo y desarrollo")
    s.text(40, 46, "Cómo se desarrolló el proyecto", size=24, weight=700)
    s.text(40, 72, "Arriba, las fases de trabajo. Abajo, lo que registra el historial de git (fechas y horas reales de los commits).",
           size=14, fill=MUTED)
    phases = ["Análisis del reto", "Propuesta de solución", "Desarrollo del motor", "Integración y web", "Pruebas y revisión", "Demo y defensa"]
    descs = [["Dataset, política del SOC,", "runbooks y niveles del reto"], ["Sistema experto auditable", "+ LLM que explica"],
             ["Investigadores por regla,", "matriz, correlación"], ["API, interfaz, tiempo real,", "Vigía, defensa"],
             ["Tests de regresión y", "sintéticos, revisión cruzada"], ["Modo demo, SIEM y tickets", "en directo"]]
    w, gx = 184, 15
    for i, (p, d) in enumerate(zip(phases, descs)):
        x = 40 + i * (w + gx)
        s.box(x, 100, w, 96, p, d, dark=(i == 5), size=14)
        if i < 5:
            s.arrow(x + w, 148, x + w + gx - 1, 148)
    s.path("M 928 196 V 226 H 530 V 199")
    s.text(729, 246, "iteración: cada prueba o revisión devolvía cambios al motor y a la web", size=12.5, fill=MUTED, anchor="middle", italic=True)

    # línea temporal de commits
    s.text(40, 296, "LO QUE REGISTRA GIT", size=12, weight=700, fill=MUTED)
    y0 = 430
    s.add(f'<line x1="60" y1="{y0}" x2="1180" y2="{y0}" stroke="{INK}" stroke-width="2"/>')
    events = [
        (70, "7 nov · 15:38", ["Primer commit: el sistema base", "(motor, correlación, investigación,", "API y web; 12.534 líneas)"], True),
        (290, "7 nov · 16:38–18:34", ["Tiempo real, panel con KPIs,", "Vigía con el LLM de la UAB,", "carga de Defensa y demo guiada"], False),
        (520, "7 nov · 21:48", ["«Revisión de los compañeros:", "cifras honestas y criterio", "fiel a la política»"], True),
        (740, "7 nov · 22:28–22:41", ["Puerta de evidencia, tiempo", "real sin fugas de futuro,", "Vigía honesto"], False),
        (960, "8 nov · 08:54–14:09", ["Modo demo, SIEM en directo,", "chat con Vigía y tickets", "en tiempo real"], True),
    ]
    for x, when, lines, up in events:
        s.add(f'<circle cx="{x + 10}" cy="{y0}" r="7" fill="{INK}"/>')
        ty = y0 - 98 if up else y0 + 34
        s.add(f'<line x1="{x + 10}" y1="{y0}" x2="{x + 10}" y2="{ty + (88 if up else -12)}" stroke="{GRAY}" stroke-width="1.2"/>')
        s.text(x, ty, when, size=13.5, weight=700)
        for k, ln in enumerate(lines):
            s.text(x, ty + 20 + k * 18, ln, size=12.5, fill=MUTED)
    s.text(1180, y0 + 140, "2 dic: el README pasa a apuntar a este repositorio", size=12.5, fill=MUTED, anchor="end")
    s.rect(40, 610, 1160, 78, fill=FOG, stroke=FOG, r=10)
    s.text(60, 638, "34 commits entre el 7 y el 8 de noviembre de 2026 (y uno el 2 de diciembre).", size=13.5, weight=600)
    s.text(60, 662, "El primer commit ya trae el sistema base: el historial refleja sobre todo la fase final de integración, pruebas y preparación", size=12.5, fill=MUTED)
    s.text(60, 680, "de la demo. El trabajo anterior al primer commit no está en git.", size=12.5, fill=MUTED)
    s.save("organizacion/flujo_trabajo.svg")


# ------------------------------------------------------------------------------------------------ gráficos de resultados
def hbar_chart(rel, title, subtitle, rows, note, width=1000, unit_total=None):
    """Barras horizontales con etiqueta directa. rows: (etiqueta, valor, texto_valor, oscuro)."""
    bar_x, bar_w, row_h = 330, 470, 54
    h = 130 + len(rows) * row_h + 60
    s = Svg(width, h, title)
    s.text(40, 44, title, size=21, weight=700)
    s.text(40, 68, subtitle, size=13.5, fill=MUTED)
    vmax = max(v for _, v, _, _ in rows)
    y = 106
    for label, v, vtxt, dark in rows:
        s.text(40, y + 23, label, size=14, weight=600)
        s.add(f'<rect x="{bar_x}" y="{y + 8}" width="{bar_w}" height="20" rx="4" fill="{FOG}"/>')
        bw = max(4, bar_w * v / vmax)
        s.add(f'<rect x="{bar_x}" y="{y + 8}" width="{bw:.1f}" height="20" rx="4" fill="{INK if dark else GRAY}"/>')
        s.text(bar_x + bar_w + 16, y + 23, vtxt, size=14, weight=600)
        y += row_h
    s.text(40, y + 26, note, size=12.5, fill=MUTED)
    s.save(rel)


def resultados():
    m = json.load(open(os.path.join(ROOT, "out", "metrics.json"), encoding="utf-8"))
    hd = m["headline"]
    n = hd["alertas"]
    hbar_chart("resultados/destino_alertas.svg", f"Qué pasa con las {num(n)} alertas",
               "Cada alerta acaba en uno de estos tres sitios. Negro: llega a una persona del N2. Gris: lo resuelve o documenta la IA.",
               [("Cerradas por la IA con su argumento", hd["alertas_cerradas_sin_humano"],
                 f'{num(hd["alertas_cerradas_sin_humano"])}  ({pct(hd["pct_alertas_cerradas_sin_humano"])})', False),
                ("Documentadas sin escalar", hd["alertas_documentadas_sin_escalar"],
                 f'{num(hd["alertas_documentadas_sin_escalar"])}  ({pct(hd["pct_alertas_documentadas_sin_escalar"])})', False),
                ("Suben al N2", hd["alertas_en_tickets_escalados"],
                 f'{num(hd["alertas_en_tickets_escalados"])}  ({pct(100 - hd["pct_alertas_sin_escalar"])})', True)],
               "«Documentadas sin escalar» son verdaderos positivos sin efecto (bloqueados) o campañas: van a la revisión diaria en lote. Fuente: out/metrics.json.")
    hbar_chart("resultados/tickets.svg", f"De {num(n)} alertas a {hd['tickets']} tickets",
               f"Agrupación de soc/correlate.py. {hd['tickets_escalados']} tickets suben al N2 y {hd['informes_de_incidente']} llevan informe de investigación.",
               [("Incidentes", hd["incidentes"], str(hd["incidentes"]), True),
                ("Lotes de ruido", hd["lotes_de_ruido"], str(hd["lotes_de_ruido"]), False),
                ("Tickets individuales", hd["tickets_individuales"], str(hd["tickets_individuales"]), False)],
               "Un incidente junta las alertas del mismo ataque; un lote junta ruido con la misma explicación. Fuente: out/metrics.json.")
    sev = m["alert_severity"]
    order = [("critical", "Crítica"), ("high", "Alta"), ("medium", "Media"), ("low", "Baja"), ("informational", "Informativa")]
    hbar_chart("resultados/severidad_final.svg", "Severidad final que asigna el sistema a cada alerta",
               "Después de aplicar la matriz de la política con la criticidad real del activo o la identidad.",
               [(lab, sev.get(k, 0), num(sev.get(k, 0)), k in ("critical", "high")) for k, lab in order],
               "La severidad de la regla del SIEM no es la final: la mayoría del ruido baja a informativa. Fuente: out/metrics.json.")


if __name__ == "__main__":
    arquitectura()
    flujo_triaje()
    organizacion()
    flujo_trabajo()
    resultados()
