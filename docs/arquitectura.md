# Arquitectura

> [Volver al README](../README.md) · Palabras técnicas: [glosario](glosario.md)

## Las partes del proyecto

| Carpeta | Qué es |
|---|---|
| `soc/` | **El motor.** Toda la lógica: leer los datos, revisar las alertas, agruparlas, investigar y hablar con el LLM. Funciona solo, sin la web |
| `server/` | **El servidor** (FastAPI). Arranca el motor y pasa los resultados a la web |
| `ui/` | **La web.** Un HTML y un JavaScript, sin frameworks |
| `tests/` | **Las pruebas** |

Aparte, hace falta el **dataset del reto** en la carpeta de al lado ([cómo conseguirlo](../data/README.md)). La **API simulada**,
que "ejecuta" las acciones como aislar un equipo, también viene con el dataset.

![Arquitectura](../images/arquitectura/arquitectura.svg)

## Qué hace cada fichero del motor (`soc/`)

| Fichero | Qué hace |
|---|---|
| `data.py` | Lee todo el dataset y lo ordena por equipo, usuario, IP, fecha…, para que buscar sea muy rápido. Lo guarda en `out/cache/` y así el siguiente arranque tarda segundos |
| `tools.py` | Las "herramientas" para consultar los datos. Cada consulta se apunta en una **traza**, que es lo que se ve en la web |
| `engine.py` | El jefe de orquesta: lleva cada alerta por todos los pasos y decide |
| `investigators/` | Un investigador por cada tipo de alerta (44 en total), agrupados según los 10 runbooks: identidad, correo, ordenadores, red, web, cloud, y datos/IA/OT. `common.py` tiene comprobaciones que se repiten y `hunt.py` busca cosas raras en los logs |
| `policy.py` | Las normas del equipo de seguridad de Tarvia pasadas a código (la tabla que dice lo grave que es cada cosa) |
| `injection.py` | Detecta textos del atacante que intentan dar órdenes a la IA |
| `model.py` | Cómo se guarda el resultado de revisar una alerta |
| `correlate.py` | Agrupa las alertas en tickets |
| `investigate.py` | Para los casos graves, reconstruye el ataque paso a paso |
| `priority.py` | Calcula la prioridad de 0 a 100 |
| `pipeline.py` | Ejecuta todo de golpe y guarda los resultados en `out/` |
| `llm.py` | Vigía: habla con el LLM y guarda los textos que ya ha escrito |
| `replay.py` | La vista "tiempo real": repite las cuatro semanas en orden |
| `simulate.py` | El simulador: probar casos y cambiarlos («¿y si viniera de Tor?») |
| `workflow.py` | En qué paso está cada caso |
| `checklist.py` | Las 10 comprobaciones de un N1 que se ven en la demo |
| `defensa.py` | Cargar alertas nuevas el día de la presentación |
| `timeutil.py` | Las fechas (los logs van en hora UTC y la empresa está en Madrid) |

**Servidor (`server/`):** `app.py` tiene la API (unas 50 rutas, ver [API](API.md)), `live_desk.py` abre los tickets de las alertas
que llegan en directo y `siem_link.py` se conecta a un SIEM de verdad si hay uno.

## Cómo se comunican

- **Web ↔ servidor:** la web pide los datos a la API en JSON. Los textos de Vigía llegan poco a poco (*streaming*).
- **Servidor ↔ motor:** están en el mismo programa. El servidor usa directamente el código de `soc/`.
- **Servidor → API simulada** (puerto 8000): solo para las acciones. Primero pide un permiso con el nombre de quien lo aprueba y
  después ejecuta la acción.
- **Vigía → LLM:** por internet al LLM de la UAB, o a Ollama en el propio portátil. Si uno falla, prueba con el otro.
- **SIEM → servidor** (opcional, puerto 8099): si hay un SIEM conectado, cada alerta nueva se revisa al momento.

## El camino de una alerta

![Recorrido de una alerta](../images/arquitectura/flujo_triaje.svg)

1. Al arrancar, se carga el dataset (la primera vez tarda 1 o 2 minutos).
2. Cada alerta pasa por los pasos 1 a 6 del dibujo y sale con su decisión, gravedad, pruebas y traza.
3. Se agrupan en tickets y se les pone prioridad.
4. Los ataques graves se investigan a fondo.
5. Todo se guarda en `out/` y se ve en la web.
6. Desde la web, una persona aprueba (o no) las acciones, confirma o corrige decisiones y puede preguntar a Vigía.

## Qué genera (`out/`)

| Fichero | Qué tiene |
|---|---|
| `tickets.jsonl` | Un ticket por línea |
| `incidents.json` | El informe de cada ataque grave, con todos sus pasos |
| `metrics.json` | Las cifras generales |
| `triage_results.jsonl` | El resultado de cada alerta con su traza (no se sube a git porque se regenera) |
| `llm_cache.json` | Textos de Vigía ya escritos, para la demo |

## Tecnologías

| Tecnología | Para qué | Por qué |
|---|---|---|
| **Python 3.12** | Motor, servidor y pruebas | El motor casi solo usa lo que trae Python. La única librería externa que necesita es `requests`, para hablar con el LLM |
| **FastAPI + Uvicorn** | El servidor | Se monta con poco código y deja enviar texto poco a poco |
| **HTML + CSS + JavaScript** | La web | Sin frameworks, así no hay que compilar nada |
| **LLM de la UAB (`ornith`)** | Vigía | El que daba la hackathon. Tarda unos 2 s por respuesta |
| **Ollama (`qwen2.5:1.5b`)** | Vigía, plan B | Funciona sin internet |
| **uv** | Instalar Python y las librerías | Así a todos nos salen las mismas versiones |

Siguiente: [Metodología](metodologia.md)
