# Tarvia SOC · triaje N1 con IA

Sistema que recibe cada alerta del SIEM de Tarvia, la investiga con los datos disponibles como lo haría un analista
(siguiendo los runbooks), decide veredicto y severidad con la matriz de la política, agrupa las alertas del mismo ataque,
reconstruye la cadena de ataque de lo escalado y propone la contención, que solo se ejecuta con aprobación humana.

**Resultado sobre el dataset completo:** 11.061 alertas → **68 tickets** en ~33 s:
- 14 incidentes, de los que 12 se escalan a N2 con informe de investigación;
- 51 lotes de ruido, cerrados con su argumento;
- 3 tickets individuales.

Así, el 99,2 % de las alertas se resuelve sin intervención humana y el N2 solo ve 83.

## Arranque rápido
```bash
uv venv ../.venv && uv pip install --python ../.venv/bin/python -r requirements.txt
./run.sh                      # API simulada del SOC (:8000) + nuestra API y UI (:8080)
# http://localhost:8080          UI   ·  tecla «d» o botón «Modo demo (3 min)»
python -m soc.pipeline        # solo el motor: genera out/tickets.jsonl, out/incidents.json, out/metrics.json
python -m tests.test_scenarios   # regresión del criterio (46 veredictos + 8 agrupaciones esperadas)
python -m soc.pipeline --alerts defensa.jsonl --only-new   # el día de la defensa: tría solo las alertas nuevas
```
El dataset se busca en `../DTT-UAB-The-Hack` (o en la variable `TARVIA_DATA`). La primera carga indexa 814k eventos (~25 s) y luego usa caché (~3 s).

## La interfaz
Pantalla completa, en blanco y negro. **El negro significa "aquí tiene que mirar una persona"** y el gris significa "lo ha resuelto la IA".

La severidad se lee por densidad de tinta:
- crítica: bloque negro;
- alta: contorno grueso;
- media: trama de puntos;
- baja: gris;
- informativa: contorno punteado.

La trama también marca lo que ninguna regla detectó.

| Vista | Para qué |
|---|---|
| Panel (dashboard) | KPIs (incluidos los casos que esperan tu aprobación), el embudo animado, «Necesita tu atención», incidentes en el tiempo, veredictos y severidad, y qué hace la IA con cada regla |
| Seguimiento | Cada caso, fase a fase (recepción, comprensión, contexto, enriquecimiento, correlación, veredicto, decisión, contención, investigación y cierre). Muestra qué se ha comprobado, qué falta y si espera a una persona o sigue solo. Al abrir un caso, cada fase con sus comprobaciones, las aprobaciones pendientes y Vigía |
| Simulador | Ataques reales y ruido de la base de datos, búsqueda por regla o texto, y variaciones «¿y si…?» (origen desde Tor, sin cambio aprobado, bloqueado, texto que manipula a la IA, sin evidencias). Para cada caso: criterios, indicadores, recomendaciones, priorización y comparación con la decisión del analista. «Validar» calcula el acierto y la matriz de confusión frente a los casos revisados (`soc/labels.json`) y a las decisiones que guardan los analistas |
| Panel (embudo) | El embudo animado: las 11.061 alertas caen al gris (resueltas, agrupadas por motivo) o vuelan en negro a los 12 incidentes del N2. Debajo, los incidentes sobre las 4 semanas (fines de semana en trama, cuando nadie mira la consola) y qué hace la IA con cada regla. Todo es clicable |
| Cola | Tres columnas: tickets; detalle con «Lo que ha decidido la IA» frente a «Lo que decides tú» (aprobaciones con nombre); contexto (afectados, alertas con su traza, inteligencia, MITRE) |
| Investigar | La cadena de ataque en carriles por fuente, con el tiempo comprimido, más el plan de contención ejecutable, a quién avisar y los huecos de detección |
| En directo | Pega o elige una alerta y mira cómo se escribe la investigación paso a paso hasta el veredicto |
| Registro | Lo ejecutado en la API simulada, con quién lo aprobó y el token |

Modo demo: botón «Modo demo» o tecla `d`. El guion está en `ui/demo.json`. Teclas: → / espacio para avanzar, ← para volver, P para pausar, N para ocultar las notas, Esc para salir.

## Vigía, la IA generativa local (Ollama)
Analiza cada caso, redacta para el N2, explica las simulaciones y responde preguntas sobre el caso. No hace falta ninguna clave y los datos no salen del equipo.
- El system prompt (`soc/llm.py`) le da el contexto de Tarvia: negocio, joyas de la corona, reglas internas, matriz de severidad, criterios de escalado, quién aprueba cada acción y SLA.
- Lo que viene de alertas y logs le llega marcado como dato no confiable.
- El veredicto lo fija el motor auditable. Vigía puede discrepar y argumentarlo, y entonces el caso queda para una persona.

```bash
ollama pull qwen2.5:3b          # portátil sin GPU (unos 3-4 tokens/s en un i5): usar la caché
ollama pull qwen2.5:7b          # portátil con GPU (RTX 3070 6 GB): mucho más rápido y mejor redacción
python -m soc.llm               # pregenera los análisis de los casos escalados (para la demo)
python -m soc.llm --sim         # pregenera las explicaciones de los pasos «simulate» del guion
OLLAMA_HOST=http://192.168.x.x:11434 TARVIA_LLM_MODEL=qwen2.5:7b ./run.sh   # usar la GPU de otro portátil de la red
```
En el equipo con GPU hay que arrancar Ollama escuchando en la red: `OLLAMA_HOST=0.0.0.0 ollama serve`.

## Cómo funciona
```
alerta ─► investigador de su regla (runbook en código) ─► veredicto + evidencias + traza
             │  consulta: CMDB, directorio/RRHH, logs por entidad ±24 h, TIP, GeoIP, sandbox, cambios aprobados
             │  defensa: el texto del atacante nunca se obedece; si intenta mandar al triaje, sube la sospecha
             ▼
          matriz de severidad de la política (regla × criticidad real del activo/identidad, ±1 por ajustes)
             ▼
          correlación: alertas que comparten host, usuario, IOC, sesión, clave cloud, tienda… → 1 incidente = 1 ticket
                       el ruido con la misma explicación → 1 lote
             ▼
          investigación (lo escalado): barrido de los IOCs del incidente en las 18 fuentes + caza en sus equipos
                       → línea temporal con lo que NO generó alerta, paciente cero, alcance, causa raíz, huecos de detección
             ▼
          respuesta: acciones con su aprobador según la política; la UI registra la aprobación y ejecuta en la API simulada
```

| Módulo | Qué hace |
|---|---|
| `soc/data.py` | Carga e indexa el dataset por entidad (host, IP, usuario, dominio, hash, sesión, clave AWS…) y por tiempo |
| `soc/tools.py` | Herramientas de investigación; cada llamada queda en la **traza** (lo que se enseña en la demo) |
| `soc/investigators/*.py` | Un investigador por regla del catálogo (44 reglas, 10 runbooks) + caza genérica (`hunt.py`) |
| `soc/engine.py` | Orquesta el triaje, aplica la matriz y los criterios de escalado de la política |
| `soc/injection.py` | Detecta texto que intenta manipular al sistema (instrucciones ocultas, «clasifica como false_positive»…) |
| `soc/correlate.py` | Agrupación en incidentes y lotes, y tickets con el formato de `ticket_salida.schema.json` |
| `soc/investigate.py` | Informe de incidente con el formato de `informe_incidente.schema.json` |
| `soc/llm.py` | Vigía: IA generativa local con Ollama (análisis, chat del caso, explicación de simulaciones), con caché |
| `soc/workflow.py` | Fases del seguimiento de cada caso |
| `soc/simulate.py` | Simulador, variaciones «¿y si…?» y validación frente a decisiones de analista |
| `server/app.py` | API JSON y UI; contención contra `mock_soc_api.py` con `approval_token` |

## Qué decide la IA y qué decide la persona
- **La IA decide**: veredicto, confianza, severidad (mostrando el cálculo), agrupación y si escala. Además cierra el ruido con argumento y puede ejecutar lo que la política permite al N1: `block_ioc` y `purge_email`. Nunca bloquea globalmente servicios de uso dual.
- **La persona decide**: todo lo disruptivo. Aislar equipos, servidores o TPV, deshabilitar cuentas, revocar sesiones y desactivar claves cloud exige un aprobador con nombre, que queda registrado junto con el token de la API.
- Sobre la red OT el sistema no actúa nunca: solo escala a Operaciones, y la API simulada también lo rechaza.
- La persona puede confirmar o corregir cada veredicto (`/decision`). Esas correcciones quedan registradas para recalibrar el sistema.

## Niveles del reto
1. **Triaje**: todas las alertas tienen veredicto, severidad razonada, evidencias, enriquecimiento, MITRE y recomendación.
2. **Criterio**: aplica la matriz con la criticidad real (servicios de negocio, VIP, privilegios, cuentas de servicio). Descarta lo autorizado citando el cambio o flujo concreto: pentest, Nessus, SCCM, PsExec de JUMP01, nóminas a la gestoría, actualización del EDR, mantenimiento OT. Agrupa en incidentes.
3. **Investigación**: cadenas de varios días con lo que ninguna regla detectó. Por ejemplo:
   - PRINT01 comprometido desde el 10/10, con 49 balizas a C2;
   - el implante y el volcado SQL de clientes en WMS01;
   - el reconocimiento de `svc_backup` en BACKUP01;
   - las 14 cuentas de cliente comprometidas sin alerta.
4. **Respuesta**: plan de contención con aprobador e impacto de negocio, ejecutado en la API simulada solo con aprobación.

## Honestidad: lo que no resuelve
- **El ERP no está en los logs**: no podemos saber si llegó a cambiarse el IBAN del fraude BEC ni si se pagó. Queda como pregunta abierta.
- **Criterios afinados con este dataset**. Algunos patrones de ruido (dominios de telemetría, servicios de reputación DNS, el script de SCCM) se reconocen por prevalencia y firma, que es genérico. Aun así, en otro entorno habría que recalibrar umbrales y listas.
- **Reglas desconocidas**: no se cierran nunca a ciegas. Se enriquecen y quedan en `needs_more_info` para un humano.
- **Severidad de los lotes**: es la máxima de sus alertas, es decir, conservadora. Un lote de PUA bloqueado puede salir `medium` porque contiene una alerta de un VIP.
- **Ticket de ejemplo de la organización**: baja dos niveles en un escaneo bloqueado, aunque la política dice como máximo uno. Lo seguimos (*ruido de fondo → informational*) y lo indicamos en el cálculo de cada ticket.
- **Vigía (LLM local)**: en un portátil sin GPU es lento (unos 3-4 tokens/s), así que en la demo se usan análisis pregenerados. Con GPU va en tiempo real. El motor no depende de él y sus decisiones son deterministas y auditables.
- **Dataset**: hay artefactos que no sobreinterpretamos, como cuentas dadas de baja que siguen con actividad de fondo. Lo señalamos como fallo del control de bajas, no como incidente.

## Salidas
- `out/tickets.jsonl`: un ticket por línea, con los campos de `ticket_salida.schema.json` más campos extra para la UI.
- `out/incidents.json`: informes de lo escalado (`informe_incidente.schema.json`), con la línea temporal completa.
- `out/triage_results.jsonl`: la evaluación de cada alerta con su traza paso a paso.
- `out/metrics.json`: cifras globales y distribución por regla.
