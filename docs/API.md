# API para la interfaz (contrato estable)

Base: `http://localhost:8080`. Todo es JSON. La UI actual (`ui/`) es solo un cliente de esta API. Se puede rehacer entera sin tocar el motor.

| Método y ruta | Devuelve |
|---|---|
| `GET /api/summary` | `headline` (alertas, tickets, incidentes, escalados, `alertas_cerradas_sin_humano` y su %, `alertas_documentadas_sin_escalar` y su %, `alertas_en_tickets_escalados`, `pct_alertas_sin_escalar`, segundos), `verdicts`, `by_rule`, `escalated[]`, `mock_api` (bool), `llm` (bool) |
| `GET /api/tickets?kind=&severity=&verdict=&q=&escalated=&min_priority=&sort=priority` | `{total, items[]}`. Cada item es un resumen del ticket: `ticket_id, kind (incident/batch/single), title, verdict, confidence, severity, n_alerts, escalate, escalate_to, has_report, executed, manipulation, human, priority` (0–100) y, en los tickets en directo, `live` (siem/manual), `opened_at, updated_at, state`. `q` busca también por número de ticket. `min_priority` filtra y `sort=priority` ordena de más a menos prioritario |
| `GET /api/workflow?filter=` y `GET /api/dashboard` | Los casos llevan `priority` (0–100) y salen ordenados por ella. «Siguiente por prioridad real» es el de mayor prioridad que necesita a una persona |
| `GET /api/priority/levels` | Los 5 niveles de criticidad: `severity, name, from, to` (franja de prioridad), `sla, what` |
| `GET /api/tickets/{id}` | El ticket completo (esquema de `ticket_salida` + `evidence[].kind` malicious/context, `injection[]`, `notify[]`, `executed_actions[]`, `human_decisions[]`) + `alerts[]` (resumen por alerta). Los tickets en directo añaden `source, number, opened_at, updated_at, state, history[{t, kind, what}]` y, si se fusionó, `merged_into` |
| `GET /api/alerts/{alert_id}` | La evaluación completa: `priority {score, band, factors[{factor, points, max, detail}]}`, `verdict, severity, severity_rationale, reasoning[], findings[], enrichment[], trace[]` (cada paso: `tool, args, summary, n, refs, ms`), `raw_alert`, `runbook_text`, `ticket_id` |
| `GET /api/incidents` | Lista de informes: `incident_id, ticket_id, title, severity, patient_zero, stats{timeline_events, unalerted_events}` |
| `GET /api/incidents/{ticket_id}` | El informe (esquema de `informe_incidente`). La `timeline[]` lleva `local, source, event_id, description, mitre, alerted (bool)` |
| `POST /api/triage` | Cuerpo: una alerta, una lista o `{alerts:[...]}`. Devuelve `{assessments[], tickets[]}` (triaje en directo con traza). Cada alerta abre un ticket `TKT-LIVE-NNNN` o se suma a uno abierto; cada ticket lleva `new` (true si lo ha abierto esta llamada) |
| `GET /api/tickets/feed?since=N` | Cambios en los tickets en directo desde la revisión `N`: `{boot, rev, open, total, events[]}`. Cada evento: `rev, t, type` (nuevo/actualizado/fusionado/retirado), `ticket_id, title, severity, verdict, escalate, state, n, lines[]` (qué ha cambiado, en texto; vacío si no hay nada que avisar), `merged_into`. Si cambia `boot`, el servidor se ha reiniciado: vuelve a pedir desde la `rev` que devuelve |
| `GET /api/sample-alerts?n=` | Alertas de la muestra de desarrollo para la demo |
| `POST /api/tickets/{id}/actions` | Cuerpo: `{index, approver}`. Si la acción requiere aprobación y no hay `approver`, devuelve 400. Si lo hay, pide el `approval_token` a la API simulada y ejecuta |
| `POST /api/tickets/{id}/decision` | Cuerpo: `{decision: confirm/reject, verdict, analyst, note}`. Registra la decisión humana |
| `POST /api/demo/reset` | Quita los tickets de prueba de «En directo» (con sus informes y alertas); los del SIEM en directo se quedan. **No toca la auditoría**: el registro de acciones y las decisiones son de solo añadir |
| `GET /api/actions` | Registro de acciones (más recientes primero), cuadrado con `GET /containment/log` de la API simulada: lo que conste allí y falte aquí se recupera con `recovered: true` |

Enlaces directos de la UI:
- `/?t=TKT-INC-0004` abre un ticket.
- `/?r=TKT-INC-0004` abre un informe.
- `/?a=ALR-...` abre una alerta.
- `/?v=incidents` abre una pestaña concreta.
- `/?demo` arranca el modo demo.

El modo demo recorre, una por pantalla, las alertas cargadas en Defensa (`GET /api/defensa/demo`). Si no hay ninguna cargada, no arranca y abre Defensa.

## SIEM en directo
| Endpoint | Qué hace |
|---|---|
| `GET /api/siem` | `{url, connected, since, error, events, triaged, last, alerts, items[]}`. Cada item es una alerta del SIEM con lo que ha concluido la IA del SOC: `alert_id, created_at, rule_id, siem_rule_name, src, siem_severity, siem_score, updates, triaged` y, si ya está triada, `verdict, severity, title, confidence, priority, escalate, ticket_id`. La más reciente primero |
| `GET /api/siem/{alert_id}` | La alerta triada, como `/api/triage`: `{assessments:[…con traza], tickets:[…], siem:{la alerta tal como la dio el SIEM}}`. 404 si aún no está triada |

## Alertas de la defensa
| Endpoint | Qué hace |
|---|---|
| `GET /api/defensa` | `{loaded:false, sources[], logs[]}` si no hay nada cargado. Si lo hay: `{loaded, loaded_at, seconds, items[], tickets[], sources[], logs[]}`. Cada item lleva `alert_id` (con `-DEF` si el ID ya existía en el dataset), `original_id, order, rule_id, rule_name, created_at, title, verdict, confidence, severity, escalate, escalate_to, ticket_id (TKT-DEF-xx), related[] ({ticket_id, keys[]}), dataset_twin, triage_ms, injection, questions[]` |
| `POST /api/defensa` | Cuerpo: el fichero tal cual (JSONL, lista JSON u `{alerts:[...]}`). Tría, agrupa, relaciona con lo conocido y guarda en `out/defensa/`. Sustituye la carga anterior. 400 con el motivo si el formato no es válido |
| `POST /api/defensa/logs?name=edr_events.jsonl` (o `?src=edr_events`) | Cuerpo: logs nuevos (JSONL o CSV con cabecera). Devuelve `{src, rows, added, duplicated}`. Primero los logs y después las alertas |
| `POST /api/defensa/ensayo` | Carga `demo/ensayo_10.jsonl` (10 alertas reales del dataset) como si fueran las de la defensa |
| `GET /api/defensa/demo` | Lo que usa la demo guiada. Por alerta, lo mismo que `GET /api/defensa` más `summary, reasoning[], findings[], trace[], mitre[], facts, raw` (la alerta tal como llegó), `severity_rationale, rule_severity, escalate_reason`. También lleva `checks[]` (10 pasos: `n, title, guide, state ok/warn/crit/na, line, datum, reduces, n1_min`), `n1_min` total, `actions[]` (`label, target, approver, why`) y `review` |
| `POST /api/defensa/review` | Cuerpo: `{alert_id, agree: true}` o `{alert_id, agree: false, verdict, note}`, o `{alert_id, clear: true}`. Guarda la revisión humana en `out/defensa/revisiones.json` |
| `DELETE /api/defensa` | Quita las alertas de la defensa y los logs guardados. Los eventos ya cargados siguen en memoria hasta que reinicies |


---

## Anexo: endpoints que no estaban en este documento

*Añadido al reorganizar el repositorio (diciembre de 2026), a partir de `server/app.py`. El resto de este documento es el original.*

**Corrección:** se ha quitado de la tabla de arriba el endpoint `POST /api/tickets/{id}/llm-review`, que estaba documentado pero
no existe en `server/app.py`. La segunda opinión de la IA la da Vigía con las rutas `/api/llm/...` de abajo.

| Método y ruta | Qué hace |
|---|---|
| `GET /api/overview` | Datos compactos para el embudo y la línea de tiempo del panel: una fila por alerta |
| `GET /api/llm/status` | Si Vigía está disponible, con qué modelo y, si no, por qué |
| `GET /api/llm/config` · `POST /api/llm/config` | Configuración de Vigía. El POST cambia en caliente el modo (`{"mode": "local" \| "api"}`) o el modelo |
| `GET /api/llm/analyze/{tid}` | Vigía analiza el caso en directo (texto en *streaming*). Con `?cached=true` devuelve el último análisis guardado |
| `POST /api/llm/chat/{tid}` | Cuerpo: `{question, history}`. Respuesta de Vigía sobre el caso, en *streaming*. 503 si no hay IA disponible |
| `POST /api/llm/alert` | Nota de Vigía sobre una alerta, escrita en directo. El texto guardado solo sale con `?cached=true` o si la IA no está disponible (y lo dice) |
| `POST /api/llm/sim` | Cuerpo: `{item}` (un resultado del simulador). Vigía explica la simulación; usa la caché si ya existe |
| `GET /api/replay/status` | Estado de la preparación de la vista de tiempo real (`ready`, `progress`) |
| `GET /api/replay/timeline` | Datos de la reproducción en tiempo real. 409 mientras se prepara |
| `GET /api/replay/events?t0=&t1=&limit=` | Eventos de log entre dos instantes (como mucho 7 días y 200 eventos) |
| `GET /api/replay/alert/{aid}?at=arrival` | La alerta triada tal como se vio al llegar, más el resultado final para compararlo |
| `GET /api/workflow/{tid}` | Seguimiento de un caso, fase a fase |
| `GET /api/autonomy` · `POST /api/autonomy` | Modo de la IA. El POST lo cambia (`{"mode": "auto" \| "asistido" \| "manual"}`); en `auto` ejecuta en ese momento las acciones del N1 pendientes |
| `GET /api/sim/scenarios` | Casos reales del simulador (ataques y ruido habitual) |
| `GET /api/sim/mutations` | Las variaciones «¿y si…?» disponibles |
| `GET /api/sim/search?rule=&q=&n=` | Busca alertas del dataset por regla o texto |
| `POST /api/sim/run` | Cuerpo: `{alert_ids}` o `{alerts}`, y opcionalmente `mutation`. Tría y devuelve los resultados del simulador |
| `POST /api/sim/mutate` | Cuerpo: `{alert, mutation}`. Devuelve la alerta modificada |
| `GET /api/sim/labels` · `POST /api/sim/labels` | Decisiones de analista de referencia (`soc/labels.json` + `out/analyst_labels.jsonl`). El POST guarda una nueva |
| `POST /api/sim/validate` | Compara la IA con las decisiones de referencia (matriz de confusión). Con `{"sample": N}` añade N alertas al azar |
| `GET /api/export/tickets.jsonl` · `GET /api/export/incidents.json` | Descarga de los ficheros de salida |
