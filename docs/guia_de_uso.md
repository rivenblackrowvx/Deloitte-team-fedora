# Guía de uso

> [Volver al README](../README.md) · Para instalarlo: [Instalación](instalacion.md) · Palabras técnicas: [glosario](glosario.md)

Las capturas son reales, de la aplicación funcionando con el dataset. Se hicieron sin LLM conectado, por eso Vigía sale como
«Ollama apagado».

## Cómo leer la web

Es toda en blanco y negro a propósito:

- **Negro** = «esto lo tiene que mirar una persona».
- **Gris** = «lo ha resuelto la IA».

La gravedad se ve por lo "lleno" que está el cuadradito: **crítica** negro entero, **alta** borde gordo, **media** puntos,
**baja** gris, **informativa** borde de puntos.

## Las pantallas

| Pantalla | Para qué sirve |
|---|---|
| **Panel** | Lo siguiente que hay que atender, el modo de la IA (Auto, Asistido o Manual) y las cifras principales |
| **Defensa** | Cargar alertas nuevas (las del día de la presentación) y verlas una a una |
| **Tiempo real** | Repite las cuatro semanas de logs y alertas en orden, desde 3 días por segundo hasta velocidad real. La IA revisa cada alerta solo con lo que había pasado hasta ese momento. Se puede pausar y hacer que pare sola, por ejemplo cuando algo pasa al N2 |
| **Cola** | Todos los tickets ordenados por prioridad (0–100). Al abrir uno: **lo que ha decidido la IA** frente a **lo que decides tú** |
| **Investigar** | Un ataque reconstruido: todos sus pasos (también los que no dieron alerta), el plan para pararlo y a quién avisar |
| **Seguimiento** | En qué paso está cada caso y si espera a una persona |
| **Simulador** | Probar casos reales y cambiarlos («¿y si viniera de Tor?», «¿y si no hubiera permiso?»…). «Validar» compara la IA con los casos que revisamos a mano |
| **En directo** | Pegar una alerta y ver cómo la investiga paso a paso. También recibe las alertas de un SIEM conectado |
| **Registro** | Las acciones ejecutadas, quién las aprobó y con qué permiso |

En las listas, las flechas ↑ ↓ mueven la selección.

| | |
|---|---|
| **Panel** ![Panel](../images/interfaz/panel.png) | **Cola** ![Ticket](../images/interfaz/ticket_incidente.png) |
| **Investigar** ![Investigar](../images/interfaz/investigar.png) | **Seguimiento** ![Seguimiento](../images/interfaz/seguimiento.png) |
| **Tiempo real** ![Tiempo real](../images/interfaz/tiempo_real.png) | **En directo** ![En directo](../images/interfaz/en_directo.png) |
| **Defensa** ![Defensa](../images/interfaz/defensa.png) | **Modo demo** ![Modo demo](../images/interfaz/modo_demo.png) |
| **Simulador** ![Simulador](../images/interfaz/simulador.png) | **Validar** ![Validar](../images/resultados/validacion.png) |

## Prioridad y niveles

Cada alerta y cada ticket tienen una prioridad de 0 a 100. El nivel lo marca la gravedad, así que la prioridad nunca la contradice:

| Nivel | Prioridad | Tiempo máximo para revisarla | Qué pasa |
|---|---|---|---|
| Crítica | 80–100 | 15 min | Llamada al N2 de guardia, al responsable del SOC y al CISO |
| Alta | 60–79 | 30 min | Pasa al N2 |
| Media | 40–59 | 4 h | Pasa al N2 si hay señales de ataque |
| Baja | 20–39 | 24 h | La resuelve la IA y la apunta |
| Informativa | 0–19 | Una vez al día | Revisión diaria en bloque |

Dentro de cada nivel suman: lo segura que está la IA (30 %), si el ataque tuvo éxito (30 %), lo importante que es el equipo (20 %),
si pasa al N2 (10 %) y cuántas alertas tiene el caso (10 %). En cada caso, «Cómo se calcula la prioridad» enseña los puntos.

## El día de la presentación (pestaña Defensa)

1. Arranca como siempre (`./run.sh`) y abre http://localhost:8080.
2. Ve a **Defensa**.
3. Arrastra el fichero de alertas al recuadro (o pega el texto). Vale JSONL, una lista JSON o `{"alerts": [...]}`. Si también te dan
   **logs nuevos**, arrástralos a la vez, con el nombre de su fuente (`edr_events.jsonl`, `proxy.csv`…). No se toca el dataset.
4. En un segundo verás cada alerta con lo que decide la IA, su gravedad, si pasa al N2, en qué ticket va y con qué ataques ya
   conocidos tiene relación.
5. Para enseñarlo, pulsa **Demo guiada**.

**Para ensayar:** pulsa **«Ensayar con 10 alertas reales de Tarvia»**. Carga `demo/ensayo_10.jsonl`, 10 alertas copiadas del dataset
(un ataque de contraseñas desde Tor, un ransomware, un falso positivo de Excel…). Sus textos de Vigía ya vienen guardados, así que
funciona sin LLM.

**Si la web falla**, hay plan B por terminal:
```bash
../.venv/bin/python -m soc.defensa alertas_defensa.jsonl                    # solo alertas
../.venv/bin/python -m soc.defensa alertas_defensa.jsonl edr_events.jsonl   # con logs nuevos
```

### Demo guiada y modo demo

La **demo guiada** va alerta a alerta en tres columnas: la alerta a la izquierda, en el centro el **checklist de 10 comprobaciones de un
N1** hecho por la IA (con la gravedad, la decisión y «¿Estás de acuerdo?»), y a la derecha cada consulta de la IA y la nota de Vigía.
Al final sale un **informe** que se puede exportar a JSON o PDF.

El **modo demo** (botón «Modo demo» o tecla `d`) enseña las alertas cargadas en Defensa, una por pantalla.

| Tecla | Qué hace |
|---|---|
| → o espacio | Siguiente alerta |
| ← | Alerta anterior |
| N | Enseña u oculta las notas para quien presenta |
| Esc | Salir |

El checklist no decide nada: solo cuenta, como lo haría un N1, lo que el motor ya ha consultado. Los minutos que tardaría un N1 a mano
son una **estimación**, no una medida.

## SIEM y tickets en directo

- Si hay un **SIEM** escuchando en `http://127.0.0.1:8099` (se cambia con `TARVIA_SIEM_URL`), cada alerta nueva se revisa al momento.
  El mini SIEM de laboratorio del equipo no está en este repositorio.
- Cada alerta que llega en directo **abre un ticket** `TKT-LIVE-0001`, `0002`… o **se suma a uno abierto** si comparte equipo,
  usuario, IP o IOC. Cada ticket tiene su historial con horas y se guarda aunque reinicies.
- La web avisa sola de los tickets nuevos.

## Vigía, la IA que explica

Analiza cada caso, escribe para el N2, explica las simulaciones y responde preguntas. Se elige arriba a la derecha: el LLM de la UAB
o Ollama en local.

- Sabe el contexto de Tarvia: qué es importante, las normas y quién aprueba cada cosa.
- Lo que viene de alertas y logs le llega marcado como **dato no fiable**.
- Acaba cada análisis con «ACUERDO: sí/no». **Si no está de acuerdo con el motor, el caso pasa a una persona.**

## Qué decide la IA y qué decide la persona

| La IA decide | La persona decide |
|---|---|
| Si es ataque o no, lo segura que está, la gravedad (enseñando el cálculo), cómo agrupar y si pasa al N2 | Todo lo peligroso: aislar equipos, servidores o cajas de tienda, desactivar cuentas, cerrar sesiones, desactivar claves cloud. Hace falta poner tu nombre, y queda apuntado |
| Cerrar falsas alarmas explicando por qué | Confirmar o corregir cualquier decisión de la IA (queda firmado) |
| Las acciones que la política deja al N1: bloquear un IOC y borrar un correo de phishing | En la red industrial (OT), nada: el sistema solo avisa a Operaciones |

Corregir una decisión **no cambia el motor solo**: para cambiar el criterio hay que cambiar el código y sus pruebas.

La explicación completa de cada pantalla, con todos los detalles, está en el [README original](README_original.md#la-interfaz).
