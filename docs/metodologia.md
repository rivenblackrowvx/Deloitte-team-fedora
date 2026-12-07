# Metodología

> [Volver al README](../README.md) · Palabras técnicas: [glosario](glosario.md)

Cómo pasamos del enunciado al sistema en las 24 horas de la hackathon. Las fechas y horas salen del historial de git.

![Flujo de trabajo](../images/organizacion/flujo_trabajo.svg)

## 1. Entender el problema

Empezamos leyendo la documentación del reto:

- La ficha de la empresa y la **política** del equipo de seguridad: qué es importante proteger, lo grave que es cada cosa y qué
  necesita aprobación.
- Los **runbooks**: los pasos que sigue un analista con cada tipo de alerta.
- La lista de los **44 tipos de alerta** y 150 alertas de ejemplo.

De ahí sacamos tres ideas clave:

1. El jurado iba a valorar sobre todo que **las decisiones fueran correctas y estuvieran explicadas**, que **funcionara con los
   datos de verdad**, que quedara claro **qué decide la IA y qué la persona**, y que fuéramos **sinceros** con lo que no funciona.
2. Lo grave que dice la alerta **no es lo grave que es de verdad**: depende de lo importante que sea el equipo o el usuario.
3. Muchos ataques **solo se ven juntando alertas de días distintos**.

## 2. Pensar la solución

Decidimos separar dos trabajos:

- **Decidir** lo hace un **motor con reglas claras**, que sigue los runbooks y apunta todo lo que consulta.
- **Explicar** lo hace un **LLM (Vigía)**, que no puede cambiar la decisión.

El porqué está en [Decisiones técnicas](decisiones_tecnicas.md).

## 3. Repartir el trabajo

No nos repartimos el proyecto en trozos cerrados: los tres trabajamos sobre el mismo sistema y fuimos cambiando de tarea según lo
que hiciera falta. Más en [Organización del equipo](organizacion_equipo.md).

## 4. Programar las partes

Fuimos en el orden de los niveles del reto, porque cada uno se apoya en el anterior:

| Orden | Qué hicimos | Nivel |
|---|---|---|
| 1 | Leer y ordenar los datos (`data.py`) y las herramientas que apuntan cada consulta (`tools.py`) | Base |
| 2 | El motor (`engine.py`), las normas (`policy.py`) y un investigador por tipo de alerta | 1 · Triaje |
| 3 | Gravedad real, cerrar lo autorizado y agrupar alertas (`correlate.py`) | 2 · Criterio |
| 4 | Reconstruir los ataques (`investigate.py`) | 3 · Investigación |
| 5 | Proponer y ejecutar acciones con aprobación (`server/app.py`) | 4 · Respuesta |
| 6 | La web, Vigía y las pantallas para la demo | Demo |

El primer commit (7 de noviembre, 15:38) ya trae toda esta base, unas 12.500 líneas. Lo que se hizo antes de ese commit no está en git.

## 5. Juntarlo todo

Después del primer commit, el historial muestra sobre todo cómo fuimos uniendo piezas y preparando la demo:

| Cuándo (2026) | Qué se añadió |
|---|---|
| 7 nov, 15:41–16:27 | Guía de instalación para Linux, macOS y Windows; web más rápida; primeros textos de Vigía guardados |
| 7 nov, 16:38 | Vista de **tiempo real** |
| 7 nov, 17:02–17:11 | **Panel** con prioridades y cifras; Vigía conectado al LLM de la UAB |
| 7 nov, 17:26–17:45 | Pestaña **Defensa** para cargar alertas nuevas y **demo guiada** |
| 7 nov, 18:14–18:34 | **Prioridad de 0 a 100** y mejoras de la web |
| 7 nov, 19:23 | El modo demo ya **no borra** las acciones ni las decisiones guardadas |
| 8 nov, 08:54–10:45 | **Modo demo** con las alertas de la defensa |
| 8 nov, 11:23 | Conexión con un **SIEM en directo** |
| 8 nov, 12:11–12:23 | **Chat con Vigía** |
| 8 nov, 14:09 | **Tickets en directo**: cada alerta nueva abre su ticket o se suma a uno abierto |

## 6. Probar

Tenemos tres pruebas en `tests/`:

| Prueba | Qué comprueba | Comando |
|---|---|---|
| `test_scenarios.py` | Que el motor sigue decidiendo bien 47 casos, 9 agrupaciones, 6 tipos de falsas alarmas y 7 normas de la política que revisamos a mano, y que salen las cifras de siempre (11.061 alertas → 68 tickets) | `python -m tests.test_scenarios` |
| `test_sinteticas.py` | Que con 82 alertas inventadas o incompletas el motor **no se inventa** datos | `python -m tests.test_sinteticas` |
| `test_auditoria.py` | Que reiniciar la demo no borra las acciones ni las decisiones guardadas | `python -m tests.test_auditoria` |

También nos **revisamos entre nosotros**. El commit del 7 de noviembre a las 21:48 se llama *«Revisión de los compañeros: cifras
honestas y criterio fiel a la política»*. En la hora siguiente llegaron cambios en la misma línea: no afirmar lo que los logs no
demuestran, que el tiempo real no "vea el futuro" y que Vigía avise cuando un texto está guardado y no es nuevo.

En diciembre de 2026, al reorganizar este repositorio, volvimos a pasar las tres pruebas y todas salen bien:

```
47 veredictos, 9 agrupaciones, 6 reglas de ruido y 7 criterios de política comprobados · 11061 alertas → 68 tickets (13 escalados) en 26.2 s
OK: todo el criterio esperado se cumple

82 alertas sintéticas (todas las reglas) y 9 casos de la revisión comprobados
OK: con datos nuevos o incompletos el motor no se inventa nada

auditoría: reinicio sin borrar, limpieza de «En directo» (API simulada apagada: cuadre no comprobado)
OK
```

**Ojo:** que acierte el 100 % de los casos revisados no quiere decir que acierte siempre. Esos casos los revisamos nosotros
mientras ajustábamos el motor. Sirven para saber que no rompemos nada al cambiar el código, no para medir lo bueno que es.

## 7. Resultado

La última versión del repositorio (8 de noviembre, 14:09) es la que preparamos para la presentación: revisa las 11.061 alertas en
unos 30 segundos, tiene la web completa, el modo demo para las alertas del jurado y Vigía funcionando con el LLM de la UAB o con
Ollama. Las cifras están en el [README](../README.md#resultados).

Siguiente: [Organización del equipo](organizacion_equipo.md)
