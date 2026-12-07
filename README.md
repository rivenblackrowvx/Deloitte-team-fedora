# Tarvia SOC · triaje de alertas con IA

Proyecto que hicimos tres estudiantes de Ingeniería Informática para el **reto de Deloitte Cyber** en la hackathon
**UAB THE HACK! 2026**. Teníamos **24 horas**.

**La idea en una frase:** un programa que revisa las alertas de seguridad de una empresa como lo haría un analista, decide cuáles
son peligrosas y cuáles no, y explica por qué. Lo importante (aislar un equipo, bloquear una cuenta…) **siempre lo aprueba una persona**.

![Panel principal](images/interfaz/panel.png)

> ¿Palabras raras como SOC, SIEM, N1 o IOC? Están explicadas en el [glosario](docs/glosario.md).

## El problema

La empresa del reto, **Tarvia Group**, es inventada. Es una cadena de tiendas de moda y hogar con tienda online.

- Su equipo de seguridad (el **SOC**) recibe unas **4.000 alertas al día** y hay muy poca gente para revisarlas.
- Revisar una alerta a mano lleva unos **15 minutos**.
- **La mayoría son falsas alarmas**, pero entre ellas se esconden ataques de verdad.
- Algunos datos los escribe el atacante para **engañar** a quien los lea, sea una persona o una IA.

El reto era hacer con IA el trabajo del **analista de nivel 1** (el que revisa las alertas primero) y enseñarlo en una demo visual.

## Nuestra solución

Lo dividimos en dos partes que hacen cosas distintas:

| Parte | Qué hace |
|---|---|
| **El motor** (`soc/`) | Revisa cada alerta siguiendo los mismos pasos que un analista: mira el equipo, el usuario, los logs y si la IP o el dominio son peligrosos. Después **decide**: si es un ataque o no, cómo de grave es y si hay que pasarlo al nivel 2. Apunta todo lo que consulta, para que se vea en qué se basa |
| **Vigía** (`soc/llm.py`) | Una IA tipo chat (un LLM) que **explica** cada caso con palabras normales y responde preguntas. **No puede cambiar la decisión del motor**: si no está de acuerdo, el caso lo revisa una persona |

Y una **web** para verlo todo: la cola de casos ordenada por prioridad, cada ataque paso a paso, una repetición en "tiempo real"
de las cuatro semanas de datos y un modo demo para la presentación.

| Lo que decide la IA y lo que decides tú | Un ataque reconstruido paso a paso |
|---|---|
| ![Ticket](images/interfaz/ticket_incidente.png) | ![Investigar](images/interfaz/investigar.png) |
| **Modo demo:** una alerta por pantalla | **Tiempo real:** la IA revisa cada alerta según llega |
| ![Modo demo](images/interfaz/modo_demo.png) | ![Tiempo real](images/interfaz/tiempo_real.png) |

Todas las pantallas explicadas: [Guía de uso](docs/guia_de_uso.md).

## Cómo funciona

![Arquitectura](images/arquitectura/arquitectura.svg)

Los pasos que sigue cada alerta:

![Recorrido de una alerta](images/arquitectura/flujo_triaje.svg)

**Tecnologías:** Python (motor y servidor con FastAPI), HTML + CSS + JavaScript sin framework (web) y un LLM para Vigía
(el de la UAB por internet, u Ollama en el propio portátil). Más detalle en [Arquitectura](docs/arquitectura.md).

## Resultados

Con los datos completos del reto (**11.061 alertas** de cuatro semanas):

| | Resultado |
|---|---|
| Tiempo en revisar todas | **unos 30 segundos** (hasta 1,5 min en ordenadores más lentos) |
| Casos (tickets) que salen | **68**: 14 incidentes (ataques), 51 grupos de falsas alarmas y 3 casos sueltos |
| Cerradas por la IA explicando por qué | **6.470** (58,5 %) |
| Ataques reales que se apuntan pero no hace falta escalar | **4.434** (40,1 %): los que ya paró el antivirus o el firewall, o campañas de phishing. Se revisan una vez al día en bloque |
| Pasan al nivel 2 (personas) | **157** alertas (1,4 %), en **13** casos |

| | |
|---|---|
| ![Destino de las alertas](images/resultados/destino_alertas.svg) | ![De alertas a tickets](images/resultados/tickets.svg) |

| Ensayo con 10 alertas para la defensa | Comparación con lo que revisamos a mano |
|---|---|
| ![Informe](images/resultados/informe_defensa.png) | ![Validación](images/resultados/validacion.png) |

> **Ojo:** el 100 % de aciertos de la segunda imagen es sobre 46 casos que revisamos **nosotros mismos** mientras
> ajustábamos el motor. Sirve para saber que no hemos roto nada, pero **no demuestra** que acierte con alertas nuevas.
> Todo lo que no resuelve está en [Limitaciones](docs/limitaciones.md).

## Cómo probarlo

Necesitas `git`, [`uv`](https://docs.astral.sh/uv/) y el dataset del reto, que está en otro repositorio y se descarga al lado
de este ([más info](data/README.md)). En Linux o macOS:

```bash
mkdir -p ~/hackathon && cd ~/hackathon
git clone https://github.com/dttdfr/DTT-UAB-The-Hack && git -C DTT-UAB-The-Hack checkout 5d75692
git clone https://github.com/rivenblackrowvx/Deloitte-team-fedora tarvia-soc-ai
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -r tarvia-soc-ai/requirements.txt

cd tarvia-soc-ai
../.venv/bin/python -m tests.test_scenarios   # tiene que acabar en «OK»
./run.sh                                      # y abre http://localhost:8080
```

Windows, la IA de Vigía y los problemas típicos: [Instalación](docs/instalacion.md).

## Qué hay en cada carpeta

```
├── README.md          esta página
├── docs/              toda la documentación (empieza por introduccion.md)
├── soc/               el motor que revisa las alertas
│   └── investigators/ un "investigador" para cada tipo de alerta
├── server/            el servidor web (FastAPI)
├── ui/                la web (index.html + app.js)
├── tests/             las pruebas
├── demo/              10 alertas de ejemplo para ensayar la defensa
├── out/               los resultados que genera el motor
├── data/              cómo descargar el dataset (no viene incluido)
├── images/            capturas, diagramas y los scripts que los crean
├── run.sh / run.ps1   arrancan todo (Linux-macOS / Windows)
└── requirements.txt   las librerías de Python
```

## Documentación

| Documento | De qué va |
|---|---|
| [Introducción](docs/introduccion.md) | Por qué hicimos el proyecto y qué problema resuelve |
| [Arquitectura](docs/arquitectura.md) | Las partes del programa y cómo se conectan |
| [Metodología](docs/metodologia.md) | Cómo lo hicimos durante la hackathon |
| [Organización del equipo](docs/organizacion_equipo.md) | Cómo trabajamos los tres |
| [Decisiones técnicas](docs/decisiones_tecnicas.md) | Qué elegimos, por qué y qué problemas tiene |
| [Conclusiones](docs/conclusiones.md) | Qué conseguimos, qué aprendimos y qué mejoraríamos |
| [Limitaciones](docs/limitaciones.md) | Lo que no resuelve |
| [Instalación](docs/instalacion.md) · [Guía de uso](docs/guia_de_uso.md) | Cómo instalarlo y usarlo |
| [Glosario](docs/glosario.md) | Las palabras técnicas, explicadas |
| [API](docs/API.md) · [README original](docs/README_original.md) | Referencia técnica y el README que escribimos en la hackathon |

## Equipo

Somos tres estudiantes de Ingeniería Informática. Trabajamos al mismo nivel, sin jefe, y los tres participamos en todas las fases.

![Organización del equipo](images/organizacion/organizacion_equipo.svg)

| Integrante | GitHub |
|---|---|
| rivenblackrowvx | [@rivenblackrowvx](https://github.com/rivenblackrowvx) |
| arturmoret | [@arturmoret](https://github.com/arturmoret) |
| alex60243 | [@alex60243](https://github.com/alex60243) |

## Lo que nos llevamos

- Para decidir sobre miles de alertas nos fue mejor un **motor con reglas claras** que dejarlo todo a un LLM. El LLM lo usamos para **explicar**.
- Hay que proteger a la IA de los **datos escritos por el atacante**.
- Tiene que quedar claro **qué decide la máquina y qué decide la persona**.
- Nuestro motor está **ajustado a estos datos**: el siguiente paso sería probarlo con alertas que no hayamos visto nunca.

Más en [Conclusiones](docs/conclusiones.md).

## Licencia

El código tiene [licencia MIT](LICENSE). El dataset, la empresa Tarvia y la API simulada son de la organización del reto
(Deloitte Cyber, UAB THE HACK! 2026) y no están en este repositorio. El proyecto empezó en
[`alex60243/Deloitte-team-fedora`](https://github.com/alex60243/Deloitte-team-fedora), y este repositorio mantiene todo su historial.
