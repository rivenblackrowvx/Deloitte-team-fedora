# README original del proyecto

> Este es el README tal y como lo escribimos durante la hackathon, sin cambios. Lo guardamos aquí para no perder ningún detalle. La versión resumida y más fácil de leer está en el [README principal](../README.md) y en el resto de documentos de `docs/`.

---

## Tarvia SOC · triaje N1 con IA

Sistema que recibe cada alerta del SIEM de Tarvia, la investiga con los datos disponibles como lo haría un analista
(siguiendo los runbooks), decide veredicto y severidad con la matriz de la política, agrupa las alertas del mismo ataque,
reconstruye la cadena de ataque de lo escalado y propone la contención, que solo se ejecuta con aprobación humana.

**Resultado sobre el dataset completo:** 11.061 alertas → **68 tickets**, en un tiempo de entre 30 s y 1,5 min según el equipo:
- 14 incidentes, de los que 12 se escalan a N2 con informe de investigación;
- 1 lote de credential stuffing frenado por el rate limit que también sube al N2, porque la política obliga a escalar todo verdadero positivo alto;
- 51 lotes de ruido, cerrados con su argumento;
- 3 tickets individuales.

Lo que eso significa, con cada cifra por su nombre:
- **58,5 % cerradas por la IA con su argumento** (6.470): falsos positivos y actividad autorizada, citando el cambio o el flujo.
- **40,1 % documentadas sin escalar** (4.434): verdaderos positivos que la política no manda al N2, como ataques bloqueados sin efecto (escaneos parados por el WAF, antivirus, rate limit) o campañas de phishing. No son «sin humano»: van a la revisión diaria en lote y, en modo Asistido, purgar una campaña lo lanza una persona con un clic.
- **1,4 % sube al N2** (157 alertas en 13 tickets). Dicho al revés, el 98,6 % no llega al N2: esa es la reducción de carga del N2, no el porcentaje que nadie mira.

## Instalación paso a paso (para que os funcione exactamente igual)

Sigue los pasos en orden y no te saltes ninguno. Las versiones están fijadas: mismo código, mismo dataset, mismo Python, mismas librerías y mismo modelo de IA.

| Pieza | Versión exacta |
|---|---|
| Este repositorio | rama `main` |
| Dataset de la organización | `dttdfr/DTT-UAB-The-Hack`, commit `5d75692` |
| Python | 3.12 (lo instala `uv`, no hace falta tenerlo) |
| Librerías | las de `requirements.txt` (todas con `==`) |
| Ollama | 0.40.15 o posterior |
| IA generativa | LLM de la UAB `ornith` por API (por defecto, clave en `.env`); plan B local: `qwen2.5:1.5b` en Ollama |

**Requisitos:** `git`, unos 5 GB libres en disco y un navegador (Chrome, Firefox o Edge). En Windows, PowerShell.

### 1. Instalar `uv`, el gestor de Python
```bash
# Linux / macOS
curl -LsSf https://astral.sh/uv/install.sh | sh
# Cierra y vuelve a abrir la terminal, y comprueba:
uv --version
```
```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
# Cierra y vuelve a abrir PowerShell, y comprueba:
uv --version
```

### 2. Descargar los dos repositorios, uno al lado del otro
La estructura tiene que quedar así:
```
hackathon/
├── DTT-UAB-The-Hack/   (dataset de la organización)
├── tarvia-soc-ai/      (este repositorio)
└── .venv/              (lo crea el paso 3)
```
```bash
# Linux / macOS
mkdir -p ~/hackathon && cd ~/hackathon
git clone https://github.com/dttdfr/DTT-UAB-The-Hack
git -C DTT-UAB-The-Hack checkout 5d75692
git clone https://github.com/alex60243/Deloitte-team-fedora tarvia-soc-ai
```
```powershell
# Windows
mkdir $HOME\hackathon; cd $HOME\hackathon
git clone https://github.com/dttdfr/DTT-UAB-The-Hack
git -C DTT-UAB-The-Hack checkout 5d75692
git clone https://github.com/alex60243/Deloitte-team-fedora tarvia-soc-ai
```
El código está en `alex60243/Deloitte-team-fedora`. Si `git` pide usuario, haz antes `gh auth login`.

Comprobación: dentro de `tarvia-soc-ai` tiene que haber un `requirements.txt`. Si la carpeta sale vacía, has clonado otro repositorio.

### 3. Crear el entorno de Python con las librerías exactas
```bash
# Linux / macOS (desde ~/hackathon)
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r tarvia-soc-ai/requirements.txt
```
```powershell
# Windows (desde $HOME\hackathon)
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -r tarvia-soc-ai\requirements.txt
```

### 4. Comprobar que el motor da los mismos resultados
```bash
# Linux / macOS
cd ~/hackathon/tarvia-soc-ai
../.venv/bin/python -m tests.test_scenarios
```
```powershell
# Windows
cd $HOME\hackathon\tarvia-soc-ai
..\.venv\Scripts\python.exe -m tests.test_scenarios
```
La primera vez tarda 1 o 2 minutos, porque indexa 814.471 eventos y crea `out/cache/`; las siguientes, segundos. Tiene que terminar con estas dos líneas (los segundos pueden variar):
```
47 veredictos, 9 agrupaciones, 6 reglas de ruido y 7 criterios de política comprobados · 11061 alertas → 68 tickets (13 escalados) en 30 s
OK: todo el criterio esperado se cumple
```
Si sale otra cifra, el dataset no está en el commit `5d75692` o no está en la carpeta de al lado (repite el paso 2).

Opcionales, terminan en `OK` (en Windows, cambia `../.venv/bin/python` por `..\.venv\Scripts\python.exe`):
- `../.venv/bin/python -m tests.test_auditoria`: reiniciar la demo no borra acciones ni decisiones firmadas, y una acción rechazada no se marca como hecha. Usa copias temporales.
- `../.venv/bin/python -m tests.test_sinteticas`: con alertas nuevas o incompletas el motor no se inventa nada.

### 5. Configurar la IA generativa (Vigía)
**A) LLM de la UAB (recomendado y el que usamos por defecto).** Va rápido, unos 2 s por nota. Necesita internet y la clave del equipo.
```bash
# Linux / macOS
cp .env.example .env
# Windows: copy .env.example .env
```
Abre `.env` y cambia `uth-PON_AQUI_LA_CLAVE_DEL_EQUIPO` por la clave del equipo (empieza por `uth-`; está en la pestaña «Recursos» de vuestra plaza o pídesela a Artur). Comprueba que funciona:
```bash
set -a; . ./.env; set +a
curl -s https://dcc-llm-gw.uab.cat/uabthehack/v1/chat/completions -H "Authorization: Bearer $UTH_KEY" -H "Content-Type: application/json" -d '{"model":"ornith","messages":[{"role":"user","content":"Hola"}],"chat_template_kwargs":{"enable_thinking":false}}'
```
Tiene que responder un JSON con `choices`. **El `.env` no se sube nunca a GitHub** (está en `.gitignore`), así que cada uno pone la clave en su ordenador.

**B) Modelo local con Ollama (plan B: sin internet).** Si la API de la UAB no responde, Vigía pasa solo a este modelo. También se puede elegir desde el selector «IA» de la cabecera.
```bash
# Linux, sin sudo (se instala en ~/.local/ollama)
mkdir -p ~/.local/ollama
curl -L https://ollama.com/download/ollama-linux-amd64.tar.zst | tar --zstd -x -C ~/.local/ollama
~/.local/ollama/bin/ollama serve &        # déjalo corriendo
~/.local/ollama/bin/ollama pull qwen2.5:1.5b
```
- **macOS:** instala la app desde https://ollama.com/download, ábrela y ejecuta `ollama pull qwen2.5:1.5b`.
- **Windows:** instala desde https://ollama.com/download (se queda en la bandeja del sistema) y, en PowerShell, ejecuta `ollama pull qwen2.5:1.5b`.

Comprueba que responde con `curl http://127.0.0.1:11434/api/tags`; en la lista tiene que aparecer `qwen2.5:1.5b`.

Vigía genera en directo el análisis de cada caso y las respuestas del chat. Lo único que se guarda son textos ya generados, en dos sitios:
- `out/llm_cache.json`, versionado: notas y análisis pregenerados con `python -m soc.llm`. La mayoría son del LLM de la UAB (`ornith`) y unos pocos de `qwen2.5`.
- `out/llm_cache.local.json`, fuera de git: lo que genera la web en tu equipo. Así, usarla no ensucia el repositorio.

Cuando la web enseña un texto guardado, lo dice («Texto guardado (fecha · modelo): no se ha generado ahora») y lo muestra de golpe, sin simular que se escribe. Si no hay ninguna IA disponible, el panel de Vigía ofrece «Ver el último análisis guardado», que es lo que usa el paso 5 del modo demo en ese caso.

### 6. Arrancarlo todo y abrir la demo
```bash
# Linux / macOS
cd ~/hackathon/tarvia-soc-ai && ./run.sh
```
```powershell
# Windows (si PowerShell bloquea el script: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned)
cd $HOME\hackathon\tarvia-soc-ai; .\run.ps1
```
Espera a que salga `Application startup complete` (unos 30 s, porque tría las 11.061 alertas al arrancar). La vista «Tiempo real» necesita unos 20 s más la primera vez, para triar cada alerta en su momento; después queda en caché. Después abre **http://localhost:8080** y pulsa **«Modo demo»** o la tecla `d`.

Arriba a la derecha tienen que verse dos puntos rellenos: «API simulada del SOC» y «Capa LLM».

### 7. (Opcional) Usar la GPU de otro portátil para la IA
En el portátil con GPU (por ejemplo, la RTX 3070 de 6 GB):
```bash
ollama pull qwen2.5:7b
OLLAMA_HOST=0.0.0.0 ollama serve          # en Windows: $env:OLLAMA_HOST="0.0.0.0"; ollama serve
```
En el portátil que presenta, poniendo la IP del de la GPU:
```bash
OLLAMA_HOST=http://192.168.1.50:11434 TARVIA_LLM_MODEL=qwen2.5:7b ./run.sh
# Windows: $env:OLLAMA_HOST="http://192.168.1.50:11434"; $env:TARVIA_LLM_MODEL="qwen2.5:7b"; .\run.ps1
```
Con otro modelo, pregenera los análisis de la demo con las mismas variables de entorno:
```bash
OLLAMA_HOST=http://192.168.1.50:11434 TARVIA_LLM_MODEL=qwen2.5:7b ../.venv/bin/python -m soc.llm
OLLAMA_HOST=http://192.168.1.50:11434 TARVIA_LLM_MODEL=qwen2.5:7b ../.venv/bin/python -m soc.llm --sim
OLLAMA_HOST=http://192.168.1.50:11434 TARVIA_LLM_MODEL=qwen2.5:7b ../.venv/bin/python -m soc.llm --notes
# --force vuelve a generar aunque ya haya texto guardado de otro modelo (sin --force, lo que ya existe no se toca)
```

### 8. (Opcional) Otro proveedor de API
Vale cualquier proveedor compatible con `/chat/completions` de OpenAI. La clave va siempre en `.env` o en una variable de entorno, nunca en el repositorio.
```bash
TARVIA_LLM_MODE=api TARVIA_LLM_API_BASE=https://api.proveedor.com/v1 TARVIA_LLM_API_KEY=… TARVIA_LLM_API_MODEL=nombre-del-modelo ./run.sh
```
El modo también se cambia en caliente con `POST /api/llm/config {"mode": "local" | "api"}`.

### Otros comandos útiles
```bash
../.venv/bin/python -m soc.pipeline                                   # solo el motor: regenera out/
../.venv/bin/python -m soc.pipeline --alerts defensa.jsonl --only-new  # día de la defensa: tría solo las alertas nuevas
```
En Windows, cambia `../.venv/bin/python` por `..\.venv\Scripts\python.exe`.

### Problemas frecuentes
- **«address already in use» (puertos 8000 u 8080):** ya hay otra copia arrancada. Ciérrala, o abre directamente http://localhost:8080.
- **«IA» con el punto vacío:** en modo API, falta el `.env` con `UTH_KEY` (paso 5A) o no hay internet. En modo local, Ollama no está arrancado (`ollama serve`) o falta el modelo (`ollama pull qwen2.5:1.5b`). El triaje funciona igual sin IA generativa.
- **«API simulada» vacía:** no se ha arrancado `mock_soc_api.py`. `run.sh` y `run.ps1` lo arrancan solos si el dataset está en `../DTT-UAB-The-Hack`.
- **El dataset está en otra carpeta:** indícala con `TARVIA_DATA=/ruta/al/DTT-UAB-The-Hack ./run.sh` (en Windows, `$env:TARVIA_DATA="C:\ruta"`).
- **Has cambiado algo del dataset y los resultados no cambian:** borra `out/cache/` para que vuelva a indexar.
- **La tipografía se ve distinta:** se carga de Google Fonts. Sin internet usa la fuente del sistema; todo funciona igual.
- **Repetir la demo:** el modo demo no borra nada. El registro de acciones y las decisiones firmadas son de solo añadir, y lo ejecutado en la API simulada no se puede deshacer: queda en `../DTT-UAB-The-Hack/06_herramientas/containment_log.jsonl` y la web siempre se cuadra con él. `curl -X POST localhost:8080/api/demo/reset` solo quita los tickets de prueba de «En directo».

## Día de la defensa: cargar las alertas que nos den
1. Arranca como siempre (`./run.sh` o `.\run.ps1`) y abre http://localhost:8080.
2. Ve a la pestaña **Defensa** (segundo botón de la izquierda).
3. Suelta el fichero de alertas en el recuadro, o haz clic para elegirlo. También puedes pegar el texto.
   - Sirve JSONL (una alerta por línea, como `alertas.jsonl`), una lista JSON o `{"alerts": [...]}`.
   - Si además dan **logs nuevos**, suéltalos a la vez que las alertas. Cada fichero debe llamarse como su fuente: `edr_events.jsonl`, `proxy.csv`, `idp_signins_nuevos.jsonl`… Se añaden en memoria y los ficheros del dataset no se tocan. Los eventos repetidos (mismo `event_id`) se ignoran.
4. En un segundo verás cada alerta con:
   - lo que concluye la IA, el veredicto, la criticidad y si sube al N2;
   - el ticket en que la agrupa y su relación con los incidentes que ya conocemos (por las entidades o IOCs que comparten);
   - si la alerta ya estaba en el dataset, con qué ticket se trió allí.
5. Para enseñarlo al jurado, usa **Demo guiada** (detalles abajo). Clic en una fila para abrir esa alerta con su traza; clic en un ticket para verlo en la cola.
6. **Cargar otras** quita las alertas de la defensa. El resto de la web no cambia en ningún momento.

Para ensayar hoy, en la pestaña vacía pulsa **Ensayar con 10 alertas reales de Tarvia**. Carga `demo/ensayo_10.jsonl`, que son 10 alertas copiadas tal cual de `alertas.jsonl`:
- un password spraying desde Tor con acceso correcto;
- un adjunto ejecutado;
- el escaneo autorizado de NESSUS01;
- un viaje notificado;
- el ransomware de FS01;
- un túnel DNS;
- un antivirus que bloqueó;
- una inyección bloqueada por el WAF;
- Excel abriendo SAP (falso positivo);
- el proveedor Logisoft: un acceso desde un origen nuevo de madrugada que coincide con el túnel DNS de WMS01. La IA lo da por verdadero positivo y lo pasa a una persona, que debe confirmarlo con Logisoft.

Como ya estaban en el dataset, cada una indica en qué ticket se trió allí. Las notas de Vigía de estas 10 ya vienen guardadas en `out/llm_cache.json`, así que el ensayo sale igual sin API ni Ollama.

### Demo guiada
Va alerta a alerta, en tres columnas.
- **Izquierda, la alerta:** las entidades, lo que dice el SIEM, la alerta original y, al terminar, lo que ha averiguado la IA.
- **Centro, el checklist de un N1 hecho por la IA:** 10 comprobaciones con su estado (✓ correcto, ! sospechoso, ✕ crítico, – no aplica), el resultado y el dato consultado. Después vienen:
  - la escala de severidad con el cálculo de la política (regla × criticidad, ±1);
  - el veredicto y la confianza, mostradas por separado;
  - el tiempo de la IA frente a una estimación de un N1 a mano;
  - la decisión: qué acciones, quién las aprueba y si lo resuelve la IA o necesita a una persona y por qué;
  - «¿Estás de acuerdo?», para que el analista o quien presente marque si coincide.
- **Derecha:** cada consulta que hace la IA, en directo, y la nota de Vigía.

Al acabar la última alerta se abre el **informe**. Incluye:
- el resumen en números;
- el ranking por gravedad (clic en una fila para volver a esa alerta);
- el reparto por severidad;
- la IA frente a la persona (matriz con las revisiones marcadas);
- las descartadas y qué las descartó;
- los casos que necesitan a una persona, con las discrepancias destacadas;
- una conclusión;
- exportar a JSON o imprimir o guardar en PDF.

| Tecla o botón | Qué hace |
|---|---|
| Espacio / Pausa | Para y reanuda en cualquier momento, también a mitad del checklist |
| → / ← | Alerta siguiente o anterior (en la última, → abre el informe) |
| Velocidad ×1 / ×2 | Duración |
| Explicaciones | Muestra debajo de cada comprobación qué está haciendo la IA |
| Esc / Salir | Vuelve a la lista |

Duración sin pausas:
- **×1:** unos 18 s por alerta (10 comprobaciones a 0,55 s y 12 s para leer la decisión). Con 10 alertas, unos **3 min**.
- **×2:** unos **1 min 35 s**.

Marcar «De acuerdo» o «No» pausa la demo, para que dé tiempo a explicarlo.

El checklist no decide nada: traduce a los pasos de un N1 lo que el motor ya ha consultado y concluido (`soc/checklist.py`). Los minutos de un N1 a mano son una **estimación declarada**: minutos típicos por comprobación, menos si sale limpia y más si hay que profundizar. No son una medida.

Las alertas cargadas se guardan en `out/defensa/` (fuera de git), así que siguen ahí aunque reinicies la web.

Si la web falla, hay un plan B por terminal: tría, agrupa e imprime el resumen, y la próxima vez que arranques la web ya aparecen en la pestaña.
```bash
../.venv/bin/python -m soc.defensa alertas_defensa.jsonl                    # solo alertas
../.venv/bin/python -m soc.defensa alertas_defensa.jsonl edr_events.jsonl   # con logs nuevos
```
Por API: `curl -X POST --data-binary @alertas_defensa.jsonl localhost:8080/api/defensa` (más detalles en `docs/API.md`).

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
| Defensa | Carga las alertas nuevas del día de la defensa (y sus logs, si los hay) y las presenta una a una, con su relación con lo que ya conocemos. Ver «Día de la defensa» |
| Tiempo real | Reproduce los 814.471 logs y las 11.061 alertas en orden cronológico, de 3 días/s a tiempo real. **La IA solo ve el pasado**: cada alerta se tría al llegar, con lo ocurrido hasta ese segundo, y se reevalúa al llegar una alerta relacionada (misma entidad o IOC) y en un seguimiento diario. Los incidentes se agrupan con lo que se sabía en cada momento y la barra temporal solo pinta el pasado. Se puede pausar en cualquier alerta, ir alerta a alerta, saltar en la línea temporal y parar automáticamente (algo que sube al N2, una crítica, un cambio de criterio, una regla o un usuario). Muestra el caudal de logs por fuente, cómo trabaja la IA cada alerta, su criticidad, los incidentes que se van formando y las notas de Vigía |
| Panel (dashboard) | «Siguiente por prioridad real» con botón para atenderlo, **modo de la IA** (Auto / Asistido / Manual, con efecto real: en Auto la IA ejecuta sola lo que la política permite al N1; en Manual no cierra nada), estado de la IA generativa (latencia y plan B), 12 KPIs (abiertos, críticos, esperando aprobación, escalados, cerradas por la IA con su argumento, % que no llega al N2, % falsos positivos, ms de triaje, ritmo, revisiones de analistas, o los casos de regresión mientras no haya ninguna, acciones, totales), el embudo, «Necesita tu atención», alertas por día, abiertos por severidad, tiempo de triaje frente al SLA, qué decide la IA, incidentes correlados con «Investigar» y qué hace la IA con cada regla |
| Seguimiento | Cada caso, fase a fase (recepción, comprensión, contexto, enriquecimiento, correlación, veredicto, decisión, contención, investigación y cierre). Muestra qué se ha comprobado, qué falta y si espera a una persona o sigue solo. Al abrir un caso, cada fase con sus comprobaciones, las aprobaciones pendientes y Vigía |
| Simulador | Ataques reales y ruido de la base de datos, búsqueda por regla o texto, y variaciones «¿y si…?» (origen desde Tor, sin cambio aprobado, bloqueado, texto que manipula a la IA, sin evidencias). Para cada caso: criterios, indicadores, recomendaciones, priorización y comparación con la decisión del analista. «Validar» calcula el acierto y la matriz de confusión frente a los casos revisados (`soc/labels.json`) y a las decisiones que guardan los analistas. Los 46 casos de `labels.json` son los mismos del test: sirven de **regresión**, no de validación independiente |
| Panel (embudo) | El embudo animado: las 11.061 alertas caen al gris (resueltas, agrupadas por motivo) o vuelan en negro a los tickets que suben al N2. Debajo, los incidentes sobre las 4 semanas (fines de semana en trama, cuando nadie mira la consola) y qué hace la IA con cada regla. Todo es clicable |
| Cola | Tres columnas: tickets ordenados por **prioridad de 0 a 100**, con los niveles de criticidad arriba (clic en uno para filtrar desde su franja) y un deslizador de prioridad mínima; detalle con «Lo que ha decidido la IA» (con la prioridad y cómo se calcula) frente a «Lo que decides tú» (aprobaciones con nombre); contexto (afectados, alertas con su traza, inteligencia, MITRE) |
| Investigar | La cadena de ataque en carriles por fuente, con el tiempo comprimido, más el plan de contención ejecutable, a quién avisar y los huecos de detección |
| En directo | **SIEM en directo**: si hay un SIEM escuchando (ver abajo), cada alerta que genera aparece aquí al momento, triada por la IA del SOC, con su traza, su veredicto y la nota de Vigía. Además, pega o elige una alerta y mira cómo se escribe la investigación paso a paso hasta el veredicto |
| Registro | Lo ejecutado en la API simulada, con quién lo aprobó y el token. Es de solo añadir y se cuadra siempre con el registro de la API simulada: si allí consta algo que la web no tiene, lo recupera |

Modo demo: botón «Modo demo» o tecla `d`. Son solo las alertas cargadas en Defensa, una por pantalla, para explicarlas una a una: datos de la alerta, el checklist del N1 hecho por la IA, cada consulta, la severidad, la decisión y la nota de Vigía. Las alertas se cargan antes, fuera de la demo, en la pestaña Defensa; si no hay ninguna cargada, el botón no arranca la demo y lleva a Defensa.

Teclas: → o espacio, la siguiente alerta; ←, la anterior; N muestra u oculta el texto de apoyo (lo que ha concluido la IA, para quien presenta); Esc sale y vuelve a la tabla. Los números de arriba saltan a cualquier alerta.

### SIEM en directo

La web escucha un SIEM en tiempo real (`server/siem_link.py`). Por defecto busca uno en `http://127.0.0.1:8099`; se cambia con `TARVIA_SIEM_URL` y se apaga con `TARVIA_SIEM_URL=off`. Si no hay ninguno, espera en silencio y el punto «SIEM en directo» de la cabecera sale vacío.

Con cada alerta nueva o que cambia, la web:
1. Trae sus eventos del SIEM (`/api/eventos`) y los añade a los logs en memoria, igual que los logs de la defensa. El dataset no se toca.
2. La tría con el mismo motor que el resto del SOC.
3. La pasa a la mesa de tickets en directo (ver abajo): abre un ticket o la suma al del mismo ataque. Un atacante que escanea, ataca la web y prueba contraseñas acaba en un solo incidente.

### Tickets en tiempo real

Cada alerta que llega en directo, del SIEM o pegada en «En directo», genera su ticket al momento (`server/live_desk.py`), como en un gestor de tickets de verdad:

- **Número fijo y correlativo:** `TKT-LIVE-0001`, `0002`… No cambia aunque lleguen más alertas ni tras un reinicio, y nunca se repite.
- **Se suma o abre:** una alerta nueva se suma al ticket abierto con el que comparte equipo, usuario, IP o IOC, con las mismas claves y ventanas que la agrupación del dataset (`soc/correlate.py`). Si no comparte nada, abre uno nuevo. Si une dos tickets, el más reciente se fusiona en el más antiguo, y su número sigue abriendo un aviso que lleva al bueno. El ruido con la misma explicación va a un lote durante un día.
- **Historial con hora:** apertura, alertas que se suman, cambios de severidad, de veredicto o de estado, paso al N2, acciones ejecutadas, decisiones de las personas, discrepancias de Vigía y fusiones. Se ve en el detalle del ticket, en la Cola.
- **Sobrevive a un reinicio:** el estado se guarda en `out/tickets_en_directo/estado.json`, y el historial, de solo añadir, en `historial.jsonl`. Las acciones y decisiones se recuperan de sus propios registros de auditoría, como las del resto de tickets.
- **La web se actualiza sola** (pregunta por los cambios cada segundo y medio, `GET /api/tickets/feed`):
  - sale un aviso «Ticket nuevo TKT-LIVE-…», y al pulsarlo se abre el ticket;
  - el botón «Cola» lleva un contador de tickets nuevos sin abrir;
  - en la Cola, las filas marcan «En directo», «Nuevo» o «Actualizado», y el ticket abierto se refresca sin saltar arriba ni borrar lo que se está escribiendo;
  - el panel y Seguimiento también se refrescan.

  En el Modo demo no salen avisos: solo cambia el contador.
- **Cuentan en el trabajo abierto del panel:** casos abiertos, críticos, esperando aprobación o analista, escalados abiertos y «Siguiente por prioridad real». Las cifras históricas (alertas, % cerradas, por día) siguen siendo las del dataset.
- **Pruebas:** `curl -X POST localhost:8080/api/demo/reset` retira los tickets de las alertas pegadas a mano en «En directo». Los del SIEM son vigilancia real y se quedan.
- Para buscarlos, escribe `TKT-LIVE` en el buscador de arriba.

El SIEM tiene que ofrecer `/api/state` (las alertas que tiene), `/api/stream` (eventos SSE `alert`) y `/api/eventos?ids=…` (los eventos en el formato de `04_logs/`), con las alertas en el formato de `03_alertas/alertas.jsonl`. Así lo hace el mini SIEM de laboratorio del equipo, que no está en este repositorio.

En cualquier listado vertical (Cola, Seguimiento, Investigar, Simulador, Defensa y Tiempo real), las flechas ↑ ↓ mueven la selección y abren el caso.

### Niveles de criticidad y prioridad de 0 a 100
Cada alerta y cada ticket llevan una prioridad de 0 a 100 para ordenar y filtrar (`soc/priority.py`). La franja la fija la severidad de la política, así que la puntuación nunca contradice el nivel:

| Nivel | Prioridad | SLA de triaje | Qué pasa |
|---|---|---|---|
| Crítica | 80–100 | 15 min | Teléfono al N2 de guardia, responsable del SOC y CISO |
| Alta | 60–79 | 30 min | Sube al N2 |
| Media | 40–59 | 4 h | Sube al N2 si hay indicios de compromiso |
| Baja | 20–39 | 24 h | La resuelve la IA y la documenta |
| Informativa | 0–19 | Lote diario | Revisión diaria en lote |

Dentro de la franja, en un verdadero positivo suman:
- la confianza (30 %);
- la evidencia de éxito: ejecución, acceso, credenciales, persistencia, datos o fraude (30 %);
- la criticidad del activo (20 %);
- si sube al N2 (10 %);
- el alcance, es decir, cuántas alertas tiene el caso (10 %).

En un falso positivo o una actividad autorizada pasa al revés: cuanto más segura está la IA, más abajo va. La prioridad de un ticket es la de su alerta más prioritaria. En cada caso, «Cómo se calcula la prioridad» enseña los puntos de cada factor.

## Vigía, la IA generativa (LLM de la UAB u Ollama en local)
Analiza cada caso, redacta para el N2, explica las simulaciones y responde preguntas sobre el caso. Se elige arriba a la derecha: el LLM de la UAB (necesita el `.env` del paso 5A) o un modelo local en Ollama, sin claves y sin que los datos salgan del equipo. Si la API falla, pasa sola al modelo local.
- El system prompt (`soc/llm.py`) le da el contexto de Tarvia: negocio, joyas de la corona, reglas internas, matriz de severidad, criterios de escalado, quién aprueba cada acción y SLA.
- Lo que viene de alertas y logs le llega marcado como dato no confiable.
- El veredicto lo fija el motor auditable. Vigía termina cada análisis con «ACUERDO: sí/no». **Si discrepa, el caso pasa a una persona**: sale en «Necesita tu atención» y en el Seguimiento, con el motivo, hasta que alguien confirme o corrija el veredicto. Las discrepancias quedan en `out/vigia_desacuerdos.jsonl`.
- El análisis del caso y el chat se generan **siempre en directo**: no hay respuestas predefinidas. Solo las notas breves de cada alerta (demo guiada y defensa) se guardan para no repetirlas. El último análisis queda disponible con `GET /api/llm/analyze/{ticket}?cached=true`, y la web lo marca como guardado.

```bash
ollama pull qwen2.5:1.5b        # modelo local por defecto: ligero (unos 14 s por nota en un i5 sin GPU)
ollama pull qwen2.5:7b          # portátil con GPU (RTX 3070 6 GB): mucho más rápido y mejor redacción
python -m soc.llm               # pregenera los análisis de los casos escalados (para la demo)
python -m soc.llm --sim         # pregenera las explicaciones de los pasos «simulate» del guion
python -m soc.llm --notes       # pregenera las notas breves de las alertas escaladas en la reproducción
python -m soc.llm --force       # vuelve a generar aunque ya haya texto guardado (también de otro modelo)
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
| `soc/llm.py` | Vigía: IA generativa por API (LLM de la UAB) o local con Ollama (análisis, chat del caso, explicación de simulaciones), con caché de lo ya generado |
| `soc/workflow.py` | Fases del seguimiento de cada caso |
| `soc/simulate.py` | Simulador, variaciones «¿y si…?» y validación frente a decisiones de analista |
| `soc/replay.py` | Tiempo real: vista causal (nada posterior), reevaluación por evidencia y agrupación al llegar |
| `soc/priority.py` | Prioridad de 0 a 100 dentro de la franja de cada nivel de criticidad |
| `soc/checklist.py` | Checklist N1 de la demo guiada, derivado de la traza real |
| `soc/defensa.py` | Carga de las alertas (y logs) del día de la defensa |
| `server/app.py` | API JSON y UI; contención contra `mock_soc_api.py` con `approval_token` |

## Qué decide la IA y qué decide la persona
- **La IA decide**: veredicto, confianza, severidad (mostrando el cálculo), agrupación y si escala. Además cierra el ruido con argumento y puede ejecutar lo que la política permite al N1: `block_ioc` y `purge_email`. Nunca bloquea globalmente servicios de uso dual.
- **La persona decide**: todo lo disruptivo. Aislar equipos, servidores o TPV, deshabilitar cuentas, revocar sesiones y desactivar claves cloud exige un aprobador con nombre, que queda registrado junto con el token de la API.
- Sobre la red OT el sistema no actúa nunca: solo escala a Operaciones, y la API simulada también lo rechaza.
- La persona puede confirmar o corregir cada veredicto (`/decision`). Queda firmado con nombre y fecha en un registro de solo añadir (`out/human_decisions.jsonl`), que se ve en la Cola y en el Seguimiento.
- **No hay recalibración automática:** corregir un veredicto no cambia el motor. Lo que sí se usa para medir a la IA son las decisiones que se guardan en el Simulador (`out/analyst_labels.jsonl`), que entran en «Validar» junto a los casos revisados de `soc/labels.json`. Cambiar el criterio es cambiar el código de los investigadores, con sus tests.

## Niveles del reto
1. **Triaje**: todas las alertas tienen veredicto, severidad razonada, evidencias, enriquecimiento, MITRE y recomendación.
2. **Criterio**: aplica la matriz con la criticidad real (servicios de negocio, VIP, privilegios, cuentas de servicio). Descarta lo autorizado citando el cambio o flujo concreto: pentest, Nessus, SCCM, PsExec de JUMP01, nóminas a la gestoría, actualización del EDR, mantenimiento OT. Agrupa en incidentes.
3. **Investigación**: cadenas de varios días con lo que ninguna regla detectó. Por ejemplo:
   - PRINT01 comprometido desde el 10/10, con 49 balizas a C2;
   - el implante y el volcado SQL de clientes en WMS01;
   - el reconocimiento de `svc_backup` en BACKUP01;
   - en el credential stuffing, los miles de intentos de login desde 18 IPs que no dispararon ninguna alerta.
4. **Respuesta**: plan de contención con aprobador e impacto de negocio, ejecutado en la API simulada solo con aprobación.

## Honestidad: lo que no resuelve
- **Tiempo real:** al llegar, la IA solo usa lo ocurrido hasta ese segundo: logs, alertas, informes de sandbox (por `analyzed_at`), vulnerabilidades (`detectada`), RRHH (`fecha`), inteligencia (`first_seen`) y rutas de la tienda que ya habían respondido. Hay dos excepciones, porque son conocimiento de base: la prevalencia de dominios y binarios en la flota y el calendario de cambios aprobados.
- **Reevaluación:** 57 alertas cambian de veredicto o severidad al llegar evidencia nueva y se marcan como «reevaluada». Se comprueba al llegar cada alerta relacionada y en un seguimiento diario, y el cambio se marca en el primer momento en que la evidencia ya lo justifica: 3 al llegar una alerta relacionada y 54 en el seguimiento diario. 54 son de una sola regla (DGA), porque su veredicto depende de cómo se comporta el dominio en los días siguientes.
- **La traza** nombra cada consulta como el endpoint equivalente de la API simulada (`GET /assets/{host}`, `GET /logs/…`), pero se resuelve en local sobre los datos de Tarvia. Solo las acciones de contención llaman de verdad a la API simulada.
- **Datos nuevos o incompletos**: si una alerta llega sin evidencia y ningún evento de los logs la respalda, el motor no se la inventa. La deja en «falta información» y decide una persona. Los hechos graves (ejecución, acceso, robo de credenciales…) que ningún evento respalda se retiran y quedan como «afirmado por la alerta, sin verificar», sin subir la severidad. Los campos que faltan salen como «no consta». `tests/test_sinteticas.py` lo comprueba con 82 alertas sintéticas, una por regla en dos variantes, y con los casos que encontró la revisión del equipo.
- **Criterio aprendido del dataset**: muchas reglas solo tienen las ramas que aparecen en las 4 semanas de Tarvia, porque hay reglas con una sola alerta. Con un patrón nuevo, la puerta de evidencia evita afirmar lo que no está en los datos y deja el caso a una persona, pero el criterio puede quedarse corto. Por eso en el dataset no sale ninguna «falta información»: todas sus alertas traen evidencia y eventos. Con alertas nuevas incompletas, sí sale.
- **El ERP no está en los logs**: no podemos saber si llegó a cambiarse el IBAN del fraude BEC ni si se pagó. Queda como pregunta abierta.
- **Criterios afinados con este dataset**. Algunos patrones de ruido (dominios de telemetría, servicios de reputación DNS, el script de SCCM) se reconocen por prevalencia y firma, que es genérico. Aun así, en otro entorno habría que recalibrar umbrales y listas.
- **Reglas desconocidas**: no se cierran nunca a ciegas. Se enriquecen y quedan en `needs_more_info` para un humano.
- **Severidad de los lotes**: es la máxima de sus alertas, es decir, conservadora. Un lote de PUA bloqueado puede salir `medium` porque contiene una alerta de un VIP.
- **Un nivel de ajuste como máximo** (política, apartado 2). La única excepción es la del ticket de ejemplo de la organización: un escaneo bloqueado contra una **ruta que no existe** baja a informational. Antes de aplicarla, se comprueba en los logs del WAF que esa ruta nunca ha respondido a un cliente. Si la ruta existe, como en las 692 inyecciones SQL contra `/api/v1/products`, solo baja un nivel. El credential stuffing y el password spraying bloqueados también bajan solo un nivel: el stuffing queda en alta y, por política, sube al N2.
- **OT**: que el origen sea ENG-WS01 o WMS01 no basta para darlo por autorizado. Además tiene que usar solo puertos industriales (Modbus, S7, EtherNet/IP, OPC UA…) y el equipo no puede tener alertas ni procesos sospechosos en las 72 h previas. Si no, es un verdadero positivo y se escala a Operaciones. El SOC nunca propone aislar un PLC ni un HMI: esa acción se convierte en «escalar a Operaciones».
- **Servicios de uso dual** (mega.nz, AnyDesk, WeTransfer…): bloquearlos como IOC pide aprobación del N2, como dice la política.
- **Acciones que no se ejecutan**: si la API simulada rechaza una acción o no responde, queda en el registro como «no ejecutada», no como hecha, y se puede reintentar.
- **Plan de contención**: cada acción disruptiva lleva su impacto de negocio y el responsable de `servicios_negocio.csv` que la aprueba. Si el equipo no figura en ese fichero (FS01, por ejemplo), se dice así.
- **Vigía (LLM)**: analiza en directo. Con el modelo local en un portátil sin GPU es lento (unos 3-4 tokens/s); con la API de la UAB o con GPU va bien. El motor no depende de él y sus decisiones son deterministas y auditables.
- **El 100 % de acierto es regresión, no validación**: los 46 casos de `soc/labels.json` los revisamos nosotros y son los mismos que comprueba el test, y el motor se ha ajustado con ellos. Que los acierte todos prueba que no hemos roto nada, no que generalice. La validación independiente son las revisiones de analistas, en el Simulador, en la Cola o en la demo guiada de la defensa: la primera prueba de verdad son las alertas que nos den el último día.
- **La confianza no es una probabilidad calibrada**: la asigna cada camino del investigador según la evidencia que encuentra (8 niveles, entre 0,80 y 0,98 en este dataset). Sirve para ordenar y comparar, no para leerla como «acierta el 90 % de las veces». Para calibrarla harían falta muchos más casos etiquetados.
- **Sin escalar no es sin humano**: ver las tres cifras de arriba. Los verdaderos positivos que no suben al N2 van a la revisión en lote, y las acciones del N1 en modo Asistido las lanza una persona.
- **Cuentas dadas de baja**: si siguen activas, se señala como fallo del control de bajas. Si además suben ficheros fuera, como nuria.vidal seis días después de irse, es un verdadero positivo y se une a su incidente.

## Salidas
- `out/tickets.jsonl`: un ticket por línea, con los campos de `ticket_salida.schema.json` más campos extra para la UI.
- `out/incidents.json`: informes de lo escalado (`informe_incidente.schema.json`), con la línea temporal completa.
- `out/triage_results.jsonl`: la evaluación de cada alerta con su traza paso a paso.
- `out/metrics.json`: cifras globales y distribución por regla.
