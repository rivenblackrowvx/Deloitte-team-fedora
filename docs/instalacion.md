# Instalación

> [Volver al README](../README.md) · Después: [Guía de uso](guia_de_uso.md)

**Necesitas:** `git`, unos 5 GB libres y un navegador. En Windows, PowerShell.

**Versiones con las que funciona:**

| Qué | Versión |
|---|---|
| Este repositorio | rama `main` |
| Dataset del reto | `dttdfr/DTT-UAB-The-Hack`, commit `5d75692` |
| Python | 3.12 (lo instala `uv`). También probado con 3.14 |
| Librerías | las de `requirements.txt` |
| Vigía (opcional) | LLM de la UAB `ornith`, u Ollama con `qwen2.5:1.5b` |

## 1. Instalar `uv`

`uv` instala Python y las librerías con las versiones exactas.

```bash
# Linux / macOS
curl -LsSf https://astral.sh/uv/install.sh | sh
```
```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Cierra y vuelve a abrir la terminal, y comprueba que funciona con `uv --version`.

## 2. Descargar el dataset y este repositorio, uno al lado del otro

Tiene que quedar así:

```
hackathon/
├── DTT-UAB-The-Hack/   ← el dataset
├── tarvia-soc-ai/      ← este repositorio
└── .venv/              ← lo crea el paso 3
```

```bash
# Linux / macOS
mkdir -p ~/hackathon && cd ~/hackathon
git clone https://github.com/dttdfr/DTT-UAB-The-Hack
git -C DTT-UAB-The-Hack checkout 5d75692
git clone https://github.com/rivenblackrowvx/Deloitte-team-fedora tarvia-soc-ai
```
```powershell
# Windows
mkdir $HOME\hackathon; cd $HOME\hackathon
git clone https://github.com/dttdfr/DTT-UAB-The-Hack
git -C DTT-UAB-The-Hack checkout 5d75692
git clone https://github.com/rivenblackrowvx/Deloitte-team-fedora tarvia-soc-ai
```

## 3. Crear el entorno de Python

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

**Sin `uv`:** también funciona con el Python que tengas instalado (lo probamos con 3.14):
```bash
python3 -m venv .venv
.venv/bin/pip install -r tarvia-soc-ai/requirements.txt
```

## 4. Comprobar que todo va bien

```bash
cd ~/hackathon/tarvia-soc-ai
../.venv/bin/python -m tests.test_scenarios
```
(En Windows, cambia `../.venv/bin/python` por `..\.venv\Scripts\python.exe` aquí y en el resto de comandos.)

La primera vez tarda 1 o 2 minutos porque ordena los 814.471 logs y los guarda en `out/cache/`. Tiene que acabar así (los
segundos pueden cambiar):

```
47 veredictos, 9 agrupaciones, 6 reglas de ruido y 7 criterios de política comprobados · 11061 alertas → 68 tickets (13 escalados) en 30 s
OK: todo el criterio esperado se cumple
```

Si sale otra cifra, el dataset no está en el commit `5d75692` o no está en la carpeta de al lado (repite el paso 2).

Las otras dos pruebas, que también tienen que acabar en `OK`:
```bash
../.venv/bin/python -m tests.test_auditoria   # reiniciar la demo no borra nada
../.venv/bin/python -m tests.test_sinteticas  # con alertas nuevas o incompletas no se inventa nada
```

## 5. (Opcional) Configurar Vigía, la IA que explica los casos

Sin esto, todo funciona menos los textos nuevos de Vigía.

**Opción A: el LLM de la UAB.** Va rápido (unos 2 s por respuesta), pero necesita internet y la clave del equipo de la hackathon
(empieza por `uth-`).

```bash
cp .env.example .env        # en Windows: copy .env.example .env
```

Abre `.env` y pon la clave donde dice `uth-PON_AQUI_LA_CLAVE_DEL_EQUIPO`. **El `.env` nunca se sube a GitHub** (está en `.gitignore`).
Para comprobar que funciona:

```bash
set -a; . ./.env; set +a
curl -s https://dcc-llm-gw.uab.cat/uabthehack/v1/chat/completions -H "Authorization: Bearer $UTH_KEY" -H "Content-Type: application/json" -d '{"model":"ornith","messages":[{"role":"user","content":"Hola"}],"chat_template_kwargs":{"enable_thinking":false}}'
```

Tiene que responder un JSON con `choices`.

**Opción B: Ollama, en tu ordenador y sin internet.** Si la opción A falla, Vigía cambia sola a esta.

```bash
# Linux, sin sudo
mkdir -p ~/.local/ollama
curl -L https://ollama.com/download/ollama-linux-amd64.tar.zst | tar --zstd -x -C ~/.local/ollama
~/.local/ollama/bin/ollama serve &        # déjalo abierto
~/.local/ollama/bin/ollama pull qwen2.5:1.5b
```

En macOS y Windows, instálalo desde https://ollama.com/download y ejecuta `ollama pull qwen2.5:1.5b`. Para comprobarlo:
`curl http://127.0.0.1:11434/api/tags` (tiene que salir `qwen2.5:1.5b`).

Vigía escribe en directo. Lo único que se guarda son textos ya escritos: `out/llm_cache.json` (se sube a git, para la demo) y
`out/llm_cache.local.json` (lo que genera tu web, no se sube). Cuando la web enseña un texto guardado, lo avisa.

## 6. Arrancar

```bash
cd ~/hackathon/tarvia-soc-ai && ./run.sh                 # Linux / macOS
```
```powershell
cd $HOME\hackathon\tarvia-soc-ai; .\run.ps1              # Windows
# Si PowerShell no deja ejecutarlo: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Espera a que salga `Application startup complete` (unos 30 s) y abre **http://localhost:8080**. Pulsa **«Modo demo»** o la tecla `d`.
Arriba a la derecha tienen que salir rellenos los puntos «API simulada del SOC» y «IA» (este último solo si configuraste Vigía).

`run.sh` arranca tres cosas: la API simulada (puerto 8000), la web (puerto 8080) y Ollama si lo tienes instalado.

## Extras

**Usar la GPU de otro portátil para Vigía.** En el portátil con GPU:
```bash
ollama pull qwen2.5:7b
OLLAMA_HOST=0.0.0.0 ollama serve          # en Windows: $env:OLLAMA_HOST="0.0.0.0"; ollama serve
```
En el portátil que presenta (con la IP del otro):
```bash
OLLAMA_HOST=http://192.168.1.50:11434 TARVIA_LLM_MODEL=qwen2.5:7b ./run.sh
```
Con otro modelo, se pueden volver a generar los textos guardados de la demo con las mismas variables delante de
`../.venv/bin/python -m soc.llm` (y lo mismo con `--sim` y `--notes`; `--force` los rehace aunque ya existan).

**Otro proveedor de LLM** (cualquiera compatible con `/chat/completions` de OpenAI; la clave nunca en el repositorio):
```bash
TARVIA_LLM_MODE=api TARVIA_LLM_API_BASE=https://api.proveedor.com/v1 TARVIA_LLM_API_KEY=… TARVIA_LLM_API_MODEL=nombre-del-modelo ./run.sh
```

**Solo el motor, sin web:**
```bash
../.venv/bin/python -m soc.pipeline                                   # vuelve a generar out/
../.venv/bin/python -m soc.pipeline --alerts defensa.jsonl --only-new  # revisa solo un fichero de alertas nuevas
```

## Problemas típicos

| Problema | Solución |
|---|---|
| «address already in use» (puerto 8000 u 8080) | Ya hay otra copia abierta. Ciérrala o abre directamente http://localhost:8080 |
| El punto «IA» sale vacío | Falta el `.env` con la clave o no hay internet (opción A), o Ollama no está abierto o le falta el modelo (opción B). Lo demás funciona igual |
| «API simulada» vacía | No se ha arrancado `mock_soc_api.py`. `run.sh` lo arranca solo si el dataset está en `../DTT-UAB-The-Hack` |
| El dataset está en otra carpeta | `TARVIA_DATA=/ruta/al/DTT-UAB-The-Hack ./run.sh` (en Windows, `$env:TARVIA_DATA="C:\ruta"`) |
| Has cambiado el dataset y no cambian los resultados | Borra `out/cache/` |
| La letra se ve distinta | Se carga de Google Fonts. Sin internet usa la del sistema; todo funciona igual |
| Quieres repetir la demo | El modo demo no borra nada. `curl -X POST localhost:8080/api/demo/reset` quita los tickets de prueba de «En directo» |

Toda la guía original, con más detalle, está en el [README original](README_original.md#instalación-paso-a-paso-para-que-os-funcione-exactamente-igual).
