# Datos

Este repositorio **no incluye datos**. El sistema trabaja con el dataset que la organización de la hackathon publicó en
un repositorio aparte, y que hay que clonar **al lado** de este:

| | |
|---|---|
| Repositorio | [`dttdfr/DTT-UAB-The-Hack`](https://github.com/dttdfr/DTT-UAB-The-Hack) |
| Commit con el que funciona | `5d75692` |
| Contenido | Cuatro semanas del SOC de Tarvia Group, una empresa ficticia: 11.061 alertas del SIEM y 814.471 eventos de log |
| Tamaño | Unos 270 MB |

```bash
# desde la carpeta que contiene este repositorio
git clone https://github.com/dttdfr/DTT-UAB-The-Hack
git -C DTT-UAB-The-Hack checkout 5d75692
```

La estructura tiene que quedar así:

```
hackathon/
├── DTT-UAB-The-Hack/   ← el dataset
├── tarvia-soc-ai/      ← este repositorio
└── .venv/              ← el entorno de Python
```

Si el dataset está en otra carpeta, se indica con la variable `TARVIA_DATA` (por ejemplo, `TARVIA_DATA=/ruta/al/dataset ./run.sh`).
El código lo busca en `soc/data.py`.

## Por qué no lo copiamos aquí

- El dataset es de la organización de la hackathon y no trae licencia, así que no lo redistribuimos.
- Así se usa siempre la misma versión (el commit `5d75692`), que es con la que se comprueban las cifras de los tests.

## Qué usa el sistema de cada carpeta del dataset

| Carpeta | Qué contiene | Para qué lo usa el sistema |
|---|---|---|
| `01_contexto/` | Empresa, política del SOC, catálogo de casos de uso, runbooks y esquemas de salida | La política está pasada a código en `soc/policy.py`; el texto de los runbooks se enseña en la web |
| `02_inventario/` | Activos, usuarios, servicios de negocio, red, vulnerabilidades, RRHH, cambios aprobados | Criticidad real, quién es cada usuario, viajes, bajas y cambios que autorizan una actividad |
| `03_alertas/` | Las alertas del SIEM y la muestra de desarrollo | La entrada del triaje |
| `04_logs/` | Los logs crudos de cada fuente (proxy, DNS, EDR, IdP, WAF, correo…) | Las evidencias y la caza de lo que no generó alerta |
| `05_inteligencia/` | TIP interno, GeoIP/ASN e informes de sandbox | Enriquecimiento de IPs, dominios y hashes |
| `06_herramientas/` | La API simulada del SOC (`mock_soc_api.py`) | La contención con aprobación (puerto 8000; la arrancan `run.sh` y `run.ps1`) |

## Datos que sí están en este repositorio

- `demo/ensayo_10.jsonl`: 10 alertas **copiadas tal cual** de `03_alertas/alertas.jsonl`, para ensayar el día de la defensa.
- `soc/labels.json`: los 46 casos que revisamos a mano, para comprobar que no rompemos nada al cambiar el código.
- `out/`: los resultados que genera el motor (ver [Arquitectura](../docs/arquitectura.md#qué-genera-out)).

> **Aviso de la organización:** una parte de los indicadores maliciosos del dataset (IPs, dominios y hashes) son **reales y
> públicos**. Solo se pueden consultar en servicios de reputación; no hay que visitarlos, descargar nada de ellos ni escanearlos.
