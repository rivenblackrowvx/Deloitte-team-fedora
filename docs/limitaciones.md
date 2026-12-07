# Limitaciones: lo que no resuelve

> [Volver al README](../README.md) · Palabras técnicas: [glosario](glosario.md)

El jurado valoraba mucho ser sinceros con lo que no funciona. Esta es nuestra lista. La versión completa y más técnica está en el
[README original](README_original.md#honestidad-lo-que-no-resuelve).

## Sobre lo bien que acierta

- **El 100 % de aciertos no es una prueba real.** Son 46 casos (`soc/labels.json`) que revisamos nosotros y con los que ajustamos el
  motor. Que los acierte todos solo demuestra que no hemos roto nada. La prueba de verdad son alertas nuevas revisadas por otra
  persona, como las alertas comunes que el jurado iba a dar el último día.
- **La "confianza" no es una probabilidad.** Va de 0,80 a 0,98 según las pruebas que encuentra cada investigador. Sirve para ordenar,
  no para decir «acierta el 90 % de las veces».
- **Está ajustado a estos datos.** Muchos tipos de alerta solo tienen una o pocas alertas en el dataset, así que el motor solo conoce
  esos casos. Con algo nuevo, no afirma lo que no puede demostrar y lo pasa a una persona, pero su criterio se puede quedar corto.
  Algunos trucos para reconocer falsas alarmas (dominios de telemetría, el script de SCCM…) habría que recalibrarlos en otra empresa.
- **Tipos de alerta que no conoce:** nunca se cierran sin mirar. Quedan como «falta información» para una persona.

## Sobre los datos

- **Datos nuevos o incompletos:** si una alerta no trae pruebas y los logs no la respaldan, el motor no se inventa nada. Lo que
  falta sale como «no consta» y decide una persona. Lo comprueban 82 alertas inventadas en `tests/test_sinteticas.py`.
- **En el dataset no sale ninguna «falta información»**, porque todas sus alertas traen pruebas. Con alertas nuevas e incompletas, sí.
- **El ERP no está en los logs:** no podemos saber si en el fraude por correo (BEC) se llegó a cambiar la cuenta bancaria ni si se pagó.
- **Las consultas de la traza** se llaman como la ruta equivalente de la API simulada (`GET /assets/{host}`…), pero se hacen en local
  sobre los datos. Solo las acciones llaman de verdad a la API simulada.

## Sobre el tiempo real

- **La IA solo ve el pasado**, con dos excepciones que se consideran conocimiento de base: lo habitual que es un dominio o un programa
  en la empresa, y el calendario de cambios aprobados.
- **57 alertas cambian de decisión** cuando llegan pruebas nuevas, y se marcan como «reevaluada». 54 son del mismo tipo (dominios
  generados por malware, DGA), porque para saberlo hay que ver qué pasa con el dominio los días siguientes.

## Sobre la gravedad

- **Un lote de falsas alarmas tiene la gravedad de su peor alerta.** Es prudente, pero a veces exagera: un lote de programas no deseados
  bloqueados puede salir como «media» porque una de sus alertas era de una persona importante (VIP).
- **Como mucho un nivel de ajuste** arriba o abajo, como dice la política. La única excepción es la del ticket de ejemplo de la
  organización: un escaneo bloqueado contra una página que **no existe** baja a informativa (antes se comprueba en los logs que esa
  página nunca ha respondido). Si la página existe, solo baja un nivel.

## Sobre las acciones

- **Red industrial (OT):** que el origen sea un equipo autorizado no basta. Además tiene que usar solo puertos industriales y no tener
  nada raro en las 72 h anteriores. El sistema **nunca** propone aislar una máquina industrial: lo pasa al equipo de Operaciones.
- **Servicios que también se usan para trabajar** (mega.nz, AnyDesk, WeTransfer…): bloquearlos necesita la aprobación del N2.
- **Acciones que fallan:** si la API simulada no responde o la rechaza, la acción queda como «no ejecutada» y se puede repetir.
- **Plan de contención:** cada acción dice qué afecta al negocio y quién la aprueba. Si un equipo no aparece en la lista de servicios
  (por ejemplo FS01), se dice.
- **"Sin escalar" no es "nadie lo mira":** los ataques que no pasan al N2 se revisan una vez al día en bloque.
- **Cuentas de gente que ya se fue:** si siguen activas, se avisa de que ha fallado el control de bajas. Si además sacan datos (como
  `nuria.vidal`, seis días después de irse), es un ataque real.

## Sobre Vigía (el LLM)

- **En un portátil sin GPU es lento** (unos 3–4 tokens por segundo). Con la API de la UAB o con GPU va bien.
- **El motor no depende de él.** Las decisiones son siempre del motor, y se pueden repetir y revisar.
