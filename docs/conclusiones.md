# Conclusiones

> [Volver al README](../README.md)

## Qué hemos conseguido

- Revisar las **11.061 alertas** del reto en unos 30 segundos, cada una con su decisión, gravedad, pruebas y qué hacer.
- Pasar de 11.061 alertas a **68 tickets**. Solo **13** pasan al nivel 2 (157 alertas, el 1,4 %).
- Que la IA cierre el **58,5 %** explicando por qué, y que otro **40,1 %** quede apuntado para revisarlo en bloque.
- Llegar a los **cuatro niveles** del reto.
- Una **web** donde se ve qué consulta la IA, en qué se basa y qué decide la persona.
- **Tres pruebas** que siguen saliendo bien.

Estas cifras salen de `out/metrics.json` y de las pruebas. No miden lo bien que acierta con alertas nuevas (ver más abajo).

## Qué hemos aprendido

- **Cómo funciona un SOC por dentro**: qué hace un analista, por qué casi todo son falsas alarmas y por qué lo grave que dice
  la alerta no es lo grave que es de verdad.
- **No todo tiene que hacerlo un LLM.** Para decidir sobre miles de alertas nos fue mejor un motor con reglas claras, y usar el
  LLM para lo que hace bien: explicar.
- **A la IA también la pueden atacar.** El atacante puede escribir textos para engañarla, y en el dataset hay casos así.
- **Que un número salga bien no quiere decir que el programa funcione.** Aprendimos la diferencia entre comprobar que no rompemos
  nada y medir lo bueno que es, y a explicar cada cifra sin exagerar.
- **Es muy fácil hacer trampa con el tiempo.** En la vista de tiempo real tuvimos que asegurarnos de que la IA solo viera el pasado.
- **Ser sinceros** con lo que no funciona hace que el proyecto sea más creíble.

## Dificultades

- **Muchísimos datos**: 814.471 logs. Hubo que ordenarlos y guardarlos para no esperar minutos en cada arranque.
- **"Ver el futuro" en el tiempo real** (commit *«Tiempo real sin fugas de futuro…»*).
- **Alertas sin pruebas**: había que evitar que el motor afirmara cosas que solo decía la alerta.
- **El LLM en local es lento** sin GPU (unos 3–4 *tokens*, trozos de palabra, por segundo), y los textos guardados se llegaron a borrar cuando se escribían
  dos a la vez (commit *«Vigía: la caché ya no se borra con escrituras simultáneas»*).
- **Que la demo no borrara nada** al reiniciarla.
- **El tiempo**: 24 horas para todo, incluida la presentación.

## Limitaciones

Todas están en [Limitaciones](limitaciones.md). Las principales:

- **Está ajustado a estos datos.** En otra empresa habría que revisar las reglas.
- **El 100 % de aciertos no es una prueba real**: son 46 casos que revisamos nosotros mientras ajustábamos el motor.
- **La "confianza" no es una probabilidad real.**
- **Faltan datos para cerrar algunos casos**, por ejemplo saber si en el fraude por correo llegaron a cambiar la cuenta bancaria.
- **Vigía depende del LLM que haya**: sin internet ni GPU va lento.

## Qué haríamos con más tiempo

- **Probarlo con alertas nuevas** que haya clasificado otra persona, para saber cuánto acierta de verdad.
- **Ajustar la confianza** para que sea una probabilidad real.
- **Hacer las reglas más generales**, para casos que no salen en estos datos.
- **Pasar las pruebas automáticamente** en cada cambio (por ejemplo, con GitHub Actions).
- **Partir `ui/app.js`** en ficheros más pequeños.
- **Añadir más fuentes de datos**, como el ERP (el programa de gestión de la empresa), para cerrar las preguntas que quedan abiertas.

## Para acabar

Lo que más nos llevamos no es el número de tickets. Es haber entendido un problema real de seguridad y haberlo resuelto entre los
tres con un sistema que se puede explicar paso a paso. Y que el resultado no es de una persona, sino de todo el equipo.
