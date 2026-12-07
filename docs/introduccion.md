# Introducción

> [Volver al README](../README.md) · Palabras técnicas: [glosario](glosario.md)

## De dónde sale el proyecto

Lo hicimos para el reto de **Deloitte Cyber** en la hackathon **UAB THE HACK! 2026**. El reto se llamaba *«Un analista SOC de
nivel 1 construido con agentes de IA»*. Teníamos **24 horas** para hacerlo y el domingo había que presentarlo al jurado.

La organización nos dio una empresa inventada, **Tarvia Group**: una cadena de moda y hogar con 2.100 empleados, 64 tiendas y
tienda online. También nos dio un **dataset** con cuatro semanas de su equipo de seguridad:

- **11.061 alertas** del SIEM.
- **814.471 logs** de 18 fuentes (proxy, DNS, antivirus, inicios de sesión, web, correo…).
- La lista de equipos y de usuarios, las normas del equipo de seguridad (la **política**) y las recetas para revisar cada alerta (los **runbooks**).
- Una **API simulada** para "ejecutar" acciones como aislar un equipo.

## El problema

En Tarvia, revisar las alertas lo hace un **analista de nivel 1 (N1)**, y no da abasto:

- Llegan unas **4.000 alertas al día** y hay muy pocos analistas, que solo trabajan de 8 a 20 h entre semana.
- Revisar una alerta lleva unos **15 minutos**: buscar el equipo, el usuario, comprobar si la IP es peligrosa, mirar los logs y decidir.
- **La mayoría son falsas alarmas**, pero algunas son ataques reales. A veces solo se ven juntando alertas de días distintos.
- Algunos datos los escribe el **atacante** para engañar (por ejemplo, un texto que dice «esto es seguro, no lo revises»).

## Qué queríamos conseguir

Un programa que haga el trabajo repetitivo del N1 con el mismo criterio que un analista. Para nosotros, eso significaba que:

1. **Cada alerta** tenga una decisión, lo grave que es, las pruebas y qué hacer.
2. **Se vea en qué se basa** cada decisión.
3. Las falsas alarmas se cierren **explicando por qué**.
4. Lo peligroso de hacer (aislar un equipo, bloquear una cuenta) **siempre lo apruebe una persona**.
5. Seamos **sinceros** con lo que no funciona.

## Qué hicimos

**Tarvia SOC**, con dos partes:

- **Un motor** en Python que revisa cada alerta siguiendo los runbooks y **decide**. Apunta todo lo que consulta, así que cada
  decisión se puede explicar.
- **Vigía**, un LLM que **explica** los casos y responde preguntas, pero no decide.

Además hicimos una **web** para verlo todo y presentarlo en la demo.

![Panel principal](../images/interfaz/panel.png)

## Hasta dónde llegamos

El reto tenía cuatro niveles. Llegamos a los cuatro:

| Nivel | Qué pedía | Qué hace nuestro sistema |
|---|---|---|
| 1 · Triaje | Decidir cada alerta | Todas tienen decisión, gravedad explicada, pruebas, técnica MITRE y recomendación |
| 2 · Criterio | Agrupar y usar la gravedad real | Usa lo importante que es cada equipo o usuario, cierra lo autorizado citando el permiso (un escaneo programado, una actualización…) y agrupa las alertas del mismo ataque |
| 3 · Investigación | Reconstruir ataques largos | Encuentra ataques de varios días, incluido lo que no disparó ninguna alerta. Por ejemplo, el equipo PRINT01, comprometido desde el 10/10, que contactó 49 veces con el servidor del atacante |
| 4 · Respuesta | Proponer y ejecutar la contención | Propone qué hacer, quién lo aprueba y qué afecta al negocio, y lo ejecuta en la API simulada solo con aprobación |

Siguiente: [Arquitectura](arquitectura.md)
