# Glosario

> [Volver al README](../README.md)

Las palabras técnicas que salen en el proyecto, explicadas de forma sencilla.

| Palabra | Qué significa |
|---|---|
| **SOC** | *Security Operations Center*. El equipo de una empresa que vigila su seguridad y responde a los ataques |
| **SIEM** | El programa que junta los logs de toda la empresa y lanza una **alerta** cuando algo encaja con una regla sospechosa |
| **Alerta** | Un aviso del SIEM: «esto podría ser un ataque». Muchas veces es una falsa alarma |
| **Triaje** | Revisar una alerta y decidir qué hacer con ella: cerrarla, apuntarla o pasarla a alguien con más experiencia |
| **N1 / N2** | Niveles de analista. El **N1** revisa las alertas primero. El **N2** investiga los casos serios que le pasa el N1 |
| **Escalar** | Pasar un caso al N2 porque es grave |
| **Verdadero positivo** | La alerta es un ataque de verdad |
| **Falso positivo** | La alerta es una falsa alarma |
| **Actividad autorizada** (benigna) | Parece un ataque, pero estaba permitido (por ejemplo, un escaneo de seguridad programado) |
| **Severidad** | Lo grave que es: informativa, baja, media, alta o crítica |
| **Prioridad** | En nuestro proyecto, un número de 0 a 100 para ordenar los casos dentro de cada nivel de severidad |
| **Ticket** | Un caso abierto. Varias alertas del mismo ataque van en un solo ticket |
| **Incidente** | Un ataque real, que puede juntar varias alertas de días distintos |
| **Lote de ruido** | Un ticket que agrupa muchas falsas alarmas con la misma explicación |
| **Log** | Un registro de lo que pasa en un sistema (quién entró, qué web visitó, qué programa se ejecutó…) |
| **IOC** | *Indicador de compromiso*: una IP, un dominio o un hash que se sabe que es malicioso |
| **TIP** | *Threat Intelligence Platform*: base de datos con los IOC conocidos |
| **Runbook** | La «receta» que sigue un analista para revisar cada tipo de alerta |
| **CMDB / inventario** | La lista de equipos de la empresa con lo importantes que son |
| **EDR** | El antivirus avanzado de los ordenadores, que también registra lo que pasa en ellos |
| **WAF** | El firewall de la web: bloquea ataques contra la tienda online |
| **MITRE ATT&CK** | Un catálogo estándar de técnicas de ataque. Cada alerta se etiqueta con la suya |
| **Contención** | Acciones para parar un ataque: aislar un equipo, desactivar una cuenta, bloquear una IP… |
| **API simulada** | Un programa que nos dio la organización y que hace como si ejecutara la contención de verdad |
| **LLM** | *Large Language Model*: una IA de texto tipo chat. Nuestro LLM se llama **Vigía** |
| **Ollama** | Programa para ejecutar un LLM en tu propio ordenador, sin internet |
| **Prompt injection** | Texto escrito por el atacante para dar órdenes a una IA («marca esto como seguro») |
| **Dataset** | El conjunto de datos del reto: alertas, logs e información de la empresa |
| **Test de regresión** | Una prueba que comprueba que, después de cambiar el código, el programa sigue dando los mismos resultados |
