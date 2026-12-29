# Lo que viene

Ideas con nombre reservado. El orden no es un compromiso.

| Nombre | Qué hará | Necesita de Blackwire |
|---|---|---|
| **Etiquetas dinámicas al enviar** | Etiquetas dentro del request que se calculan al enviar: HMAC, hora, UUID, Base64 | Que los addons actúen también en lo que envían Repeater, Intruder y Collections |
| **Revisor pasivo del historial** | Reglas pasivas sobre el historial: cookies, CORS, errores, versiones, librerías vulnerables | Una lista de avisos sin repetir, que se conviertan en hallazgo |
| **Receptor de interacciones externas** | Interacciones externas por DNS, HTTP y SMTP con interactsh, enlazadas con su request | Tareas en segundo plano y un sitio donde ver los resultados |
| **Puente a herramientas externas** | Mandar un request a un programa del equipo (sqlmap, ffuf, nuclei) y traer la salida | Ejecutar en el equipo, no en el contenedor, y pedir permiso |
| **Descubridor de contenido oculto** | Descubrir contenido desde el Site Map, distinguiendo los falsos 404 | Tareas en segundo plano con límite de velocidad y scope |
| **Exportador con plantillas** | Exportar requests y hallazgos con plantillas propias | Acciones sobre un hallazgo, no solo sobre un request |
| **Lanzador de condiciones de carrera** | Enviar requests a la vez para condiciones de carrera (un solo paquete, último byte) | Un motor de envío propio y acciones sobre varios requests |
