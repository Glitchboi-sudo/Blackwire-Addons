# Rebote

Encuentra SSRF, XXE, inyección de comandos y otras fallas ciegas: pone en el request una dirección única y avisa si alguien la visita por DNS, HTTP o SMTP. Usa un servidor [interactsh](https://github.com/projectdiscovery/interactsh).

1. Escribe tu servidor en las opciones y pulsa **Escuchar**.
2. Pon `{{oob}}` donde quieras probar, en Repeater, Intruder o Collections. Cada envío lleva una dirección distinta.
3. Cada interacción aparece en **Issues**, enlazada con el request que la provocó.

**Dame una dirección** genera una para usarla fuera de Blackwire.

Usa tu propio servidor cuando trabajes para un cliente. En uno público, el contenido va cifrado hasta ti, pero el operador ve quién se conecta y qué dirección visita. Una interacción solo por DNS puede venir de un antivirus o de un proxy que resuelve nombres: no prueba por sí sola que el servidor haga la petición.
