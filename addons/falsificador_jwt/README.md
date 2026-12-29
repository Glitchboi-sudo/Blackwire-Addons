# Falsificador de JWT

Trabaja con los JWT de un request del historial. Clic derecho:

- **Examinar JWT**: muestra la cabecera y el contenido, si caduca, qué datos expone y si la clave HMAC es débil. Prueba las claves habituales, variantes del dominio y las que añadas.
- **Falsificar JWT → Repeater**: cambia el contenido y vuelve a firmar el primer token según **Cómo falsificar**. No envía nada: abre el request en el Repeater.

| Método | Qué comprueba |
|---|---|
| Sin firma | Que el servidor acepta `alg: none` |
| Firmar con una clave | Que la clave encontrada sirve |
| Confusión RS → HS | Que usa la clave pública como si fuera un secreto HMAC |
| kid a un archivo vacío | Que lee la clave de la ruta indicada en `kid` |
| Clave propia (jwk) | Que confía en la clave que trae el propio token |

Un token aceptado en el Repeater es el hallazgo; que se pueda generar, no. Para listas de claves grandes usa `hashcat -m 16500`: aquí el límite son 20 segundos.
