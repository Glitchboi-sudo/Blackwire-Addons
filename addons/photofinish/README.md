# PhotoFinish

Envía varios requests para que el servidor los procese a la vez y encontrar condiciones de carrera: cupones que se canjean dos veces, saldos que se gastan de más, límites que se saltan.

- Clic derecho en un request → **Enviar a la vez**: manda varias copias.
- Marca varios en el historial y usa **Addons** en la barra: manda cada uno una vez.

| Método | Cómo |
|---|---|
| HTTP/2, un solo paquete | Envía todo menos el final de cada request, y después todos los finales juntos. La red no influye en el orden |
| HTTP/1.1, último byte | Una conexión por request y el último byte de todas seguido. Menos preciso |

El resultado agrupa las respuestas por estado y tamaño, y cada una queda en el historial. Que haya varias correctas es la pista: confirma el efecto en la aplicación.

Los requests son reales. Prueba con operaciones que puedas deshacer. No pasan por los demás addons ni sustituyen `{{variables}}`.
