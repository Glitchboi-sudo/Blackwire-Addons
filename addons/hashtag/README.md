# HashTag

Etiquetas que se calculan justo al enviar desde Repeater, Intruder o Collections. Cambias el body y la firma sigue siendo válida:

```http
POST /api/pay HTTP/1.1
X-Timestamp: <@timestamp/>
X-Signature: <@hmac_sha256("clave")><@timestamp/>.<@body/><@/hmac_sha256>

{"id": "<@uuid/>", "amount": 1}
```

- **Con contenido**: hashes, HMAC, Base64, hexadecimal, URL, HTML y JSON, y sus inversas. Se pueden anidar.
- **Sin contenido**: hora, UUID, valores aleatorios y partes del request, como `<@body/>` o `<@path/>`.

La lista completa está en **Extensions → HashTag → Ver las etiquetas**. Para no escribir una clave en el request, guárdala en **Claves** y usa `<@hmac_sha256($nombre)>`.

Primero se calcula la URL, después el body y al final las cabeceras, de arriba abajo. Si una etiqueta está mal escrita, no se envía nada y se muestra el motivo.
