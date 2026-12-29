# CLInk

Manda un request del historial a un programa de tu equipo. Clic derecho → **Addons → Mandar a sqlmap**, o al que configures.

El programa se ejecuta en tu equipo, no en el contenedor de Blackwire. Antes se muestra el comando completo y tienes que aceptarlo.

| En el comando | Es |
|---|---|
| `{req}` | Archivo con el request completo |
| `{url}` `{base}` `{host}` `{scheme}` `{path}` | Partes de la URL |
| `{method}` `{body}` `{cookie}` `{jwt}` | Partes del request |
| `{proxy}` | El proxy de este Blackwire |
| `{https?--force-ssl}` | Solo se añade si el request es HTTPS |

- Se separa en argumentos antes de sustituir, y sin pasar por una shell: lo que traiga el request no puede añadir opciones ni comandos.
- Los programas incluidos salen por el proxy de Blackwire, para que quede registro.
- La salida de `nuclei -jsonl` se convierte en avisos de **Issues**.

El archivo del request lleva cookies y tokens. Se borra al cerrar la ventana del programa.
