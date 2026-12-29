# DeReojo

Revisa lo que ya está en el historial, sin enviar nada, y deja los avisos en la página **Issues**.

- **Revisar el historial**: pasa por todo lo capturado.
- **Vigilar lo nuevo**: sigue lo que va llegando hasta que lo detengas.

| Mira | Ejemplos |
|---|---|
| Cookies | Sesión sin `Secure`, `HttpOnly` o `SameSite` |
| CORS | `Origin` repetido con credenciales, `null`, `*` con `Authorization` |
| Errores | Trazas de Python, Java, .NET, Node.js y PHP, errores de SQL |
| Exposición | Source maps, IP y hosts internos, versiones, credenciales en la URL |
| Página | Parámetros reflejados, contenido HTTP en HTTPS |
| Librerías | jQuery, Bootstrap, AngularJS, Lodash, Moment.js y Handlebars con fallos conocidos |

Un mismo aviso sale una vez por host o por ruta, aunque aparezca en mil respuestas. Son indicios: confírmalos antes de reportarlos. Que una librería sea vulnerable no significa que la aplicación use la función afectada.
