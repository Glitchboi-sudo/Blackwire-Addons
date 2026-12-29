# Firma HMAC

Recalcula la firma de los requests a un host después de que los modifiques en el proxy, y puede firmar uno del historial y mandarlo al Repeater.

| API | Qué se firma | Cabecera |
|---|---|---|
| Solo el body | `{body}` | `X-Signature` |
| Con hora | `{timestamp}.{body}` | `X-Signature`, y la hora en `X-Timestamp` |
| Request completo | `{method}\n{path}\n{query}\n{body}` | la que use la API |

La clave se guarda en la configuración del proyecto, sin cifrar. Activo, firma tanto lo que pasa por el proxy como lo que envían Repeater, Intruder y Collections. El modo HTTP crudo se envía tal cual.
