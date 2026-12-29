# Firma HMAC

Recalcula la firma de los requests a un host después de que los modifiques en el proxy, y puede firmar uno del historial y mandarlo al Repeater.

| API | Qué se firma | Cabecera |
|---|---|---|
| Solo el body | `{body}` | `X-Signature` |
| Con hora | `{timestamp}.{body}` | `X-Signature`, y la hora en `X-Timestamp` |
| Request completo | `{method}\n{path}\n{query}\n{body}` | la que use la API |

La clave se guarda en la configuración del proyecto, sin cifrar. **Lo que envían Repeater e Intruder no pasa por los addons**: usa la acción para firmar antes de enviar.
