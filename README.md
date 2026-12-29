# Blackwire Addons

Catálogo de addons de [Blackwire](https://github.com/Glitchboi-sudo/Blackwire). Se instalan desde la app: **Extensions → Catálogo**.

| Addon | Qué hace |
|---|---|
| [Headers Injector](addons/headers_injector) | Añade o sustituye cabeceras en los requests del proxy |
| [Rate Limiter](addons/rate_limiter) | Separa los requests en el tiempo, por host |
| [Firma HMAC](addons/hmac_signer) | Recalcula la firma después de modificar un request |
| [PoC de CSRF](addons/csrf_poc) | Genera la página HTML desde el historial |
| [Copiar como Python](addons/copy_as_python) | Convierte un request en un script |

> Un addon ve y puede cambiar todo tu tráfico, credenciales incluidas. El catálogo garantiza que recibes exactamente lo publicado aquí, no que sea seguro: lee el código antes de instalarlo.

## Publicar un addon

1. En Blackwire, **Extensions → Nuevo…** crea la carpeta con un ejemplo que funciona.
2. Prográmalo y pruébalo con **Depurar**. La [guía](https://github.com/Glitchboi-sudo/Blackwire/wiki/07-Sistema-de-Extensiones) explica las funciones y los campos.
3. Copia la carpeta a `addons/` de este repositorio y regenera el índice:

   ```bash
   python3 tools/build_index.py
   ```

4. Abre un pull request. Se revisa solo que el formato sea correcto y que el índice esté al día.

Para probarlo desde el catálogo antes de publicar, arranca Blackwire desde el código con `BLACKWIRE_ADDONS_SOURCE=/ruta/a/Blackwire-Addons`.

### Estructura

```
addons/mi_addon/
  addon.json   id (igual que la carpeta), name, version, description, author,
               license, tags, min_blackwire
  main.py      FIELDS, ACTIONS y las funciones on_*
  README.md    qué hace y cómo se configura
index.json     generado: no lo edites a mano
```

### Reglas

- Sube `version` con cada cambio: así la app ofrece la actualización.
- Explica en el README qué lee, qué modifica y si envía algo fuera.
- Nada de código ofuscado ni descargado al ejecutarse.
- Solo la biblioteca estándar, `mitmproxy` y `httpx`.
- `FIELDS` y `ACTIONS` son valores fijos: se leen sin ejecutar el addon.
