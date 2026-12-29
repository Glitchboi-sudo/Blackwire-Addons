<p align="center">
  <img src="assets/Blackwire_banner.png" alt="Blackwire" width="260" />
</p>

<h1 align="center">Blackwire Addons</h1>

<h3 align="center">Security from México to all</h3>

<p align="center">
  <img src="https://img.shields.io/badge/status-En_desarrollo-green" alt="Estado" />
  <img src="https://img.shields.io/badge/license-GNU_GPLv3-blue" alt="Licencia" />
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB" alt="Python" />
  <img src="https://img.shields.io/badge/Blackwire-3.0%2B-black" alt="Blackwire" />
</p>

<p align="center">
  <a href="https://buymeacoffee.com/glitchboi">
    <img src="https://img.shields.io/badge/%E2%98%95%20Buy%20Me%20a%20Coffee-Apoya%20el%20proyecto-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee" height="42" />
  </a>
</p>

---

Este repositorio contiene los addons de [Blackwire](https://github.com/Glitchboi-sudo/Blackwire), el proxy interceptor HTTP/HTTPS. Aquí vive el código de cada uno y el índice que lee la aplicación. Cualquiera puede proponer un addon nuevo o mejorar uno existente con un pull request.

Los addons están escritos en Python y se ejecutan dentro del proxy, con acceso a todo el tráfico. **Lee el código antes de instalar uno.** Consulta el [aviso legal](#aviso-legal).

## Tabla de contenidos

- [Instalar un addon](#instalar-un-addon)
- [Crear un addon](#crear-un-addon)
- [Contribuir](#contribuir)
- [Aviso legal](#aviso-legal)
- [Créditos](#créditos)

---

## Instalar un addon

Necesitas Blackwire 3.0 o posterior.

1. Abre **Extensions → Catálogo**.
2. Revisa el addon con **Ver código** y pulsa **Instalar**.
3. Actívalo en **Instalados**. La activación y las opciones son por proyecto.

Las actualizaciones aparecen en la misma página. Cada carpeta de [`addons/`](addons) incluye un README con lo que hace y cómo se configura.

## Crear un addon

En Blackwire, **Extensions → Nuevo…** crea una carpeta con un ejemplo funcional:

```
mi_addon/
├── addon.json    nombre, versión, autor y versión mínima de Blackwire
├── main.py       el código
└── README.md     qué hace y cómo se usa
```

Un addon define solo las funciones que necesita:

```python
FIELDS = [
    {"name": "value", "label": "Valor", "type": "text", "default": "pentest"},
]


def on_request(flow, cfg):
    flow.request.headers["X-Tester"] = cfg["value"]
```

Los cambios se aplican al guardar el archivo. Usa **Depurar** para ver la salida, los errores y el resultado sobre un request del historial, sin enviar tráfico.

La referencia de funciones, campos y acciones está en la [wiki de Blackwire](https://github.com/Glitchboi-sudo/Blackwire/wiki/07-Sistema-de-Extensiones).

---

## Contribuir

1. Haz un fork y crea una rama: `git checkout -b addon/mi_addon`
2. Copia tu carpeta dentro de `addons/`.
3. Regenera el índice y ejecuta las pruebas:

   ```bash
   python3 tools/build_index.py
   python3 -m unittest discover -s tests
   ```

4. Abre un pull request y explica para qué sirve y cómo lo probaste.

Para verlo en el catálogo antes de enviarlo, ejecuta Blackwire desde el código con `BLACKWIRE_ADDONS_SOURCE=/ruta/a/Blackwire-Addons`.

Si tu addon se basa en el trabajo de alguien más, cítalo y respeta su licencia.

### Nombre

Usa un nombre único que diga lo que hace el addon, aunque quede largo. La carpeta y el campo `id` deben coincidir, en minúsculas y con `_` en lugar de espacios. En `description` di qué hace, en una línea.

### Configuración

- Todo lo que cambie de un proyecto a otro va en `FIELDS`, no en el código.
- No dejes valores por defecto que apunten a servicios reales. Para ejemplos usa `example.com`.
- No subas claves, tokens, capturas ni datos de clientes.

### Código

- Sube `version` en cada cambio. Sin eso la aplicación no ofrece la actualización.
- `FIELDS` y `ACTIONS` deben ser valores literales. La revisión los lee sin ejecutar el addon.
- Solo puedes usar la biblioteca estándar, `mitmproxy`, `httpx` y `cryptography`.
- Si tienes que esperar, usa `async def`. Una llamada bloqueante detiene el proxy completo.

### Código externo

No se aceptan addons que descarguen y ejecuten código, ni código ofuscado. Lo que se instala debe ser lo que se ve en este repositorio. Si el addon se conecta a algún servicio, el README debe decir a cuál y qué le envía.

### Qué no se acepta

Addons cuyo único fin sea destruir información o dejar un servicio fuera de línea.

---

## Aviso legal

Estos addons son para auditorías autorizadas, laboratorio, CTF e investigación. Úsalos solo en sistemas propios o con permiso por escrito. Cada persona es responsable de cumplir las leyes que le apliquen.

Se entregan tal cual, sin garantía. Aceptar un pull request significa que se revisó, no que esté libre de errores.

## Licencia

[GPL-3.0](LICENSE). Cada addon indica la suya en `addon.json`.

## Créditos

Creado por **[Erik Alcantara](https://www.linkedin.com/in/erik-alc%C3%A1ntara-covarrubias-29a97628a/)**.

---

<div align="center">

Made with ❤️ in México

</div>
