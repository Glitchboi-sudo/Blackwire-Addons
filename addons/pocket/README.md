# PoCket

Exporta un hallazgo a un archivo de texto con tu plantilla, o copia un request listo para compartir.

- En un hallazgo, **Addons → Exportar con plantilla**.
- En un request del historial: **Copiar como fetch**, **como cURL** o **como Markdown**.

La plantilla incluida genera un reporte en Markdown con los pasos numerados. Para usar la tuya, pégala en las opciones:

```
# {{title}} ({{severity}})
{{#evidence}}
{{n}}. {{method}} {{url}}
{{note}}
{{/evidence}}
```

**Ver los campos de la plantilla** muestra todos. Las credenciales reconocibles se tachan. Los datos personales no: revisa el archivo antes de compartirlo.
