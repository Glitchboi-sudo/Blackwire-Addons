import json
import re
import shlex
from datetime import date
from urllib.parse import urlsplit

FIELDS = [
    {"name": "redact", "label": "Ocultar credenciales", "type": "checkbox", "default": True,
     "help": "Tacha cookies, tokens y contraseñas reconocibles. Los datos personales, no."},
    {"name": "author", "label": "Autor", "type": "text"},
    {"name": "max", "label": "Largo máximo de cada body", "type": "number", "default": 3000,
     "min": 100, "max": 1000000},
    {"name": "extension", "label": "Tipo de archivo", "type": "text", "default": "md"},
    {"name": "template", "label": "Plantilla propia", "type": "textarea",
     "help": "Vacía = la incluida. {{campo}}, {{#lista}}…{{/lista}} repite, {{^campo}}…{{/campo}} "
             "si está vacío. Usa «Ver los campos» para la lista completa."},
]
ACTIONS = [
    {"id": "export", "label": "Exportar con plantilla", "scope": "finding"},
    {"id": "fetch", "label": "Copiar como fetch"},
    {"id": "curl", "label": "Copiar como cURL sin credenciales"},
    {"id": "markdown", "label": "Copiar como Markdown"},
    {"id": "fields", "label": "Ver los campos de la plantilla", "scope": "project"},
]

SEVERITY = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja",
            "info": "Informativa"}
STATUS = {"open": "Abierto", "confirmed": "Confirmado", "fixed": "Corregido",
          "accepted": "Riesgo aceptado", "false_positive": "Falso positivo"}
HIDDEN = "[OCULTO]"
SECRET_HEADER = re.compile(r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
                           r".*(?:token|secret|api-?key|session|password|signature).*)$", re.I)
NAME = (r"[\w.\-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api_?key|apikey|session_?id|"
        r"authorization)[\w.\-]*")
SECRETS = [
    (re.compile(rf'("{NAME}"\s*:\s*)("(?:[^"\\]|\\.)*"|-?\d+)', re.I), rf'\1"{HIDDEN}"'),
    (re.compile(rf"((?:^|[?&\s;]){NAME}=)[^&\s;\"'<>]+", re.I), rf"\1{HIDDEN}"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"), HIDDEN),
]

TEMPLATE = """# {{title}}

| | |
|---|---|
| **Severidad** | {{severity}} |
| **Estado** | {{status}} |
{{#target}}| **Objetivo** | {{target}} |
{{/target}}{{#cvss}}| **CVSS** | {{cvss}} |
{{/cvss}}{{#cwe}}| **CWE** | {{cwe}} |
{{/cwe}}{{#author}}| **Autor** | {{author}} |
{{/author}}| **Fecha** | {{date}} |

## Descripción

{{description}}{{^description}}Pendiente.{{/description}}

## Evidencia
{{#evidence}}

### Paso {{n}}: {{method}} {{path}}

{{note}}

```http
{{request}}
```
{{#response}}

```http
{{response}}
```
{{/response}}
{{/evidence}}
{{#steps}}

## Pasos para reproducir

{{steps}}
{{/steps}}

## Impacto

{{impact}}{{^impact}}Pendiente.{{/impact}}

## Remediación

{{remediation}}{{^remediation}}Pendiente.{{/remediation}}
"""
HELP = """Del hallazgo: title severity status target cvss cwe description steps impact
remediation date author count

Dentro de {{#evidence}}…{{/evidence}}, un paso cada vez:
n note method url path host status request response curl

  {{title}}                          escribe el campo
  {{#evidence}} … {{/evidence}}      repite por cada paso
  {{#cwe}} … {{/cwe}}                solo si no está vacío
  {{^cwe}} … {{/cwe}}                solo si está vacío
"""


def hide(text, cfg):
    if not cfg["redact"] or not text:
        return text or ""
    for pattern, new in SECRETS:
        text = pattern.sub(new, text)
    return text


def pairs(headers, cfg):
    for name, value in headers.items():
        for item in value if isinstance(value, list) else [value]:
            secret = cfg["redact"] and SECRET_HEADER.match(name)
            yield name, HIDDEN if secret else hide(str(item), cfg)


def message(first, headers, body, cfg):
    body = hide(body, cfg)
    if len(body) > cfg["max"]:
        body = f"{body[:int(cfg['max'])]}\n[… {len(body) - int(cfg['max'])} caracteres más]"
    lines = [first, *(f"{k}: {v}" for k, v in pairs(headers, cfg))]
    return "\n".join(lines) + (f"\n\n{body}" if body else "")


def fenced(text):
    """Que el contenido no pueda cerrar el bloque de código."""
    return text.replace("```", "`\u200b``")


def step(exchange, cfg, n=1):
    url = hide(exchange["url"], cfg)
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    status = exchange["response_status"]
    return {
        "n": n, "note": hide(exchange.get("note"), cfg), "method": exchange["method"],
        "url": url, "path": path, "host": parts.netloc, "status": status or "",
        "request": fenced(message(f"{exchange['method']} {url}", exchange["headers"],
                                  exchange["body"], cfg)),
        "response": "" if status is None else fenced(message(
            f"HTTP {status}", exchange["response_headers"], exchange["response_body"], cfg)),
        "curl": curl(exchange, cfg)}


def curl(request, cfg):
    skip = {"host", "content-length", "connection"}
    out = ["curl", "-X", request["method"], shlex.quote(hide(request["url"], cfg))]
    for name, value in pairs(request["headers"], cfg):
        if name.lower() not in skip:
            out += ["\\\n  -H", shlex.quote(f"{name}: {value}")]
    if request["body"]:
        out += ["\\\n  --data-raw", shlex.quote(hide(request["body"], cfg))]
    return " ".join(out)


def fetch(request, cfg):
    skip = {"host", "content-length", "connection", "cookie", "origin", "referer", "user-agent",
            "accept-encoding"}
    options = {"method": request["method"], "credentials": "include"}
    headers = {k: v for k, v in pairs(request["headers"], cfg)
               if k.lower() not in skip and not k.lower().startswith("sec-")}
    if headers:
        options["headers"] = headers
    if request["body"]:
        options["body"] = hide(request["body"], cfg)
    url = json.dumps(hide(request["url"], cfg), ensure_ascii=False)
    return (f"const res = await fetch({url}, "
            f"{json.dumps(options, indent=2, ensure_ascii=False)});\n"
            "console.log(res.status, await res.text());\n")


BLOCK = re.compile(r"\{\{([#^])(\w+)\}\}(.*?)\{\{/\2\}\}", re.S)


def render(template, data):
    def block(match):
        value = data.get(match[2])
        if match[1] == "^":
            return "" if value else render(match[3], data)
        if isinstance(value, list):
            return "".join(render(match[3], {**data, **item}) for item in value)
        return render(match[3], data) if value else ""

    # Los bloques se resuelven aparte: un valor que contenga {{…}} no se interpreta.
    out, at = [], 0
    for match in BLOCK.finditer(template):
        out += [fill(template[at:match.start()], data), block(match)]
        at = match.end()
    return "".join([*out, fill(template[at:], data)])


def fill(text, data):
    return re.sub(r"\{\{(\w+)\}\}", lambda m: str(data.get(m[1], m[0])), text)


def slug(title):
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "hallazgo"


def export(finding, cfg):
    data = {k: hide(finding.get(k), cfg).strip() for k in (
        "title", "target", "cvss", "cwe", "description", "steps", "impact", "remediation")}
    evidence = [step(e, cfg, i) for i, e in enumerate(finding["evidence"], 1)]
    data.update(severity=SEVERITY.get(finding["severity"], finding["severity"]),
                status=STATUS.get(finding["status"], finding["status"]),
                author=cfg.get("author") or "", date=date.today().isoformat(),
                evidence=evidence, count=len(evidence))
    text = render(cfg.get("template") or TEMPLATE, data)
    text = re.sub(r"\n{3,}", "\n\n", text)
    extension = re.sub(r"\W", "", cfg.get("extension") or "") or "md"
    return {"title": data["title"], "text": text, "file": f"{slug(data['title'])}.{extension}"}


def on_action(action, subject, cfg):
    if action == "fields":
        return {"title": "Campos", "text": HELP}
    if action == "export":
        return export(subject, cfg)
    if action == "fetch":
        return {"title": "fetch", "text": fetch(subject, cfg), "file": "poc.js"}
    if action == "curl":
        return {"title": "cURL", "text": curl(subject, {**cfg, "redact": True}) + "\n"}
    data = step(subject, cfg)
    text = f"```http\n{data['request']}\n```\n"
    if data["response"]:
        text += f"\n```http\n{data['response']}\n```\n"
    return {"title": "Markdown", "text": text, "file": "request.md"}
