FIELDS = [
    {"name": "host", "label": "Host", "type": "text", "placeholder": "example.com",
     "help": "Solo para hosts que contengan este texto. Vacío = todos."},
    {"name": "headers", "label": "Cabeceras", "type": "list", "add": "Añadir cabecera",
     "fields": [
         {"name": "enabled", "type": "checkbox", "default": True},
         {"name": "name", "type": "text", "placeholder": "X-Custom-Header"},
         {"name": "value", "type": "text", "placeholder": "valor"},
     ]},
]


def on_request(flow, cfg):
    if cfg.get("host") and cfg["host"] not in flow.request.pretty_host:
        return
    for header in cfg.get("headers") or []:
        if header.get("enabled", True) and header.get("name"):
            flow.request.headers[header["name"]] = header.get("value") or ""
