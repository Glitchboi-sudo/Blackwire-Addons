import base64
import hashlib
import hmac
import logging
import re
import time
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

ORDER = 90  # la última: firma lo que ya cambiaron los demás

FIELDS = [
    {"name": "host", "label": "Host", "type": "text", "placeholder": "api.example.com",
     "help": "Obligatorio: solo se firman los hosts que contengan este texto."},
    {"name": "secret", "label": "Clave", "type": "password"},
    {"name": "algorithm", "label": "Algoritmo", "type": "select", "default": "sha256",
     "options": ["sha256", "sha512", "sha1", "md5"]},
    {"name": "message", "label": "Qué se firma", "type": "text", "default": "{body}",
     "help": "Combina {method} {url} {path} {query} {body} {timestamp}; \\n = salto de línea."},
    {"name": "header", "label": "Cabecera de la firma", "type": "text",
     "default": "X-Signature"},
    {"name": "format", "label": "Formato", "type": "select", "default": "hex",
     "options": ["hex", "base64"]},
    {"name": "prefix", "label": "Prefijo", "type": "text", "placeholder": "sha256="},
    {"name": "timestamp_header", "label": "Cabecera de la hora", "type": "text",
     "help": "Si se indica, lleva los segundos actuales, los mismos de {timestamp}."},
]
ACTIONS = [{"id": "sign", "label": "Firmar y enviar al Repeater"}]


def signature(cfg, method, url, body, now):
    parts = urlsplit(url)
    path = parts.path or "/"
    values = {"method": method, "url": url, "query": parts.query, "timestamp": now,
              "path": path}
    message = b""
    # El body se inserta en bytes: convertirlo a texto podría cambiarlo.
    for i, piece in enumerate(cfg["message"].replace("\\n", "\n").split("{body}")):
        piece = re.sub(r"\{(\w+)\}", lambda m: values.get(m[1], m[0]), piece)
        message += (body if i else b"") + piece.encode()
    digest = hmac.new(cfg["secret"].encode(), message, getattr(hashlib, cfg["algorithm"]))
    text = (digest.hexdigest() if cfg["format"] == "hex"
            else base64.b64encode(digest.digest()).decode())
    return (cfg.get("prefix") or "") + text


def ready(cfg):
    return bool(cfg.get("host") and cfg.get("secret") and cfg.get("header"))


def on_request(flow, cfg):
    request = flow.request
    if not ready(cfg) or cfg["host"] not in request.pretty_host:
        return
    now = str(int(time.time()))
    if cfg.get("timestamp_header"):
        request.headers[cfg["timestamp_header"]] = now
    body = request.get_content(strict=False) or b""
    request.headers[cfg["header"]] = signature(cfg, request.method, request.pretty_url,
                                               body, now)
    log.info("Firmado %s %s", request.method, request.path)


def on_send(request, cfg):
    """Repeater, Intruder y Collections. El modo crudo se envía tal cual."""
    host = urlsplit(request["url"]).netloc
    if "raw" in request or not ready(cfg) or cfg["host"] not in host:
        return None
    return signed(request, cfg)


def signed(request, cfg):
    now = str(int(time.time()))
    replaced = {cfg["header"].lower(), (cfg.get("timestamp_header") or "").lower()}
    headers = {k: v for k, v in request["headers"].items() if k.lower() not in replaced}
    if cfg.get("timestamp_header"):
        headers[cfg["timestamp_header"]] = now
    headers[cfg["header"]] = signature(cfg, request["method"], request["url"],
                                       (request["body"] or "").encode(), now)
    return {**request, "headers": headers}


def on_action(action, request, cfg):
    if not cfg.get("secret") or not cfg.get("header"):
        return "Falta la clave o la cabecera: rellénalas en Extensions → Firma HMAC."
    return {"request": signed(request, cfg)}
