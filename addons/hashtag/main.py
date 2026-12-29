import base64
import binascii
import hashlib
import hmac
import html
import json
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlsplit

FIELDS = [
    {"name": "keys", "label": "Claves", "type": "list", "add": "Añadir clave",
     "help": "Para no escribirlas en el request: <@hmac_sha256($api)>…<@/hmac_sha256>",
     "fields": [
         {"name": "name", "type": "text", "placeholder": "api", "width": 120},
         {"name": "value", "type": "password", "placeholder": "valor", "width": 320}]},
]
ACTIONS = [{"id": "help", "label": "Ver las etiquetas", "scope": "project"}]

ORDER = 40

TAG = re.compile(
    r"""<@(?P<end>/?)(?P<name>[a-z]\w*)
        (?P<args>\((?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^()"'])*\))?\s*(?P<void>/?)>""", re.X)
ARG = re.compile(r"""\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^,"']+))\s*(?:,|$)""")

HELP = """Escríbelas en la URL, las cabeceras o el body de Repeater, Intruder o Collections.
Se calculan justo antes de enviar, y el historial guarda el resultado.

── Con contenido: <@nombre>…<@/nombre> ──
md5 sha1 sha256 sha512                    hash
hmac_md5 hmac_sha1 hmac_sha256 hmac_sha512("clave")
base64 base64url hex url html json        codificar
unbase64 unhex unurl                      descodificar
upper lower trim repeat(3)
set("nombre")                             guarda el contenido y no escribe nada

Los hash salen en hexadecimal. Para otro formato: sha256("base64"), hmac_sha256("clave", "base64").
Formatos: hex, base64, base64url y raw, que solo sirve dentro de otra etiqueta.

── Sin contenido: <@nombre/> ──
timestamp timestamp_ms date("%Y-%m-%dT%H:%M:%SZ")     hora UTC, la misma en todo el request
uuid random(16) random_hex(16) random_int(1, 100)     uuid("a") repite el mismo valor
method path query host body header("X-Fecha")         partes del request ya calculadas
get("nombre")

── Ejemplo: firmar hora y body ──
X-Timestamp: <@timestamp/>
X-Signature: <@hmac_sha256("clave")><@timestamp/>.<@body/><@/hmac_sha256>

Se calcula primero la URL, después el body y al final las cabeceras, de arriba abajo.
"""

HASHES = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256,
          "sha512": hashlib.sha512}


def b64(data, table=base64.b64encode):
    out = table(data)
    return out.rstrip(b"=") if table is base64.urlsafe_b64encode else out


def unb64(data):
    text = re.sub(rb"\s", b"", data).replace(b"-", b"+").replace(b"_", b"/").rstrip(b"=")
    return base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)


FORMATS = {"hex": binascii.hexlify, "base64": b64, "raw": bytes,
           "base64url": lambda d: b64(d, base64.urlsafe_b64encode)}
WRAPS = {
    "base64": b64, "base64url": FORMATS["base64url"], "hex": binascii.hexlify,
    "url": lambda d: quote(d, safe="").encode(),
    "html": lambda d: html.escape(d.decode("utf-8", "surrogateescape")).encode(
        "utf-8", "surrogateescape"),
    "json": lambda d: json.dumps(d.decode(), ensure_ascii=False)[1:-1].encode(),
    "unbase64": unb64, "unhex": lambda d: binascii.unhexlify(re.sub(rb"\s", b"", d)),
    "unurl": lambda d: unquote(d.decode()).encode(),
    "upper": lambda d: d.decode().upper().encode(),
    "lower": lambda d: d.decode().lower().encode(), "trim": bytes.strip,
}


def digest_format(name):
    if name not in FORMATS:
        raise ValueError(f"formato desconocido: {name}")
    return FORMATS[name]


class Tags:
    """Calcula las etiquetas de un request. Los valores se comparten entre sus partes."""

    def __init__(self, keys):
        self.keys = keys
        self.now = time.time()
        self.parts = {}    # method, path, query, host, body
        self.headers = {}
        self.saved = {}
        self.same = {}     # aleatorios con nombre

    def args(self, text):
        out = []
        rest = (text or "")[1:-1]
        while rest.strip():
            match = ARG.match(rest)
            if not match:
                raise ValueError(f"no entiendo los argumentos {text}")
            quoted = match[1] if match[1] is not None else match[2]
            if quoted is not None:
                out.append(re.sub(r"\\(.)", r"\1", quoted))
            else:
                out.append(self.key(match[3].strip()))
            rest = rest[match.end():]
        return out

    def key(self, word):
        if not word.startswith("$"):
            return word
        if word[1:] not in self.keys:
            raise ValueError(f"no hay ninguna clave llamada {word[1:]!r} en HashTag")
        return self.keys[word[1:]]

    def wrap(self, name, args, content):
        if name in WRAPS:
            return WRAPS[name](content)
        if name in HASHES:
            return digest_format(args[0] if args else "hex")(HASHES[name](content).digest())
        if name.startswith("hmac_") and name[5:] in HASHES:
            if not args:
                raise ValueError(f'{name} necesita la clave: <@{name}("clave")>')
            digest = hmac.new(args[0].encode(), content, HASHES[name[5:]]).digest()
            return digest_format(args[1] if len(args) > 1 else "hex")(digest)
        if name == "repeat":
            times = int(args[0])
            if times * len(content) > 10_000_000:
                raise ValueError("repeat: demasiado grande")
            return content * times
        if name == "set":
            self.saved[args[0]] = content
            return b""
        raise ValueError(f"no existe la etiqueta <@{name}>")

    def void(self, name, args):
        if name in ("method", "path", "query", "host", "body"):
            if name not in self.parts:
                raise ValueError(f"<@{name}/> todavía no está calculado en ese punto")
            return self.parts[name]
        if name == "header":
            wanted = args[0].lower()
            if wanted not in self.headers:
                raise ValueError(f"la cabecera {args[0]} no está más arriba")
            return self.headers[wanted]
        if name == "get":
            if args[0] not in self.saved:
                raise ValueError(f"nada guardado con el nombre {args[0]!r}")
            return self.saved[args[0]]
        if name == "timestamp":
            return str(int(self.now)).encode()
        if name == "timestamp_ms":
            return str(int(self.now * 1000)).encode()
        if name == "date":
            pattern = args[0] if args else "%Y-%m-%dT%H:%M:%SZ"
            return datetime.fromtimestamp(self.now, timezone.utc).strftime(pattern).encode()
        makers = {
            "uuid": lambda: str(uuid.uuid4()),
            "random": lambda: "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                                      for _ in range(int(args[0]) if args else 16)),
            "random_hex": lambda: secrets.token_hex(int(args[0]) if args else 16),
            "random_int": lambda: str(int(args[0]) + secrets.randbelow(
                int(args[1]) - int(args[0]) + 1)),
        }
        if name not in makers:
            raise ValueError(f"no existe la etiqueta <@{name}/>")
        if name == "uuid" and args:
            return self.same.setdefault(args[0], makers[name]().encode())
        return makers[name]().encode()

    def render(self, text):
        if "<@" not in text:
            return text.encode("utf-8", "surrogateescape")
        stack = [(None, None, [])]  # (nombre, argumentos, trozos)
        at = 0
        for match in TAG.finditer(text):
            stack[-1][2].append(text[at:match.start()].encode("utf-8", "surrogateescape"))
            at = match.end()
            name = match["name"]
            if match["void"]:
                stack[-1][2].append(self.void(name, self.args(match["args"])))
            elif not match["end"]:
                stack.append((name, self.args(match["args"]), []))
            else:
                if stack[-1][0] != name:
                    raise ValueError(f"<@/{name}> cierra una etiqueta que no está abierta")
                _, args, pieces = stack.pop()
                try:
                    stack[-1][2].append(self.wrap(name, args, b"".join(pieces)))
                except (binascii.Error, UnicodeDecodeError, IndexError) as e:
                    raise ValueError(f"<@{name}>: contenido o argumentos no válidos ({e})")
        if len(stack) > 1:
            raise ValueError(f"falta cerrar <@{stack[-1][0]}>")
        stack[0][2].append(text[at:].encode("utf-8", "surrogateescape"))
        return b"".join(stack[0][2])

    def text(self, source):
        try:
            return self.render(source).decode()
        except UnicodeDecodeError:
            raise ValueError("el resultado es binario: codifícalo, por ejemplo con <@base64>")

    def place(self, method, url):
        parts = urlsplit(url)
        self.parts.update(method=method.encode(), path=(parts.path or "/").encode(),
                          query=parts.query.encode(), host=parts.netloc.encode())


def calculate(request, keys):
    tags = Tags(keys)
    if "raw" in request:
        return {**request, "raw": calculate_raw(request, tags)}
    url = tags.text(request["url"])
    tags.place(request["method"], url)
    body = tags.text(request["body"] or "")
    tags.parts["body"] = body.encode()
    headers = {}
    for name, value in request["headers"].items():
        new = [tags.text(v) for v in value] if isinstance(value, list) else tags.text(value)
        headers[tags.text(name)] = new
        tags.headers[name.lower()] = (new[0] if isinstance(new, list) else new).encode()
    return {**request, "url": url, "headers": headers, "body": body or request["body"]}


def calculate_raw(request, tags):
    head, gap, body = request["raw"].partition("\r\n\r\n")
    first, *lines = head.split("\r\n")
    first = tags.text(first)
    method, _, target = first.partition(" ")
    base = urlsplit(request["url"])
    tags.place(method, f"{base.scheme}://{base.netloc}{target.split(' ')[0]}")
    body = tags.text(body)
    tags.parts["body"] = body.encode()
    out = [first]
    for line in lines:
        line = tags.text(line)
        name, _, value = line.partition(":")
        tags.headers[name.strip().lower()] = value.strip().encode()
        out.append(line)
    return "\r\n".join(out) + gap + body


def on_send(request, cfg):
    texts = [request.get("raw") or "", request["url"], request.get("body") or "",
             str(request.get("headers") or "")]
    if not any("<@" in t for t in texts):
        return None
    keys = {k["name"]: k.get("value") or "" for k in cfg.get("keys") or [] if k.get("name")}
    return calculate(request, keys)


def on_action(action, request, cfg):
    return {"title": "Etiquetas", "text": HELP}
