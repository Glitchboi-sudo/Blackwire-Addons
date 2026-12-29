import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit

FIELDS = [
    {"name": "host", "label": "Host", "type": "text", "placeholder": "example.com",
     "help": "Solo vigila hosts que contengan este texto. Vacío = todos."},
    {"name": "ignore", "label": "Parámetros que ignorar", "type": "text",
     "placeholder": "utm_source, _ga"},
]
ACTIONS = [{"id": "sniff", "label": "Olfatear parámetros"}]

# (qué probar, palabras del nombre)
NAMES = [
    ("IDOR", "id uid user account order invoice customer number no key profile doc report "
             "transaction payment merchant store folio cuenta usuario pedido factura cliente"),
    ("Redirección abierta", "redirect return next continue goto dest destination target callback "
                            "returnurl redirecturl redirecturi successurl"),
    ("SSRF", "url uri link host domain webhook proxy feed endpoint site fetch img image src"),
    ("Lectura de archivos", "file filename path folder dir document page include template load "
                            "download archivo ruta plantilla"),
    ("Inyección de comandos", "cmd exec command execute ping run process daemon cli shell"),
    ("Inyección SQL", "sort order orderby column field filter where query search select table "
                      "group having buscar filtro"),
    ("SSTI / XSS", "template preview content message comment title name text html body view "
                   "mensaje comentario"),
    ("Asignación masiva / privilegios", "admin role isadmin permission permissions privilege "
                                        "group level scope type status verified rol permiso"),
    ("Manipulación de importe", "price amount total qty quantity discount coupon currency fee "
                                "balance precio monto importe cantidad descuento cupon"),
    ("Modo depuración", "debug test dev trace verbose env config mode"),
]
NAMES = [(what, set(words.split())) for what, words in NAMES]
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
VALUES = [
    ("Redirección abierta / SSRF: el valor es una URL", re.compile(r"(?:https?:)?//[\w.-]+", re.I)),
    ("Lectura de archivos: el valor es una ruta",
     re.compile(r"(?:\.{0,2}/)?(?:[\w.-]+/)+[\w-]+\.\w{1,5}"
                r"|[\w-]+\.(?:php|jsp|html?|pdf|xml|txt)")),
    ("Deserialización: objeto de Java", re.compile(r"rO0AB")),
    ("Deserialización: objeto de PHP", re.compile(r'[aO]:\d+:["{]')),
    ("Deserialización: ViewState de .NET", re.compile(r"/wEP")),
    ("XXE: el valor es XML", re.compile(r"\s*<(?:\?xml|!DOCTYPE|\w+[ >])")),
]
_seen = set()


def words(name):
    """`redirectUrl` → {redirect, url, redirecturl}."""
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)
    return {p.lower() for p in parts} | {re.sub(r"[^a-z0-9]", "", name.lower())}


def flatten(value, name=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from flatten(item, f"{name}.{key}" if name else str(key))
    elif isinstance(value, list):
        for item in value[:20]:
            yield from flatten(item, name + "[]")
    elif name:
        yield name, "" if value is None else str(value)


def parameters(url, body):
    yield from parse_qsl(urlsplit(url).query, keep_blank_values=True)
    try:
        yield from flatten(json.loads(body))
        return
    except (ValueError, RecursionError):
        pass
    if "=" in body and not body.lstrip().startswith("<") and "\n" not in body:
        yield from parse_qsl(body, keep_blank_values=True)


def smell(name, value):
    """Qué probar en un parámetro, según su nombre y su valor."""
    last = re.sub(r"\[\]$", "", name).split(".")[-1]
    found = words(last)
    out = [what for what, pattern in VALUES if pattern.match(unquote(value))]
    by_name = [what for what, known in NAMES if found & known]
    if "IDOR" in by_name and not (value.isdigit() or UUID.fullmatch(value)
                                  or "id" in found):
        by_name.remove("IDOR")
    return out + [w for w in by_name if not any(o.startswith(w) for o in out)]


def template(url):
    """Ruta con los identificadores tapados, para no repetir avisos."""
    parts = urlsplit(url)
    path = "/".join("{id}" if p.isdigit() or UUID.fullmatch(p) else p
                    for p in parts.path.split("/"))
    return f"{parts.hostname}{path}"


def ignored(cfg):
    return {n.strip().lower() for n in (cfg.get("ignore") or "").split(",") if n.strip()}


def on_request(flow, cfg):
    request = flow.request
    if cfg.get("host") and cfg["host"] not in request.pretty_host:
        return
    skip, place = ignored(cfg), f"{request.method} {template(request.pretty_url)}"
    if len(_seen) > 50000:
        _seen.clear()
    for name, value in parameters(request.pretty_url, request.get_text(strict=False) or ""):
        key = (place, name)
        if key in _seen or name.lower() in skip:
            continue
        _seen.add(key)
        found = smell(name, value)
        if found:
            print(f"{place}  {name} → {', '.join(found)}")


def on_action(action, request, cfg):
    skip, rows = ignored(cfg), {}
    for name, value in parameters(request["url"], request["body"] or ""):
        if name.lower() not in skip and name not in rows:
            rows[name] = (value, smell(name, value))
    for part in urlsplit(request["url"]).path.split("/"):
        if part.isdigit() or UUID.fullmatch(part):
            rows[f"ruta: {part}"] = (part, ["IDOR"])
    hits = {k: v for k, v in rows.items() if v[1]}
    if not hits:
        return f"Nada sospechoso en {len(rows)} parámetros." if rows else "No tiene parámetros."
    out = [f"{request['method']} {request['url'].split('?')[0]}", ""]
    for name, (value, found) in hits.items():
        out += [f"{name} = {value[:80]}", *(f"   • {what}" for what in found), ""]
    clean = [n for n in rows if n not in hits]
    return "\n".join(out + ([f"Sin pistas: {', '.join(clean)}"] if clean else []))
