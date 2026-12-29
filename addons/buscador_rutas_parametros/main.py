import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit

FIELDS = [
    {"name": "domain", "label": "Dominio", "type": "text", "placeholder": "example.com",
     "help": "Para buscar subdominios. Vacío = el del request."},
    {"name": "static", "label": "Incluir archivos estáticos", "type": "checkbox",
     "default": False},
]
ACTIONS = [{"id": "routes", "label": "Sacar rutas y parámetros"},
           {"id": "words", "label": "Sacar wordlist"}]

# Con topes de longitud: un bundle de varios MB no debe disparar el tiempo.
ROUTE = re.compile(
    r"""(?<=["'`])(
        (?:https?:)?//[\w.-]{1,253}(?::\d+)?(?:/[^\s"'`<>\\]{0,2000})?   # URL completa
        | \.{0,2}/[A-Za-z0-9_$@{:][^\s"'`<>\\]{0,2000}         # /ruta, ./ruta, ../ruta
        | [\w-]{1,80}/[\w/-]{1,300}(?:\.\w{1,5})?(?:\?[^\s"'`<>\\]{0,2000})?   # api/ruta
    )(?=["'`])""", re.X)
MIME = re.compile(r"(?:application|audio|font|image|multipart|text|video|model|message)/")
STATIC = re.compile(r"\.(?:css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp[34]|webm)$", re.I)
INPUT = re.compile(r"""<(?:input|select|textarea)\b[^>]{0,500}?\bname=["']?([\w.\[\]-]+)""", re.I)
QUERY = re.compile(r"[?&]([A-Za-z_][\w.\[\]-]{0,60})=")
SOURCE_MAP = re.compile(r"sourceMappingURL=([^\s*]+)")
WORD = re.compile(r"[A-Za-z][\w-]{1,40}")


def keys(value):
    """Nombres de campo de un JSON, a cualquier profundidad."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys(item)


def names_in(body):
    try:
        return set(keys(json.loads(body)))
    except (ValueError, RecursionError):
        return set()


def base_domain(host, wanted):
    if wanted:
        return wanted.strip().lower().lstrip("*.")
    labels = host.split(".")
    return ".".join(labels[1:]) if len(labels) > 2 else host


def dig(request, cfg):
    text = (request["response_body"] or "").replace("\\/", "/")
    host = (urlsplit(request["url"]).hostname or "").lower()
    routes = set()
    for route in ROUTE.findall(text):
        path = route.split("?")[0].split("#")[0]
        if MIME.match(route) or (STATIC.search(path) and not cfg["static"]):
            continue
        # `a/b` sin barra inicial da mucho ruido: solo con aspecto de ruta.
        if not route.startswith(("/", ".", "http")) and not re.search(
                r"^(?:api|v\d|rest|graphql|auth|admin|user)|\?|/.*/", route, re.I):
            continue
        routes.add(route)
    params = names_in(text) | set(INPUT.findall(text)) | set(QUERY.findall(text))
    params |= {k for k, _ in parse_qsl(urlsplit(request["url"]).query, keep_blank_values=True)}
    params |= names_in(request["body"] or "")
    domain = base_domain(host, cfg.get("domain"))
    hosts = set()
    if "." in domain and not domain.replace(".", "").isdigit():
        found = re.findall(rf"\b((?:[\w-]{{1,63}}\.){{1,6}}{re.escape(domain)})\b", text, re.I)
        hosts = {h.lower() for h in found} - {host}
    return routes, params, hosts, set(SOURCE_MAP.findall(text))


def words(routes, params):
    out = set(params)
    for route in routes:
        path = urlsplit(route).path if "//" in route else route.split("?")[0]
        out |= {part for part in unquote(path).split("/") if WORD.fullmatch(part)}
    return sorted(out, key=str.lower)


def on_action(action, request, cfg):
    routes, params, hosts, maps = dig(request, cfg)
    if action == "words":
        return {"title": "wordlist", "text": "\n".join(words(routes, params))
                or "No hay nada que extraer en esta respuesta."}
    out = []
    for title, found in (("Rutas", routes), ("Parámetros", params), ("Subdominios", hosts),
                         ("Source maps (código original)", maps)):
        if found:
            out += [f"── {title} ({len(found)}) ──", *sorted(found, key=str.lower), ""]
    return "\n".join(out) or "No hay nada que extraer en esta respuesta."
