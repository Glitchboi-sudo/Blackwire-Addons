import asyncio
import re
from html import escape
from urllib.parse import parse_qsl, urljoin, urlsplit

FIELDS = [
    {"name": "level", "label": "Avisar desde", "type": "select", "default": "info",
     "options": [{"value": "info", "label": "Informativa"}, {"value": "low", "label": "Baja"},
                 {"value": "medium", "label": "Media"}]},
    {"name": "ignore", "label": "Hosts que ignorar", "type": "text",
     "placeholder": "cdn.example.com, analytics"},
    {"name": "all", "label": "Mirar también lo que está fuera de scope", "type": "checkbox",
     "default": False},
]
ACTIONS = [
    {"id": "all", "label": "Revisar el historial", "scope": "project", "long": True},
    {"id": "watch", "label": "Vigilar lo nuevo", "scope": "project", "long": True},
]

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_TEXT = 1_000_000
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
SESSION = re.compile(r"sess|sid\b|auth|token|jwt|login|remember|connect\.sid", re.I)
SECRET = re.compile(r"^(?:.*[_-])?(?:pass(?:word|wd)?|pwd|secret|token|api_?key|access_?key|"
                    r"jwt|session_?id)$", re.I)
PASSWORD = re.compile(r'(?:^|[&"])(?:password|passwd|pwd|contrase\w+)["=]', re.I)
PRIVATE_IP = re.compile(r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))"
                        r"\.\d{1,3}\.\d{1,3}(?![\d.])")
INTERNAL_HOST = re.compile(r"\bhttps?://((?:[\w-]{1,63}\.){1,5}(?:internal|intranet|corp|lan|"
                           r"local|svc))\b", re.I)
SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL=([^\s*'\"]{1,300})")
MIXED = re.compile(r"""<(script|iframe|link|form|img)\b[^>]{0,300}?\b(?:src|href|action)=
                       ["']?(http://[^\s"'>]{1,300})""", re.I | re.X)
VERSION = re.compile(r"/\d|\d+\.\d+")

ERRORS = [
    ("Traza de Python", "low", r"Traceback \(most recent call last\):"),
    ("Traza de Java", "low", r"\bat [\w$.]{3,200}\([\w$]{1,100}\.java:\d+\)"),
    ("Traza de .NET", "low", r"\bat [\w.<>`]{3,200}\([^)\n]{0,200}\) in [^\n]{1,200}:line \d+"),
    ("Traza de Node.js", "low", r"\bat [^\n(]{1,200}\((?:/|file:|node:)[^)\n]{1,200}:\d+:\d+\)"),
    ("Error de PHP", "low", r"(?:Fatal error|Parse error|Warning|Notice)(?:</b>)?: .{1,300} in "
                            r"(?:<b>)?/[^\s<]{1,200}(?:</b>)? on line"),
    ("Error de SQL", "medium",
     r"You have an error in your SQL syntax|ORA-\d{5}:|PG::\w+Error|SQLSTATE\[\w+\]|"
     r"Unclosed quotation mark after the character string|SQLite3?(?:::|\.)\w*(?:Error|Exception)|"
     r"psycopg2\.errors|com\.mysql\.jdbc|System\.Data\.SqlClient\.SqlException"),
    ("Página de depuración", "medium",
     r"Werkzeug Debugger|<title>[^<]{0,200}Django[^<]{0,50}DEBUG|Whoops, looks like something|"
     r"Laravel\b.{0,100}\bIgnition\b|<title>phpinfo\(\)</title>"),
]
ERRORS = [(name, severity, re.compile(pattern)) for name, severity, pattern in ERRORS]

# (nombre, cómo aparece la versión, [(corregido en, desde, motivo)])
LIBRARIES = [
    ("jQuery", r"jquery[/@-]v?(\d+\.\d+\.\d+)|jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
     [("3.5.0", "1.2.0", "XSS al insertar HTML: CVE-2020-11022 y CVE-2020-11023"),
      ("3.4.0", "1.0.0", "Contaminación de prototipo: CVE-2019-11358")]),
    ("Bootstrap", r"bootstrap[/@-]v?(\d+\.\d+\.\d+)|Bootstrap v(\d+\.\d+\.\d+)",
     [("3.4.1", "0", "XSS en tooltip y popover: CVE-2019-8331"),
      ("4.3.1", "4.0.0", "XSS en tooltip y popover: CVE-2019-8331")]),
    ("AngularJS", r"angular(?:js)?[/@-]v?(1\.\d+\.\d+)|AngularJS v(1\.\d+\.\d+)",
     [("2.0.0", "1.0.0", "Sin soporte desde 2022, con fallos que no se corregirán")]),
    ("Lodash", r"lodash(?:\.js)?[/@-]v?(\d+\.\d+\.\d+)|lodash (\d+\.\d+\.\d+)",
     [("4.17.21", "0", "Inyección en template: CVE-2021-23337")]),
    ("Moment.js", r"moment(?:\.js)?[/@-]v?(\d+\.\d+\.\d+)|//! version : (\d+\.\d+\.\d+)",
     [("2.29.4", "2.18.0", "Bloqueo con fechas largas: CVE-2022-31129")]),
    ("Handlebars", r"handlebars(?:\.js)?[/@-]v?(\d+\.\d+\.\d+)|handlebars v(\d+\.\d+\.\d+)",
     [("4.7.7", "0", "Ejecución de código en plantillas: CVE-2021-23369")]),
]
LIBRARIES = [(name, re.compile(pattern, re.I), bad) for name, pattern, bad in LIBRARIES]


def number(version):
    return tuple(int(n) for n in version.split("."))


class Page:
    """Un intercambio del historial, con lo que usan varias reglas ya preparado."""

    def __init__(self, row):
        self.row, self.url = row, row["url"]
        self.parts = urlsplit(self.url)
        self.host = self.parts.hostname or ""
        self.https = self.parts.scheme == "https"
        self.sent = {k.lower(): v for k, v in row["headers"].items()}
        self.headers = {k.lower(): v for k, v in row["response_headers"].items()}
        self.type = self.first("content-type").split(";")[0].strip().lower()
        text = "" if self.type.startswith(("image/", "font/", "audio/", "video/")) else (
            row["response_body"] or "")
        self.body = text[:MAX_TEXT]
        self.html = "html" in self.type
        path = "/".join("{id}" if p.isdigit() or UUID.fullmatch(p) else p
                        for p in self.parts.path.split("/"))
        self.place = f"{self.host}{path}"

    def all(self, name):
        value = self.headers.get(name, [])
        return value if isinstance(value, list) else [value]

    def first(self, name, sent=False):
        value = (self.sent if sent else self.headers).get(name, "")
        return (value[0] if value else "") if isinstance(value, list) else value


def cookies(page):
    for cookie in page.all("set-cookie"):
        name, _, _ = cookie.partition("=")
        flags = {f.split("=")[0].strip().lower() for f in cookie.split(";")[1:]}
        name = name.strip()
        if not SESSION.search(name) or "=;" in cookie.replace(" ", ""):
            continue
        wanted = ["HttpOnly", "SameSite"] if not page.https else ["Secure", "HttpOnly", "SameSite"]
        missing = [flag for flag in wanted if flag.lower() not in flags]
        if missing:
            serious = set(missing) & {"Secure", "HttpOnly"}
            yield (f"Cookie {name} sin {', '.join(missing)}", "low" if serious else "info",
                   cookie.replace(cookie.partition("=")[2].split(";")[0], "…", 1),
                   f"cookie|{page.host}|{name}")


def cors(page):
    allowed = page.first("access-control-allow-origin")
    origin = page.first("origin", sent=True)
    credentials = page.first("access-control-allow-credentials").lower() == "true"
    own = f"{page.parts.scheme}://{page.parts.netloc}"
    if allowed == "null" and credentials:
        yield ("CORS acepta el origen null con credenciales", "medium",
               "Una página en un iframe aislado puede leer la respuesta.",
               f"cors-null|{page.place}")
    elif allowed and allowed == origin and allowed != own and credentials:
        related = page.host.split(".")[-2:] == (urlsplit(origin).hostname or "").split(".")[-2:]
        yield ("CORS repite el Origin y permite credenciales", "info" if related else "high",
               f"Origin enviado: {origin}\nComprueba si acepta cualquier otro.",
               f"cors|{page.place}")
    elif allowed == "*" and page.first("authorization", sent=True):
        yield ("CORS abierto en una ruta con Authorization", "info",
               "Cualquier web puede leer la respuesta si consigue el token.",
               f"cors-any|{page.place}")


def errors(page):
    for name, severity, pattern in ERRORS:
        found = pattern.search(page.body)
        if found:
            start = max(0, found.start() - 100)
            yield (f"{name} en la respuesta", severity,
                   page.body[start:found.end() + 400].strip(), f"error|{name}|{page.place}")


def source_maps(page):
    if page.parts.path.endswith(".map") and page.row["response_status"] == 200:
        if '"sources"' in page.body[:200_000] and '"mappings"' in page.body:
            code = '"sourcesContent"' in page.body
            yield ("Source map publicado", "low" if code else "info",
                   "Incluye el código original." if code else "Solo los nombres de archivo.",
                   f"map|{page.place}")
        return
    if "javascript" in page.type or page.parts.path.endswith(".js"):
        found = SOURCE_MAP.search(page.body[-5000:])
        if found and not found[1].startswith("data:"):
            yield ("El JavaScript apunta a un source map", "info",
                   f"Comprueba si existe: {urljoin(page.url, found[1])}", f"map-link|{page.place}")


def internal(page):
    own = PRIVATE_IP.fullmatch(page.host)
    headers = "\n".join(f"{k}: {v}" for k, v in page.headers.items())
    text = headers + "\n" + page.body
    found = set() if own else set(PRIVATE_IP.findall(text))
    found |= {h.lower() for h in INTERNAL_HOST.findall(text)} - {page.host}
    if found:
        names = sorted(found)[:20]
        yield ("Direcciones internas en la respuesta", "info", "\n".join(names),
               f"internal|{page.host}|{names[0]}")


def banners(page):
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                 "x-generator"):
        value = page.first(name)
        if value and VERSION.search(value):
            yield (f"{name.title()} muestra la versión: {value[:80]}", "info", f"{name}: {value}",
                   f"banner|{page.host}|{name}|{value[:80]}")


def reflection(page):
    if not page.html:
        return
    sent = parse_qsl(page.parts.query)
    if "x-www-form-urlencoded" in page.first("content-type", sent=True):
        sent += parse_qsl(page.row["body"] or "")
    for name, value in sent[:60]:
        if len(value) < 5 or value.isdigit() or value not in page.body:
            continue
        special = value != escape(value)
        at = page.body.index(value)
        yield (f"El parámetro {name} se refleja" + (" sin codificar" if special else ""),
               "medium" if special else "info",
               page.body[max(0, at - 80):at + len(value) + 80], f"reflected|{page.place}|{name}")


def mixed(page):
    if not (page.https and page.html):
        return
    for tag, url in MIXED.findall(page.body):
        tag = tag.lower()
        if tag == "link" and ".css" not in url:
            continue  # canonical y similares no cargan nada
        severity = {"script": "medium", "iframe": "low", "form": "low", "link": "low"}
        yield (f"Contenido HTTP en una página HTTPS: <{tag}>", severity.get(tag, "info"), url,
               f"mixed|{page.place}|{tag}")


def libraries(page):
    if not (page.html or "javascript" in page.type or page.parts.path.endswith(".js")):
        return
    text = page.url + "\n" + (page.body if page.html else page.body[:3000])
    for name, pattern, bad in LIBRARIES:
        for version in {a or b for a, b in pattern.findall(text)}:
            reasons = [why for fixed, since, why in bad
                       if number(since) <= number(version) < number(fixed)]
            if reasons:
                yield (f"{name} {version} tiene fallos conocidos", "low", "\n".join(reasons),
                       f"library|{page.host}|{name}|{version}")


def exposed(page):
    for name, value in parse_qsl(page.parts.query):
        if SECRET.match(name) and len(value) > 5:
            yield (f"Credencial en la URL: {name}", "low",
                   "Queda en registros, en el historial del navegador y en Referer.",
                   f"url-secret|{page.place}|{name}")
    if page.https:
        return
    if page.first("authorization", sent=True):
        yield ("Authorization viaja sin cifrar", "medium", "", f"clear-auth|{page.host}")
    if PASSWORD.search(page.row["body"] or ""):
        yield ("Contraseña enviada sin cifrar", "medium", "", f"clear-password|{page.place}")


RULES = (cookies, cors, errors, source_maps, internal, banners, reflection, mixed, libraries,
         exposed)


def inspect(row):
    if row["response_status"] is None:
        return
    page = Page(row)
    for rule in RULES:
        yield from rule(page)


async def scan(bw, cfg, after):
    """Revisa desde `after`; devuelve el último id, cuántos miró y cuántos avisos hay."""
    ignore = [h.strip().lower() for h in (cfg.get("ignore") or "").split(",") if h.strip()]
    level, seen, keys, total = RANK[cfg["level"]], 0, set(), await bw.last_id()
    async for row in bw.history(after=after, in_scope=not cfg["all"]):
        after, seen = row["id"], seen + 1
        host = (urlsplit(row["url"]).hostname or "").lower()
        if any(h in host for h in ignore):
            continue
        for title, severity, detail, key in inspect(row):
            if RANK[severity] < level or key in keys:
                continue
            keys.add(key)
            await bw.issue(title, severity, detail, row["url"], row["id"], key=key)
        if seen % 25 == 0:
            bw.progress(after, total, f"{len(keys)} avisos")
            await asyncio.sleep(0)
    return after, seen, len(keys)


async def on_action(action, request, cfg, bw):
    if action == "all":
        _, seen, found = await scan(bw, cfg, 0)
        return f"{seen} requests revisados, {found} avisos distintos. Míralos en Issues."
    after, found = await bw.last_id(), 0
    while True:
        bw.progress(text=f"Vigilando: {found} avisos")
        await asyncio.sleep(3)
        after, _, new = await scan(bw, cfg, after)
        found += new
