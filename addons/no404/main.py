import asyncio
import re
import secrets
from collections import Counter
from urllib.parse import urljoin, urlsplit

FIELDS = [
    {"name": "builtin", "label": "Usar la lista incluida", "type": "checkbox", "default": True},
    {"name": "words", "label": "Palabras propias", "type": "textarea",
     "help": "Una por línea. Puedes pegar aquí la wordlist que saca RAP."},
    {"name": "extensions", "label": "Extensiones", "type": "text",
     "placeholder": "php, bak, json", "help": "Se prueban además de la palabra sola."},
    {"name": "parallel", "label": "Requests a la vez", "type": "number", "default": 5, "min": 1,
     "max": 20},
    {"name": "delay_ms", "label": "Pausa entre requests (ms)", "type": "number", "default": 50,
     "min": 0, "max": 10000},
    {"name": "session", "label": "Enviar la sesión del request", "type": "checkbox",
     "default": True},
]
ACTIONS = [{"id": "search", "label": "Buscar contenido aquí", "long": True}]

WORDS = """.env .git/HEAD .git/config .svn/entries .DS_Store .htaccess .well-known/security.txt
.well-known/openid-configuration actuator actuator/env actuator/health admin admin/login
administrator api api-docs api/docs api/health api/swagger.json api/v1 api/v2 api/v3 app
assets auth backup backup.sql backup.zip backups bin cgi-bin client_secret.json cms composer.json
composer.lock config config.json config.php config.yml console core cron dashboard data database
db db.sql debug demo deploy dev docker-compose.yml docs download downloads dump.sql elmah.axd
error error.log errors export files graphiql graphql health healthcheck healthz help home images
import include includes index info info.php install internal jenkins js lib log login logout logs
mail maintenance manage management manager manifest.json media metrics monitor monitoring new
nginx_status node_modules old openapi.json openapi.yaml package-lock.json package.json panel
phpinfo.php phpmyadmin ping plugins portal private profile public readme.md redoc register reports
rest robots.txt root rss scripts search secret secure security.txt server-info server-status
service services settings setup shell signin signup site sitemap.xml soap sql src staff stage
staging static stats status storage support swagger swagger-ui swagger-ui.html swagger.json
swagger.yaml sys system temp templates test test.php tests tmp tools trace.axd upload uploads
user users v1 v2 vendor version version.txt web web.config webhook wp-admin wp-config.php.bak
wp-json wp-login.php ws wsdl xmlrpc.php""".split()
SENSITIVE = re.compile(r"\.(?:env|git|svn|sql|bak|zip|log|yml|axd)\b|config|secret|backup|dump|"
                       r"phpinfo|actuator/env|server-status", re.I)
KEEP = {"cookie", "authorization", "user-agent", "accept", "accept-language", "x-api-key"}
MISSING = {404, 410}
MAX_ERRORS = 20


def folder(url):
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path.rsplit('/', 1)[0]}/"


def kind(name):
    """Los nombres de un mismo tipo suelen dar el mismo 404 falso."""
    last = name.rstrip("/").rsplit("/", 1)[-1]
    if last.startswith("."):
        return "."
    return "." + last.rsplit(".", 1)[1] if "." in last else ""


def candidates(cfg):
    words = [w.strip().lstrip("/") for w in (cfg.get("words") or "").splitlines()]
    words = [w for w in words if w and not w.startswith("#")]
    words += WORDS if cfg["builtin"] else []
    ends = [e.strip().lstrip(".") for e in (cfg.get("extensions") or "").split(",")]
    out = dict.fromkeys(words)
    for word in words:
        if not kind(word):
            out.update(dict.fromkeys(f"{word}.{e}" for e in ends if e))
    return list(out)


class Shape:
    """Forma de una respuesta sin contar el nombre pedido, que muchas páginas repiten."""

    def __init__(self, response, name):
        clean = lambda t: t.replace(name, "")  # noqa: E731
        self.status = response["status"]
        location = next((v for k, v in response["headers"].items() if k.lower() == "location"), "")
        self.location = clean(location if isinstance(location, str) else location[0])
        self.words = Counter(re.findall(r"\w+", clean(response["body"])[:50_000]))
        self.size = sum(self.words.values())

    def like(self, other):
        if (self.status, self.location) != (other.status, other.location):
            return False
        total = self.size + other.size
        common = sum((self.words & other.words).values())
        return not total or 2 * common / total > 0.92


class Search:
    def __init__(self, request, cfg, bw):
        self.bw, self.cfg, self.base = bw, cfg, folder(request["url"])
        self.headers = {k: v for k, v in request["headers"].items() if k.lower() in KEEP} \
            if cfg["session"] else {}
        self.false = {}    # tipo de nombre -> formas de su 404 falso
        self.locks = {}
        self.found, self.done, self.errors, self.wait = [], 0, 0, cfg["delay_ms"] / 1000

    async def get(self, name, record=False):
        for _ in range(6):
            await asyncio.sleep(self.wait)
            response = await self.bw.send({"method": "GET", "url": urljoin(self.base, name),
                                           "headers": self.headers}, record=record)
            if response["status"] not in (429, 503):
                return response
            self.wait = min(max(self.wait * 2, 0.5), 30)
            self.bw.log(f"El servidor pide calma: pausa de {self.wait:.1f} s")
        return response

    async def missing(self, name):
        """Cómo responde el servidor a algo de este tipo que seguro no existe."""
        type_ = kind(name)
        async with self.locks.setdefault(type_, asyncio.Lock()):
            if type_ not in self.false:
                shapes = []
                for size in (6, 14):  # dos largos: el tamaño puede depender del nombre
                    fake = secrets.token_hex(size)
                    fake = type_ + fake if type_ == "." else fake + type_
                    shapes.append(Shape(await self.get(fake), fake))
                self.false[type_] = shapes
        return self.false[type_]

    async def check(self, name):
        shapes = await self.missing(name)
        response = await self.get(name)
        shape = Shape(response, name)
        if response["status"] in MISSING or any(shape.like(s) for s in shapes):
            return
        # Se repite, ya guardándolo: descarta fallos pasajeros y deja la evidencia.
        again = await self.get(name, record=True)
        if not Shape(again, name).like(shape):
            return
        status = again["status"]
        serious = status == 200 and SENSITIVE.search(name)
        self.found.append((name, status, again["size"], shape.location))
        self.bw.log(status, name)
        await self.bw.issue(
            f"Encontrado: {name}", "medium" if serious else "info",
            f"HTTP {status}, {again['size']} bytes"
            + (f", redirige a {shape.location}" if shape.location else ""),
            urljoin(self.base, name), again["request_id"], key=f"{self.base}{name}|{status}")

    async def worker(self, queue, total):
        while queue:
            name = queue.pop()
            try:
                await self.check(name)
                self.errors = 0
            except Exception as e:
                if "out of scope" in str(e) or "project changed" in str(e):
                    raise
                self.errors += 1
                self.bw.log(f"{name}: {e}")
                if self.errors >= MAX_ERRORS:
                    raise RuntimeError(f"{MAX_ERRORS} errores seguidos, el último: {e}")
            self.done += 1
            self.bw.progress(self.done, total, f"{len(self.found)} encontrados")


async def on_action(action, request, cfg, bw):
    names = candidates(cfg)
    if not names:
        return "No hay palabras: activa la lista incluida o escribe las tuyas."
    search = Search(request, cfg, bw)
    if not await bw.allowed(search.base):
        return f"{search.base} está fuera de scope."
    queue = names[::-1]
    async with asyncio.TaskGroup() as group:
        for _ in range(int(cfg["parallel"])):
            group.create_task(search.worker(queue, len(names)))
    if not search.found:
        return f"Nada nuevo en {search.base} tras probar {len(names)} nombres."
    lines = [f"{s}  {size:>8}  {urljoin(search.base, n)}" + (f"  → {to}" if to else "")
             for n, s, size, to in sorted(search.found, key=lambda f: (f[1], f[0]))]
    return "\n".join([f"{len(lines)} de {len(names)} en {search.base}", "", *lines])
