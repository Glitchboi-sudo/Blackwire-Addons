"""Pruebas de los addons que hablan con Blackwire, con un `bw` de mentira y servidores locales.

Necesita httpx, cryptography y h2, que Blackwire ya incluye.
"""

import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import ssl
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlsplit

from test_addons import config, load, request


class Blackwire:
    """Lo que un addon recibe como `bw`."""

    def __init__(self, rows=(), send=None, item=None, output=None):
        self.rows, self.item, self.output = list(rows), item, output
        self.issues, self.logs, self.stored, self.saved, self._send = {}, [], {}, [], send

    def log(self, *parts):
        self.logs.append(" ".join(map(str, parts)))

    def progress(self, done=0, total=0, text=""):
        pass

    async def send(self, request, follow=False, record=True):
        return {"request_id": 1 if record else None, "ms": 1, **await self._send(request)}

    async def allowed(self, url):
        return True

    async def save(self, exchange):
        self.saved.append(exchange)
        return len(self.saved)

    async def history(self, after=0, search="", in_scope=True):
        for row in self.rows:
            if row["id"] > after and search in str(row):
                yield row

    async def last_id(self):
        return max((r["id"] for r in self.rows), default=0)

    async def issue(self, title, severity="info", detail="", url="", request_id=None, key=None):
        self.issues.setdefault(key, (title, severity, detail, url, request_id))

    async def get(self, name, default=None):
        return self.stored.get(name, default)

    async def set(self, name, value):
        self.stored[name] = json.loads(json.dumps(value))


class HashTagTests(unittest.TestCase):
    def setUp(self):
        self.addon = load("hashtag")
        self.cfg = config(self.addon, keys=[{"name": "api", "value": "k)\"'"}])

    def send(self, **values):
        base = {"method": "POST", "url": "https://h/a?b=1", "headers": {}, "body": "", "source": "repeater"}
        return self.addon.on_send({**base, **values}, self.cfg)

    def test_a_signature_follows_the_body(self):
        out = self.send(body='{"n": "<@random(8)/>"}', headers={
            "X-Time": "<@timestamp/>", "X-Path": "<@method/> <@path/>?<@query/>",
            "X-Sign": 'v1=<@hmac_sha256("k")><@header("X-Time")/>.<@body/><@/hmac_sha256>'})
        self.assertRegex(out["body"], r'^\{"n": "[a-z0-9]{8}"\}$')
        self.assertEqual(out["headers"]["X-Path"], "POST /a?b=1")
        self.assertAlmostEqual(int(out["headers"]["X-Time"]), time.time(), delta=3)
        message = f"{out['headers']['X-Time']}.{out['body']}".encode()
        self.assertEqual(out["headers"]["X-Sign"],
                         "v1=" + hmac.new(b"k", message, hashlib.sha256).hexdigest())

    def body(self, text):
        return self.send(body=text)["body"]

    def test_tags(self):
        for text, expected in {
            "<@base64>a<@upper>ñb<@/upper><@/base64>": base64.b64encode("aÑB".encode()).decode(),
            '<@base64><@sha256("raw")>x<@/sha256><@/base64>':
                base64.b64encode(hashlib.sha256(b"x").digest()).decode(),
            '<@md5("base64url")>a<@/md5>':
                base64.urlsafe_b64encode(hashlib.md5(b"a").digest()).decode().rstrip("="),
            "<@hmac_md5($api)>x<@/hmac_md5>": hmac.new(b"k)\"'", b"x", "md5").hexdigest(),
            "<@hmac_md5('k\\')')>x<@/hmac_md5>": hmac.new(b"k')", b"x", "md5").hexdigest(),
            "<@unbase64>YWI<@/unbase64><@unhex>63 64<@/unhex>": "abcd",
            "<@url>a b/&<@/url><@html><\"><@/html><@json>\"\n<@/json>": 'a%20b%2F%26&lt;&quot;&gt;\\"\\n',
            '<@set("t")>v<@/set><@get("t")/><@get("t")/>': "vv", "<@repeat(3)>ab<@/repeat>": "ababab",
            "1 <2> <@ x": "1 <2> <@ x"}.items():
            self.assertEqual(self.body(text), expected, text)
        a, b = self.body('<@uuid("a")/> <@uuid("a")/>').split()
        self.assertEqual(a, b)
        self.assertIn(int(self.body("<@random_int(5, 6)/>")), (5, 6))

    def test_mistakes_stop_the_request(self):
        for text, why in {"<@nope/>": "no existe", "<@nope>a<@/nope>": "no existe",
                          "<@base64>a": "falta cerrar", "a<@/hex>": "no está abierta",
                          "<@hmac_md5>a<@/hmac_md5>": "necesita la clave", '<@md5("raw")>a<@/md5>': "binario",
                          "<@unhex>zz<@/unhex>": "no válidos", "<@hmac_md5($x)>a<@/hmac_md5>": "ninguna clave",
                          '<@header("X")/>': "más arriba", "<@body/>": "todavía"}.items():
            with self.assertRaisesRegex(ValueError, why, msg=text):
                self.body(text)

    def test_untouched_and_raw(self):
        self.assertIsNone(self.send(body="{{x}} <b>"))
        raw = 'POST /p?q=1 HTTP/1.1\r\nX-T: <@path/>\r\nX-S: <@md5><@body/><@/md5>\r\n\r\n<@hex>a<@/hex>'
        out = self.addon.on_send({"raw": raw, "url": "https://h", "source": "repeater"}, self.cfg)["raw"]
        self.assertEqual(out, "POST /p?q=1 HTTP/1.1\r\nX-T: /p\r\n"
                              f"X-S: {hashlib.md5(b'61').hexdigest()}\r\n\r\n61")

    def test_hmac_signer_signs_last(self):
        signer = load("hmac_signer")
        self.assertGreater(signer.ORDER, self.addon.ORDER)
        self.assertGreater(self.addon.ORDER, load("rebote").ORDER)
        cfg = config(signer, host="h", secret="k")
        out = signer.on_send(self.send(body="<@hex>a<@/hex>", headers={"x-signature": "old"}), cfg)
        self.assertEqual(out["headers"], {"X-Signature": hmac.new(b"k", b"61", "sha256").hexdigest()})
        self.assertIsNone(signer.on_send({"raw": "x", "url": "https://h"}, cfg))


def row(n, url="https://app.shop.test/a", sent=None, status=200, body="", kind="text/html", data="", **headers):
    return {"id": n, "method": "GET", "url": url, "headers": sent or {}, "body": data, "response_status": status,
            "response_headers": {"Content-Type": kind, **{k.replace("_", "-"): v for k, v in headers.items()}},
            "response_body": body}


class DeReojoTests(unittest.TestCase):
    def found(self, *rows, **cfg):
        addon, bw = load("dereojo"), Blackwire(rows)
        text = asyncio.run(addon.on_action("all", None, config(addon, **cfg), bw))
        self.assertIn(f"{len(rows)} requests", text)
        return bw.issues

    def one(self, expected, severity, **values):
        found = self.found(row(1, **values))
        self.assertEqual([(expected in i[0], i[1]) for i in found.values()], [(True, severity)], found)

    def test_rules(self):
        self.one("Cookie sid sin Secure, HttpOnly", "low", Set_Cookie=["sid=1; SameSite=Lax", "theme=x"])
        self.one("CORS repite", "high", sent={"Origin": "https://evil.test"},
                 Access_Control_Allow_Origin="https://evil.test", Access_Control_Allow_Credentials="true")
        self.one("Traza de Python", "low", body="<pre>Traceback (most recent call last):\n x")
        self.one("Traza de Java", "low", body="at com.shop.Cart.add(Cart.java:42)")
        self.one("Error de SQL", "medium", body="You have an error in your SQL syntax near")
        self.one("Source map publicado", "low", url="https://h.test/a.js.map", kind="application/json",
                 body='{"version":3,"sources":["a"],"sourcesContent":["x"],"mappings":""}')
        self.one("apunta a un source map", "info", url="https://h.test/a.js", kind="text/javascript",
                 body="x\n//# sourceMappingURL=a.js.map")
        self.one("internas", "info", body="db 10.1.2.3 and http://ci.corp/")
        self.one("Server muestra", "info", Server="nginx/1.18.0")
        self.one("sin codificar", "medium", url='https://h.test/?q=%3Cb%3E%22x', body='<p><b>"x</p>')
        self.one("se refleja", "info", url="https://h.test/?q=hello", body="<p>hello</p>")
        self.one("<script>", "medium", body='<script src="http://cdn.test/a.js"></script>')
        self.one("jQuery 3.4.1", "low", body='<script src="/js/jquery-3.4.1.min.js">')
        self.one("Credencial en la URL: access_token", "low", url="https://h.test/?access_token=abcdef", kind="a/b")
        self.one("Contraseña enviada sin cifrar", "medium", url="http://h.test/login", data="user=a&password=b")

    def test_no_noise(self):
        clean = self.found(
            row(1, Set_Cookie="sid=1; Secure; HttpOnly; SameSite=Lax", Server="nginx"),
            row(2, body='<link rel="canonical" href="http://a.test/"><script src="/jquery-3.7.1.js">'),
            row(3, url="https://h.test/?q=1234567", body="1234567 version 110.1.2.3.4"),
            row(4, sent={"Origin": "https://app.shop.test"}, Access_Control_Allow_Origin="https://app.shop.test",
                Access_Control_Allow_Credentials="true"),
            row(5, status=None), row(6, kind="image/png", body="Traceback (most recent call last):"),
            row(7, url="http://10.0.0.5/", body="10.0.0.6"))
        self.assertEqual(clean, {})

    def test_each_problem_once(self):
        rows = [row(i, url=f"https://h.test/orders/{i}", body="ORA-00933: x", Server="a/1.0") for i in range(1, 60)]
        self.assertEqual(len(self.found(*rows)), 2)
        self.assertEqual(len(self.found(*rows, level="medium")), 1)
        self.assertEqual(self.found(*rows, ignore="h.test"), {})

    def test_big_bodies_do_not_stall_it(self):
        start = time.monotonic()
        for body in ("at " * 300000, "<script " * 100000, "http://a." * 100000, "a." * 500000,
                     "Warning: " * 100000, "10.1." * 200000):
            self.found(row(1, body=body))
        self.assertLess(time.monotonic() - start, 15)


class Interactsh:
    """Servidor con el cifrado real, en las dos variantes que han existido."""

    def __init__(self, mode):
        self.mode, self.users, self.queue = mode, {}, []

    async def __call__(self, reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode().split("\r\n")
        size = next((int(h.split(":")[1]) for h in head if h.lower().startswith("content-length")), 0)
        data, path = json.loads(await reader.readexactly(size) or "{}"), head[0].split(" ")[1]
        status, out = 200, {}
        if path == "/register":
            self.users[data["correlation-id"]] = (data["secret-key"], base64.b64decode(data["public-key"]))
        elif path.startswith("/poll"):
            query = parse_qs(urlsplit(path).query)
            user = self.users.get(query["id"][0])
            if user and user[0] == query["secret"][0]:
                out = self.encrypt(user[1])
            else:
                status = 400
        body = json.dumps(out).encode()
        writer.write(f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        await writer.drain()
        writer.close()

    def encrypt(self, pem):
        import os

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        key, sha, data = os.urandom(32), hashes.SHA256(), []
        for item in self.queue:
            iv = os.urandom(16)
            tool = Cipher(algorithms.AES(key), getattr(modes, self.mode)(iv)).encryptor()
            data.append(base64.b64encode(iv + tool.update(json.dumps(item).encode()) + tool.finalize()).decode())
        self.queue = []
        aes = serialization.load_pem_public_key(pem).encrypt(
            key, padding.OAEP(mgf=padding.MGF1(sha), algorithm=sha, label=None))
        return {"data": data, "aes_key": base64.b64encode(aes).decode()}


class ReboteTests(unittest.IsolatedAsyncioTestCase):
    async def test_an_interaction_points_to_its_request(self):
        for mode in ("CTR", "CFB"):
            addon, fake = load("rebote"), Interactsh(mode)
            server = await asyncio.start_server(fake, "127.0.0.1", 0)
            async with server:
                port = server.sockets[0].getsockname()[1]
                cfg, bw = config(addon, server=f"http://127.0.0.1:{port}"), Blackwire()
                sent = {"method": "GET", "url": "https://h/?u=http://{{oob}}/", "headers": {"X": ["{{oob}}"]},
                        "body": None, "source": "repeater"}
                first, second = await asyncio.gather(addon.on_send(sent, cfg, bw), addon.on_send(sent, cfg, bw))
                mark = first["url"].split("//")[2].rstrip("/")
                self.assertEqual(first["headers"]["X"], [mark])
                self.assertRegex(mark, r"^[a-z0-9]{33}\.127\.0\.0\.1$")
                self.assertNotEqual(first["url"], second["url"])
                self.assertEqual(len(fake.users), 1, "una sola sesión")
                self.assertIsNone(await addon.on_send({**sent, "url": "https://h/", "headers": {}}, cfg, bw))

                bw.rows = [{"id": 8, **first}]
                fake.users.clear()  # el servidor se reinició
                fake.queue = [{"protocol": "http", "full-id": mark.split(".")[0].upper(), "remote-address": "9.9.9.9",
                               "raw-request": "GET / HTTP/1.1"}, {"protocol": "dns", "full-id": "x", "q-type": "A"}]
                for hit in await addon.poll(cfg, bw.stored["session"]):
                    await addon.report(bw, bw.stored["session"], hit)
                (title, severity, detail, url, rid), other = bw.issues.values()
                self.assertEqual((title, severity, url, rid),
                                 ("Interacción externa por HTTP", "high", first["url"], 8))
                self.assertIn("9.9.9.9", detail)
                self.assertEqual((other[1], other[4]), ("medium", None))
        with self.assertRaisesRegex(ValueError, "falta el servidor"):
            await addon.on_send(sent, config(addon), Blackwire())


class CLInkTests(unittest.TestCase):
    def run_tool(self, command, output=None, **values):
        addon = load("clink")
        bw = Blackwire(item={"name": "t", "command": command}, output=output)
        base = request(url="https://h.test:8443/a b?x=1;id", body="p='$(id)'", Cookie=["a=1", "b=2"])
        return asyncio.run(addon.on_action("run", {**base, **values}, config(addon), bw)), bw

    def test_a_request_cannot_add_arguments(self):
        out, _ = self.run_tool("tool -r {req} {https?--force-ssl} -u {url} --data={body} -c {cookie} '{otro} x'")
        self.assertEqual(out["run"]["command"], [
            "tool", "-r", "{dir}/request.txt", "--force-ssl", "-u", "https://h.test:8443/a b?x=1;id",
            "--data=p='$(id)'", "-c", "a=1; b=2", "{otro} x"])
        self.assertEqual(out["run"]["files"]["request.txt"],
                         "POST /a b?x=1;id HTTP/1.1\r\nHost: h.test:8443\r\nCookie: a=1\r\nCookie: b=2\r\n\r\np='$(id)'")
        out, _ = self.run_tool("tool {https?--force-ssl}", url="http://h/")
        self.assertEqual(out["run"]["command"], ["tool"])

    def test_problems(self):
        self.assertIn("ningún JWT", self.run_tool("jwt_tool {jwt}")[0])
        self.assertIn("No se puede", self.run_tool("tool 'x")[0])
        self.assertIn("vacío", self.run_tool("")[0])

    def test_nuclei_becomes_issues(self):
        command = "nuclei -u {base} -jsonl"
        self.assertEqual(self.run_tool(command)[0]["run"]["then"], "run")
        line = json.dumps({"template-id": "t", "matched-at": "https://h/x", "info": {"name": "N", "severity": "high"}})
        text, bw = self.run_tool(command, output=f"basura\n{line}\n{line}\n")
        self.assertIn("2 resultados", text)
        self.assertEqual([i[:2] for i in bw.issues.values()], [("N", "high")])
        self.assertIn("sin encontrar", self.run_tool(command, output="")[0])


class No404Tests(unittest.TestCase):
    def search(self, site, words="admin\nold.zip\n.env\nmissing\nhome", **cfg):
        addon, seen = load("no404"), []

        async def send(request):
            path = urlsplit(request["url"]).path
            seen.append((path, request["headers"]))
            status, body, *location = site(path)
            return {"status": status, "body": body, "size": len(body),
                    "headers": {"Location": location[0]} if location else {}}

        bw = Blackwire(send=send)
        cfg = config(addon, builtin=False, words=words, delay_ms=0, **cfg)
        text = asyncio.run(addon.on_action("search", request(
            "GET", "https://h.test/app/page?x=1", Cookie="s=1", Referer="r"), cfg, bw))
        return text, bw, seen

    def test_false_404s_are_learnt(self):
        def site(path):  # responde 200 a todo, y repite el nombre en la página
            name = path.rsplit("/", 1)[-1]
            if name == "admin":
                return 302, "", "/login"
            if name == ".env":
                return 200, "DB_PASSWORD=x\nAPP_KEY=y"
            if name == "home":
                return 200, "<h1>Panel</h1>" + "<p>ventas compras usuarios</p>" * 5
            return 200, f"<h1>No encontramos {name}</h1><p>Vuelve a la portada o usa el buscador</p>"

        text, bw, seen = self.search(site)
        self.assertEqual(sorted(i[0] for i in bw.issues.values()),
                         ["Encontrado: .env", "Encontrado: admin", "Encontrado: home"])
        self.assertEqual({i[0]: i[1] for i in bw.issues.values()}["Encontrado: .env"], "medium")
        self.assertIn("→ /login", text)
        self.assertTrue(all(p.startswith("/app/") and h == {"Cookie": "s=1"} for p, h in seen))

    def test_redirect_to_login_for_everything(self):
        text, bw, _ = self.search(lambda p: (302, "", f"/login?next={p}"), extensions="php")
        self.assertEqual(bw.issues, {})
        self.assertIn("tras probar 8 nombres", text)

    def test_it_slows_down_and_gives_up(self):
        answers = iter([(429, "")] * 2)
        text, bw, _ = self.search(lambda p: next(answers, (404, "")), words="a")
        self.assertIn("pide calma", bw.logs[0])

        def broken(path):
            raise OSError("sin conexión")
        with self.assertRaises(ExceptionGroup):
            self.search(broken, words="\n".join(map(str, range(50))))
        self.assertIn("No hay palabras", self.search(broken, words="")[0])


class PoCketTests(unittest.TestCase):
    FINDING = {"title": "IDOR en {{severity}}", "severity": "high", "status": "open", "target": "https://h",
               "cvss": "", "cwe": "CWE-639", "description": "token=abc123 lo permite", "steps": "", "impact": "",
               "remediation": "Validar", "evidence": [
                   {"note": "como bob", "method": "POST", "url": "https://h/o?token=abc123", "body": '{"password": "x1"}',
                    "headers": {"Cookie": ["s=1"], "X-A": "it's"}, "response_status": 200,
                    "response_headers": {"Set-Cookie": "s=2"}, "response_body": "```\n" + "z" * 5000},
                   {"note": "", "method": "GET", "url": "https://h/", "body": None, "headers": {},
                    "response_status": None, "response_headers": {}, "response_body": None}]}

    def test_report(self):
        addon = load("pocket")
        out = addon.on_action("export", self.FINDING, config(addon))
        text = out["text"]
        self.assertEqual(out["file"], "idor-en-severity.md")
        for expected in ("# IDOR en {{severity}}", "| **Severidad** | Alta |", "### Paso 1: POST /o?token=[OCULTO]",
                         "### Paso 2: GET /", "Cookie: [OCULTO]", "caracteres más]", "Validar", "Pendiente."):
            self.assertIn(expected, text)
        for secret in ("abc123", "s=1", "s=2", "x1", "**CVSS**", "{{#"):
            self.assertNotIn(secret, text)
        self.assertEqual(text.count("```"), 6, "el contenido no cierra el bloque")
        self.assertIn("abc123", addon.on_action("export", self.FINDING, config(addon, redact=False))["text"])

    def test_own_template(self):
        addon = load("pocket")
        cfg = config(addon, extension=".html", template="{{count}}{{#evidence}} {{n}}:{{status}}{{^status}}?{{/status}}"
                                                        "{{/evidence}} {{nada}}")
        out = addon.on_action("export", self.FINDING, cfg)
        self.assertEqual((out["text"], out["file"][-5:]), ("2 1:200 2:? {{nada}}", ".html"))

    def test_requests(self):
        addon = load("pocket")
        exchange = self.FINDING["evidence"][0]
        curl = addon.on_action("curl", exchange, config(addon, redact=False))["text"]
        self.assertIn("-H 'X-A: it'\"'\"'s'", curl)
        self.assertNotIn("abc123", curl, "siempre sin credenciales")
        js = addon.on_action("fetch", exchange, config(addon))["text"]
        self.assertIn('"X-A": "it\'s"', js)
        self.assertNotIn("Cookie", js)
        self.assertIn("```http\nPOST", addon.on_action("markdown", exchange, config(addon))["text"])


class PhotoFinishTests(unittest.IsolatedAsyncioTestCase):
    def certificate(self):
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([])
        now = datetime.datetime(2026, 1, 1)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(9999))
                .sign(key, hashes.SHA256()))
        with tempfile.NamedTemporaryFile(suffix=".pem") as file:
            file.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())
                       + cert.public_bytes(serialization.Encoding.PEM))
            file.flush()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(file.name)
        return context

    async def fire(self, handler, url, context=None, requests=None, **cfg):
        addon, bw = load("photofinish"), Blackwire()
        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
        async with server:
            base = f"{url}://127.0.0.1:{server.sockets[0].getsockname()[1]}"
            requests = requests or [request("POST", "/pay?a=1", "abc", Host="shop.test", Connection="x")]
            requests = [{**r, "url": base + r["url"]} for r in requests]
            text = await addon.on_action("race", requests, config(addon, warm_ms=80, **cfg), bw)
        return text, bw.saved

    async def test_h2_ends_every_request_in_one_packet(self):
        from h2 import events
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        ends, seen, coupon = [], [], [1]

        async def handler(reader, writer):
            conn, bodies = H2Connection(H2Configuration(client_side=False, header_encoding="utf-8")), {}
            conn.initiate_connection()
            writer.write(conn.data_to_send())
            while data := await reader.read(65536):
                ended = []
                for event in conn.receive_data(data):
                    if isinstance(event, events.RequestReceived):
                        seen.append(dict(event.headers))
                    elif isinstance(event, events.DataReceived):
                        bodies[event.stream_id] = bodies.get(event.stream_id, b"") + event.data
                    elif isinstance(event, events.StreamEnded):
                        ended.append(event.stream_id)
                if ended:
                    ends.append(len(ended))
                for stream in ended:
                    good = bool(bodies.get(stream) == b"abc" and coupon)
                    if good:
                        coupon.pop()
                    body = gzip.compress(b"canjeado" if good else b"usado")
                    conn.send_headers(stream, [(":status", "200" if good else "409"), ("content-encoding", "gzip")])
                    conn.send_data(stream, body, end_stream=True)
                writer.write(conn.data_to_send())

        context = self.certificate()
        context.set_alpn_protocols(["h2", "http/1.1"])
        text, saved = await self.fire(handler, "https", context, copies=20)
        self.assertEqual(ends, [20], "todos los finales llegaron juntos")
        self.assertEqual((seen[0][":authority"], seen[0][":path"], seen[0]["content-length"]),
                         ("shop.test", "/pay?a=1", "3"))
        self.assertNotIn("connection", seen[0])
        self.assertIn("20 requests · HTTP/2, un solo paquete", text)
        self.assertIn("2 respuestas distintas", text)
        self.assertEqual(sorted(s["response_body"] for s in saved)[0], "canjeado")
        self.assertEqual(len(saved), 20)

    async def test_h1_holds_the_last_byte(self):
        arrivals = []

        async def handler(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            size = 3 if b"Content-Length: 3" in head else 0
            await reader.readexactly(size)
            arrivals.append(time.perf_counter())
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
            await writer.drain()

        got = request("GET", "/b")
        text, saved = await self.fire(handler, "http", requests=[
            request("POST", "/a", "abc"), got, got, got])
        self.assertLess(max(arrivals) - min(arrivals), 0.05)
        self.assertIn("Todas las respuestas son iguales", text)
        self.assertEqual([s["response_body"] for s in saved], ["ok"] * 4)

    async def test_failures_and_limits(self):
        async def cut(reader, writer):
            writer.close()
        text, saved = await self.fire(cut, "http", copies=3)
        self.assertIn("error", text)
        self.assertEqual(saved[0]["response_status"], None)
        with self.assertRaisesRegex(ValueError, "hace falta HTTPS"):
            await self.fire(cut, "http", mode="h2")
        text, saved = await self.fire(cut, "http", requests=[request("GET", "/")] * 51)
        self.assertIn("50 requests como máximo", text)


if __name__ == "__main__":
    unittest.main()
