"""Pruebas de los addons, sin Blackwire ni mitmproxy."""

import asyncio
import hashlib
import hmac
import importlib.util
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_index  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "addons" / name / "main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def config(module, **values):
    defaults = {f["name"]: f["default"] for f in module.FIELDS if "default" in f}
    return {"enabled": True, **defaults, **values}


def flow(host="api.test", body=b"", **headers):
    return SimpleNamespace(request=SimpleNamespace(
        method="POST", pretty_host=host, pretty_url=f"https://{host}/a?b=1", path="/a?b=1",
        headers=dict(headers), get_content=lambda strict: body))


def request(method="POST", url="https://h/a", body="", **headers):
    return {"method": method, "url": url, "body": body,
            "headers": {k.replace("_", "-"): v for k, v in headers.items()}}


class AddonTests(unittest.TestCase):
    def test_headers_injector(self):
        addon, f = load("headers_injector"), flow()
        headers = [{"name": "X-A", "value": "1"}, {"name": "X-B", "value": "2", "enabled": False}]
        addon.on_request(f, config(addon, headers=headers))
        self.assertEqual(f.request.headers, {"X-A": "1"})
        other = flow("cdn.other")
        addon.on_request(other, config(addon, headers=headers, host="api.test"))
        self.assertEqual(other.request.headers, {})
        addon.on_request(f, config(addon))  # sin configurar

    def test_rate_limiter_spaces_each_host(self):
        addon = load("rate_limiter")
        cfg = config(addon, delay_ms=60)

        async def run(*hosts):
            start = time.monotonic()
            await asyncio.gather(*(addon.on_request(flow(h), cfg) for h in hosts))
            return time.monotonic() - start

        self.assertGreater(asyncio.run(run("a", "a", "a")), 0.11)
        self.assertLess(asyncio.run(run("b", "c", "d")), 0.05)
        cfg.update(apply_to="specific_host", target_host="z")
        self.assertLess(asyncio.run(run("e", "e")), 0.05)

    def test_csrf_poc(self):
        addon = load("csrf_poc")
        cfg = config(addon)
        form = addon.on_action("poc", request(
            body='a=1&b="><script>x', Content_Type="application/x-www-form-urlencoded"), cfg)
        self.assertIn('name="a" value="1"', form)
        self.assertNotIn("<script>x", form)
        self.assertNotIn("submit()", form)
        get = addon.on_action("poc", request("GET", "https://h/a?x=1"), config(addon, auto=True))
        self.assertIn('action="https://h/a"', get)
        self.assertIn('name="x"', get)
        self.assertIn("submit()", get)
        js = addon.on_action("poc", request(
            body='{"a":"</script>"}', Content_Type="application/json"), cfg)
        self.assertEqual(js.count("</script>"), 1)
        self.assertIn("preflight", addon.on_action("poc", request("PUT", body="x"), cfg))

    def test_python_script_is_valid_and_keeps_the_request(self):
        addon = load("copy_as_python")
        text = addon.on_action("python", request(
            body='{"a": "\'"}', Cookie=["a=1", "b=2"], Host="h"), config(addon, proxy="http://p"))["text"]
        compile(text, "x", "exec")
        self.assertIn("'Cookie': 'a=1; b=2'", text)
        self.assertNotIn("Host", text)
        self.assertIn("proxies=proxies", text)

    def test_hmac(self):
        addon = load("hmac_signer")
        cfg = config(addon, host="api.test", secret="k", prefix="v1=")
        expected = "v1=" + hmac.new(b"k", b'{"a": "{url}"}', hashlib.sha256).hexdigest()
        f = flow(body=b'{"a": "{url}"}')
        addon.on_request(f, cfg)
        self.assertEqual(f.request.headers["X-Signature"], expected)
        self.assertEqual(addon.on_action("sign", request(
            body='{"a": "{url}"}', x_signature="old"), cfg)["request"]["headers"],
            {"X-Signature": expected})
        cfg.update(message="{method}\\n{path}\\n{query}", format="base64", prefix="")
        import base64
        raw = hmac.new(b"k", b"POST\n/a\nb=1", hashlib.sha256).digest()
        self.assertEqual(addon.signature(cfg, "POST", "https://h/a?b=1", b"", "1"),
                         base64.b64encode(raw).decode())
        for incomplete in (config(addon), {**cfg, "host": "other"}):
            f = flow()
            addon.on_request(f, incomplete)
            self.assertEqual(f.request.headers, {})


class JwtTests(unittest.TestCase):
    def setUp(self):
        self.addon = load("falsificador_jwt")
        self.head, self.payload = {"alg": "HS256", "typ": "JWT"}, {"sub": "7", "role": "user"}
        self.token = self.addon.sign(self.head, self.payload, b"api_secret")
        self.request = request("GET", f"https://shop.test/?t={self.token}",
                               Authorization=f"Bearer {self.token}", Cookie=["a=1", "b=2"])

    def forge(self, **values):
        out = self.addon.on_action("forge", self.request, config(self.addon, **values))
        new = out["request"]["headers"]["Authorization"].split()[1]
        self.assertIn(new, out["request"]["url"])
        self.assertEqual(out["request"]["headers"]["Cookie"], ["a=1", "b=2"])
        return new, *self.addon.parse(new)

    def test_known_vector(self):
        # Ejemplo público de jwt.io
        token = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ikpv"
                 "aG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
        self.assertEqual(self.addon.crack(token, config(self.addon), "https://h/"),
                         "your-256-bit-secret")
        self.assertEqual(self.addon.sign(*self.addon.parse(token), b"your-256-bit-secret"), token)

    def test_examine(self):
        text = self.addon.on_action("examine", self.request, config(self.addon))
        for expected in ("JWT 1 de 1", '"role": "user"', "CLAVE ENCONTRADA: 'api_secret'", "No caduca"):
            self.assertIn(expected, text)
        strong = self.addon.sign(self.head, {"exp": 1}, b"x9!kQ")
        cfg = config(self.addon)
        self.assertIsNone(self.addon.crack(strong, cfg, "https://h/"))
        cfg["words"] = "a\nx9!kQ\n"
        self.assertEqual(self.addon.crack(strong, cfg, "https://h/"), "x9!kQ")
        self.assertIn("Ya caducó", " ".join(self.addon.notes(strong, cfg, "https://h/")))
        self.assertIn("ningún JWT", self.addon.on_action("examine", request(), cfg))

    def test_forgeries(self):
        token, head, payload = self.forge(claims='{"role": "admin", "sub": null}')
        self.assertTrue(token.endswith("."))
        self.assertEqual((head["alg"], payload), ("none", {"role": "admin"}))
        token, head, _ = self.forge(attack="secret", secret="k")
        self.assertEqual(token, self.addon.sign(head, self.payload, b"k"))
        token, head, _ = self.forge(attack="kid")
        self.assertIn("/dev/null", head["kid"])
        self.assertEqual(token, self.addon.sign(head, self.payload, b""))
        self.head = {"alg": "RS256"}
        self.token = f"{self.addon.encode(self.head)}.{self.addon.encode(self.payload)}.AAAA"
        self.request = request("GET", f"https://h/?t={self.token}",
                               Authorization=self.token.join(["Bearer ", ""]), Cookie=["a=1", "b=2"])
        token, head, _ = self.forge(attack="confusion", public_key="-----PEM-----\n")
        self.assertEqual(token, self.addon.sign({"alg": "HS256"}, self.payload, b"-----PEM-----\n"))

    def test_mistakes_are_explained(self):
        for values in ({"attack": "secret"}, {"claims": "{"}, {"claims": "[1]"}):
            out = self.addon.on_action("forge", self.request, config(self.addon, **values))
            self.assertIn("No se pudo", out)

    def test_own_key(self):
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError:
            self.skipTest("sin cryptography")
        token, head, _ = self.forge(attack="jwk")
        number = lambda k: int.from_bytes(self.addon.decode(head["jwk"][k]), "big")  # noqa: E731
        key = rsa.RSAPublicNumbers(number("e"), number("n")).public_key()
        message, signature = token.rsplit(".", 1)
        key.verify(self.addon.decode(signature), message.encode(), padding.PKCS1v15(), hashes.SHA256())


class ReconTests(unittest.TestCase):
    def answer(self, body, url="https://app.shop.test/x?ref=1", sent=""):
        return {**request("GET", url, sent), "response_body": body}

    def test_routes(self):
        addon = load("buscador_rutas_parametros")
        js = """fetch("/api/v1/users?id=" + x); get('api/orders'); a="https://admin.shop.test/panel";
            t="text/html"; i="/img/logo.png"; d="dd/mm"; r="./chunk/a.js"; j="https:\\/\\/cdn.shop.test\\/z";
            <input type=text name="csrf_token"> //# sourceMappingURL=app.js.map"""
        text = addon.on_action("routes", self.answer(js), config(addon))
        for expected in ("/api/v1/users?id=", "api/orders", "https://admin.shop.test/panel",
                         "./chunk/a.js", "csrf_token", "app.js.map", "\ncdn.shop.test", "\nref"):
            self.assertIn(expected, text)
        for noise in ("text/html", "logo.png", "dd/mm"):
            self.assertNotIn(noise, text)
        self.assertIn("logo.png", addon.on_action("routes", self.answer(js), config(addon, static=True)))
        found = addon.on_action("words", self.answer('{"a": [{"userId": 1}]}'), config(addon))["text"]
        self.assertEqual(found.split(), ["a", "ref", "userId"])
        self.assertIn("No hay nada", addon.on_action("routes", self.answer(None, "https://1.1.1.1/"), config(addon)))

    def test_routes_are_fast_on_big_bundles(self):
        addon, start = load("buscador_rutas_parametros"), time.monotonic()
        for body in ('"' + "a/" * 500000, "a.b-" * 300000, '"/a' * 300000, "<input " * 100000):
            addon.on_action("routes", self.answer(body), config(addon))
        self.assertLess(time.monotonic() - start, 10)

    def test_suspicious_parameters(self):
        import contextlib
        import io
        addon = load("detector_parametros_sospechosos")
        cases = {("redirectUrl", "/home"): "Redirección abierta", ("x", "https://h/"): "URL",
                 ("user_id", "5"): "IDOR", ("f", "../../etc/a.conf"): "ruta", ("cmd", "ls"): "comandos",
                 ("d", "rO0ABXNy"): "Java", ("isAdmin", "false"): "privilegios", ("amount", "5"): "importe"}
        for (name, value), expected in cases.items():
            self.assertIn(expected, " ".join(addon.smell(name, value)), name)
        self.assertEqual(addon.smell("lang", "es"), [])
        self.assertEqual(addon.smell("identity", "x"), [], "no basta con contener id")
        text = addon.on_action("sniff", request(
            url="https://h/orders/42?lang=es", body='{"a": {"file": "x"}, "l": [{"price": 1}]}'), config(addon))
        for expected in ("ruta: 42", "a.file", "l[].price", "Sin pistas: lang"):
            self.assertIn(expected, text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for path in ("/a/1?file=x", "/a/2?file=y", "/b?file=x&_ga=1"):
                f = flow()
                f.request.pretty_url, f.request.get_text = f"https://api.test{path}", lambda strict: ""
                addon.on_request(f, config(addon, ignore="_ga"))
        self.assertEqual(len(out.getvalue().splitlines()), 2, out.getvalue())


class ProtobufTests(unittest.TestCase):
    # {1: 150, 2: "testing", 3: {1: 150}, 4: float 1.5, 5: bytes ff00}
    MESSAGE = bytes.fromhex("089601" "120774657374696e67" "1a03089601" "250000c03f" "2a02ff00")

    def read(self, data):
        """Como lo guarda Blackwire: UTF-8 si vale, si no latin-1."""
        try:
            text = data.decode()
        except UnicodeDecodeError:
            text = data.decode("latin-1")
        return "\n".join(load("lector_protobuf_grpc").read(text))

    def test_messages(self):
        text = self.read(self.MESSAGE)
        for expected in ("1: 150   (sint 75)", "2: 'testing'", "3: {\n  1: 150", "decimal 1.5", "[2 bytes] ff 00"):
            self.assertIn(expected, text)
        self.assertIn("1: 'ñandú'", self.read(b"\x0a\x07" + "ñandú".encode()))

    def test_grpc(self):
        import base64
        import gzip
        frame = lambda flag, d: bytes([flag]) + len(d).to_bytes(4, "big") + d  # noqa: E731
        data = (frame(0, self.MESSAGE) + frame(1, gzip.compress(self.MESSAGE))
                + frame(0x80, b"grpc-status: 0\r\n"))
        for body in (data, base64.b64encode(data)):
            text = self.read(body)
            self.assertEqual(text.count("2: 'testing'"), 2)
            self.assertIn("grpc-status: 0", text)

    def test_other_content(self):
        for data in (b'{"a": 1}', b"<html></html>", b"a=1&b=2", b"\x89PNG\r\n\x1a\n\x00\x00", b"\x08"):
            self.assertIn("No parece", self.read(data), data)
        self.assertEqual(self.read(b""), "(vacío)")


class IndexTests(unittest.TestCase):
    def test_changes_need_a_new_version(self):
        old = {"id": "a", "version": "1.0.0", "files": [1]}
        same, new = {**old, "files": [2]}, {**old, "files": [2], "version": "1.0.1"}
        self.assertTrue(build_index.unbumped([same], {"addons": [old]}))
        self.assertFalse(build_index.unbumped([new], {"addons": [old]}))
        self.assertFalse(build_index.unbumped([same], {}))


if __name__ == "__main__":
    unittest.main()
