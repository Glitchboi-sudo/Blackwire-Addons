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


class IndexTests(unittest.TestCase):
    def test_changes_need_a_new_version(self):
        old = {"id": "a", "version": "1.0.0", "files": [1]}
        same, new = {**old, "files": [2]}, {**old, "files": [2], "version": "1.0.1"}
        self.assertTrue(build_index.unbumped([same], {"addons": [old]}))
        self.assertFalse(build_index.unbumped([new], {"addons": [old]}))
        self.assertFalse(build_index.unbumped([same], {}))


if __name__ == "__main__":
    unittest.main()
