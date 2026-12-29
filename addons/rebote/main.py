import asyncio
import base64
import json
import re
import secrets
import uuid

import httpx

FIELDS = [
    {"name": "server", "label": "Servidor interactsh", "type": "text",
     "placeholder": "oast.example.com",
     "help": "Mejor el tuyo. En uno público, lo que envíe el objetivo pasa por un tercero."},
    {"name": "token", "label": "Token", "type": "password", "help": "Si tu servidor lo pide."},
    {"name": "insecure", "label": "Aceptar un certificado no válido", "type": "checkbox",
     "default": False},
    {"name": "every", "label": "Preguntar cada (segundos)", "type": "number", "default": 5,
     "min": 1, "max": 300},
    {"type": "note", "label": "Escribe {{oob}} en un request de Repeater o Intruder: cada envío "
                              "lleva una dirección distinta y se sabe cuál provocó el aviso."},
]
ACTIONS = [
    {"id": "listen", "label": "Escuchar", "scope": "project", "long": True},
    {"id": "payload", "label": "Dame una dirección", "scope": "project"},
    {"id": "forget", "label": "Cerrar la sesión", "scope": "project"},
]

ORDER = 10  # antes de las firmas: tienen que incluir la dirección
MARK = "{{oob}}"
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
ID, NONCE = 20, 13  # largo que usa interactsh
SEVERITY = {"dns": "medium", "http": "high", "smtp": "high", "ldap": "high", "smb": "high",
            "ftp": "high", "responder": "high"}
_lock = asyncio.Lock()


def word(size):
    return "".join(secrets.choice(ALPHABET) for _ in range(size))


def base_url(cfg):
    server = (cfg.get("server") or "").strip().rstrip("/")
    if not server:
        raise ValueError("falta el servidor: ponlo en las opciones de Rebote")
    return server if "://" in server else f"https://{server}"


def domain(cfg):
    return base_url(cfg).split("://", 1)[1].split("/")[0].split(":")[0]


async def ask(cfg, method, path, **kw):
    headers = {"Authorization": cfg["token"]} if cfg.get("token") else {}
    async with httpx.AsyncClient(verify=not cfg.get("insecure"), timeout=20) as client:
        return await client.request(method, base_url(cfg) + path, headers=headers, **kw)


async def register(cfg, session):
    from cryptography.hazmat.primitives import serialization as s
    key = s.load_pem_private_key(session["key"].encode(), None)
    public = key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)
    res = await ask(cfg, "POST", "/register", json={
        "public-key": base64.b64encode(public).decode(), "secret-key": session["secret"],
        "correlation-id": session["id"]})
    if res.status_code != 200:
        raise ValueError(f"el servidor no aceptó el registro: HTTP {res.status_code} "
                         f"{res.text[:200]}")


async def open_session(cfg, bw):
    """La sesión del proyecto con este servidor; la crea si hace falta."""
    async with _lock:
        session = await bw.get("session")
        if session and session["server"] == base_url(cfg):
            return session
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = await asyncio.to_thread(rsa.generate_private_key, 65537, 2048)
        session = {
            "server": base_url(cfg), "id": word(ID), "secret": str(uuid.uuid4()),
            "key": key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                     s.NoEncryption()).decode()}
        await register(cfg, session)
        await bw.set("session", session)
        return session


def address(session, cfg):
    return f"{session['id']}{word(NONCE)}.{domain(cfg)}"


def decrypt(session, answer):
    """Interacciones de una respuesta de /poll."""
    if not answer.get("data"):
        return []
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = s.load_pem_private_key(session["key"].encode(), None)
    sha = hashes.SHA256()
    aes = key.decrypt(base64.b64decode(answer["aes_key"]),
                      padding.OAEP(mgf=padding.MGF1(sha), algorithm=sha, label=None))
    out = []
    for item in answer["data"]:
        data = base64.b64decode(item)
        for mode in (modes.CTR, modes.CFB):  # cambió entre versiones del servidor
            tool = Cipher(algorithms.AES(aes), mode(data[:16])).decryptor()
            try:
                out.append(json.loads(tool.update(data[16:]) + tool.finalize()))
                break
            except ValueError:
                continue
    return out


async def poll(cfg, session):
    path = f"/poll?id={session['id']}&secret={session['secret']}"
    res = await ask(cfg, "GET", path)
    if res.status_code != 200:
        # El servidor olvida las sesiones tras un reinicio o unos días.
        await register(cfg, session)
        res = await ask(cfg, "GET", path)
        res.raise_for_status()
    return decrypt(session, res.json())


async def report(bw, session, hit):
    full = str(hit.get("full-id") or hit.get("unique-id") or "").lower()
    found = re.search(rf"{session['id']}[a-z0-9]{{{NONCE}}}", full)
    mark = found[0] if found else full
    source = None
    if found:
        async for row in bw.history(search=mark, in_scope=False):
            source = row
            break
    protocol = str(hit.get("protocol") or "?").lower()
    detail = [f"Desde {hit.get('remote-address')} el {hit.get('timestamp')}",
              f"Dirección: {full}"]
    if hit.get("q-type"):
        detail.append(f"Consulta DNS: {hit['q-type']}")
    if hit.get("smtp-from"):
        detail.append(f"Remitente: {hit['smtp-from']}")
    if not source:
        detail.append("No está en el historial el request que la llevaba.")
    detail += ["", str(hit.get("raw-request") or "")[:5000]]
    await bw.issue(
        f"Interacción externa por {protocol.upper()}", SEVERITY.get(protocol, "medium"),
        "\n".join(detail), source["url"] if source else "", source["id"] if source else None,
        key=f"{protocol}|{mark}")
    bw.log(protocol.upper(), full, "←", source["url"] if source else "origen desconocido")


async def listen(cfg, bw):
    session, hits, failures = await open_session(cfg, bw), 0, 0
    while True:
        try:
            for hit in await poll(cfg, session):
                await report(bw, session, hit)
                hits += 1
            failures = 0
        except (httpx.HTTPError, ValueError) as e:
            failures += 1
            bw.log(f"Sin respuesta del servidor: {e or type(e).__name__}")
            if failures >= 10:
                raise ValueError("el servidor lleva demasiado tiempo sin responder")
        bw.progress(text=f"{domain(cfg)}: {hits} interacciones")
        await asyncio.sleep(max(1, cfg["every"]) * min(1 + failures, 6))


async def on_send(request, cfg, bw):
    texts = [request.get("raw"), request["url"], request.get("body"),
             str(request.get("headers") or "")]
    if not any(MARK in (t or "") for t in texts):
        return None
    mark = address(await open_session(cfg, bw), cfg)
    swap = lambda text: text.replace(MARK, mark)  # noqa: E731
    out = {**request, "url": swap(request["url"])}
    for name in ("raw", "body"):
        if request.get(name):
            out[name] = swap(request[name])
    if "headers" in request:
        out["headers"] = {k: [swap(x) for x in v] if isinstance(v, list) else swap(v)
                          for k, v in request["headers"].items()}
    return out


async def on_action(action, request, cfg, bw):
    if action == "listen":
        await listen(cfg, bw)
    if action == "payload":
        mark = address(await open_session(cfg, bw), cfg)
        return {"title": "Dirección", "text": f"{mark}\nhttp://{mark}/\n"}
    session = await bw.get("session")
    if session:
        await bw.set("session", None)
        await ask(cfg, "POST", "/deregister", json={
            "correlation-id": session["id"], "secret-key": session["secret"]})
    return "Sesión cerrada: las direcciones anteriores ya no avisarán."
