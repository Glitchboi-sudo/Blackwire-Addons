import asyncio
import gzip
import hashlib
import ssl
import time
import zlib
from collections import Counter
from urllib.parse import urlsplit

FIELDS = [
    {"name": "copies", "label": "Copias de un solo request", "type": "number", "default": 10,
     "min": 2, "max": 50, "help": "Si marcas varios en el historial, cada uno va una vez."},
    {"name": "mode", "label": "Método", "type": "select", "default": "auto",
     "options": [{"value": "auto", "label": "Automático"},
                 {"value": "h2", "label": "HTTP/2, un solo paquete"},
                 {"value": "h1", "label": "HTTP/1.1, último byte"}]},
    {"name": "warm_ms", "label": "Pausa antes del final (ms)", "type": "number", "default": 150,
     "min": 0, "max": 5000},
    {"type": "note", "label": "Envía requests reales y repetidos: prueba con operaciones que "
                              "puedas deshacer."},
]
ACTIONS = [{"id": "race", "label": "Enviar a la vez", "scope": "requests"}]

TIMEOUT = 20
MAX_BODY = 5 * 1024 * 1024
HOP = {"connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "te",
       "content-length", "host"}


def fields(request, extra=()):
    """Cabeceras [(nombre, valor)] sin las que dependen de la conexión."""
    for name, value in request["headers"].items():
        if name.lower() in HOP or name.lower() in extra or name.startswith(":"):
            continue
        for item in value if isinstance(value, list) else [value]:
            yield name, str(item)


def host_of(request):
    value = next((v for k, v in request["headers"].items() if k.lower() == "host"), None)
    value = value[0] if isinstance(value, list) else value
    return value or urlsplit(request["url"]).netloc


def target(url):
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def address(url):
    parts = urlsplit(url)
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def tls(protocols):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(protocols)
    return context


async def connect(url, protocols):
    host, port = address(url)
    secure = urlsplit(url).scheme == "https"
    extra = {"ssl": tls(protocols), "server_hostname": host} if secure else {}
    # Sin límite de lectura corto: una cabecera larga no debe cortar la carrera.
    return await asyncio.wait_for(
        asyncio.open_connection(host, port, limit=MAX_BODY, **extra), TIMEOUT)


def unpack(headers, body):
    kind = next((v for k, v in headers if k.lower() == "content-encoding"), "").lower()
    try:
        if kind == "gzip":
            return gzip.decompress(body)
        if kind == "deflate":
            return zlib.decompress(body)
    except (OSError, EOFError, zlib.error):
        pass
    return body


def answer(status, headers, body, ms):
    return {"status": status, "headers": headers, "ms": round(ms, 1),
            "body": unpack(headers, body)}


# --- HTTP/2: todos los finales caben en un paquete ---

async def race_h2(reader, writer, requests, warm):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2 import events
    conn = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.increment_flow_control_window(2 ** 24)
    writer.write(conn.data_to_send())
    out, pending, start = [None] * len(requests), {}, 0.0

    async def receive():
        data = await asyncio.wait_for(reader.read(65536), TIMEOUT)
        if not data:
            raise ConnectionError("el servidor cerró la conexión")
        got = conn.receive_data(data)
        for event in got:
            stream = pending.get(getattr(event, "stream_id", None))
            if isinstance(event, events.ConnectionTerminated):
                raise ConnectionError(f"el servidor cerró la conexión ({event.error_code})")
            if stream is None:
                continue
            if isinstance(event, events.ResponseReceived):
                stream["headers"] = [(str(k), str(v)) for k, v in event.headers]
            elif isinstance(event, events.DataReceived):
                stream["body"] += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (events.StreamEnded, events.StreamReset)):
                ms = (time.perf_counter() - start) * 1000
                headers = [h for h in stream["headers"] if not h[0].startswith(":")]
                status = dict(stream["headers"]).get(":status")
                out[stream["at"]] = answer(int(status) if status else None, headers,
                                           bytes(stream["body"]), ms)
                del pending[event.stream_id]
        writer.write(conn.data_to_send())
        return got

    while not any(isinstance(e, events.RemoteSettingsChanged) for e in await receive()):
        pass
    if conn.remote_settings.max_concurrent_streams < len(requests):
        raise ValueError(f"el servidor solo admite {conn.remote_settings.max_concurrent_streams} "
                         "a la vez: baja las copias")
    ends = []
    for at, request in enumerate(requests):
        stream, body = conn.get_next_available_stream_id(), (request["body"] or "").encode()
        headers = [(":method", request["method"]), (":authority", host_of(request)),
                   (":scheme", urlsplit(request["url"]).scheme), (":path", target(request["url"]))]
        headers += [(k.lower(), v) for k, v in fields(request)]
        if body:
            headers.append(("content-length", str(len(body))))
        conn.send_headers(stream, headers)
        early = body[:-1]
        while early:
            room = min(conn.local_flow_control_window(stream), conn.max_outbound_frame_size)
            if room <= 0:
                raise ValueError("el body es demasiado grande para HTTP/2: usa HTTP/1.1")
            conn.send_data(stream, early[:room])
            early = early[room:]
        pending[stream] = {"at": at, "headers": [], "body": bytearray()}
        ends.append((stream, body[-1:]))
    writer.write(conn.data_to_send())
    await writer.drain()
    await asyncio.sleep(warm)
    conn.ping(b"warmedup")  # despierta la conexión para que el paquete final no espere
    writer.write(conn.data_to_send())
    await writer.drain()
    for stream, last in ends:
        conn.send_data(stream, last, end_stream=True)
    start = time.perf_counter()
    writer.write(conn.data_to_send())
    await writer.drain()
    while pending:
        await receive()
    return out


# --- HTTP/1.1: una conexión por request, y el último byte de todas seguido ---

def wire(request):
    body = (request["body"] or "").encode()
    lines = [f"{request['method']} {target(request['url'])} HTTP/1.1",
             f"Host: {host_of(request)}"]
    lines += [f"{k}: {v}" for k, v in fields(request, {"accept-encoding"})]
    if body or request["method"] in ("POST", "PUT", "PATCH"):
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


async def read_h1(reader, method):
    while True:
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
        status = int(head[0].split(" ")[1])
        if status >= 200:
            break
    headers = [(k.strip(), v.strip()) for k, _, v in (h.partition(":") for h in head[1:]) if k]
    known = {k.lower(): v for k, v in headers}
    if method == "HEAD" or status in (204, 304):
        body = b""
    elif "chunked" in known.get("transfer-encoding", "").lower():
        body = b""
        while size := int((await reader.readline()).split(b";")[0], 16):
            body += await reader.readexactly(size)
            await reader.readline()
    elif known.get("content-length", "").isdigit():
        body = await reader.readexactly(min(int(known["content-length"]), MAX_BODY))
    else:
        body = await reader.read(-1)
    return status, headers, body


async def race_h1(streams, requests, warm):
    messages = [wire(r) for r in requests]
    for (_, writer), message in zip(streams, messages):
        writer.write(message[:-1])
    await asyncio.gather(*(w.drain() for _, w in streams))
    await asyncio.sleep(warm)
    start = time.perf_counter()
    for (_, writer), message in zip(streams, messages):
        writer.write(message[-1:])

    async def one(reader, request):
        try:
            parts = await asyncio.wait_for(read_h1(reader, request["method"]), TIMEOUT)
            return answer(*parts, (time.perf_counter() - start) * 1000)
        except (OSError, ValueError, IndexError, asyncio.IncompleteReadError,
                asyncio.TimeoutError, asyncio.LimitOverrunError) as e:
            return {"status": None, "headers": [], "ms": 0, "body": b"",
                    "error": str(e) or type(e).__name__}

    return await asyncio.gather(*(one(r, q) for (r, _), q in zip(streams, requests)))


async def race(requests, mode, warm):
    """(protocolo usado, respuestas)"""
    writers = []
    first = requests[0]["url"]
    try:
        if mode != "h1" and urlsplit(first).scheme == "https":
            same = len({(urlsplit(r["url"]).scheme, *address(r["url"])) for r in requests}) == 1
            if same:
                reader, writer = await connect(first, ["h2"])
                writers.append(writer)
                if writer.get_extra_info("ssl_object").selected_alpn_protocol() == "h2":
                    return "HTTP/2, un solo paquete", await race_h2(
                        reader, writer, requests, warm)
        if mode == "h2":
            raise ValueError("hace falta HTTPS, HTTP/2 y que todos vayan al mismo servidor")
        streams = await asyncio.gather(*(connect(r["url"], ["http/1.1"]) for r in requests))
        writers += [w for _, w in streams]
        return "HTTP/1.1, último byte", await race_h1(streams, requests, warm)
    finally:
        for writer in writers:
            writer.close()


def summary(protocol, requests, answers, ids):
    kinds = Counter((a["status"], len(a["body"]), hashlib.sha256(a["body"]).digest())
                    for a in answers)
    good = [a["ms"] for a in answers if a["status"] is not None]
    out = [f"{len(answers)} requests · {protocol}"]
    if good:
        out.append(f"Las respuestas llegaron entre {min(good)} y {max(good)} ms")
    out += [f"{len(kinds)} respuestas distintas" if len(kinds) > 1
            else "Todas las respuestas son iguales", ""]
    out.append("Veces  Status    Bytes")
    out += [f"{n:>5}  {status or 'error':>6}  {size:>7}"
            for (status, size, _), n in kinds.most_common()]
    out += ["", "    #  Status    Bytes       ms  Request"]
    for request, a, rid in zip(requests, answers, ids):
        what = a.get("error") or f"{request['method']} {target(request['url'])}"
        out.append(f"{rid or '-':>5}  {a['status'] or 'error':>6}  {len(a['body']):>7}  "
                   f"{a['ms']:>7}  {what}")
    out += ["", "Compara cuántas tuvieron éxito con cuántas deberían, y comprueba el estado final."]
    return "\n".join(out)


async def on_action(action, requests, cfg, bw):
    if len(requests) == 1:
        requests = requests * int(cfg["copies"])
    if len(requests) > 50:
        return "Marca 50 requests como máximo."
    for url in {r["url"] for r in requests}:
        if not await bw.allowed(url):
            return f"{url} está fuera de scope: no se envió nada."
    protocol, answers = await race(requests, cfg["mode"], cfg["warm_ms"] / 1000)
    ids = []
    for request, a in zip(requests, answers):
        headers = {}
        for name, value in a["headers"]:
            headers.setdefault(name, []).append(value)
        ids.append(await bw.save({
            "method": request["method"], "url": request["url"], "headers": request["headers"],
            "body": request["body"], "response_status": a["status"],
            "response_headers": {k: v[0] if len(v) == 1 else v for k, v in headers.items()},
            "response_body": a["body"].decode("utf-8", "replace")
            or (f"[Error: {a['error']}]" if a.get("error") else ""),
            "response_size": len(a["body"]), "duration_ms": round(a["ms"])}))
    return summary(protocol, requests, answers, ids)
