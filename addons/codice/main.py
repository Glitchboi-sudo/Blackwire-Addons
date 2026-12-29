import base64
import binascii
import struct
import zlib

ACTIONS = [{"id": "read", "label": "Leer Protobuf / gRPC"}]

MAX_DEPTH = 12
MAX_FRAME = 10 * 1024 * 1024


def originals(text):
    """Bytes que pudo tener el body. Blackwire lo guarda como UTF-8 si es válido, y si no
    como latin-1: solo con el texto no se sabe cuál fue."""
    out = [text.encode("utf-8", "surrogateescape")]
    try:
        out.insert(0, text.encode("latin-1"))
    except UnicodeEncodeError:
        pass
    return list(dict.fromkeys(out))


def varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]  # IndexError si está cortado
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7
        if shift > 63:
            raise ValueError("varint")


def fields(data):
    """[(número, tipo, valor)]; ValueError o IndexError si no es Protobuf."""
    out, at = [], 0
    while at < len(data):
        tag, at = varint(data, at)
        number, kind = tag >> 3, tag & 7
        if not 0 < number < 1 << 29:
            raise ValueError("campo")
        if kind == 0:
            value, at = varint(data, at)
        elif kind in (1, 2, 5):
            size = {1: 8, 5: 4}.get(kind)
            if size is None:
                size, at = varint(data, at)
            if at + size > len(data):
                raise ValueError("cortado")
            value, at = data[at:at + size], at + size
        else:
            raise ValueError("tipo")
        out.append((number, kind, value))
    return out


def try_fields(data):
    try:
        return fields(data)
    except (ValueError, IndexError):
        return None


def try_message(data):
    """Como `try_fields`, para un cuerpo entero: otros formatos binarios también encajan a
    veces, pero dan números de campo que ningún .proto usa."""
    message = try_fields(data)
    return message if message and min(number for number, _, _ in message) < 1000 else None


def as_text(data):
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return None
    return text if all(c.isprintable() or c in "\r\n\t" for c in text) else None


def show(message, depth=0):
    pad = "  " * depth
    for number, kind, value in message:
        start = f"{pad}{number}: "
        if kind == 0:
            signed = (value >> 1) ^ -(value & 1)
            also = [f"sint {signed}"] if value > 1 else []
            if value >> 63:
                also.append(f"int {value - (1 << 64)}")
            yield f"{start}{value}" + (f"   ({', '.join(also)})" if also else "")
        elif kind in (1, 5):
            whole, real = ("<Q", "<d") if kind == 1 else ("<I", "<f")
            yield (f"{start}{struct.unpack(whole, value)[0]}   "
                   f"(decimal {struct.unpack(real, value)[0]:.6g})")
        else:
            text = as_text(value)
            nested = try_fields(value) if value and depth < MAX_DEPTH else None
            if text is not None and (nested is None or len(text) > 3 and text.isprintable()):
                yield f"{start}{text!r}"
            elif nested is not None:
                yield f"{start}{{"
                yield from show(nested, depth + 1)
                yield f"{pad}}}"
            else:
                yield f"{start}[{len(value)} bytes] {value[:64].hex(' ')}"


def frames(data):
    """Mensajes gRPC [(marca, contenido)], o None si no tiene esa forma."""
    out, at = [], 0
    while at < len(data):
        if at + 5 > len(data) or data[at] not in (0, 1, 0x80, 0x81):
            return None
        flag, size = data[at], int.from_bytes(data[at + 1:at + 5], "big")
        if at + 5 + size > len(data):
            return None
        out.append((flag, data[at + 5:at + 5 + size]))
        at += 5 + size
    return out or None


def unzip(data):
    tool = zlib.decompressobj(31)
    return tool.decompress(data, MAX_FRAME)


def read_bytes(data):
    """Líneas legibles, o None si no se reconoce."""
    if data[:2] == b"\x1f\x8b":
        try:
            data = unzip(data)
        except Exception:
            return None
    messages = frames(data)
    if messages is None:
        message = try_message(data)
        return list(show(message)) if message else None
    out = []
    for i, (flag, content) in enumerate(messages, 1):
        if flag & 0x80:
            out += ["── Trailers ──", *content.decode("utf-8", "replace").split("\r\n")]
            continue
        if flag & 1:
            try:
                content = unzip(content)
            except Exception:
                out.append(f"── Mensaje {i}: comprimido con un método desconocido ──")
                continue
        message = try_fields(content)
        out.append(f"── Mensaje {i} ({len(content)} bytes) ──")
        out += show(message) if message is not None else [content[:256].hex(" ")]
    return out


def read(text):
    if not text:
        return ["(vacío)"]
    compact = "".join(text.split())
    if len(compact) >= 4 and len(compact) % 4 == 0:  # grpc-web-text, o base64 suelto
        try:
            lines = read_bytes(base64.b64decode(compact, validate=True))
            if lines:
                return lines
        except (binascii.Error, ValueError):
            pass
    for data in originals(text):
        lines = read_bytes(data)
        if lines:
            return lines
    return ["No parece Protobuf ni gRPC."]


def on_action(action, request, cfg):
    return "\n".join(["══ Request ══", *read(request["body"]), "",
                      "══ Respuesta ══", *read(request["response_body"])])
