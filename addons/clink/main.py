import json
import re
import shlex
from urllib.parse import urlsplit

FIELDS = [
    {"name": "tools", "label": "Programas", "type": "list", "add": "Añadir programa",
     "help": "Aparecen al hacer clic derecho en un request. Se ejecutan en tu equipo, después "
             "de que veas y aceptes el comando.",
     "fields": [
         {"name": "enabled", "type": "checkbox", "default": True},
         {"name": "name", "type": "text", "placeholder": "nombre", "width": 100},
         {"name": "command", "type": "text", "placeholder": "programa {req}", "width": 640}],
     "default": [
         {"enabled": True, "name": "sqlmap",
          "command": "sqlmap -r {req} {https?--force-ssl} --batch "
                     "--proxy={proxy}"},
         {"enabled": True, "name": "nuclei",
          "command": "nuclei -u {base} -jsonl -silent -proxy {proxy}"},
         {"enabled": True, "name": "ffuf",
          "command": "ffuf -request {req} -request-proto {scheme} "
                     "-w ruta/a/la/wordlist.txt "
                     "-x {proxy}"},
         {"enabled": True, "name": "jwt_tool", "command": "jwt_tool {jwt}"}]},
    {"type": "note", "label": "{req} archivo con el request · {proxy} el de Blackwire · {url} "
                              "{base} {host} {scheme} {method} {path} {body} {cookie} {jwt} · "
                              "{https?opción} solo en HTTPS"},
]
ACTIONS = [{"id": "run", "label": "Mandar a {name}", "each": "tools"}]

JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
SEVERITIES = {"critical", "high", "medium", "low", "info"}


def values(headers, name):
    found = next((v for k, v in headers.items() if k.lower() == name), "")
    return "; ".join(found) if isinstance(found, list) else found


def raw_request(request):
    """El request en HTTP/1.1, como lo leen sqlmap y ffuf."""
    parts = urlsplit(request["url"])
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    lines = [f"{request['method']} {target} HTTP/1.1"]
    if not values(request["headers"], "host"):
        lines.append(f"Host: {parts.netloc}")
    for name, value in request["headers"].items():
        if name.startswith(":"):
            continue
        for item in value if isinstance(value, list) else [value]:
            lines.append(f"{name}: {item}")
    return "\r\n".join(lines) + "\r\n\r\n" + (request["body"] or "")


def arguments(template, request):
    """Separa primero y sustituye después: un valor del request nunca añade argumentos."""
    parts = urlsplit(request["url"])
    text = f"{request['headers']} {request['url']} {request['body']}"
    token = JWT.search(text)
    data = {
        "req": "{dir}/request.txt", "url": request["url"],
        "base": f"{parts.scheme}://{parts.netloc}", "host": parts.hostname or "",
        "scheme": parts.scheme, "method": request["method"], "path": parts.path or "/",
        "body": request["body"] or "", "cookie": values(request["headers"], "cookie"),
        "jwt": token[0] if token else ""}
    out = []
    for arg in shlex.split(template):
        only = re.fullmatch(r"\{https\?(.+)\}", arg)
        if only:
            if parts.scheme != "https":
                continue
            arg = only[1]
        if arg == "{jwt}" and not token:
            raise ValueError("este request no lleva ningún JWT")
        out.append(re.sub(r"\{(\w+)\}", lambda m: data.get(m[1], m[0]), arg))
    if not out:
        raise ValueError("el comando está vacío")
    return out


async def import_nuclei(output, bw):
    count = 0
    for line in output.splitlines():
        try:
            row = json.loads(line)
            info = row["info"]
        except (ValueError, KeyError, TypeError):
            continue
        severity = str(info.get("severity") or "info").lower()
        where = str(row.get("matched-at") or row.get("host") or "")
        detail = [str(info.get("description") or "").strip(),
                  f"Plantilla: {row.get('template-id')}"]
        if row.get("extracted-results"):
            detail.append(f"Extraído: {', '.join(map(str, row['extracted-results']))}")
        await bw.issue(str(info.get("name") or row.get("template-id")),
                       severity if severity in SEVERITIES else "info",
                       "\n".join(d for d in detail if d), where,
                       key=f"nuclei|{row.get('template-id')}|{where}")
        count += 1
    return count


async def on_action(action, request, cfg, bw):
    if bw.output is not None:
        count = await import_nuclei(bw.output, bw)
        return (f"{count} resultados añadidos a Issues." if count
                else "Terminó sin encontrar nada.")
    try:
        command = arguments(bw.item.get("command") or "", request)
    except ValueError as e:
        return f"No se puede ejecutar {bw.item['name']}: {e}"
    return {"title": bw.item["name"], "run": {
        "command": command, "files": {"request.txt": raw_request(request)},
        # La salida de nuclei con -jsonl se convierte en avisos.
        "then": "run" if "nuclei" in command[0] and "-jsonl" in command else ""}}
