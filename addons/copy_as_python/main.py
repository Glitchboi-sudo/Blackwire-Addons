FIELDS = [
    {"name": "proxy", "label": "Proxy", "type": "text", "default": "",
     "placeholder": "http://127.0.0.1:8080", "help": "Vacío = conexión directa."},
]
ACTIONS = [{"id": "python", "label": "Copiar como Python"}]

SKIP = {"host", "content-length", "connection", "proxy-connection", "accept-encoding",
        "transfer-encoding"}


def on_action(action, request, cfg):
    headers = {}
    for name, value in request["headers"].items():
        if name.lower() not in SKIP and not name.startswith(":"):
            joined = "; " if name.lower() == "cookie" else ", "
            headers[name] = joined.join(value) if isinstance(value, list) else value
    lines = ["import requests", "", f"url = {request['url']!r}", "headers = {"]
    lines += [f"    {k!r}: {v!r}," for k, v in headers.items()]
    lines += ["}"]
    args = [repr(request["method"]), "url", "headers=headers"]
    if request["body"]:
        lines += [f"data = {request['body']!r}.encode()"]
        args.append("data=data")
    if cfg.get("proxy"):
        lines += [f"proxies = {{'http': {cfg['proxy']!r}, 'https': {cfg['proxy']!r}}}"]
        args += ["proxies=proxies", "verify=False"]
    args.append("allow_redirects=False")
    lines += ["", f"response = requests.request({', '.join(args)})",
              "print(response.status_code)", "print(response.text)"]
    return {"title": "Python", "text": "\n".join(lines) + "\n"}
