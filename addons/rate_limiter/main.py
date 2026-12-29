import asyncio
import time

FIELDS = [
    {"name": "delay_ms", "label": "Espera entre requests (ms)", "type": "number",
     "default": 500, "min": 0, "max": 60000},
    {"name": "apply_to", "label": "Aplicar a", "type": "select", "default": "all",
     "options": [{"value": "all", "label": "Todos los hosts"},
                 {"value": "specific_host", "label": "Un host"}]},
    {"name": "target_host", "label": "Host", "type": "text", "placeholder": "example.com",
     "show_if": {"apply_to": "specific_host"}},
]

_next = {}  # host -> cuándo puede salir el siguiente


async def on_request(flow, cfg):
    host = flow.request.pretty_host
    if cfg["apply_to"] == "specific_host" and cfg.get("target_host", "") not in host:
        return
    # Se reserva el turno antes de esperar: los requests simultáneos también se separan.
    now = time.monotonic()
    turn = max(now, _next.get(host, 0))
    _next[host] = turn + cfg["delay_ms"] / 1000
    await asyncio.sleep(turn - now)
