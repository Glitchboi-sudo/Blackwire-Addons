#!/usr/bin/env python3
"""Revisa los addons y genera index.json. Solo usa la biblioteca estándar.

    python3 tools/build_index.py                     # revisa y escribe index.json
    python3 tools/build_index.py --check             # falla si index.json no está al día
    python3 tools/build_index.py --check --base X    # y si algo cambió sin subir la versión
    python3 tools/build_index.py --only DIR          # revisa solo un addon
"""

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ("on_load", "on_request", "on_response", "on_websocket_message", "on_send",
         "on_action")
SCOPES = {"request", "requests", "finding", "project"}
FIELD_TYPES = {"text", "password", "textarea", "number", "checkbox", "select", "list", "note"}
REQUIRED = ("id", "name", "version", "description", "author", "license", "min_blackwire")
ID = re.compile(r"[a-z][a-z0-9_]{1,63}")
FILE = re.compile(r"(?:[A-Za-z0-9_][\w-]*/)*[A-Za-z0-9_][\w-]*(?:\.\w+)+")
VERSION = re.compile(r"\d+\.\d+\.\d+")
MAX_FILE, MAX_FILES = 1024 * 1024, 40


def literal(tree: ast.Module, name: str):
    """Valor de una constante del módulo sin ejecutarlo; None si no está."""
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    return None


def check_fields(fields, where: str) -> list:
    errors, seen = [], set()
    for field in fields:
        name, kind = field.get("name"), field.get("type", "text")
        if kind not in FIELD_TYPES:
            errors.append(f"{where}: tipo desconocido {kind!r}")
        if kind == "note":
            continue
        if not name or name in seen or (name == "enabled" and where == "FIELDS"):
            errors.append(f"{where}: nombre vacío, repetido o reservado: {name!r}")
        seen.add(name)
        if kind == "select" and not field.get("options"):
            errors.append(f"{where}.{name}: faltan las opciones")
        if kind == "list":
            errors += check_fields(field.get("fields") or [], f"{where}.{name}")
    return errors


def check(folder: Path) -> tuple:
    """(entrada del índice, errores) de un addon."""
    try:
        manifest = json.loads((folder / "addon.json").read_text(encoding="utf-8"))
        code = (folder / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(code)
    except (OSError, ValueError, SyntaxError) as e:
        return None, [f"{folder.name}: {e}"]
    errors = [f"addon.json: falta {k}" for k in REQUIRED if not manifest.get(k)]
    if manifest.get("id") != folder.name or not ID.fullmatch(folder.name):
        errors.append("la carpeta y `id` deben coincidir: minúsculas, números y _")
    for key in ("version", "min_blackwire"):
        if not VERSION.fullmatch(str(manifest.get(key))):
            errors.append(f"addon.json: {key} debe ser como 1.2.3")
    functions = {n.name for n in tree.body
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    hooks = [h for h in HOOKS if h in functions]
    if not hooks:
        errors.append(f"main.py: define al menos una función de {', '.join(HOOKS)}")
    try:
        errors += check_fields(literal(tree, "FIELDS") or [], "FIELDS")
        actions = literal(tree, "ACTIONS") or []
        if any(not a.get("id") or not a.get("label") for a in actions):
            errors.append("ACTIONS: cada acción lleva id y label")
        names = {f.get("name") for f in literal(tree, "FIELDS") or []}
        if any(a.get("scope", "request") not in SCOPES or a.get("each", None) not in {None, *names}
               for a in actions):
            errors.append("ACTIONS: scope desconocido, o each sin su campo")
        if bool(actions) != ("on_action" in functions):
            errors.append("ACTIONS y on_action van juntos")
    except ValueError:
        errors.append("FIELDS y ACTIONS deben ser valores fijos, sin código")
    files = []
    for path in sorted(p for p in folder.rglob("*")
                       if p.is_file() and "__pycache__" not in p.parts):
        name, data = path.relative_to(folder).as_posix(), path.read_bytes()
        if not FILE.fullmatch(name) or path.is_symlink():
            errors.append(f"{name}: nombre no válido")
        if len(data) > MAX_FILE:
            errors.append(f"{name}: ocupa más de 1 MB")
        files.append({"path": name, "sha256": hashlib.sha256(data).hexdigest()})
    if len(files) > MAX_FILES:
        errors.append(f"tiene más de {MAX_FILES} archivos")
    if not (folder / "README.md").is_file():
        errors.append("falta README.md")
    entry = {**{k: manifest.get(k) for k in REQUIRED}, "tags": manifest.get("tags") or [],
             "hooks": hooks, "files": files}
    return entry, [f"{folder.name}: {e}" for e in errors]


def unbumped(entries: list, base: dict) -> list:
    old = {e["id"]: e for e in base.get("addons", [])}
    return [f"{e['id']}: cambió sin subir la versión {e['version']}" for e in entries
            if e["id"] in old and old[e["id"]]["files"] != e["files"]
            and old[e["id"]]["version"] == e["version"]]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--base", type=Path)
    parser.add_argument("--only", type=Path)
    args = parser.parse_args()
    folders = [args.only.resolve()] if args.only else sorted(
        p for p in (ROOT / "addons").iterdir() if p.is_dir())
    entries, errors = [], []
    for folder in folders:
        entry, found = check(folder)
        errors += found
        if entry:
            entries.append(entry)
    if args.base and args.base.is_file():
        errors += unbumped(entries, json.loads(args.base.read_text() or "{}"))
    if not args.only and not errors:
        text = json.dumps({"format": "blackwire-addons", "version": 1, "addons": entries},
                          indent=2, ensure_ascii=False) + "\n"
        index = ROOT / "index.json"
        if not args.check:
            index.write_text(text, encoding="utf-8")
        elif not index.is_file() or index.read_text(encoding="utf-8") != text:
            errors.append("index.json no está al día: ejecuta tools/build_index.py")
    print("\n".join(errors) or f"{len(entries)} addons correctos")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
