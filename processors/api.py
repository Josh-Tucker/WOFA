"""Validate the public v1 contracts before publishing JSON."""

import json
from pathlib import Path

import fastjsonschema

SCHEMAS = Path(__file__).resolve().parents[1] / "static"


def write_json(path: Path, data: dict, *, indent: int | None = 2) -> None:
    schema = json.loads((SCHEMAS / f"{path.stem}.schema.json").read_bytes())
    validate = fastjsonschema.compile(schema, use_default=False)
    validate(data)
    content = json.dumps(data, indent=indent, ensure_ascii=False).encode("utf-8")
    if path.exists() and path.stat().st_size == len(content) and path.read_bytes() == content:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
