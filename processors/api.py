"""Validate the public v1 contracts before publishing JSON."""

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

import fastjsonschema

SCHEMAS = Path(__file__).resolve().parents[1] / "static"


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def version_path(entry: dict) -> str:
    return f"{slug(entry['Group'])}/{slug(entry['VersionLabel'])}"


def feed_groups(entries: list[dict]) -> dict[str, list[dict]]:
    """Use the raw family and version labels, including Insider versions."""
    groups = {}
    for entry in entries:
        groups.setdefault(entry["Group"], []).append(entry)
    return groups


def scoped_feeds(feed: dict):
    for family, entries in feed_groups(feed["OSVersions"]).items():
        yield slug(family), family, entries
        for entry in entries:
            yield version_path(entry), entry["OSVersion"], [entry]


def stamp_feed(data: dict, timestamp: str) -> dict:
    canonical = json.dumps(data, sort_keys=True, ensure_ascii=False)
    return {
        **data,
        "UpdateHash": hashlib.sha256(canonical.encode()).hexdigest(),
        "LastCheck": timestamp,
    }


@lru_cache
def _validator(name: str):
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_bytes())
    return fastjsonschema.compile(schema, use_default=False)


def write_json(
    path: Path, data: dict, *, indent: int | None = 2, schema: str | None = None
) -> None:
    _validator(schema or path.stem)(data)
    content = json.dumps(data, indent=indent, ensure_ascii=False).encode("utf-8")
    if path.exists() and path.stat().st_size == len(content) and path.read_bytes() == content:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
