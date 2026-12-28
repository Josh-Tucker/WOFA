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


def _has_kev(release: dict) -> bool:
    return any(cve["in_kev"] for cve in release["CVEs"].values())


def _is_oob(release: dict) -> bool:
    # Only B-week and OOB records enter SecurityReleases.
    return release["PatchTuesdayRelease"] is False


def _matching_versions(entries, matches):
    for entry in entries:
        releases = [r for r in entry["SecurityReleases"] if matches(r)]
        if releases:
            yield {
                **entry,
                "Latest": {key: releases[0][key] for key in entry["Latest"]},
                "SecurityReleases": releases,
                "NonSecurityReleases": [],
            }


def filtered_feeds(feed: dict):
    scopes = list(scoped_feeds(feed))
    for path, label, entries in scopes:
        yield path, label, entries, ""
    for key, matches in (("kev", _has_kev), ("oob", _is_oob)):
        for path, label, entries in [("", "All Windows versions", feed["OSVersions"]), *scopes]:
            target = f"{path}/{key}" if path else key
            yield target, label, list(_matching_versions(entries, matches)), key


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
