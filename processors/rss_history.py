"""Assign RSS publication times once per release, before splitting into feeds."""

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from processors.api import slug


def releases(feed):
    for entry in feed["OSVersions"]:
        for release in entry["SecurityReleases"]:
            yield entry, release, False
        for release in entry.get("NonSecurityReleases", []):
            yield entry, release, True


def identity(entry, release, preview):
    os = slug(entry["OSVersion"])
    if preview:
        return f"wofa:preview:{os}:{release['ReleaseDate']}:{release['ProductVersion']}:{release['KB']}"
    link = release.get("SecurityInfo") or release.get("UpdateName") or release["ReleaseDate"]
    return f"{link}#{os}"


def _kev_ids(release):
    return {key for key, data in release.get("CVEs", {}).items() if data["in_kev"]}


def _ordered(feed):
    return sorted(releases(feed), key=lambda item: item[1]["ReleaseDate"], reverse=True)


def bootstrap(feed):
    """End each historical batch at its old midnight so bookmarks don't replay it."""
    items = _ordered(feed)
    links = Counter(r.get("SecurityInfo") for _, r, preview in items if not preview)
    history = {}
    previous = None
    for entry, release, preview in items:
        midnight = datetime.fromisoformat(release["ReleaseDate"]).replace(tzinfo=timezone.utc)
        published = int(midnight.timestamp())
        if previous is not None:
            published = min(published, previous - 1)
        previous = published
        key = identity(entry, release, preview)
        link = release.get("SecurityInfo")
        ids = sorted(_kev_ids(release))
        history[key] = {
            "published": published,
            "guid": link if not preview and link and links[link] == 1 else key,
            "kev": [{"published": published, "ids": ids}] if ids else [],
        }
    return history


def discover(history, feed, now):
    """Keep past records across source outages and the rolling feed cutoff."""
    pending = []
    for entry, release, preview in _ordered(feed):
        key = identity(entry, release, preview)
        record = history.get(key)
        known = {cve for event in record["kev"] for cve in event["ids"]} if record else set()
        added = sorted(_kev_ids(release) - known)
        if record is None or added:
            pending.append((key, added))

    # End a normal batch at the check time. Keep increasing across rapid retries
    # or a clock adjustment even when the previous batch used the same second.
    last = max(
        (r["kev"][-1]["published"] if r["kev"] else r["published"] for r in history.values()),
        default=0,
    )
    published = max(last + 1, int(now.timestamp()) - len(pending) + 1)
    for key, added in reversed(pending):
        record = history.setdefault(key, {"published": published, "guid": key, "kev": []})
        if added:
            record["kev"].append({"published": published, "ids": added})
        published += 1


def load(path: Path, snapshot: Path, feed: dict) -> dict:
    if path.exists():
        return json.loads(path.read_bytes())
    # On upgrade, compare the current run with the last published JSON snapshot.
    return bootstrap(json.loads(snapshot.read_bytes()) if snapshot.exists() else feed)


def save(path: Path, history: dict) -> None:
    data = json.dumps(history, sort_keys=True, indent=2).encode()
    if path.exists() and path.read_bytes() == data:
        return
    temp = path.with_suffix(".tmp")
    temp.write_bytes(data)
    temp.replace(path)
