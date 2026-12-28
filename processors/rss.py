"""
RSS feed generator.

Produces an RSS 2.0 feed from the WOFA feed data. Include all matching releases.
"""

import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from feedgen.feed import FeedGenerator

import config
from processors import rss_history
from processors.api import slug

logger = logging.getLogger(__name__)

FEED_TITLE = "WOFA — Windows Updates"
FEED_LINK = "https://github.com/wofa/wofa"
FEED_DESCRIPTION = (
    "Windows release history including monthly updates, out-of-band fixes and previews."
)


def write_rss(path: Path, feed: dict, *, history: dict, label: str = "", alert: str = "") -> None:
    """Preserve lastBuildDate and HTTP validators across unchanged builds."""
    content = generate_rss(feed, history=history, label=label, alert=alert).encode("utf-8")
    if path.exists():
        date_tag = re.compile(rb"<lastBuildDate>[^<]*</lastBuildDate>")
        if date_tag.sub(b"", path.read_bytes(), count=1) == date_tag.sub(b"", content, count=1):
            return
    path.write_bytes(content)
    logger.info("Written %s", path)


def generate_rss(feed: dict, *, history: dict, label: str = "", alert: str = "") -> str:
    """Publish the tracked release history newest first, including all matches for alerts."""
    fg = FeedGenerator()
    link = FEED_LINK
    title = f"WOFA — {label} updates" if label else FEED_TITLE
    if alert:
        category = {"kev": "CISA KEV", "oob": "Out-of-band updates"}[alert]
        title = f"WOFA — {category} — {label}"
        link = f"{config.SITE_URL.rstrip('/')}/resources.html#{alert}"
    elif label:
        page = (
            f"{slug(label)}.html"
            if any(entry["OSVersion"] == label for entry in feed["OSVersions"])
            else "resources.html#os-feeds"
        )
        link = f"{config.SITE_URL.rstrip('/')}/{page}"
    fg.id(link)
    fg.title(title)
    fg.link(href=link, rel="alternate")
    fg.description(title if alert else FEED_DESCRIPTION)
    fg.language("en")
    fg.lastBuildDate(datetime.now(timezone.utc))

    items = []
    for entry, release, preview in rss_history.releases(feed):
        key = rss_history.identity(entry, release, preview)
        record = history[key]
        if alert == "kev":
            for i, event in enumerate(record["kev"]):
                guid = f"{key}/kev" if not i else f"{key}/kev/{event['published']}"
                items.append((event["published"], guid, entry, release, event["ids"], False))
        else:
            guid = key if label else record["guid"]
            if alert:
                guid = f"{guid}/{alert}"
            items.append((record["published"], guid, entry, release, None, preview))

    items.sort(key=lambda item: item[0], reverse=True)
    for published, guid, os_entry, release, ids, preview in items:
        os_name = os_entry["OSVersion"]
        is_insider = os_entry.get("IsInsider", False)
        update_name = release.get("UpdateName", os_name)
        if preview:
            kind = "Insider Preview" if is_insider else "Non-security preview"
            update_name = f"[{kind}] {os_name} - Build {release['ProductVersion']}"
            if release["KB"]:
                update_name += f" (KB{release['KB']})"
        elif is_insider:
            update_name = f"[Insider Preview] {update_name}"
        release_date_str = release.get("ReleaseDate")
        security_info = release.get("SecurityInfo", "")
        exploited = release.get("ActivelyExploitedCVEs", [])
        cve_count = release.get("UniqueCVEsCount", 0)
        product_version = release.get("ProductVersion", "")

        lines = [f"<p><strong>{update_name}</strong></p>", f"<p>Released: {release_date_str}</p>"]
        if product_version:
            lines.append(f"<p>Build: {product_version}</p>")
        if not preview:
            lines.append(f"<p>CVEs addressed: {cve_count}</p>")
        if ids:
            lines.append(f"<p><strong>CISA KEV ({len(ids)}):</strong> {', '.join(ids)}</p>")
        elif exploited:
            lines.append(
                f"<p><strong>Actively exploited CVEs ({len(exploited)}):</strong> "
                + ", ".join(exploited[:10])
                + ("…" if len(exploited) > 10 else "")
                + "</p>"
            )
        if security_info:
            lines.append(f'<p><a href="{security_info}">KB article</a></p>')

        fe = fg.add_entry(order="append")
        page = f"{config.SITE_URL.rstrip('/')}/{slug(os_name)}.html"
        fe.id(guid)
        if ids:
            update_name = f"[CISA KEV] {update_name} — {', '.join(ids)}"
        fe.title(update_name)
        fe.link(href=security_info or page)
        fe.description("".join(lines))
        fe.pubDate(datetime.fromtimestamp(published, timezone.utc))

    return fg.rss_str(pretty=True).decode("utf-8")
