"""
RSS feed generator.

Produces an RSS 2.0 feed from the WOFA feed data, with one entry
per OS version's latest release. Uses feedgen.
"""

import contextlib
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from feedgen.feed import FeedGenerator

import config
from processors.api import slug

logger = logging.getLogger(__name__)

FEED_TITLE = "WOFA — Windows Security Updates"
FEED_LINK = "https://github.com/wofa/wofa"
FEED_DESCRIPTION = (
    "Windows cumulative security update feed tracking CVEs, "
    "exploited vulnerabilities, and patch details per OS version."
)


def write_rss(path: Path, feed: dict, *, label: str = "") -> None:
    """Preserve lastBuildDate and HTTP validators across unchanged builds."""
    content = generate_rss(feed, label=label).encode("utf-8")
    if path.exists():
        date_tag = re.compile(rb"<lastBuildDate>[^<]*</lastBuildDate>")
        if date_tag.sub(b"", path.read_bytes(), count=1) == date_tag.sub(b"", content, count=1):
            return
    path.write_bytes(content)
    logger.info("Written %s", path)


def generate_rss(feed: dict, *, label: str = "") -> str:
    """
    Generate an RSS feed string from a feed dict.
    Each OS version's latest security release becomes one RSS entry.
    """
    fg = FeedGenerator()
    link = FEED_LINK
    if label:
        page = (
            f"{slug(label)}.html"
            if any(entry["OSVersion"] == label for entry in feed["OSVersions"])
            else "resources.html#os-feeds"
        )
        link = f"{config.SITE_URL.rstrip('/')}/{page}"
    fg.id(link)
    fg.title(f"WOFA — {label} security updates" if label else FEED_TITLE)
    fg.link(href=link, rel="alternate")
    fg.description(FEED_DESCRIPTION)
    fg.language("en")
    fg.lastBuildDate(datetime.now(timezone.utc))

    for os_entry in feed.get("OSVersions", []):
        releases = os_entry.get("SecurityReleases", [])
        if not releases:
            continue

        latest = releases[0]
        is_insider = os_entry.get("IsInsider", False)
        update_name = latest.get("UpdateName", os_entry["OSVersion"])
        if is_insider:
            update_name = f"[Insider Preview] {update_name}"
        release_date_str = latest.get("ReleaseDate")
        security_info = latest.get("SecurityInfo", "")
        exploited = latest.get("ActivelyExploitedCVEs", [])
        cve_count = latest.get("UniqueCVEsCount", 0)
        product_version = latest.get("ProductVersion", "")

        # Parse release date
        pub_date = None
        if release_date_str:
            with contextlib.suppress(ValueError):
                pub_date = datetime.fromisoformat(release_date_str).replace(tzinfo=timezone.utc)

        # Build description
        lines = [f"<p><strong>{update_name}</strong></p>"]
        if product_version:
            lines.append(f"<p>Build: {product_version}</p>")
        lines.append(f"<p>CVEs addressed: {cve_count}</p>")
        if exploited:
            lines.append(
                f"<p><strong>Actively exploited CVEs ({len(exploited)}):</strong> "
                + ", ".join(exploited[:10])
                + ("…" if len(exploited) > 10 else "")
                + "</p>"
            )
        if security_info:
            lines.append(f'<p><a href="{security_info}">KB article</a></p>')

        fe = fg.add_entry()
        guid = security_info or f"{FEED_LINK}/{update_name}"
        # A single KB can service multiple versions in the same family.
        fe.id(f"{guid}#{slug(os_entry['OSVersion'])}" if label else guid)
        fe.title(update_name)
        fe.link(href=security_info or link)
        fe.description("".join(lines))
        if pub_date:
            fe.pubDate(pub_date)

    return fg.rss_str(pretty=True).decode("utf-8")
