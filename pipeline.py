#!/usr/bin/env python3
"""
WOFA Pipeline — entry point.

Fetches Windows security update data from public sources and writes:
  output/v1/windows_data_feed.json  — full feed with CVE severity/exploitation data
  output/v1/<family>[/<version>].{json,rss} — filtered feeds
  output/metadata.json              — hash + timestamp
  output/windows_release_feed.rss   — RSS feed (full tracked release history including previews per OS version)

Usage:
  python pipeline.py
"""

import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastjsonschema import JsonSchemaException

from processors import api, merge, rss, site
from processors.api import write_json

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("wofa.pipeline")

OUTPUT = Path("output")


def main() -> None:
    logger.info("WOFA pipeline starting")

    data = merge.build_feed()
    timestamp = datetime.now(timezone.utc).isoformat()
    feed = api.stamp_feed(data, timestamp)
    feed_hash = feed["UpdateHash"]
    write_json(OUTPUT / "v1" / "windows_data_feed.json", feed)

    for path, label, entries, alert in api.filtered_feeds(feed):
        subset = api.stamp_feed({**data, "OSVersions": entries}, timestamp)
        write_json(OUTPUT / "v1" / f"{path}.json", subset, schema="windows_data_feed")
        rss.write_rss(OUTPUT / "v1" / f"{path}.rss", subset, label=label, alert=alert)

    # Metadata summary
    total_cves = sum(
        r["UniqueCVEsCount"]
        for os_entry in feed.get("OSVersions", [])
        for r in os_entry.get("SecurityReleases", [])
    )
    total_exploited = sum(
        len(r["ActivelyExploitedCVEs"])
        for os_entry in feed.get("OSVersions", [])
        for r in os_entry.get("SecurityReleases", [])
    )
    metadata = {
        "UpdateHash": feed_hash,
        "LastCheck": timestamp,
        "OSVersionsTracked": len(feed.get("OSVersions", [])),
        "TotalSecurityReleases": sum(
            len(os_entry.get("SecurityReleases", [])) for os_entry in feed.get("OSVersions", [])
        ),
        "TotalCVEsTracked": total_cves,
        "TotalActivelyExploited": total_exploited,
    }
    write_json(OUTPUT / "metadata.json", metadata)

    # RSS
    try:
        rss.write_rss(OUTPUT / "windows_release_feed.rss", feed)
    except Exception as exc:
        logger.warning("RSS generation failed (non-fatal): %s", exc)

    # Static site
    try:
        site.generate(feed)
    except JsonSchemaException:
        # A breaking CVE index change must block publication.
        raise
    except Exception as exc:
        logger.warning("Site generation failed (non-fatal): %s", exc)

    logger.info(
        "Pipeline complete — hash=%s  OS versions=%d  CVEs=%d  exploited=%d",
        feed_hash[:12],
        metadata["OSVersionsTracked"],
        total_cves,
        total_exploited,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception:
        logger.exception("Pipeline failed")
        sys.exit(1)
