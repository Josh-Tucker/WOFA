"""
Feed merge processor.

Combines Release Health, MSRC CVRF and CISA KEV into the WOFA feed structure.
"""

import logging
import re
from datetime import date, datetime, timedelta, timezone

import config
from collectors import cisa_kev, lifecycle, msrc, release_health
from collectors import os_versions as os_versions_collector

logger = logging.getLogger(__name__)


def _months_to_fetch(n: int) -> list[str]:
    """
    Return the last n monthly MSRC update IDs that exist in the index.
    Also includes any out-of-band IDs (e.g. '2025-Mar-B') within the same window.
    """
    all_updates = msrc.get_updates_index()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=n * 31)).isoformat()

    # Filter to updates within the window and exclude very old Azure Linux-only docs
    recent = [
        u
        for u in all_updates
        if u["date"] >= cutoff
        # Skip the ancient "Mariner Release Notes" entries that predate 2017 Windows CVRF
        and u["date"] >= "2017-01-01"
    ]
    return [u["id"] for u in recent]


def _security_releases(cfg: dict, history: list, fixes: dict, cutoff: date) -> list[dict]:
    """Release Health owns the timeline. Attach only fixes for the exact OS and KB."""
    releases = []
    seen = set()
    for row in sorted(history, key=lambda r: r["availability_date"]):
        kb = row["kb_number"]
        week = row["week"]
        day = date.fromisoformat(row["availability_date"])
        if week not in ("B", "OOB") or not kb or kb in seen or day < cutoff:
            continue
        seen.add(kb)
        fix = fixes.get((cfg["short_name"], kb), {})
        cves = fix.get("cves", {})
        build = row["build"]
        if re.fullmatch(r"\d{5}\.\d+", build):
            build = f"10.0.{build}"
        kind = "Security Update" if week == "B" else "Out-of-Band"
        previous = date.fromisoformat(releases[-1]["ReleaseDate"]) if releases else None
        releases.append(
            {
                "UpdateName": f"{cfg['name']} - {day:%B %Y} {kind} (KB{kb})",
                "ReleaseDate": day.isoformat(),
                "ProductVersion": build,
                "SecurityInfo": row["kb_url"] or f"https://support.microsoft.com/help/{kb}",
                "CVEs": cves,
                "ActivelyExploitedCVEs": sorted(
                    c for c, data in cves.items() if data["actively_exploited"]
                ),
                "UniqueCVEsCount": len(cves),
                "DaysSincePreviousRelease": (day - previous).days if previous else None,
                "Supersedes": fix.get("supersedes"),
                "PatchTuesdayRelease": week == "B",
            }
        )
    return releases[::-1]


def build_feed() -> dict:
    """
    Build and return the feed dict.
    """
    # --- Collect KEV CVE IDs ---
    try:
        kev_ids = cisa_kev.get_kev_cve_ids()
    except Exception as exc:
        logger.warning("Could not fetch CISA KEV (proceeding without): %s", exc)
        kev_ids = set()

    # --- Collect MSRC data across recent months ---
    update_ids = _months_to_fetch(config.MONTHS_TO_FETCH)
    logger.info("Processing %d MSRC monthly releases", len(update_ids))

    # Newest bulletin first. Keep later disclosures without duplicating earlier CVEs.
    fixes = {}
    configs = {}
    for uid in update_ids:
        doc = msrc.get_cvrf_document(uid)
        products = os_versions_collector.from_cvrf_document(doc)
        for cfg in products:
            configs.setdefault(cfg["short_name"], cfg)
        for key, incoming in msrc.extract_os_fixes(doc, products).items():
            fix = fixes.setdefault(key, {"cves": {}, "supersedes": None})
            fix["supersedes"] = fix["supersedes"] or incoming["supersedes"]
            for cve, data in incoming["cves"].items():
                if cve in kev_ids:
                    data["in_kev"] = True
                    data["actively_exploited"] = True
                fix["cves"].setdefault(cve, data)

    os_version_configs = list(configs.values())
    if not os_version_configs:
        raise RuntimeError("Could not discover any OS versions from CVRF documents")

    # --- Fetch release health data (GA versions + build history) ---
    groups_with_release_health = set(config.RELEASE_HEALTH_URLS.keys())
    ga_versions_by_group: dict[str, set[str]] = {}
    release_history_by_group: dict[str, dict[str, list]] = {}
    for group in groups_with_release_health:
        ga = release_health.get_ga_versions(group)
        if ga:
            ga_versions_by_group[group] = ga
        history = release_health.get_release_history(group)
        if history:
            release_history_by_group[group] = history

    os_versions_collector.mark_insider_builds(os_version_configs, ga_versions_by_group)

    if not config.INCLUDE_INSIDER_BUILDS:
        before = len(os_version_configs)
        os_version_configs = [c for c in os_version_configs if not c.get("is_insider")]
        logger.info(
            "Excluded %d Insider builds (INCLUDE_INSIDER_BUILDS=False)",
            before - len(os_version_configs),
        )

    # Re-sort after marking (insider penalty applied in sort key)
    os_version_configs.sort(key=os_versions_collector._sort_key)

    os_version_entries = []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=config.MONTHS_TO_FETCH * 31)).date()
    for os_cfg in os_version_configs:
        os_name = os_cfg["name"]
        is_insider = os_cfg.get("is_insider", False)
        group = os_cfg["group"]
        version_label = os_cfg["version_label"].upper()
        version_history = release_history_by_group.get(group, {}).get(version_label, [])
        if not version_history and not is_insider:
            raise RuntimeError(f"Missing Release Health history for {os_name}")
        security_releases = _security_releases(os_cfg, version_history, fixes, cutoff)
        if not security_releases and not is_insider:
            logger.info("No recent security releases for %s", os_name)
            continue
        for release in security_releases:
            if release["PatchTuesdayRelease"] and not release["CVEs"]:
                logger.warning("No MSRC fixes matched %s", release["UpdateName"])
        latest = security_releases[0] if security_releases else {}

        # Build NonSecurityReleases: D/C week previews for stable; all entries for Insider.
        non_security_releases = []
        for rel in version_history:
            week = rel.get("week", "")
            include = is_insider or week in ("D", "C")
            if not include:
                continue
            entry = {
                "UpdateType": rel["update_type"],
                "ReleaseDate": rel["availability_date"],
                "ProductVersion": rel["build"],
                "KB": rel["kb_number"],
                "SecurityInfo": rel["kb_url"] or None,
            }
            non_security_releases.append(entry)

        os_version_entries.append(
            {
                "OSVersion": os_name,
                "Group": os_cfg["group"],
                "VersionLabel": os_cfg["version_label"],
                "IsInsider": is_insider,
                "SupportEndDate": lifecycle.get_support_end_dates(os_cfg),
                "Latest": {
                    "UpdateName": latest.get("UpdateName"),
                    "ProductVersion": latest.get("ProductVersion"),
                    "ReleaseDate": latest.get("ReleaseDate"),
                    "SecurityInfo": latest.get("SecurityInfo"),
                    "ActivelyExploitedCVEs": latest.get("ActivelyExploitedCVEs", []),
                    "UniqueCVEsCount": latest.get("UniqueCVEsCount", 0),
                },
                "SecurityReleases": security_releases,
                "NonSecurityReleases": non_security_releases,
            }
        )

    return {
        "Version": "1.0",
        "OSVersions": os_version_entries,
    }
