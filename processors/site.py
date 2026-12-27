"""
Static site generator.

Renders Jinja2 templates against feed data and writes HTML files to the output directory.
"""

import logging
import re
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, select_autoescape

import config
from processors.support import additional_support, program_badge

logger = logging.getLogger(__name__)

TEMPLATES_DIR = Path("templates")
STATIC_DIR = Path("static")
OUTPUT_DIR = Path(config.OUTPUT_DIR)


def _slug(os_name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", os_name.lower()).strip("-")


def _nav_groups(os_versions: list[dict]) -> list[dict]:
    """
    Build grouped nav structure from the flat OS versions list.
    Returns [{"name": "Windows 11", "versions": [os_entry, ...]}, ...]
    preserving config order.
    """
    groups: dict[str, list] = {}
    for os in os_versions:
        group = os.get("group", os["OSVersion"])
        groups.setdefault(group, []).append(os)
    return [{"name": name, "versions": versions} for name, versions in groups.items()]


def _format_timestamp(iso: str) -> str:
    try:
        dt = datetime.fromisoformat(iso)
        return dt.strftime("%d %b %Y %H:%M UTC")
    except (ValueError, TypeError):
        return iso or ""


def _age_days(date_str: str | None) -> int | None:
    """Days since a YYYY-MM-DD date string."""
    if not date_str:
        return None
    try:
        return (date.today() - date.fromisoformat(date_str)).days
    except ValueError:
        return None


def _kb_from_update_name(update_name: str) -> str:
    match = re.search(r"KB(\d+)", update_name or "")
    return match.group(1) if match else ""


def _release_label(update_name: str) -> str:
    """
    Extract the month/year portion from a full UpdateName.
    "Windows 11 24H2 - March 2026 Security Update (KB5079473)"
    → "March 2026 Security Update"
    """
    # Strip OS prefix (everything up to and including " - ")
    if " - " in update_name:
        update_name = update_name.split(" - ", 1)[1]
    # Strip trailing KB reference
    return re.sub(r"\s*\(KB\d+\)\s*$", "", update_name).strip()


def _group_cves(cves: dict) -> list[dict]:
    """
    Group CVEs by their CVE-YEAR-NNxx prefix for display.
    e.g. CVE-2026-21510 and CVE-2026-21513 → group 'CVE-2026-21xx'
    """
    groups: dict[str, list] = defaultdict(list)
    for cve_id, data in sorted(cves.items()):
        m = re.match(r"(CVE-\d{4}-\d{2})", cve_id)
        key = f"{m.group(1)}xx" if m else "other"
        groups[key].append({"id": cve_id, **data})
    return [{"name": k, "cves": v} for k, v in sorted(groups.items())]


def _recommendation(exploited: list, kev_count: int, cve_count: int) -> str:
    if kev_count:
        return "Update immediately — contains known-exploited vulnerabilities (CISA KEV)"
    if exploited:
        return "Update immediately — actively exploited vulnerabilities present"
    if cve_count:
        return "Update to stay secure — security fixes available"
    return "Update recommended — may include unpublished security improvements"


def _summary(exploited: list, cve_count: int) -> str:
    n = len(exploited)
    if n:
        return f"Contains {n} actively exploited {'vulnerability' if n == 1 else 'vulnerabilities'}"
    if cve_count:
        return f"Addresses {cve_count} security {'issue' if cve_count == 1 else 'issues'}"
    return "No MSRC CVEs matched this OS and KB"


def _support_status(os_entry: dict, today: date) -> dict:
    """Only mark the whole release EOL when all applicable dates have passed."""
    support = os_entry.get("SupportEndDate") or {}
    editions = {"HomePro": "Home/Pro", "EnterpriseEducation": "Enterprise/Education"}
    if os_entry.get("Group") == "Windows Server":
        editions = {"EnterpriseEducation": "Extended support"}

    dates = {}
    expired = []
    active = []
    for key, label in editions.items():
        try:
            end = date.fromisoformat(support.get(key) or "")
        except (TypeError, ValueError):
            dates[key] = None
            continue
        dates[key] = end.isoformat()
        if end < today:
            expired.append(label)
        else:
            active.append((label, dates[key]))

    full = len(expired) == len(editions)
    windows = additional_support(os_entry.get("OSVersion", ""), today)
    partial = expired[0] if expired and not full else None
    badge = None
    if partial and active and windows:
        badge = "Ent/Edu + LTSC" if partial == "Home/Pro" else "Home/Pro + LTSC"
    elif partial:
        badge = f"{partial} ended"
    elif windows and not active:
        badge = program_badge(windows)
    return {
        "SupportEndDate": dates,
        "out_of_support": full and not windows,
        "support_badge": badge,
        "support_windows": windows,
        "expired_edition": partial,
        "active_editions": active,
    }


def _risk_level(exploited: list, kev_count: int) -> str:
    """'critical', 'high', or ''"""
    if kev_count:
        return "critical"
    if exploited:
        return "high"
    return ""


def _msrc_release_url(release_date: str) -> str:
    """Link to the MSRC monthly release note for this update."""
    try:
        d = date.fromisoformat(release_date)
        return f"https://msrc.microsoft.com/update-guide/releaseNote/{d.strftime('%Y-%b')}"
    except (ValueError, TypeError):
        return "https://msrc.microsoft.com/update-guide"


def _enrich_release(rel: dict, is_latest: bool) -> dict:
    """Add computed display fields to a release dict."""
    cves = rel.get("CVEs", {})
    exploited = rel.get("ActivelyExploitedCVEs", [])
    kev_count = sum(1 for d in cves.values() if d.get("in_kev"))
    cve_count = rel.get("UniqueCVEsCount", 0)
    kb = _kb_from_update_name(rel.get("UpdateName", ""))

    return {
        **rel,
        "kb": kb,
        "release_label": _release_label(rel.get("UpdateName", "")),
        "age_days": _age_days(rel.get("ReleaseDate")),
        "kev_count": kev_count,
        "cve_groups": _group_cves(cves),
        "recommendation": _recommendation(exploited, kev_count, cve_count),
        "summary": _summary(exploited, cve_count),
        "risk_level": _risk_level(exploited, kev_count),
        "msrc_url": _msrc_release_url(rel.get("ReleaseDate", "")),
        "is_latest": is_latest,
    }


def _enrich_os(os_entry: dict) -> dict:
    """Enrich all releases in an OS entry with computed display fields."""
    releases = os_entry.get("SecurityReleases", [])
    enriched = [_enrich_release(r, i == 0) for i, r in enumerate(releases)]
    return {**os_entry, "SecurityReleases": enriched}


def _patch_cycles(os_versions: list[dict]) -> list[dict]:
    """Group updates by the most recent scheduled release on or before their date."""
    releases = [
        (os, rel)
        for os in os_versions
        if not os.get("is_insider")
        for rel in os.get("SecurityReleases", [])
        if rel.get("ReleaseDate")
    ]
    dates = sorted({r["ReleaseDate"] for _, r in releases if r.get("PatchTuesdayRelease")})
    cycles = []
    for i, start in enumerate(dates):
        stop = dates[i + 1] if i + 1 < len(dates) else None
        monthly = [
            (os, r)
            for os, r in releases
            if r["ReleaseDate"] == start and r.get("PatchTuesdayRelease")
        ]
        later = [
            (os, r)
            for os, r in releases
            if not r.get("PatchTuesdayRelease")
            and r["ReleaseDate"] >= start
            and (not stop or r["ReleaseDate"] < stop)
        ]
        cycles.append(_briefing(start, monthly, later))
    return cycles[::-1]


def _briefing(start: str, monthly: list, later: list) -> dict:
    """Count distinct monthly CVEs and retain the exact release for each exposure."""
    day = date.fromisoformat(start)
    groups = defaultdict(list)
    all_cves, critical, exploited = set(), set(), set()
    exposures = {}
    updates = {}
    for os, rel in monthly + later:
        cves = rel.get("CVEs", {})
        severe = {c for c, data in cves.items() if data.get("severity") == "Critical"}
        active = {
            c for c, data in cves.items() if data.get("actively_exploited") or data.get("in_kev")
        }
        label = os["version_label"]
        group = os["group"]
        version = {"label": label, "slug": os["slug"], "group": group}
        if rel.get("PatchTuesdayRelease"):
            all_cves.update(cves)
            critical.update(severe)
            exploited.update(active)
            status = _support_status(os, day)
            groups[group].append(
                {
                    **version,
                    "release": rel,
                    "critical": len(severe),
                    "support": status["support_badge"],
                    "eol": status["out_of_support"],
                }
            )
        else:
            key = (rel["ReleaseDate"], rel["kb"] or os["slug"])
            update = updates.setdefault(key, {"release": rel, "versions": [], "active": set()})
            update["versions"].append({**version, "build": rel["ProductVersion"]})
            update["active"].update(active)

        for cve in sorted(active):
            data = cves[cve]
            key = (rel["ReleaseDate"], cve, rel["PatchTuesdayRelease"])
            entry = exposures.setdefault(
                key,
                {
                    "id": cve,
                    "date": rel["ReleaseDate"],
                    "severity": data.get("severity"),
                    "kev": False,
                    "versions": defaultdict(list),
                },
            )
            entry["kev"] |= bool(data.get("in_kev"))
            if cve in severe:
                entry["severity"] = "Critical"
            if label not in entry["versions"][group]:
                entry["versions"][group].append(label)

    for rows in groups.values():
        rows.sort(key=lambda row: row["label"], reverse=True)
    later_active = {cve for u in updates.values() for cve in u["active"]}
    return {
        "date": start,
        "month": day.strftime("%B %Y"),
        "groups": groups,
        "total": len(all_cves),
        "critical": len(critical),
        "exploited": len(exploited),
        "versions": len({os["slug"] for os, _ in monthly}),
        "exposures": sorted(exposures.values(), key=lambda e: e["date"], reverse=True),
        "updates": sorted(
            updates.values(), key=lambda u: u["release"]["ReleaseDate"], reverse=True
        ),
        "later_active": sorted(later_active),
        "new_active": len(later_active - exploited),
    }


def build_cve_index(os_versions: list[dict]) -> dict:
    """
    Build a flat CVE index for client-side search.
    Returns { cve_id: { severity, cvss_score, actively_exploited, in_kev, affected: [...] } }
    where each affected entry is one OS version + KB release.
    """
    index: dict[str, dict] = {}
    for os_entry in os_versions:
        os_name = os_entry["OSVersion"]
        slug = os_entry["slug"]
        for rel in os_entry.get("SecurityReleases", []):
            for cve_id, cve_data in (rel.get("CVEs") or {}).items():
                if cve_id not in index:
                    index[cve_id] = {
                        "severity": cve_data.get("severity"),
                        "cvss_score": cve_data.get("cvss_score"),
                        "actively_exploited": bool(cve_data.get("actively_exploited")),
                        "in_kev": bool(cve_data.get("in_kev")),
                        "affected": [],
                    }
                entry = index[cve_id]
                if cve_data.get("actively_exploited"):
                    entry["actively_exploited"] = True
                if cve_data.get("in_kev"):
                    entry["in_kev"] = True
                entry["affected"].append(
                    {
                        "os": os_name,
                        "slug": slug,
                        "kb": rel.get("kb", ""),
                        "release_date": rel.get("ReleaseDate"),
                        "security_info": rel.get("SecurityInfo"),
                        "product_version": rel.get("ProductVersion"),
                    }
                )
    for entry in index.values():
        entry["affected"].sort(key=lambda x: x.get("release_date") or "", reverse=True)
    return index


def generate(feed: dict) -> None:
    """Render all site pages from the feed dict and write to output/."""
    import json
    from urllib.parse import quote_plus

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["urlencode"] = quote_plus

    last_check = _format_timestamp(feed.get("LastCheck", ""))

    today = datetime.now(ZoneInfo("America/Los_Angeles")).date()
    os_versions = []
    for os_entry in feed.get("OSVersions", []):
        enriched = _enrich_os(os_entry)
        is_insider = os_entry.get("IsInsider", False)
        group = os_entry.get("Group", os_entry["OSVersion"])
        # Insider builds form their own carousel section
        display_group = f"{group} Insider Preview" if is_insider else group

        non_security_releases = os_entry.get("NonSecurityReleases", [])

        os_versions.append(
            {
                **enriched,
                "slug": _slug(os_entry["OSVersion"]),
                "group": display_group,
                "version_label": os_entry.get("VersionLabel", os_entry["OSVersion"]),
                **_support_status(enriched, today),
                "is_insider": is_insider,
                "non_security_releases": non_security_releases,
            }
        )

    nav_groups = _nav_groups(os_versions)

    base_ctx = {
        "os_versions": os_versions,
        "nav_groups": nav_groups,
        "last_check": last_check,
        "site_url": config.SITE_URL,
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    tmpl = env.get_template("index.html")
    html = tmpl.render(
        **base_ctx,
        current_slug=None,
        cycles=_patch_cycles(os_versions),
    )
    (OUTPUT_DIR / "index.html").write_text(html)
    logger.info("Written output/index.html")

    tmpl = env.get_template("os_version.html")
    for os_entry in os_versions:
        html = tmpl.render(**base_ctx, os=os_entry, current_slug=os_entry["slug"])
        page_path = OUTPUT_DIR / f"{os_entry['slug']}.html"
        page_path.write_text(html)
        logger.info("Written output/%s.html", os_entry["slug"])

    cve_index = build_cve_index(os_versions)
    index_path = OUTPUT_DIR / "v1" / "cve_index.json"
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(json.dumps(cve_index, ensure_ascii=False))
    logger.info("Written output/v1/cve_index.json (%d CVEs)", len(cve_index))

    tmpl = env.get_template("cve_search.html")
    html = tmpl.render(**base_ctx, current_slug="cve-search")
    (OUTPUT_DIR / "cve-search.html").write_text(html)
    logger.info("Written output/cve-search.html")

    tmpl = env.get_template("resources.html")
    html = tmpl.render(**base_ctx, current_slug="resources")
    (OUTPUT_DIR / "resources.html").write_text(html)
    logger.info("Written output/resources.html")

    # Copy static assets
    for static_file in STATIC_DIR.iterdir():
        dest = OUTPUT_DIR / static_file.name
        dest.write_bytes(static_file.read_bytes())
        logger.info("Copied static/%s → output/%s", static_file.name, static_file.name)
