"""
MSRC CVRF API collector.

Fetches monthly security update documents from the Microsoft Security Response Center
and extracts per-OS-version patch and CVE data.

CVRF field reference:
  ProductTree.FullProductName[]  — {ProductID, Value (product name)}
  Vulnerability[].CVE            — CVE identifier
  Vulnerability[].Threats[]      — Type 0 = exploitability, Type 3 = severity
  Vulnerability[].CVSSScoreSets[]— BaseScore per ProductID
  Vulnerability[].Remediations[] — Type 2 or 6 = update or rollup (the patch KB)
    .Description.Value           — KB article number (e.g. "5050009")
    .FixedBuild                  — OS build string (e.g. "10.0.26100.3775")
    .URL                         — support.microsoft.com link
    .Supercedence                — KB this update supersedes
    .SubType                     — e.g. "Security Update"
"""

import json
import logging
import re
import time
from datetime import datetime
from pathlib import Path

import requests

import config

logger = logging.getLogger(__name__)

_HEADERS = {
    "Accept": "application/json",
    "User-Agent": config.USER_AGENT,
}

# Threat type codes
_THREAT_EXPLOITABILITY = 0
_THREAT_SEVERITY = 3

# Remediation type codes
# Microsoft uses Type 2 ("Mitigation" in CVRF spec) for Windows security patches,
# with SubType="Security Update". Type 6 (Rollup) is the cumulative update.
_REM_SECURITY_UPDATE = 2
_REM_ROLLUP = 6

# Exploitability descriptions that mean actively exploited
_EXPLOITED_PHRASES = {"Exploitation Detected"}


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------


def _cache_path(name: str) -> Path:
    return Path(config.CACHE_DIR) / "msrc" / name


def _read_cache(path: Path, max_age_hours: float):
    if path.exists():
        age = (time.time() - path.stat().st_mtime) / 3600
        if age < max_age_hours:
            return json.loads(path.read_text())
    return None


def _write_cache(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


# ---------------------------------------------------------------------------
# API fetchers
# ---------------------------------------------------------------------------


def get_updates_index() -> list[dict]:
    """
    Return a list of {id, date} for all monthly MSRC updates, newest first.
    'date' is an ISO-format string.
    """
    cache = _cache_path("index.json")
    cached = _read_cache(cache, config.CACHE_TTL_INDEX_HOURS)
    if cached:
        return cached

    logger.info("Fetching MSRC updates index")
    resp = requests.get(
        f"{config.MSRC_API_BASE}/updates",
        headers=_HEADERS,
        timeout=30,
    )
    resp.raise_for_status()

    updates = []
    for item in resp.json().get("value", []):
        uid = item.get("ID")
        date_str = item.get("InitialReleaseDate", "")
        if not uid or not date_str:
            continue
        try:
            date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
            updates.append({"id": uid, "date": date.isoformat()})
        except ValueError:
            logger.warning("Unparseable date for update %s: %s", uid, date_str)

    updates.sort(key=lambda x: x["date"], reverse=True)
    _write_cache(cache, updates)
    return updates


def get_cvrf_document(update_id: str) -> dict:
    """Fetch the CVRF JSON document for a given update ID (e.g. '2025-Mar')."""
    cache = _cache_path(f"{update_id}.json")
    cached = _read_cache(cache, config.CACHE_TTL_CVRF_HOURS)
    if cached:
        logger.debug("Cache hit: CVRF %s", update_id)
        return cached

    logger.info("Fetching CVRF document: %s", update_id)
    resp = requests.get(
        f"{config.MSRC_API_BASE}/cvrf/{update_id}",
        headers=_HEADERS,
        timeout=60,
    )
    resp.raise_for_status()
    data = resp.json()
    _write_cache(cache, data)
    return data


# ---------------------------------------------------------------------------
# CVRF parsing
# ---------------------------------------------------------------------------


def _product_map(cvrf_doc: dict) -> dict[str, str]:
    """Return {ProductID: product_name} from a CVRF document."""
    return {
        p["ProductID"]: p["Value"]
        for p in cvrf_doc.get("ProductTree", {}).get("FullProductName", [])
    }


def _matching_pids(product_map: dict, patterns: list[str]) -> set[str]:
    """Match OS editions and architectures, excluding components and Server R2."""
    return {
        pid
        for pid, name in product_map.items()
        if any(
            re.fullmatch(
                re.escape(pattern) + r"(?: for .+ Systems| \(Server Core installation\))?",
                name,
                re.I,
            )
            for pattern in patterns
        )
    }


def _cve_data(vuln: dict, pids: set[str]) -> dict:
    threats = vuln.get("Threats", [])
    severity = next(
        (
            t.get("Description", {}).get("Value")
            for t in threats
            if t.get("Type") == _THREAT_SEVERITY
            and (not t.get("ProductID") or pids.intersection(t["ProductID"]))
        ),
        None,
    )
    exploited = any(
        t.get("Type") == _THREAT_EXPLOITABILITY
        and (not t.get("ProductID") or pids.intersection(t["ProductID"]))
        and t.get("Description", {}).get("Value") in _EXPLOITED_PHRASES
        for t in threats
    )
    score = next(
        (
            entry.get("BaseScore")
            for entry in vuln.get("CVSSScoreSets", [])
            if not entry.get("ProductID") or pids.intersection(entry["ProductID"])
        ),
        None,
    )
    return {
        "severity": severity,
        "cvss_score": score,
        "actively_exploited": exploited,
        "in_kev": False,
        "nist_url": f"https://nvd.nist.gov/vuln/detail/{vuln['CVE']}",
    }


def extract_os_fixes(cvrf_doc: dict, os_version_configs: list[dict]) -> dict:
    """Index explicit fixes by (OS, KB). Bulletin dates do not date the patches."""
    products = _product_map(cvrf_doc)
    targets = {
        pid: cfg["short_name"]
        for cfg in os_version_configs
        for pid in _matching_pids(products, cfg["product_patterns"])
    }
    fixes = {}
    for vuln in cvrf_doc.get("Vulnerability", []):
        cve = vuln.get("CVE")
        if not cve:
            continue
        affected = {}
        for rem in vuln.get("Remediations", []):
            if rem.get("Type") not in (_REM_SECURITY_UPDATE, _REM_ROLLUP):
                continue
            kb = rem.get("Description", {}).get("Value", "")
            if not kb or not kb.isdigit():
                continue
            for pid in rem.get("ProductID", []):
                if pid not in targets:
                    continue
                key = (targets[pid], kb)
                affected.setdefault(key, set()).add(pid)
                fix = fixes.setdefault(key, {"cves": {}, "supersedes": None})
                if rem.get("Supercedence"):
                    fix["supersedes"] = rem["Supercedence"]
        for key, pids in affected.items():
            fixes[key]["cves"][cve] = _cve_data(vuln, pids)
    return fixes
