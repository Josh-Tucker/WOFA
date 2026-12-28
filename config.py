"""
Central configuration for WOFA pipeline.
"""

import os

from dotenv import load_dotenv

load_dotenv()

# PostHog analytics for the pipeline and the generated site (see .env.example).
# Analytics stay off unless both are set.
POSTHOG_PROJECT_TOKEN = os.environ.get("POSTHOG_PROJECT_TOKEN", "").strip()
POSTHOG_HOST = os.environ.get("POSTHOG_HOST", "").strip()

# How many months of MSRC history to include in the feed
MONTHS_TO_FETCH = 12

# Public URL of the deployed site (no trailing slash).
# Used in code examples and feed endpoint references.
# Override with the WOFA_SITE_URL environment variable at build time.
SITE_URL = os.environ.get("WOFA_SITE_URL", "https://wofa.jtucker.me.uk")

# Output directory for generated feed files
OUTPUT_DIR = "output"

# Cache directory for downloaded CVRF documents (avoids re-fetching on repeated runs)
CACHE_DIR = ".cache"

# Cache TTL in hours (CVRF docs are immutable once published; index refreshes more often)
CACHE_TTL_CVRF_HOURS = 168  # 7 days — monthly docs don't change
CACHE_TTL_INDEX_HOURS = 1  # Index may add new entries (out-of-band releases)
CACHE_TTL_KEV_HOURS = 6  # CISA updates KEV a few times per week
CACHE_TTL_LIFECYCLE_HOURS = 168  # 7 days — lifecycle dates rarely change

MSRC_API_BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

USER_AGENT = "WOFA/1.0 (+https://github.com/wofa/wofa)"

# OS versions are discovered automatically from the MSRC CVRF ProductTree.
# See collectors/os_versions.py — any version Microsoft is actively patching
# will be included without manual config changes.

# Whether to include Windows Insider / pre-release builds in the feed and site.
# Insider builds are detected by cross-referencing against the Windows Release Health pages.
INCLUDE_INSIDER_BUILDS = True

# Cache TTL for Windows Release Health pages (GA version lists change infrequently)
CACHE_TTL_RELEASE_HEALTH_HOURS = 24

# Release health page URLs, keyed by OS group name
RELEASE_HEALTH_URLS: dict[str, str] = {
    "Windows Server": "https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info",
    "Windows 11": "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information",
    "Windows 10": "https://learn.microsoft.com/en-us/windows/release-health/release-information",
}
