"""
PostHog client for the Python pipeline, created once per process.

Usage:
    from analytics import posthog_client

    if posthog_client:
        posthog_client.capture(...)
"""

import atexit
import logging
import os

from posthog import Posthog

import config

logger = logging.getLogger("wofa.analytics")


def _create_client() -> Posthog | None:
    settings = {
        "POSTHOG_PROJECT_TOKEN": config.POSTHOG_PROJECT_TOKEN,
        "POSTHOG_HOST": config.POSTHOG_HOST,
    }
    missing = [name for name, value in settings.items() if not value]
    if missing:
        env = os.environ.get("ENV", os.environ.get("PYTHON_ENV", "development")).lower()
        if env != "production":
            for name in missing:
                logger.warning(
                    "%s variable required by PostHog is missing or un-configured, this causes "
                    "events to be silently missed. This error stops appearing once %s is configured",
                    name,
                    name,
                )
        return None

    client = Posthog(
        config.POSTHOG_PROJECT_TOKEN,
        host=config.POSTHOG_HOST,
        timeout=5,
        enable_exception_autocapture=True,
    )
    # The pipeline is short-lived: flush queued events before the process exits.
    # flush() takes a time limit (shutdown() does not), so an outage cannot stall the run.
    atexit.register(client.flush, 5)
    return client


posthog_client = _create_client()
