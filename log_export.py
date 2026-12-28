"""
PostHog Logs export for the Python pipeline, set up once per process.

Only lines written to `export_logger` are sent to PostHog; the pipeline's other
loggers are not exported. The lines also reach the console like any other log.

Usage:
    from log_export import export_logger

    export_logger.info("something happened", extra={"count": 1})
"""

import logging

from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.resources import Resource

import config

export_logger = logging.getLogger("wofa.posthog_logs")
export_logger.setLevel(logging.INFO)


def _attach_exporter() -> None:
    # analytics.py already warns about missing configuration.
    if not (config.POSTHOG_PROJECT_TOKEN and config.POSTHOG_HOST):
        return

    # The provider flushes queued records when the process exits.
    provider = LoggerProvider(resource=Resource.create({"service.name": "wofa-pipeline"}))
    provider.add_log_record_processor(
        BatchLogRecordProcessor(
            OTLPLogExporter(
                endpoint=f"{config.POSTHOG_HOST.rstrip('/')}/i/v1/logs",
                headers={"Authorization": f"Bearer {config.POSTHOG_PROJECT_TOKEN}"},
                timeout=5,
            )
        )
    )
    export_logger.addHandler(LoggingHandler(logger_provider=provider))


_attach_exporter()
