import json
import os
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastjsonschema import JsonSchemaException

import pipeline
from processors import rss, rss_history
from processors.api import write_json


class ApiTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)

    def test_check_time_changes_without_changing_the_feed_hash(self):
        def run(day):
            with (
                patch.object(pipeline, "OUTPUT", self.output),
                patch.object(
                    pipeline.merge, "build_feed", return_value={"Version": "1.0", "OSVersions": []}
                ),
                patch.object(pipeline.site, "generate"),
                patch.object(pipeline, "datetime") as clock,
            ):
                clock.now.return_value = datetime(2026, 1, day, tzinfo=timezone.utc)
                pipeline.main()
            metadata = json.loads((self.output / "metadata.json").read_bytes())
            feed = json.loads((self.output / "v1/windows_data_feed.json").read_bytes())
            for key in ("LastCheck", "UpdateHash"):
                self.assertEqual(feed[key], metadata[key])
            return metadata

        first, second = run(1), run(2)
        self.assertNotEqual(first["LastCheck"], second["LastCheck"])
        self.assertEqual(first["UpdateHash"], second["UpdateHash"])

    def test_schema_drift_rejected_before_write(self):
        path = self.output / "windows_data_feed.json"
        feed = {
            "Version": "1.0",
            "OSVersions": [],
            "LastCheck": "2026-01-01T00:00:00+00:00",
            "UpdateHash": "a" * 64,
        }
        write_json(path, feed)
        for invalid in (
            {**feed, "NewField": True},
            {**feed, "OSVersions": {}},
            {**feed, "Version": "2.0"},
            {**feed, "OSVersions": [{"OSVersion": "Windows 11"}]},
        ):
            with self.assertRaises(JsonSchemaException):
                write_json(path, invalid)
            self.assertEqual(json.loads(path.read_bytes()), feed)

    def test_index_preserves_mtime_and_rejects_missing_fields(self):
        path = self.output / "cve_index.json"
        entry = {
            "severity": None,
            "cvss_score": None,
            "actively_exploited": False,
            "in_kev": False,
            "affected": [],
        }
        index = {"CVE-2026-12345": entry}
        write_json(path, index, indent=None)
        os.utime(path, (1, 1))
        write_json(path, index, indent=None)
        self.assertEqual(path.stat().st_mtime, 1)
        entry["in_kev"] = True
        write_json(path, index, indent=None)
        self.assertEqual(json.loads(path.read_bytes()), index)
        del entry["affected"]
        with self.assertRaises(JsonSchemaException):
            write_json(path, index, indent=None)

    def test_rss_preserves_build_date_until_item_changes(self):
        path = self.output / "feed.rss"
        release = {"ReleaseDate": "2026-01-01", "UniqueCVEsCount": 1}
        feed = {"OSVersions": [{"OSVersion": "Windows 11", "SecurityReleases": [release]}]}
        history = rss_history.bootstrap(feed)
        with patch.object(rss, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2026, 1, 1, tzinfo=timezone.utc)
            rss.write_rss(path, feed, history=history)
            original = path.read_bytes()
            clock.now.return_value = datetime(2026, 1, 2, tzinfo=timezone.utc)
            rss.write_rss(path, feed, history=history)
            self.assertEqual(path.read_bytes(), original)
            release["UniqueCVEsCount"] = 2
            rss.write_rss(path, feed, history=history)
            self.assertIn(b"CVEs addressed: 2", path.read_bytes())
            self.assertIn(b"02 Jan 2026", path.read_bytes())
