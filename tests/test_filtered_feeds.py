import json
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from xml.etree import ElementTree

import pipeline
from processors import merge


def system(group, version):
    name = f"{group} {version}"
    history = [
        {
            "availability_date": day,
            "kb_number": kb,
            "kb_url": "",
            "week": week,
            "build": "26100.1234",
        }
        for day, kb, week in [("2026-01-13", "1234567", "B"), ("2026-01-15", "1234568", "OOB")]
    ]
    releases = merge._security_releases(
        {"name": name, "short_name": version}, history, {}, date(2026, 1, 1)
    )
    return {
        "OSVersion": name,
        "Group": group,
        "VersionLabel": version,
        "IsInsider": False,
        "SupportEndDate": {"HomePro": None, "EnterpriseEducation": None},
        "Latest": {
            key: releases[0][key]
            for key in (
                "UpdateName",
                "ProductVersion",
                "ReleaseDate",
                "SecurityInfo",
                "ActivelyExploitedCVEs",
                "UniqueCVEsCount",
            )
        },
        "SecurityReleases": releases,
        "NonSecurityReleases": [],
    }


class FilteredFeedTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)
        self.entries = [
            system("Windows 11", "24H2"),
            system("Windows 11", "25H2"),
            system("Windows 10", "24H2"),
            system("Windows Server", "2025"),
        ]

    def build(self):
        data = {"Version": "1.0", "OSVersions": self.entries}
        with (
            patch.object(pipeline, "OUTPUT", self.output),
            patch.object(pipeline.merge, "build_feed", return_value=data),
            patch.object(pipeline.site, "generate"),
        ):
            pipeline.main()

    def read(self, path):
        return json.loads((self.output / "v1" / f"{path}.json").read_bytes())

    def test_matching_scopes_preserve_history_and_distinct_rss_items_for_shared_kb(self):
        self.build()
        full = self.read("windows_data_feed")
        self.assertEqual(full["OSVersions"], self.entries)
        for path, expected in (
            ("windows-11", self.entries[:2]),
            ("windows-11/24h2", self.entries[:1]),
            ("windows-10/24h2", self.entries[2:3]),
            ("windows-server/2025", self.entries[3:]),
        ):
            subset = self.read(path)
            self.assertEqual(subset["OSVersions"], expected)
            self.assertEqual(subset["LastCheck"], full["LastCheck"])
            channel = ElementTree.parse(self.output / "v1" / f"{path}.rss")
            items = channel.findall("channel/item")
            self.assertCountEqual(
                [item.findtext("title") for item in items],
                [entry["Latest"]["UpdateName"] for entry in expected],
            )
            self.assertEqual(len({item.findtext("guid") for item in items}), len(expected))

    def test_only_affected_hashes_change(self):
        self.build()
        paths = [
            "windows_data_feed",
            "windows-11",
            "windows-11/24h2",
            "windows-11/25h2",
            "windows-10",
        ]
        before = {path: self.read(path)["UpdateHash"] for path in paths}
        self.entries[0]["SupportEndDate"]["HomePro"] = "2026-10-13"
        self.build()
        changed = [path for path in paths if self.read(path)["UpdateHash"] != before[path]]
        self.assertEqual(changed, paths[:3])
