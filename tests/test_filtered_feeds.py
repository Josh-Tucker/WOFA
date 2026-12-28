import json
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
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

    def build(self, *, from_snapshot=False):
        data = {"Version": "1.0", "OSVersions": self.entries}
        with (
            patch.object(pipeline, "OUTPUT", self.output),
            patch.object(pipeline.merge, "build_feed", return_value=data),
            patch.object(pipeline.site, "generate"),
        ):
            pipeline.main(from_snapshot=from_snapshot)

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
            self.assert_history(items, expected)

        main = ElementTree.parse(self.output / "windows_release_feed.rss")
        self.assert_history(main.findall("channel/item"), self.entries)

    def assert_history(self, items, entries):
        releases = [release for entry in entries for release in entry["SecurityReleases"]]
        releases.sort(key=lambda release: release["ReleaseDate"], reverse=True)
        self.assertEqual(
            [item.findtext("title") for item in items],
            [release["UpdateName"] for release in releases],
        )
        self.assertEqual(len({item.findtext("guid") for item in items}), len(releases))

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

    def items(self, path):
        return ElementTree.parse(self.output / "v1" / f"{path}.rss").findall("channel/item")

    def test_kev_filters_releases_without_losing_other_cves(self):
        version = self.entries[0]
        newest, older = version["SecurityReleases"]
        for release in (newest, older):
            release["CVEs"] = {
                "CVE-2026-1234": {
                    "in_kev": False,
                    "actively_exploited": True,
                    "cvss_score": None,
                    "severity": None,
                    "nist_url": "https://example.org/1234",
                }
            }
            release["ActivelyExploitedCVEs"] = ["CVE-2026-1234"]
            release["UniqueCVEsCount"] = 1
        older["CVEs"]["CVE-2026-2345"] = {
            **older["CVEs"]["CVE-2026-1234"],
            "in_kev": True,
            "nist_url": "https://example.org/2345",
        }
        older["ActivelyExploitedCVEs"].append("CVE-2026-2345")
        older["UniqueCVEsCount"] = 2
        self.build()
        for path in ("kev", "windows-11/kev", "windows-11/24h2/kev"):
            (match,) = self.read(path)["OSVersions"]
            self.assertEqual(match["SecurityReleases"], [older])
            self.assertEqual(match["Latest"]["ReleaseDate"], older["ReleaseDate"])
            self.assertEqual(match["Latest"]["UniqueCVEsCount"], 2)
            (item,) = self.items(path)
            self.assertIn("CVE-2026-2345", item.findtext("description"))
            self.assertNotIn("CVE-2026-1234", item.findtext("description"))
        self.assertEqual(self.read("windows-10/kev")["OSVersions"], [])
        self.assertEqual(self.items("windows-10/kev"), [])
        self.assertEqual(self.read("windows_data_feed")["OSVersions"][0], version)

    def test_oob_keeps_multiple_releases_without_cves_and_excludes_previews(self):
        version = self.entries[0]
        latest = version["SecurityReleases"][0]
        extra = {**latest, "ReleaseDate": "2026-01-02", "SecurityInfo": "https://example.org/other"}
        version["SecurityReleases"].append(extra)
        version["NonSecurityReleases"] = [
            {
                "ReleaseDate": "2026-01-27",
                "UpdateType": "D",
                "ProductVersion": "26100.1235",
                "KB": "9999999",
                "SecurityInfo": None,
            }
        ]
        self.build()
        path = "windows-11/24h2/oob"
        (match,) = self.read(path)["OSVersions"]
        self.assertEqual(match["SecurityReleases"], [latest, extra])
        self.assertEqual(match["NonSecurityReleases"], [])
        self.assertEqual(
            [i.findtext("link") for i in self.items(path)],
            [latest["SecurityInfo"], extra["SecurityInfo"]],
        )
        self.assertEqual(len(self.items("oob")), 5)
        self.assertEqual(self.read("windows-11/24h2")["OSVersions"], [version])
        preview, *history = self.items("windows-11/24h2")
        self.assertIn("[Non-security preview]", preview.findtext("title"))
        self.assertIn("KB9999999", preview.findtext("title"))
        self.assertNotIn("CVEs addressed", preview.findtext("description"))
        self.assertTrue(preview.findtext("link").endswith("/windows-11-24h2.html"))
        self.assert_history(history, [version])

    def test_previews_without_kbs_have_distinct_ids_and_never_enter_alerts(self):
        version = self.entries[0]
        version["NonSecurityReleases"] = [
            {
                "ReleaseDate": "2026-01-14",
                "UpdateType": "D",
                "ProductVersion": build,
                "KB": "",
                "SecurityInfo": None,
            }
            for build in ("26100.1", "26100.2")
        ]
        self.build()
        items = self.items("windows-11/24h2")
        self.assertEqual(len({item.findtext("guid") for item in items}), 4)
        self.assertIn("26100.1", items[1].findtext("title"))
        self.assertIn("26100.2", items[2].findtext("title"))
        self.assertEqual(len(self.items("windows-11/24h2/oob")), 1)
        self.assertEqual(self.items("windows-11/24h2/kev"), [])

    def test_migration_and_late_discovery_across_rebuilds(self):
        self.build()

        def dates():
            return [
                parsedate_to_datetime(item.findtext("pubDate")) for item in self.items("windows-11")
            ]

        original = dates()
        self.assertEqual(original, sorted(set(original), reverse=True))
        self.assertEqual(original[0], datetime(2026, 1, 15, tzinfo=timezone.utc))
        # Simulate upgrading an existing installation with only its previous JSON snapshot.
        (self.output / ".rss-history.json").unlink()
        self.entries.append(system("Windows 11", "26H2"))
        now = datetime(2026, 3, 1, 12, tzinfo=timezone.utc)
        with patch.object(pipeline, "datetime", wraps=datetime) as clock:
            clock.now.return_value = now
            self.build()
            after = dates()
            self.assertEqual(after[2:], original)
            self.assertEqual(after[0], now)
            self.assertEqual((after[0] - after[1]).total_seconds(), 1)
            self.assertIn(
                "Released: 2026-01-15", self.items("windows-11")[0].findtext("description")
            )
            self.entries.append(system("Windows 11", "27H2"))
            self.build()
            self.assertGreater(dates()[1], now)
        before = {p: p.read_bytes() for p in self.output.rglob("*.rss")}
        self.build(from_snapshot=True)
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_new_kev_classifications_only_publish_to_kev_feeds(self):
        self.build()
        release = self.entries[0]["SecurityReleases"][0]
        release["CVEs"] = {
            name: {
                "severity": None,
                "cvss_score": None,
                "actively_exploited": True,
                "in_kev": True,
                "nist_url": "https://example.org/" + name,
            }
            for name in ("CVE-1", "CVE-2")
        }
        release["UniqueCVEsCount"] = 2
        release["ActivelyExploitedCVEs"] = list(release["CVEs"])

        def identities():
            return {
                p: [
                    (i.findtext("guid"), i.findtext("pubDate"))
                    for i in ElementTree.parse(p).findall("channel/item")
                ]
                for p in self.output.rglob("*.rss")
                if p.name != "kev.rss"
            }

        before = identities()
        self.build()
        (first,) = self.items("kev")
        self.assertIn("CVE-1, CVE-2", first.findtext("description"))
        self.assertGreater(
            parsedate_to_datetime(first.findtext("pubDate")),
            parsedate_to_datetime(self.items("oob")[0].findtext("pubDate")),
        )
        release["CVEs"]["CVE-3"] = dict(release["CVEs"]["CVE-1"])
        self.build()
        for scope in ("kev", "windows-11/kev", "windows-11/24h2/kev"):
            new, old = self.items(scope)
            self.assertEqual(old.findtext("guid"), first.findtext("guid"))
            self.assertNotEqual(new.findtext("guid"), old.findtext("guid"))
            self.assertIn("CVE-3", new.findtext("description"))
            self.assertNotIn("CVE-1", new.findtext("description"))
            self.assertGreater(
                parsedate_to_datetime(new.findtext("pubDate")),
                parsedate_to_datetime(old.findtext("pubDate")),
            )
        self.assertEqual(self.items("windows-11/25h2/kev"), [])
        self.assertEqual(before, identities())
        expected = [i.findtext("pubDate") for i in self.items("kev")]
        # A failed catalog lookup and recovery must not notify again.
        for value in (False, True):
            for cve in release["CVEs"].values():
                cve["in_kev"] = value
            self.build()
        self.assertEqual([i.findtext("pubDate") for i in self.items("kev")], expected)
