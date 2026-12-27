from datetime import date
from unittest import TestCase
from unittest.mock import patch

from bs4 import BeautifulSoup

from collectors import msrc, release_health
from processors import merge, site


def row(day, kb, build, week="B"):
    return {
        "availability_date": day,
        "kb_number": kb,
        "build": build,
        "week": week,
        "kb_url": "",
        "update_type": f"{day[:7]} {week}",
    }


def document(month, fixes):
    return {
        "DocumentTracking": {"InitialReleaseDate": f"2026-{month}-08T00:00:00Z"},
        "ProductTree": {
            "FullProductName": [
                {"ProductID": "os", "Value": "Windows 11 Version 23H2 for x64-based Systems"},
                {
                    "ProductID": "net",
                    "Value": "Microsoft .NET Framework on Windows 11 Version 23H2",
                },
            ]
        },
        "Vulnerability": [
            {
                "CVE": cve,
                "Remediations": [
                    {
                        "ProductID": [pid],
                        "Type": 2,
                        "Description": {"Value": kb},
                        "FixedBuild": "wrong",
                    }
                ],
            }
            for cve, pid, kb in fixes
        ],
    }


class ReleaseTests(TestCase):
    def test_late_disclosures_join_original_kb_and_preserve_oob(self):
        docs = {
            "Dec": document(
                "12",
                [
                    ("late", "os", "5122880"),
                    ("original", "os", "5122880"),
                    ("component", "net", "5122880"),
                    ("other", "os", "5131087"),
                    ("oob", "os", "5136483"),
                    ("unknown", "os", "9999999"),
                ],
            ),
            "Sep": document("09", [("original", "os", "5122880")]),
        }
        history = {
            "23H2": [
                row("2026-09-08", "5122880", "22631.7582"),
                row("2026-11-13", "5136483", "22631.7714", "OOB"),
                row("2026-11-10", "5131087", "22631.7711"),
                row("2026-11-10", "5131087", "22631.7711"),
            ]
        }
        with (
            patch.object(merge, "_months_to_fetch", return_value=list(docs)),
            patch.object(msrc, "get_cvrf_document", side_effect=docs.get),
            patch.object(merge.cisa_kev, "get_kev_cve_ids", return_value={"late"}),
            patch.object(merge.config, "RELEASE_HEALTH_URLS", {"Windows 11": "test"}),
            patch.object(merge.config, "MONTHS_TO_FETCH", 1200),
            patch.object(release_health, "get_release_history", return_value=history),
            patch.object(release_health, "get_ga_versions", return_value={"23H2"}),
            patch.object(merge.lifecycle, "get_support_end_dates", return_value={}),
        ):
            (entry,) = merge.build_feed()["OSVersions"]
        oob, nov, sep = entry["SecurityReleases"]
        self.assertEqual(entry["Latest"]["ReleaseDate"], "2026-11-13")
        self.assertEqual(oob["DaysSincePreviousRelease"], 3)
        self.assertFalse(oob["PatchTuesdayRelease"])
        self.assertEqual(set(oob["CVEs"]), {"oob"})
        self.assertEqual(set(nov["CVEs"]), {"other"})
        self.assertEqual(set(sep["CVEs"]), {"late", "original"})
        self.assertEqual(sep["ProductVersion"], "10.0.22631.7582")
        self.assertEqual(sep["ActivelyExploitedCVEs"], ["late"])
        self.assertEqual(sep["UniqueCVEsCount"], 2)
        self.assertIn("September 2026", sep["UpdateName"])
        self.assertEqual(sep["ReleaseDate"], "2026-09-08")

    def test_rollup_is_separate_from_r2(self):
        doc = document("12", [("server", "os", "5126835"), ("r2", "net", "5126836")])
        for item, suffix in zip(
            doc["ProductTree"]["FullProductName"],
            [" (Server Core installation)", " R2"],
            strict=True,
        ):
            item["Value"] = "Windows Server 2012" + suffix
        doc["Vulnerability"][0]["Remediations"][0]["Type"] = 6
        cfg = {
            "short_name": "server",
            "name": "Windows Server 2012",
            "product_patterns": ["Windows Server 2012"],
        }
        fixes = msrc.extract_os_fixes(doc, [cfg])
        self.assertEqual(set(fixes), {("server", "5126835")})
        latest, rollup = merge._security_releases(
            cfg, release_health._server_2012_history(), fixes, date(2026, 10, 1)
        )
        self.assertEqual(latest["ReleaseDate"], "2026-11-06")
        self.assertEqual(rollup["ReleaseDate"], "2026-10-13")
        self.assertEqual(set(rollup["CVEs"]), {"server"})

    def test_unmatched_monthly_and_preview(self):
        rows = merge._security_releases(
            {"short_name": "win", "name": "Windows"},
            [
                row("2026-05-12", "5087544", "19045.7291"),
                row("2026-05-26", "1234567", "19045.7300", "D"),
            ],
            {},
            date(2026, 1, 1),
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["CVEs"], {})
        self.assertIn("No MSRC CVEs matched", site._summary([], 0))

    def test_first_table_and_collapsed_server_history(self):
        table = """<table><tbody><tr><th>Servicing option</th><th>Update type</th>
            <th>Availability date</th><th>Build</th><th>KB article</th></tr>
            <tr><td>LTSC</td><td>2026-12 B</td><td>2026-12-08</td>
            <td>26100.34029</td><td><a href="/help/5134635">KB5134635</a></td></tr></tbody></table>"""
        html = f"""<strong>Windows Server 2025 (OS build 26100)</strong>{table}
            <details><summary>Windows Server 2022 (OS build 20348)</summary>{table}</details>"""
        history = release_health._parse_all_from_soup(BeautifulSoup(html, "lxml"))[
            "release_history"
        ]
        self.assertEqual(set(history), {"2022", "2025"})
        self.assertEqual(history["2025"][0]["kb_number"], "5134635")
