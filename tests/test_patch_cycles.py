from unittest import TestCase

from processors.site import _patch_cycles


def release(day, kb, cve, monthly=True):
    return {
        "ReleaseDate": day,
        "PatchTuesdayRelease": monthly,
        "kb": kb,
        "ProductVersion": "10.0.12345.678",
        "CVEs": {cve: {"severity": "Critical", "in_kev": True}},
    }


def system(label, *rows):
    return {"slug": label, "group": "Windows 11", "version_label": label, "SecurityReleases": rows}


class PatchCycleTests(TestCase):
    def test_distinct_cves_and_shared_out_of_band_kbs(self):
        patch = release("2026-12-08", "1111111", "original")
        extra = release("2026-12-10", "2222222", "additional", False)
        (report,) = _patch_cycles([system("24H2", extra, patch), system("25H2", patch, extra)])
        self.assertEqual(report["date"], "2026-12-08")
        self.assertEqual(report["versions"], 2)
        for key in ("critical", "total", "exploited", "new_active"):
            self.assertEqual(report[key], 1)
        (update,) = report["updates"]
        self.assertEqual(len(update["versions"]), 2)
        self.assertEqual([e["id"] for e in report["exposures"]], ["additional", "original"])

    def test_cycle_changes_at_next_scheduled_release(self):
        current, previous = _patch_cycles(
            [
                system(
                    "24H2",
                    release("2026-12-08", "1", "new"),
                    release("2026-12-01", "2", "same", False),
                    release("2026-11-10", "3", "same"),
                ),
                {**system("Preview", release("2026-12-15", "4", "preview")), "is_insider": True},
            ]
        )
        self.assertEqual(current["updates"], [])
        self.assertEqual(previous["new_active"], 0)
        self.assertEqual(previous["updates"][0]["release"]["kb"], "2")

    def test_no_scheduled_release(self):
        self.assertEqual(
            _patch_cycles([system("24H2", release("2026-11-01", "1", "abc", False))]), []
        )
