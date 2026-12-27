from datetime import date
from unittest import TestCase
from unittest.mock import Mock, patch

from bs4 import BeautifulSoup

from collectors import lifecycle
from processors.site import _support_status


class LifecycleTests(TestCase):
    def test_parse_dates(self):
        for raw, expected in [
            ("10/14/2026 6:59:59 AM", "2026-10-13"),
            ("1/13/2027 7:59:59 AM", "2027-01-12"),
            ("2026-10-14T06:59:59Z", "2026-10-13"),
            ("2026-10-13", "2026-10-13"),
            ("3/15/2028 ", "2028-03-15"),
            ("2/30/2026", None),
            ("", None),
        ]:
            with self.subTest(raw=raw):
                cell = BeautifulSoup(
                    f'<local-time timezone="America/Los_Angeles" datetime="{raw}"></local-time>',
                    "html.parser",
                )
                self.assertEqual(lifecycle._parse_date(cell), expected)

    def test_numeric_and_half_year_versions(self):
        rows = "".join(
            f'<tr><td>Version {label}</td><td><local-time datetime="2026-10-13"></local-time></td></tr>'
            for label in ("1809", "24H2")
        )
        html = f'<table class="table"><thead><tr><th>Version</th></tr></thead><tbody>{rows}</tbody></table>'
        with patch.object(lifecycle.requests, "get", return_value=Mock(text=html)):
            self.assertEqual(
                lifecycle._scrape_lifecycle_page("test"),
                {"1809": "2026-10-13", "24H2": "2026-10-13"},
            )

    def test_edition_boundaries(self):
        past, today, future = "2026-10-13", "2026-10-14", "2027-10-12"
        for group, home, enterprise, full, partial in [
            ("Windows 11", today, future, False, None),
            ("Windows 11", past, future, False, "Home/Pro"),
            ("Windows 11", future, past, False, "Enterprise/Education"),
            ("Windows 11", past, past, True, None),
            ("Windows 11", past, None, False, "Home/Pro"),
            ("Windows 11", None, None, False, None),
            ("Windows Server", None, "11/15/2034", False, None),
            ("Windows Server", None, future, False, None),
            ("Windows Server", None, past, True, None),
        ]:
            with self.subTest(group=group, home=home, enterprise=enterprise):
                entry = {
                    "Group": group,
                    "SupportEndDate": {"HomePro": home, "EnterpriseEducation": enterprise},
                }
                status = _support_status(entry, date.fromisoformat(today))
                self.assertEqual(status["out_of_support"], full)
                self.assertEqual(status["expired_edition"], partial)

    def test_additional_support(self):
        for name, day, badge in [
            ("Windows 10 1607", "2026-10-13", "LTSB"),
            ("Windows 10 1607", "2026-10-14", "LTSB ESU"),
            ("Windows 10 1809", "2029-01-09", "LTSC"),
            ("Windows 10 1809", "2029-01-10", None),
            ("Windows 10 21H2", "2027-01-12", "LTSC"),
            ("Windows 10 21H2", "2027-01-13", "IoT LTSC + LTSC ESU"),
            ("Windows 10 21H2", "2030-01-09", "IoT LTSC"),
            ("Windows 10 22H2", "2028-10-10", "ESU available"),
            ("Windows 10 22H2", "2028-10-11", None),
            ("Windows 11 24H2", "2027-10-13", "LTSC"),
            ("Windows 11 24H2", "2029-10-10", "IoT LTSC"),
            ("Windows Server 2012", "2026-10-14", None),
            ("Windows Server 2016", "2027-01-13", "ESU available"),
        ]:
            with self.subTest(name=name, day=day):
                entry = {
                    "OSVersion": name,
                    "Group": name.rsplit(" ", 1)[0],
                    "SupportEndDate": {
                        "HomePro": "2020-01-01",
                        "EnterpriseEducation": "2021-01-01",
                    },
                }
                status = _support_status(entry, date.fromisoformat(day))
                self.assertEqual(status["support_badge"], badge)
                self.assertEqual(status["out_of_support"], badge is None)

    def test_consumer_esu_ends_before_commercial(self):
        entry = {"OSVersion": "Windows 10 22H2"}
        status = _support_status(entry, date(2027, 10, 13))
        self.assertEqual(
            [w.edition for w in status["support_windows"]], ["Commercial and education ESU"]
        )
