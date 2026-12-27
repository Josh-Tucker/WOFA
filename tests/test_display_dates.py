from unittest import TestCase

from processors.site import _format_timestamp, _long_date


class DisplayDateTests(TestCase):
    def test_ordinals(self):
        for day in (
            "1st",
            "2nd",
            "3rd",
            "4th",
            "11th",
            "12th",
            "13th",
            "21st",
            "22nd",
            "23rd",
            "31st",
        ):
            with self.subTest(day=day):
                iso = f"2026-12-{int(day[:-2]):02d}"
                self.assertEqual(_long_date(iso), f"{day} December 2026")

    def test_feed_timestamp(self):
        self.assertEqual(_format_timestamp("2026-11-02T14:30:00Z"), "2nd November 2026, 14:30 UTC")
        self.assertEqual(
            _format_timestamp("2026-11-03T01:30:00+02:00"), "2nd November 2026, 23:30 UTC"
        )

    def test_missing_dates(self):
        self.assertEqual(_long_date(""), "")
        self.assertEqual(_long_date("Unknown"), "Unknown")
