"""Additional servicing windows outside the standard edition dates in the feed."""

from datetime import date
from typing import NamedTuple

_CLIENT = (
    "https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client"
)
_ESU = "https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates"
_CONSUMER = "https://www.microsoft.com/en-us/windows/end-of-support"
_LTSC_2021 = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021"
_SERVER_2012 = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012"


class Coverage(NamedTuple):
    program: str
    edition: str
    start: date
    end: date
    source: str


# Pacific dates, inclusive. Review against the linked Microsoft tables when programs change.
_WINDOWS = {
    "Windows 10 1607": [
        Coverage(
            "LTSB",
            "Enterprise and IoT Enterprise LTSB 2016",
            date(2016, 8, 2),
            date(2026, 10, 13),
            _ESU,
        ),
        Coverage(
            "LTSB ESU",
            "Enterprise and IoT Enterprise LTSB 2016 ESU",
            date(2026, 10, 14),
            date(2029, 10, 9),
            _ESU,
        ),
    ],
    "Windows 10 1809": [
        Coverage(
            "LTSC",
            "Enterprise and IoT Enterprise LTSC 2019",
            date(2018, 11, 13),
            date(2029, 1, 9),
            _CLIENT,
        ),
    ],
    "Windows 10 21H2": [
        Coverage("LTSC", "Enterprise LTSC 2021", date(2021, 11, 16), date(2027, 1, 12), _CLIENT),
        Coverage(
            "IoT LTSC", "IoT Enterprise LTSC 2021", date(2021, 11, 16), date(2032, 1, 13), _CLIENT
        ),
        Coverage(
            "LTSC ESU", "Enterprise LTSC 2021 ESU", date(2027, 1, 13), date(2030, 1, 8), _LTSC_2021
        ),
    ],
    "Windows 10 22H2": [
        Coverage("ESU", "Consumer ESU", date(2025, 10, 15), date(2027, 10, 12), _CONSUMER),
        Coverage(
            "ESU", "Commercial and education ESU", date(2025, 10, 15), date(2028, 10, 10), _ESU
        ),
    ],
    "Windows 11 24H2": [
        Coverage("LTSC", "Enterprise LTSC 2024", date(2024, 10, 1), date(2029, 10, 9), _CLIENT),
        Coverage(
            "IoT LTSC", "IoT Enterprise LTSC 2024", date(2024, 10, 1), date(2034, 10, 10), _CLIENT
        ),
    ],
    "Windows Server 2012": [
        Coverage("ESU", "Server 2012 ESU", date(2023, 10, 11), date(2026, 10, 13), _SERVER_2012),
    ],
    "Windows Server 2016": [
        Coverage("ESU", "Server 2016 ESU", date(2027, 1, 13), date(2030, 1, 8), _ESU),
    ],
}


def additional_support(name: str, today: date) -> list[Coverage]:
    return [window for window in _WINDOWS.get(name, []) if window.start <= today <= window.end]


def program_badge(windows: list[Coverage]) -> str:
    programs = {window.program for window in windows}
    if "LTSC" in programs:
        programs.discard("IoT LTSC")
    if programs == {"ESU"}:
        return "ESU available"
    return " + ".join(sorted(programs))
