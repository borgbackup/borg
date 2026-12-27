import pytest
from datetime import datetime, timezone

from ...helpers.time import safe_ns, safe_s, safe_timestamp, SUPPORT_32BIT_PLATFORMS, calculate_relative_offset
from ...helpers.time import format_time, format_time_ns, OutputTimestamp
from ...helpers.time import ns_to_pax_time, pax_time_to_ns, parse_local_timestamp
from ...helpers.time import parse_date_pattern_interval, DatePatternError
from ...helpers import time as time_module


def utcfromtimestamp(timestamp):
    """Return a naive datetime instance representing the timestamp in the UTC time zone."""
    return datetime.fromtimestamp(timestamp, timezone.utc).replace(tzinfo=None)


def test_safe_timestamps():
    if SUPPORT_32BIT_PLATFORMS:
        # Nanoseconds fitting into int64.
        assert safe_ns(2**64) <= 2**63 - 1
        assert safe_ns(-1) == 0
        # Seconds fitting into int32.
        assert safe_s(2**64) <= 2**31 - 1
        assert safe_s(-1) == 0
        # datetime will not stumble over its Y10K problem.
        beyond_y10k = 2**100
        with pytest.raises(OverflowError):
            utcfromtimestamp(beyond_y10k)
        assert utcfromtimestamp(safe_s(beyond_y10k)) > datetime(2038, 1, 1)
        assert utcfromtimestamp(safe_ns(beyond_y10k) / 1000000000) > datetime(2038, 1, 1)
    else:
        # Nanoseconds fitting into int64.
        assert safe_ns(2**64) <= 2**63 - 1
        assert safe_ns(-1) == 0
        # Seconds are limited so that their ns conversion fits into int64.
        assert safe_s(2**64) * 1000000000 <= 2**63 - 1
        assert safe_s(-1) == 0
        # datetime will not stumble over its Y10K problem.
        beyond_y10k = 2**100
        with pytest.raises(OverflowError):
            utcfromtimestamp(beyond_y10k)
        assert utcfromtimestamp(safe_s(beyond_y10k)) > datetime(2262, 1, 1)
        assert utcfromtimestamp(safe_ns(beyond_y10k) / 1000000000) > datetime(2262, 1, 1)


def test_calculate_relative_offset_year_from_leap_day():
    # regression test for #9967: year offset from Feb 29 must not crash on non-leap target year.
    leap_day = datetime(2024, 2, 29, tzinfo=timezone.utc)
    assert calculate_relative_offset("1y", leap_day, earlier=False) == datetime(2025, 2, 28, tzinfo=timezone.utc)
    assert calculate_relative_offset("1y", leap_day, earlier=True) == datetime(2023, 2, 28, tzinfo=timezone.utc)
    # target year is also a leap year -> keep Feb 29.
    assert calculate_relative_offset("4y", leap_day, earlier=False) == datetime(2028, 2, 29, tzinfo=timezone.utc)


def test_calculate_relative_offset_year_regular():
    ts = datetime(2024, 6, 15, 12, 30, 45, tzinfo=timezone.utc)
    assert calculate_relative_offset("2y", ts, earlier=False) == datetime(2026, 6, 15, 12, 30, 45, tzinfo=timezone.utc)
    assert calculate_relative_offset("2y", ts, earlier=True) == datetime(2022, 6, 15, 12, 30, 45, tzinfo=timezone.utc)


def test_format_time_ns():
    ns = 1000000000_000123_456
    ts = safe_timestamp(ns)
    result = format_time_ns(ts, ns)
    # full nanosecond precision fraction, otherwise identical to format_time's output
    assert result.replace(".000123456", "") == format_time(ts)


def test_output_timestamp_ns_isoformat():
    ns = 1000000000_000123_456
    ots = OutputTimestamp(safe_timestamp(ns), ns=ns)
    iso = ots.isoformat()
    # full nanosecond precision fraction, otherwise identical to the seconds-precision isoformat
    assert iso.replace(".000123456", "") == safe_timestamp(ns).astimezone().isoformat(timespec="seconds")
    assert ots.to_json() == iso


def test_output_timestamp_without_ns_isoformat():
    ns = 1000000000_000123_456
    ots = OutputTimestamp(safe_timestamp(ns))  # no ns given
    assert ots.isoformat() == safe_timestamp(ns).astimezone().isoformat(timespec="microseconds")


@pytest.mark.parametrize(
    "ns, expected",
    [
        (0, "0.000000000"),
        (1, "0.000000001"),
        (1700000000_987654321, "1700000000.987654321"),
        (-1, "-0.000000001"),
        (-1500000000, "-1.500000000"),
    ],
)
def test_ns_to_pax_time(ns, expected):
    assert ns_to_pax_time(ns) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("1700000000.987654321", 1700000000_987654321),
        ("1700000000", 1700000000_000000000),
        ("1700000000.5", 1700000000_500000000),
        ("-1.5", 0),  # safe_ns clamps
        ("", None),
        ("garbage", None),
        ("NaN", None),
        ("Infinity", None),
    ],
)
def test_pax_time_to_ns(value, expected):
    assert pax_time_to_ns(value) == expected


def test_parse_local_timestamp_oserror(monkeypatch):
    # win32 fails to convert 1970-01-02T00:00:00 to local time east of UTC.
    class FailingDatetime(datetime):
        def astimezone(self, tz=None):
            raise OSError(22, "Invalid argument")

    monkeypatch.setattr(time_module, "datetime", FailingDatetime)
    with pytest.raises(ValueError, match="cannot convert 1970-01-02T00:00:00 to local time"):
        parse_local_timestamp("1970-01-02T00:00:00")


@pytest.mark.parametrize(
    "expr, start, end",
    [
        # ISO weeks: monday to the next monday
        ("2026-W12Z", "2026-03-16T00:00:00+00:00", "2026-03-23T00:00:00+00:00"),
        ("2026-W01Z", "2025-12-29T00:00:00+00:00", "2026-01-05T00:00:00+00:00"),  # starts in previous year
        ("2027-W01Z", "2027-01-04T00:00:00+00:00", "2027-01-11T00:00:00+00:00"),
        ("2026-W53Z", "2026-12-28T00:00:00+00:00", "2027-01-04T00:00:00+00:00"),  # ends in next year
        ("2026-W12-05:00", "2026-03-16T00:00:00-05:00", "2026-03-23T00:00:00-05:00"),  # week 12 at -05:00
        # DST starts on 2026-03-29 and ends on 2026-10-25, these weeks have 167h / 169h
        ("2026-W13[Europe/Berlin]", "2026-03-23T00:00:00+01:00", "2026-03-30T00:00:00+02:00"),
        ("2026-W43[Europe/Berlin]", "2026-10-19T00:00:00+02:00", "2026-10-26T00:00:00+01:00"),
        # ISO week dates
        ("2026-W12-1Z", "2026-03-16T00:00:00+00:00", "2026-03-17T00:00:00+00:00"),
        ("2026-W12-5Z", "2026-03-20T00:00:00+00:00", "2026-03-21T00:00:00+00:00"),
        ("2026-W12-5T16Z", "2026-03-20T16:00:00+00:00", "2026-03-20T17:00:00+00:00"),
        ("2026-W12-5T16:30+02:00", "2026-03-20T16:30:00+02:00", "2026-03-20T16:31:00+02:00"),
        ("2026-W12-5 16:30:15-05:00", "2026-03-20T16:30:15-05:00", "2026-03-20T16:30:16-05:00"),
        ("2026-W12-5T16:30:15.25Z", "2026-03-20T16:30:15.250+00:00", "2026-03-20T16:30:15.250+00:00"),
        ("2026-W01-1Z", "2025-12-29T00:00:00+00:00", "2025-12-30T00:00:00+00:00"),
        ("2026-W13-7[Europe/Berlin]", "2026-03-29T00:00:00+01:00", "2026-03-30T00:00:00+02:00"),
        # ordinal dates
        ("2026-001Z", "2026-01-01T00:00:00+00:00", "2026-01-02T00:00:00+00:00"),
        ("2026-203Z", "2026-07-22T00:00:00+00:00", "2026-07-23T00:00:00+00:00"),
        ("2026-203T16:30:15Z", "2026-07-22T16:30:15+00:00", "2026-07-22T16:30:16+00:00"),
        ("2026-203-05:00", "2026-07-22T00:00:00-05:00", "2026-07-23T00:00:00-05:00"),
        ("2024-366Z", "2024-12-31T00:00:00+00:00", "2025-01-01T00:00:00+00:00"),
        ("2026-088[Europe/Berlin]", "2026-03-29T00:00:00+01:00", "2026-03-30T00:00:00+02:00"),
    ],
)
def test_date_pattern_week_and_ordinal(expr, start, end):
    interval = tuple(dt.astimezone(timezone.utc) for dt in parse_date_pattern_interval(expr))
    assert interval == (datetime.fromisoformat(start), datetime.fromisoformat(end))


@pytest.mark.parametrize(
    "expr",
    [
        "2026-W00",
        "2026-W54",
        "2025-W53",  # 2025 has only 52 ISO weeks
        "2026-W1",
        "2026-W12-0",
        "2026-W12-8",
        "2026-W12T16",  # time without a day
        "2026-000",
        "2026-366",  # not a leap year
        "2024-367",
        "2026-20",  # month 20, not day 20 of the year
        "2026-2030",
    ],
)
def test_date_pattern_week_and_ordinal_invalid(expr):
    with pytest.raises(DatePatternError):
        parse_date_pattern_interval(expr)
