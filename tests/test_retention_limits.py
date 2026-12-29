"""Validation for the run retention limits on Settings > Backups (issue #99). No database."""

import pytest

from fleetwright import retention


@pytest.mark.parametrize("value, expected", [("90", 90), (" 1 ", 1), (36500, 36500), ("365", 365)])
def test_keep_period_accepts_whole_days_from_1_to_36500(value, expected):
    assert retention.clean_days(value) == expected


@pytest.mark.parametrize("value", ["", "0", "-3", "36501", "abc", "1.5", None])
def test_keep_period_refuses_everything_else(value):
    with pytest.raises(ValueError, match="keep period in days, 1 to 36500"):
        retention.clean_days(value)


@pytest.mark.parametrize("value", [None, "", "   "])
def test_empty_size_means_no_limit(value):
    assert retention.clean_max_gb(value) is None


@pytest.mark.parametrize("value, expected", [("20", 20), (" 1 ", 1), ("100000", 100000)])
def test_size_accepts_whole_gb_from_1_to_100000(value, expected):
    assert retention.clean_max_gb(value) == expected


@pytest.mark.parametrize("value", ["0", "-1", "100001", "2.5", "lots"])
def test_size_refuses_zero_negative_fractions_and_text(value):
    with pytest.raises(ValueError, match="size limit in GB"):
        retention.clean_max_gb(value)
