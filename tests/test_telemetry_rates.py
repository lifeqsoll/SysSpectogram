import json
from pathlib import Path

import pytest

from sysspectogram.collect.metrics import counter_rate, elapsed_seconds


@pytest.mark.parametrize(
    "case",
    json.loads(
        (Path(__file__).parent / "fixtures" / "telemetry_rates.json").read_text()
    ),
    ids=lambda case: case["name"],
)
def test_counter_rate_matches_shared_fixture(case):
    assert counter_rate(
        case["current"], case["previous"], case["elapsed_seconds"]
    ) == case["expected"]


def test_counter_rate_returns_none_when_baseline_is_missing():
    assert counter_rate(160, None, 2.0) is None
    assert counter_rate(160, 100, float("nan")) is None


def test_elapsed_seconds_uses_monotonic_clock_across_wall_clock_adjustments():
    assert elapsed_seconds(20.0, 18.0) == 2.0
    assert elapsed_seconds(18.0, 20.0) is None
