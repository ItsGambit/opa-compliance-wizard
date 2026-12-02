"""5.55.1: the Overview's refresh schedule carries interval_hours (int or null)."""
import pytest

import overview_extras as ox

@pytest.mark.parametrize("schedule, expected", [
    ({"enabled": True, "run_time": "03:00", "interval_hours": 6}, 6),
    ({"enabled": True, "run_time": "03:00", "interval_hours": None}, None),
    ({"enabled": True, "run_time": "03:00"}, None),
    ({"enabled": True, "run_time": "03:00", "interval_hours": True}, None),
    ({"enabled": True, "run_time": "03:00", "interval_hours": "6"}, None),
])
def test_refresh_view_schedule_carries_interval_hours(schedule, expected):
    out = ox._refresh_view({}, schedule)
    assert out["schedule"]["interval_hours"] == expected and out["schedule"]["run_time"] == "03:00" and out["schedule"]["enabled"] is True
