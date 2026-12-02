"""5.55.1: the upgrade schedule dialog's hint names 'every N hours' schedules apart from daily run times."""
import audit_store
import create_secret_folders as engine
import server.serve as serve


def test_sync_hint_lists_interval_and_daily_environments_apart(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    schedules = {"e-hourly": {"enabled": True, "run_time": "02:00", "interval_hours": 1},
                 "e-six": {"enabled": True, "run_time": "02:00", "interval_hours": 6},
                 "e-six-b": {"enabled": True, "run_time": "05:00", "interval_hours": 6},
                 "e-daily": {"enabled": True, "run_time": "04:30", "interval_hours": None},
                 "e-off": {"enabled": False, "run_time": "09:00", "interval_hours": 2}}
    monkeypatch.setattr(engine, "list_all_environments", lambda: list(schedules))
    monkeypatch.setattr(engine, "get_sync_schedule_by_id", lambda env_id: schedules[env_id])
    hint = serve.Handler._upgrade_sync_hint()
    assert hint["interval_hours_utc"] == [1, 6]
    assert hint["daily_run_times_utc"] == ["04:30"]


def test_sync_hint_treats_bool_string_zero_negative_and_missing_intervals_as_daily(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    schedules = {"bool": {"enabled": True, "run_time": "01:00", "interval_hours": True},
                 "text": {"enabled": True, "run_time": "02:00", "interval_hours": "6"},
                 "zero": {"enabled": True, "run_time": "03:00", "interval_hours": 0},
                 "neg": {"enabled": True, "run_time": "04:00", "interval_hours": -3},
                 "none": {"enabled": True, "run_time": "05:00", "interval_hours": None},
                 "absent": {"enabled": True, "run_time": "06:00"}}
    monkeypatch.setattr(engine, "list_all_environments", lambda: list(schedules))
    monkeypatch.setattr(engine, "get_sync_schedule_by_id", lambda env_id: schedules[env_id])
    hint = serve.Handler._upgrade_sync_hint()
    assert hint["interval_hours_utc"] == []
    assert hint["daily_run_times_utc"] == ["01:00", "02:00", "03:00", "04:00", "05:00", "06:00"]
