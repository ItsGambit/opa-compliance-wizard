"""5.58.2: the resource heartbeat and the growth detector, with synthetic samples (no waiting): it fires on steady growth, stays quiet on normal
churn, projects the time to the limit correctly, and its log lines hold no sensitive data."""
import json

import pytest

from server import resource_monitor as rm

LIMIT = 1024


def sample(t, files, db=None, threads=8, rss=80.0, limit=LIMIT):
    return {"t": float(t), "files": files, "kinds": {"db": 2, "wal": 2, "shm": 1, "socket": 4, "other": files - 9}, "db_conns": files // 2 if db is None else db,
            "threads": threads, "rss_mb": rss, "limit": limit, "pct": round(100.0 * files / limit, 1)}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(rm, "WARMUP_SECONDS", 0)   # 5.59.0: these tests are about the detector; the warm-up has its own tests (test_drill_gaps_5590.py)
    rm.reset()
    yield
    rm.reset()


def test_steady_growth_fires_with_the_rate_and_the_projection():
    # +4 files per minute from 100: after five samples it is 116 of 1024, so (1024-116)/4 = 227 minutes = 3.8 h
    samples = [sample(60 * i, 100 + 4 * i, db=4, threads=8) for i in range(5)]
    alerts = rm.analyse(samples, LIMIT)
    assert set(alerts) == {"files"}
    a = alerts["files"]
    assert a["rate_per_min"] == 4.0 and a["files"] == 116 and a["hours_left"] == 3.8 and a["critical"] is True   # under 4 hours
    assert "stops answering in about 3.8 hours" in rm.describe(a)


def test_database_handles_count_two_files_each_in_the_projection():
    samples = [sample(60 * i, 50 + 4 * i, db=10 + 2 * i) for i in range(5)]    # +2 connections/min = +4 files/min
    a = rm.analyse(samples, LIMIT)["db_conns"]
    assert a["rate_per_min"] == 2.0 and a["hours_left"] == round((LIMIT - 66) / 4 / 60, 1)
    assert "Open database handles growing: +2/min" in rm.describe(a)


def test_slow_growth_far_from_the_limit_is_a_warning_not_critical():
    samples = [sample(60 * i, 100 + i) for i in range(5)]                          # +1/min: 920 minutes = 15 h
    a = rm.analyse(samples, LIMIT)["files"]
    assert a["hours_left"] > 4 and a["critical"] is False


def test_high_use_is_critical_even_when_slow():
    samples = [sample(60 * i, 850 + i) for i in range(5)]                          # 83% used
    assert rm.analyse(samples, LIMIT)["files"]["critical"] is True


def test_normal_churn_stays_quiet():
    values = [60, 75, 90, 70, 65, 80, 95, 62, 70, 88, 64, 72]                      # rises and falls: requests come and go
    samples = [sample(60 * i, v, db=v // 10, threads=8 + (i % 3)) for i, v in enumerate(values)]
    for end in range(2, len(samples) + 1):
        assert rm.analyse(samples[:end], LIMIT) == {}, end
    flat = [sample(60 * i, 60, db=4) for i in range(10)]
    assert rm.analyse(flat, LIMIT) == {}


def test_a_drop_in_the_run_cancels_it():
    samples = [sample(60 * i, v) for i, v in enumerate([100, 110, 120, 105, 125])]
    assert rm.analyse(samples, LIMIT) == {}


def test_a_large_rise_over_ten_minutes_fires_even_with_dips():
    samples = [sample(60 * i, v) for i, v in enumerate([100, 140, 130, 190, 185, 240, 250])]
    assert "files" in rm.analyse(samples, LIMIT)


def test_the_alert_clears_when_the_trend_stops_and_warns_once_per_ten_minutes():
    logged = []
    log = lambda level, msg: logged.append((level, msg))
    for i in range(5):
        rm.record(sample(60 * i, 100 + 4 * i, db=4), log=log)
    assert "files" in rm.alerts() and len([m for m in logged if m[0] == "WARN"]) == 1
    rm.record(sample(300, 120, db=4), log=log)                                           # still rising: no second warning yet
    assert len([m for m in logged if m[0] == "WARN"]) == 1
    rm.record(sample(360, 70, db=4), log=log)                                            # dropped
    assert rm.alerts() == {}


def test_heartbeat_line_has_counts_only():
    line = rm.heartbeat_line(sample(0, 60, db=4))
    assert line == "[health] open files 60 (database 2, wal 2, shm 1, sockets 4, other 51) of 1024 (5.9% used); database connections 4; threads 8; memory 80.0 MB"
    live = rm.heartbeat_line(rm.take_sample())
    assert live.startswith("[health] open files") and "/" not in live.replace("/min", "") and "@" not in live


def test_startup_lines_warn_about_a_low_limit(monkeypatch):
    monkeypatch.setattr(rm, "file_limits", lambda: (1024, 4096))
    lines = rm.startup_lines()
    assert lines[0][0] == "INFO" and "open-file limit 1024 (hard 4096)" in lines[0][1] and "Python 3" in lines[0][1]
    assert lines[1][0] == "WARN" and "LimitNOFILE=8192" in lines[1][1]
    monkeypatch.setattr(rm, "file_limits", lambda: (65536, 65536))
    assert len(rm.startup_lines()) == 1


def test_a_growth_alert_reaches_the_health_view_and_the_banner(matrix_server_for_monitor):
    base_url, serve, headers = matrix_server_for_monitor
    import requests
    for i in range(5):
        rm.record(sample(60 * i, 100 + 4 * i))
    body = requests.get(base_url + "/api/server_health", headers=headers, timeout=10).json()
    assert body["severity"] == "critical" and any("Open files growing: +4/min" in m for m in body["messages"])
    rm.reset()
    assert requests.get(base_url + "/api/server_health", headers=headers, timeout=10).json()["severity"] == "ok"


from test_http_authz_matrix import ADMIN, _who, matrix_server  # noqa: E402,F401


@pytest.fixture
def matrix_server_for_monitor(matrix_server, monkeypatch):
    import audit_store
    monkeypatch.setattr(audit_store, "file_limit", lambda: 1024)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 10)
    base_url, serve = matrix_server
    return base_url, serve, _who(ADMIN, admin=True)
