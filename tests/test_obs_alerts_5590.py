"""5.59.0 alerting (spec 9.1, V-26, V-28, V-29 manager part): conditions, open / remind / resolve, flap damping, quiet hours,
the rate caps, the durable outbox, retries, the test buttons, and that no secret ever leaves the credential store. A fake
clock and fake senders: nothing here touches a network or sleeps."""
import json
import os
import re
from datetime import datetime, timezone

import pytest

from server import obs_alerts as al
from server import obs_outbound as ob

SECRET_URL = "https://chat.example.com/services/T000/B000/SUPERSECRETTOKEN123"
SECRET_PW = "hunter2-mail-password"
T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp()      # Tuesday 12:00 UTC


class Clock(object):
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class FakeSource(al.Source):
    def __init__(self):
        self.items = []
        self.fails = {}
        self.prev = None
        self.settle_state = {"state": "none"}
        self.update = None
        self.breaker = False
        self.n = 0

    def health(self):
        return {"sections": [{"key": "process", "items": [dict(i) for i in self.items]}]}

    def job_failures(self):
        return dict(self.fails)

    def last_restart(self):
        return self.prev

    def settle(self):
        return self.settle_state

    def update_available(self):
        return self.update

    def breaker_open(self):
        return self.breaker

    def set(self, key, state, reading="812 of 1,024 open", todo="Restart the service.", label="Open files"):
        self.items = [i for i in self.items if i["key"] != key]
        if state:
            self.n += 1
            self.items.append({"key": key, "label": label, "state": state, "reading": reading, "what_to_do": todo,
                               "checked_at": "c%d" % self.n})

    def recheck(self):
        for i in self.items:
            self.n += 1
            i["checked_at"] = "c%d" % self.n


class Rig(object):
    """A manager with a fake clock, fake senders and an in-memory credential store."""

    def __init__(self, tmp_path, webhook=True, email=False, settings=None, post_error=None):
        self.dir = str(tmp_path / "data")
        os.makedirs(self.dir, exist_ok=True)
        self.clock = Clock()
        self.source = FakeSource()
        self.secrets = {}
        self.posts, self.mails, self.logs, self.audits = [], [], [], []
        self.post_error = post_error
        self.manager = self.make()
        update = {"settings": settings or {}}
        if webhook:
            update["webhook_url"] = SECRET_URL
        if email:
            update["email_password"] = SECRET_PW
            update["settings"] = dict(update["settings"], email={
                "host": "smtp.example.com", "port": 587, "security": "starttls", "username": "mailer",
                "from_address": "ocw@example.com", "recipients": ["admin@example.com"]})
        self.manager.apply_update(update)

    def make(self):
        return al.AlertManager(
            self.dir, source=self.source, clock=self.clock, secret_get=self.secrets.get,
            secret_set=self.secrets.__setitem__, secret_delete=lambda n: self.secrets.pop(n, None),
            post_fn=self._post, mail_fn=self._mail, log_fn=lambda *a, **k: self.logs.append((a, k)),
            audit_fn=lambda a, d: self.audits.append((a, d)))

    def _post(self, url, body):
        if self.post_error is not None:
            raise self.post_error
        self.posts.append((url, json.loads(body.decode("utf-8"))))

    def _mail(self, cfg, password, msg):
        self.mails.append((dict(cfg), password, msg))

    def tick(self, seconds=0):
        self.clock.advance(seconds)
        self.manager._last_eval = 0.0
        self.manager.tick()

    def texts(self):
        return [p[1]["text"] for p in self.posts]


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


# ---------------------------------------------------------------------------------------------- open, remind, resolve
def test_a_critical_item_opens_after_two_checks_in_a_row_not_one(rig):
    rig.source.set("process.open_files", "critical")
    rig.tick()
    assert rig.posts == []                              # one check is not enough
    rig.source.recheck()
    rig.tick(60)
    assert len(rig.posts) == 1
    t = rig.texts()[0]
    assert t.startswith("[Critical] OPA Compliance Wizard: Open files: 812 of 1,024 open.")
    assert "What to do: Restart the service." in t and re.search(r"Reference [0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\.", t)
    assert "Since 12:00 UTC" in t


def test_the_same_check_seen_twice_is_one_check(rig):
    rig.source.set("process.open_files", "critical")
    for _ in range(4):
        rig.tick(30)                                   # the monitor has not checked again
    assert rig.posts == []


def test_a_warning_opens_after_15_minutes_not_before(rig):
    rig.source.set("process.memory", "warning", "2.1 GB", label="Memory")
    rig.tick()
    rig.tick(14 * 60)
    assert rig.posts == []
    rig.tick(61)
    assert len(rig.posts) == 1 and rig.texts()[0].startswith("[Warning]")


def test_a_warning_that_clears_before_15_minutes_never_opens(rig):
    rig.source.set("process.memory", "warning", "2.1 GB", label="Memory")
    rig.tick()
    rig.tick(10 * 60)
    rig.source.set("process.memory", None)
    rig.tick(60)
    rig.source.set("process.memory", "warning", "2.1 GB", label="Memory")
    rig.tick(60)
    rig.tick(14 * 60)                                   # the 15 minutes start again from the second sighting
    assert rig.posts == []


def test_reminders_critical_hourly_and_warning_every_six_hours(rig):
    rig.source.set("process.open_files", "critical")
    rig.source.set("process.memory", "warning", "2.1 GB", label="Memory")
    rig.tick()
    rig.source.recheck()
    rig.tick(15 * 60 + 1)
    n0 = len(rig.posts)
    assert n0 == 2
    for _ in range(5):
        rig.tick(3600)
        rig.source.recheck()
    texts = rig.texts()[n0:]
    crit = [t for t in texts if "Critical" in t]
    warn = [t for t in texts if "Warning" in t]
    assert len(crit) == 5 and all(t.startswith("[Still open, Critical]") for t in crit)
    assert warn == []                                   # five hours: no warning reminder yet
    rig.tick(3600)
    assert any(t.startswith("[Still open, Warning]") for t in rig.texts()[n0:])


def test_it_resolves_after_ten_clean_minutes_once_and_a_flapping_check_does_not_chatter(rig):
    rig.source.set("process.open_files", "critical")
    rig.tick()
    rig.source.recheck()
    rig.tick(60)
    assert len(rig.posts) == 1
    rig.source.set("process.open_files", None)
    rig.tick(60)
    rig.tick(5 * 60)                                    # clean for 5 minutes: not resolved yet
    assert len(rig.posts) == 1
    rig.source.set("process.open_files", "critical")    # it flaps back: no new "opened", the clean timer restarts
    rig.source.recheck()
    rig.tick(30)
    rig.source.set("process.open_files", None)
    rig.tick(30)
    rig.tick(9 * 60)
    assert len(rig.posts) == 1
    rig.tick(61)
    assert len(rig.posts) == 2
    assert rig.texts()[1].startswith("[Resolved] OPA Compliance Wizard: Open files: 812 of 1,024 open.")
    assert "It lasted" in rig.texts()[1]
    rig.tick(3600)
    assert len(rig.posts) == 2                          # and nothing more


def test_escalation_from_warning_to_critical_sends_the_critical(rig):
    rig.source.set("process.errors", "warning", "8 in the last hour", label="Unexpected errors")
    rig.tick()
    assert rig.texts()[0].startswith("[Warning]")
    rig.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    rig.tick(60)
    assert rig.texts()[1].startswith("[Critical]") and "60 in the last hour" in rig.texts()[1]


def test_every_condition_can_be_switched_off(tmp_path):
    r = Rig(tmp_path, settings={"conditions": [{"key": "health_critical", "enabled": False}]})
    r.source.set("process.open_files", "critical")
    r.tick()
    r.source.recheck()
    r.tick(60)
    assert r.posts == []


def test_nothing_is_evaluated_until_a_channel_is_set_up(tmp_path):
    r = Rig(tmp_path, webhook=False)
    r.source.set("process.errors", "critical", "99 in the last hour")
    r.tick()
    r.tick(60)
    assert r.posts == [] and r.manager.state["open"] == {}


# ---------------------------------------------------------------------------------------------- the other conditions
def test_archive_unavailable_is_critical_after_two_checks(rig):
    rig.source.breaker = True
    rig.tick()
    assert rig.posts == []
    rig.tick(30)
    assert len(rig.posts) == 1 and rig.texts()[0].startswith("[Critical] OPA Compliance Wizard: The archive database is unavailable.")


def test_a_failed_refresh_opens_at_the_threshold(tmp_path):
    r = Rig(tmp_path, settings={"conditions": [{"key": "refresh_failed", "enabled": True, "threshold": 3}]})
    r.source.fails = {"scheduled_refresh": 2}
    r.tick()
    assert r.posts == []
    r.source.fails = {"scheduled_refresh": 3}
    r.tick(31)
    assert len(r.posts) == 1 and "failed 3 times in a row" in r.texts()[0] and r.texts()[0].startswith("[Warning]")


def test_a_failed_upgrade_and_a_failed_settle_check_open_at_once(rig):
    rig.source.set("updater.state", "critical", "The last upgrade failed and needs attention.", "Open the Updates page.", label="State")
    rig.source.settle_state = {"state": "failed"}
    rig.tick()
    texts = rig.texts()
    assert any(t.startswith("[Critical]") and "The last upgrade failed" in t for t in texts)
    assert any(t.startswith("[Warning]") and "settle check" in t for t in texts)


def test_an_unclean_restart_alerts_once_at_the_next_start(rig):
    rig.source.prev = {"classification": "unclean", "at": "2026-12-01T11:00:00Z", "text": "x"}
    rig.tick()
    assert len(rig.posts) == 1 and "stopped unexpectedly and has restarted" in rig.texts()[0]
    rig.tick(3600)
    rig.tick(3600)
    assert len(rig.posts) == 1
    # a restart of the manager does not repeat it either
    again = rig.make()
    again.tick(rig.clock())
    assert len(rig.posts) == 1


def test_update_available_is_info_and_off_by_default(tmp_path):
    r = Rig(tmp_path)
    r.source.update = "5.60.0"
    r.tick()
    assert r.posts == []
    r.manager.apply_update({"settings": {"conditions": [{"key": "update_available", "enabled": True}]}})
    r.tick(31)
    assert len(r.posts) == 1 and r.texts()[0].startswith("[Info]") and "5.60.0" in r.texts()[0]


def test_alert_failures_do_not_alert_about_themselves(rig):
    """The alerting section of System health is never fed back into the conditions (it would loop through a dead channel)."""
    rig.source.health = lambda: {"sections": [{"key": "alerting", "items": [
        {"key": "alerting.webhook", "label": "Webhook", "state": "critical", "reading": "x", "what_to_do": None, "checked_at": "1"}]}]}
    rig.tick()
    rig.tick(60)
    assert rig.posts == []


# ---------------------------------------------------------------------------------------------- quiet hours
def _quiet(r, **kw):
    q = {"enabled": True, "start": "22:00", "end": "07:00", "zone": "UTC", "critical_ignores": True}
    q.update(kw)
    r.manager.apply_update({"settings": {"quiet_hours": q}})


def test_quiet_hours_hold_warnings_and_pass_critical(tmp_path):
    r = Rig(tmp_path)
    r.clock.t = datetime(2026, 12, 1, 23, 0, tzinfo=timezone.utc).timestamp()
    _quiet(r)
    r.source.set("process.errors", "warning", "8 in the last hour", label="Unexpected errors")
    r.source.set("process.open_files", "critical")
    r.tick()
    r.source.recheck()
    r.tick(60)
    assert len(r.posts) == 1 and r.texts()[0].startswith("[Critical]")            # the Warning is held, the Critical passes
    r.tick(3600)
    assert not any(t.startswith("[Warning]") for t in r.texts())


def test_held_warnings_arrive_as_one_summary_when_the_window_ends(tmp_path):
    r = Rig(tmp_path)
    r.clock.t = datetime(2026, 12, 1, 23, 0, tzinfo=timezone.utc).timestamp()
    _quiet(r)
    r.source.set("process.errors", "warning", "8 in the last hour", label="Unexpected errors")
    r.source.set("process.memory", "warning", "2.1 GB", label="Memory")
    r.tick()
    r.tick(16 * 60)
    assert r.posts == []
    r.clock.t = datetime(2026, 12, 2, 6, 59, tzinfo=timezone.utc).timestamp()
    r.tick()
    assert r.posts == []
    r.tick(2 * 60)                                                                # 07:01: the window is over
    assert len(r.posts) == 1
    t = r.texts()[0]
    assert t.startswith("[Summary] OPA Compliance Wizard: 2 alerts were held during quiet hours.")
    assert "Unexpected errors" in t and "Memory" in t


def test_something_that_opened_and_resolved_inside_the_window_is_not_in_the_summary(tmp_path):
    r = Rig(tmp_path)
    r.clock.t = datetime(2026, 12, 1, 23, 0, tzinfo=timezone.utc).timestamp()
    _quiet(r)
    r.source.set("process.errors", "warning", "8 in the last hour", label="Unexpected errors")
    r.tick()
    r.source.set("process.errors", None)
    r.tick(60)
    r.tick(11 * 60)
    r.clock.t = datetime(2026, 12, 2, 7, 5, tzinfo=timezone.utc).timestamp()
    r.tick()
    assert r.posts == []


def test_quiet_hours_can_hold_critical_too_when_the_setting_says_so(tmp_path):
    r = Rig(tmp_path)
    r.clock.t = datetime(2026, 12, 1, 23, 0, tzinfo=timezone.utc).timestamp()
    _quiet(r, critical_ignores=False)
    r.source.set("process.open_files", "critical")
    r.tick()
    r.source.recheck()
    r.tick(60)
    assert r.posts == []
    r.clock.t = datetime(2026, 12, 2, 7, 1, tzinfo=timezone.utc).timestamp()
    r.tick()
    # the held opening comes out as one summary (and the hourly reminder, due after eight hours, goes out with it)
    assert len([t for t in r.texts() if t.startswith("[Summary]")]) == 1


def test_quiet_hours_by_day_and_zone(tmp_path):
    r = Rig(tmp_path)
    # Tuesday 2026-12-01 23:00 UTC. Window 22:00-07:00 on Mondays only: Tuesday night is NOT quiet; Monday night is.
    _quiet(r, days=[0])
    assert r.manager.in_quiet(datetime(2026, 12, 1, 23, 0, tzinfo=timezone.utc).timestamp()) is False
    assert r.manager.in_quiet(datetime(2026, 11, 30, 23, 0, tzinfo=timezone.utc).timestamp()) is True
    assert r.manager.in_quiet(datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc).timestamp()) is True      # the Monday window's morning half
    _quiet(r, days=[], zone="Pacific/Auckland", start="09:00", end="17:00")
    # 21:00 UTC is 10:00 next day in Auckland (UTC+13 in December)
    assert r.manager.in_quiet(datetime(2026, 12, 1, 21, 0, tzinfo=timezone.utc).timestamp()) is True
    assert r.manager.in_quiet(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc).timestamp()) is False    # 01:00 there


# ---------------------------------------------------------------------------------------------- rate caps
def test_the_hourly_cap_holds_back_and_says_so_once(tmp_path):
    r = Rig(tmp_path, settings={"max_per_hour": 3})
    for i in range(6):
        r.source.set("process.errors", "critical", "%d errors" % (60 + i), label="Unexpected errors")
        # six separate events: open, then re-open by severity... simpler: use six distinct items
    r.source.items = []
    for i in range(6):
        r.source.set("disk.%d" % i, "critical", "full", label="Disk %d" % i)
    r.tick()
    r.source.recheck()
    r.tick(60)
    texts = r.texts()
    assert len([t for t in texts if t.startswith("[Critical]")]) == 3
    held = [t for t in texts if "held back" in t]
    assert held == ["More alerts were held back. Open System health."]
    r.tick(60)
    r.source.recheck()
    r.tick(60)
    assert len([t for t in r.texts() if "held back" in t]) == 1               # once, not every pass
    assert r.manager.state["held_back"] == 3
    # the count shows on System health
    items = r.manager.alerting_items()
    assert any(i["key"] == "held_back" and "3 alerts were held back" in i["reading"] for i in items)


def test_the_cap_frees_up_as_the_hour_passes(tmp_path):
    r = Rig(tmp_path, settings={"max_per_hour": 2})
    for i in range(3):
        r.source.set("disk.%d" % i, "critical", "full", label="Disk %d" % i)
    r.tick()
    r.source.recheck()
    r.tick(60)
    assert len([t for t in r.texts() if t.startswith("[Critical]")]) == 2
    r.tick(3700)
    r.source.recheck()
    r.tick(60)
    assert len([t for t in r.texts() if t.startswith("[Still open")]) >= 1


def test_the_daily_cap(tmp_path):
    r = Rig(tmp_path, settings={"max_per_hour": 4, "max_per_day": 4})
    for i in range(8):
        r.source.set("disk.%d" % i, "critical", "full", label="Disk %d" % i)
    r.tick()
    r.source.recheck()
    r.tick(60)
    assert len([t for t in r.texts() if t.startswith("[Critical]")]) == 4
    assert len([t for t in r.texts() if "held back" in t]) == 1


def test_caps_survive_a_restart(tmp_path):
    r = Rig(tmp_path, settings={"max_per_hour": 2})
    for i in range(2):
        r.source.set("disk.%d" % i, "critical", "full", label="Disk %d" % i)
    r.tick()
    r.source.recheck()
    r.tick(60)
    again = r.make()
    assert len([t for t in again.state["sent"]]) == 2


# ---------------------------------------------------------------------------------------------- outbox and delivery
def test_the_outbox_is_written_before_any_attempt_and_survives_a_restart(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TIMEOUT))
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.tick()
    path = os.path.join(r.dir, "logs", "alerts-outbox.jsonl")
    rec = [json.loads(line) for line in open(path)]
    assert len(rec) == 1 and rec[0]["state"] == "pending" and rec[0]["attempts"] == 1       # it failed once and waits to retry
    # the process restarts; the new manager finds the record and delivers it
    r.post_error = None
    again = r.make()
    again.deliver_due(r.clock() + 6)
    assert len(r.posts) == 1 and "Unexpected errors" in r.texts()[0]
    assert [json.loads(line)["state"] for line in open(path)] == ["sent"]


def test_a_message_waiting_in_the_outbox_is_sent_by_a_new_process_without_the_old_one(tmp_path):
    r = Rig(tmp_path)
    r.manager._queue(r.manager._payload("Waiting message.", "Warning", "x", "open", None, None, r.clock()), r.clock())
    assert r.posts == []
    again = r.make()
    again.deliver_due(r.clock())
    assert r.texts() == ["Waiting message."]


def test_retries_wait_5_then_30_then_120_seconds_and_then_fail(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TIMEOUT))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    rec = r.manager.outbox[0]
    t = r.clock()
    r.manager.deliver_due(t)
    assert (rec["attempts"], rec["next_at"] - t, rec["state"]) == (1, 5, "pending")
    r.manager.deliver_due(t + 4)
    assert rec["attempts"] == 1                                     # not due yet
    r.manager.deliver_due(t + 5)
    assert (rec["attempts"], rec["next_at"] - (t + 5), rec["state"]) == (2, 30, "pending")
    r.manager.deliver_due(t + 35)
    assert (rec["attempts"], rec["next_at"] - (t + 35), rec["state"]) == (3, 120, "pending")
    r.manager.deliver_due(t + 155)
    assert (rec["attempts"], rec["state"], rec["reason"]) == (4, "failed", "timeout")
    # shown on System health, audited, logged, and never retried again
    item = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert item["state"] == "warning" and "could not be delivered" in item["reading"]
    assert ("alert.delivery_failed" in [a for a, _ in r.audits])
    r.manager.deliver_due(t + 9999)
    assert rec["attempts"] == 4


def test_a_wrong_address_is_not_retried(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_STATUS, 403))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.deliver_due(r.clock())
    rec = r.manager.outbox[0]
    assert rec["state"] == "failed" and rec["attempts"] == 1
    item = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "The server answered 403. Check the address." in item["reading"]


def test_a_busy_server_is_retried(tmp_path):
    for status in (500, 502, 429, 408):
        r = Rig(tmp_path / ("s%d" % status), post_error=ob.OutboundError(ob.R_STATUS, status))
        r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
        r.manager.deliver_due(r.clock())
        assert r.manager.outbox[0]["state"] == "pending", status


def test_a_success_after_a_failure_clears_the_warning_on_system_health(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_STATUS, 404))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.deliver_due(r.clock())
    assert [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]["state"] == "warning"
    r.post_error = None
    r.manager._queue(r.manager._payload("m2", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.deliver_due(r.clock())
    item = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert item["state"] == "ok" and item["reading"].startswith("Delivered 1 Dec")


def test_every_sent_alert_is_in_the_audit_without_content_or_secrets(rig):
    rig.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    rig.tick()
    sent = [d for a, d in rig.audits if a == "alert.sent"]
    assert len(sent) == 1
    assert set(sent[0]) == {"channel", "severity", "condition", "state", "reference"}
    assert SECRET_URL not in json.dumps(rig.audits) and "SUPERSECRET" not in json.dumps(rig.audits)


def test_email_goes_to_every_recipient_as_plain_text_with_the_password_from_the_store(tmp_path):
    r = Rig(tmp_path, webhook=False, email=True)
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.tick()
    assert len(r.mails) == 1
    cfg, password, msg = r.mails[0]
    assert password == SECRET_PW and msg["To"] == "admin@example.com" and msg["From"] == "ocw@example.com"
    assert msg["Subject"].startswith("[Critical] OPA Compliance Wizard: ")
    assert "\n" not in msg["Subject"] and msg.get_content_type() == "text/plain"
    assert "Unexpected errors: 60 in the last hour" in msg.get_content()


def test_both_channels_get_every_message(tmp_path):
    r = Rig(tmp_path, email=True)
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.tick()
    assert len(r.posts) == 1 and len(r.mails) == 1


# ---------------------------------------------------------------------------------------------- formats and content
def test_webhook_formats(tmp_path):
    r = Rig(tmp_path, settings={"instance_label": "Site A"})
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.tick()
    body = r.posts[0][1]
    assert set(body) == {"text", "severity", "condition", "state", "instance", "opened_at", "reference", "url"}
    assert body["severity"] == "Critical" and body["condition"] == "unexpected_errors" and body["state"] == "open"
    assert body["instance"] == "Site A" and "(Site A)" in body["text"] and body["url"] is None
    r.manager.apply_update({"webhook_format": "slack"})
    r.manager._queue(r.manager._payload("hello", "Info", "x", "open", None, None, r.clock()), r.clock())
    r.manager.deliver_due(r.clock())
    assert r.posts[-1][1] == {"text": "hello"}
    r.manager.apply_update({"webhook_format": "teams"})
    r.manager._queue(r.manager._payload("hello", "Info", "x", "open", None, None, r.clock()), r.clock())
    r.manager.deliver_due(r.clock())
    assert r.posts[-1][1] == {"text": "hello"}          # plain text; the Adaptive Card form waits for a lab test


def test_the_link_comes_from_the_configured_site_address_only(tmp_path):
    r = Rig(tmp_path, settings={"site_address": "https://opa.example.com/"})
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.tick()
    assert r.posts[0][1]["url"] == "https://opa.example.com/#/health"
    assert r.texts()[0].endswith("Open System health: https://opa.example.com/#/health")
    r.manager.apply_update({"settings": {"include_link": False}})
    r.manager._queue(r.manager._payload("x", "Info", "x", "open", None, None, r.clock()), r.clock())
    r.manager.deliver_due(r.clock())
    assert r.posts[-1][1]["url"] is None


def test_message_text_never_carries_names_hosts_tokens_or_paths(rig):
    nasty = ("Okta for jane.doe@example.com at https://corp.okta.example.com/api failed on 10.1.2.3 and host1.internal; "
             "token ABCDEFGHIJKLMNOPQRSTUVWXYZ0123 in /var/lib/opa/audit.db; Traceback (most recent call last)")
    rig.source.set("integrations.okta", "critical", nasty, todo="See /etc/opa/secret and ops@example.com", label="Okta")
    rig.tick()
    rig.source.recheck()
    rig.tick(60)
    t = rig.texts()[0]
    for bad in ("jane.doe", "example.com", "okta.example", "10.1.2.3", "host1", "ABCDEFGH", "/var/lib", "/etc/opa", "ops@"):
        assert bad not in t, bad


def test_scrub_text_caps_and_cleans():
    assert al.scrub_text("a\x00b\nc") == "a b c"
    assert len(al.scrub_text("x " * 1000)) <= 300
    assert al.scrub_text("mail me@example.com now") == "mail now"


# ---------------------------------------------------------------------------------------------- settings
def test_settings_view_has_no_secret_and_the_host_only(tmp_path):
    r = Rig(tmp_path, email=True)
    v = r.manager.view()
    blob = json.dumps(v)
    assert SECRET_URL not in blob and "SUPERSECRET" not in blob and SECRET_PW not in blob and "/services/" not in blob
    assert v["webhook"] == {"configured": True, "host": "chat.example.com", "format": "generic", "last_result": None}
    assert v["email"]["password_set"] is True and "password" not in {k for k in v["email"] if k != "password_set"}
    assert [c["key"] for c in v["conditions"]] == list(al.CONDITION_KEYS)
    assert v["quiet_hours"]["days"] == list(range(7)) and v["max_per_hour"] == 20 and v["max_per_day"] == 100
    assert v["site_address_set"] is False and v["include_link"] is True


def test_secrets_are_only_ever_in_the_credential_store(tmp_path):
    r = Rig(tmp_path, email=True)
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.tick()
    r.manager.send_test("webhook")
    assert r.secrets == {"webhook_url": SECRET_URL, "email_password": SECRET_PW}
    for root, _dirs, files in os.walk(str(tmp_path)):
        for f in files:
            data = open(os.path.join(root, f), "rb").read()
            assert b"SUPERSECRETTOKEN" not in data and SECRET_PW.encode() not in data, f
    blob = json.dumps(r.logs, default=str) + json.dumps(r.audits, default=str)
    assert "SUPERSECRET" not in blob and SECRET_PW not in blob
    assert oct(os.stat(os.path.join(r.dir, "alerts.json")).st_mode & 0o777) == "0o600"


def test_a_failed_credential_store_saves_nothing(tmp_path):
    r = Rig(tmp_path, webhook=False)
    boom = r.make()

    def fail(name, value):
        raise RuntimeError("no keychain")
    boom._secret_set = fail
    with pytest.raises(al.AlertError) as exc:
        boom.apply_update({"webhook_url": SECRET_URL})
    assert exc.value.status == 503 and not boom.settings["webhook"]["configured"]
    assert "no keychain" not in str(exc.value)


@pytest.mark.parametrize("update", [
    {"webhook_url": "http://chat.example.com/h"},
    {"webhook_url": "https://127.0.0.1/h"},
    {"webhook_url": "https://169.254.169.254/latest/meta-data"},
    {"webhook_url": "https://[::1]/h"},
    {"webhook_url": "https://user:pw@chat.example.com/h"},
    {"webhook_url": 12},
    {"webhook_format": "discord"},
    {"bogus": 1},
    {"settings": {"bogus": 1}},
    {"settings": {"email": {"host": "smtp.example.com", "recipients": ["a@example.com"] * 1}}},          # no from address
    {"settings": {"email": {"host": "smtp.example.com", "from_address": "a@example.com", "recipients": []}}},
    {"settings": {"email": {"port": 0}}}, {"settings": {"email": {"port": 70000}}}, {"settings": {"email": {"port": "587"}}},
    {"settings": {"email": {"security": "plain"}}},
    {"settings": {"email": {"recipients": ["a@example.com\r\nBcc: x@example.com"]}}},
    {"settings": {"email": {"recipients": ["a@example.com"] * 6}}},
    {"settings": {"email": {"from_address": "no-at-sign"}}},
    {"settings": {"email": {"host": "smtp.example.com\r\n"}}},
    {"settings": {"conditions": [{"key": "nope", "enabled": True}]}},
    {"settings": {"conditions": [{"key": "refresh_failed", "threshold": 9}]}},
    {"settings": {"conditions": [{"key": "health_critical", "threshold": 2}]}},
    {"settings": {"quiet_hours": {"start": "25:00"}}}, {"settings": {"quiet_hours": {"zone": "Not/AZone"}}},
    {"settings": {"quiet_hours": {"days": [7]}}}, {"settings": {"quiet_hours": {"enabled": "yes"}}},
    {"settings": {"instance_label": "x" * 41}}, {"settings": {"instance_label": "a\nb"}},
    {"settings": {"site_address": "http://opa.example.com"}}, {"settings": {"site_address": "https://u:p@opa.example.com"}},
    {"settings": {"max_per_hour": 0}}, {"settings": {"max_per_hour": 50, "max_per_day": 10}},
    {"settings": {"reminder_critical_hours": 0}},
    {"email_password": "bad\npassword"},
])
def test_invalid_saves_are_refused_and_change_nothing(tmp_path, update):
    r = Rig(tmp_path, webhook=False)
    before = json.dumps(r.manager.settings, sort_keys=True)
    with pytest.raises(al.AlertError) as exc:
        r.manager.apply_update(update)
    assert exc.value.status == 400
    assert json.dumps(r.manager.settings, sort_keys=True) == before and r.secrets == {}
    assert SECRET_URL not in str(exc.value)


def test_removing_a_channel_deletes_its_secret(tmp_path):
    r = Rig(tmp_path, email=True)
    r.manager.apply_update({"webhook_url": ""})
    assert "webhook_url" not in r.secrets and r.manager.channels_configured() == ["email"]
    r.manager.apply_update({"settings": {"email": {"host": ""}}, "email_password": ""})
    assert r.manager.channels_configured() == [] and "email_password" not in r.secrets


def test_a_dry_run_validates_without_changing_anything(tmp_path):
    r = Rig(tmp_path, webhook=False)
    r.manager.check_update({"webhook_url": SECRET_URL})
    assert r.secrets == {} and not r.manager.settings["webhook"]["configured"]
    with pytest.raises(al.AlertError):
        r.manager.check_update({"webhook_url": "http://x.example.com"})


def test_an_own_port_in_the_webhook_address_is_refused_at_save_time(tmp_path):
    r = Rig(tmp_path, webhook=False)
    r.manager._own_ports_fn = lambda: (8766,)
    with pytest.raises(al.AlertError):
        r.manager.apply_update({"webhook_url": "https://chat.example.com:8766/h"})


def test_settings_survive_a_restart(tmp_path):
    r = Rig(tmp_path, email=True, settings={"instance_label": "Site A", "max_per_hour": 7})
    again = r.make()
    v = again.view()
    assert v["instance_label"] == "Site A" and v["max_per_hour"] == 7 and v["webhook"]["host"] == "chat.example.com"
    assert v["email"]["recipients"] == ["admin@example.com"]


# ---------------------------------------------------------------------------------------------- the test buttons
def test_send_a_test_delivers_the_fixed_text_to_that_channel_only(tmp_path):
    r = Rig(tmp_path, email=True)
    res = r.manager.send_test("webhook")
    assert res == {"ok": True, "message": "Delivered."}
    assert r.texts() == ["Test alert from OPA Compliance Wizard. If you can read this, alerts to this channel work. Nothing is wrong."]
    assert r.mails == []
    assert r.posts[0][1]["state"] == "test" and r.posts[0][1]["url"] is None
    res = r.manager.send_test("email")
    assert res["ok"] is True and r.mails[0][2].get_content().strip().startswith("Test alert from OPA Compliance Wizard.")
    assert ("alerts.test", {"channel": "webhook", "outcome": "delivered"}) in r.audits
    assert r.manager.view()["webhook"]["last_result"] == "Delivered 1 Dec"


def test_a_test_does_not_count_against_the_caps_or_use_the_outbox(tmp_path):
    r = Rig(tmp_path)
    r.manager.send_test("webhook")
    assert r.manager.state["sent"] == [] and r.manager.outbox == []


@pytest.mark.parametrize("error, message", [
    (ob.OutboundError(ob.R_STATUS, 403), "The server answered 403. Check the address."),
    (ob.OutboundError(ob.R_REDIRECT, 302), "The server answered 302. Check the address."),
    (ob.OutboundError(ob.R_TIMEOUT), "No answer within 5 seconds."),
    (ob.OutboundError(ob.R_REFUSED), al.TEXT["refused"]),
    (ob.OutboundError(ob.R_SCHEME), al.TEXT["refused"]),
    (ob.OutboundError(ob.R_DNS), al.TEXT["dns"]),
    (ob.OutboundError(ob.R_TLS), al.TEXT["tls"]),
])
def test_a_failed_test_says_why_in_words_and_never_shows_the_response(tmp_path, error, message):
    r = Rig(tmp_path, post_error=error)
    res = r.manager.send_test("webhook")
    assert res == {"ok": False, "message": message}
    assert r.manager.view()["webhook"]["last_result"] == "Failed 1 Dec"


def test_one_test_per_channel_per_30_seconds(tmp_path):
    r = Rig(tmp_path, email=True)
    r.manager.send_test("webhook")
    with pytest.raises(al.AlertError) as exc:
        r.manager.send_test("webhook")
    assert exc.value.status == 429 and 1 <= exc.value.retry_after <= 31
    r.manager.send_test("email")                                    # a different channel is its own count
    r.clock.advance(31)
    assert r.manager.send_test("webhook")["ok"] is True


def test_a_test_needs_a_saved_channel_and_a_known_name(tmp_path):
    r = Rig(tmp_path, webhook=False)
    with pytest.raises(al.AlertError) as exc:
        r.manager.send_test("webhook")
    assert exc.value.status == 409
    with pytest.raises(al.AlertError) as exc:
        r.manager.send_test("syslog")
    assert exc.value.status == 400


def test_an_unreadable_saved_secret_is_a_clear_failure(tmp_path):
    r = Rig(tmp_path)
    r.secrets.clear()
    res = r.manager.send_test("webhook")
    assert res == {"ok": False, "message": al.TEXT["no_secret"]}


# ---------------------------------------------------------------------------------------------- the real monitor
def test_the_monitors_own_items_feed_the_conditions(tmp_path, monkeypatch):
    """The manager reads a real HealthMonitor through MonitorSource: an item the monitor marks Critical opens an alert."""
    from server import obs_health, obs_gauges
    monkeypatch.setattr(obs_gauges, "fd_limit", lambda: 1024)
    clock = Clock()
    mon = obs_health.HealthMonitor(str(tmp_path / "mon"), "5.59.0", lambda: str(tmp_path / "none.db"), lambda: 1,
                                   clock=clock, updater_run_fn=lambda: None)
    rig = Rig(tmp_path)
    rig.manager.source = al.MonitorSource(mon)
    rig.manager.clock = clock
    rig.clock = clock
    mon._set("process.open_files", "Open files", "process", "critical", "1,010 of 1,024 open", "Restart the service.", clock())
    rig.tick()
    mon._set("process.open_files", "Open files", "process", "critical", "1,011 of 1,024 open", "Restart the service.", clock() + 60)
    rig.tick(60)
    assert len(rig.posts) == 1 and "Open files: 1,011 of 1,024 open." in rig.texts()[0]
    mon.register_provider("alerting", rig.manager.alerting_items)
    mon._eval_alerting(clock())
    assert mon.system_health()["sections"][0]["key"] in ("process", "alerting")


# ---------------------------------------------------------------------------------------------- 5.72.0 R1 M4: notify_direct
DIGEST = "ab12" * 16
BNAME = "ocw-backup-20260101T020000Z.tar.gz.age"


def test_notify_direct_scrubs_but_keeps_exact_digests_and_backup_names(tmp_path):
    r = Rig(tmp_path)
    r.manager.notify_direct("Backup made: %s sha256 %s by admin@example.com in /srv/ocw/backups/secret token %s see https://x.example.com/p"
                            % (BNAME, DIGEST, "Q" * 40), "Informational", "backup.made")
    r.tick()
    t = r.texts()[-1]
    assert BNAME in t and DIGEST in t
    assert "admin@example.com" not in t and "/srv/ocw" not in t and "Q" * 40 not in t and "https://" not in t
    r.manager.notify_direct("digest %s and a near miss %s" % (DIGEST, DIGEST[:-1] + "gg" + "a" * 5), "Warning", "backup.keys_changed")
    r.tick()
    t = r.texts()[-1]
    assert DIGEST in t and "gg" not in t                 # only an exact 64-hex digest comes back; the 70-character run is scrubbed as a token


def test_notify_direct_respects_quiet_hours_and_caps_unless_exempt(tmp_path):
    r = Rig(tmp_path)
    r.clock.t = datetime(2026, 12, 1, 23, 0, tzinfo=timezone.utc).timestamp()
    _quiet(r)
    r.manager.notify_direct("Backup failed at 23:00 UTC: no space.", "Warning", "backup.failed", "no_space", caps=True)
    assert r.posts == []                                  # held for quiet hours like any Warning
    r.manager.notify_direct("Backup key added on the server by an administrator: " + DIGEST, "Critical", "backup.keys_changed", DIGEST, caps=False)
    r.manager.notify_direct("Scheduled backups were turned off.", "Warning", "backup.schedule_off", "schedule", caps=False)
    r.tick()
    assert len(r.posts) == 2                              # exempt: sent in quiet hours
    r2 = Rig(tmp_path / "b", settings={"max_per_hour": 1, "max_per_day": 5})
    assert r2.manager.notify_direct("Backup failed once.", "Warning", "backup.failed", "a", caps=True)
    assert r2.manager.notify_direct("Backup failed twice.", "Warning", "backup.failed", "b", caps=True) is False      # capped
    assert r2.manager.notify_direct("Backup made", "Informational", "backup.made", "n", caps=False)                    # exempt from the cap
    r2.tick()
    assert len(r2.posts) == 2
