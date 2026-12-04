"""5.60.0: an administrator who watches an upgrade sees every step, also while the application is stopped.

From the backup onwards nginx answers every request with the maintenance page. That page now lists the run's steps with their
state and time (it reloads itself every 5 seconds, so the list moves without a script) and carries the same facts as a data block
that the Updates page reads from the failed request. Nothing in either names a version, a path, a host or a reason."""

import json
import re

import pytest

import updater_fakes as uf
from updater_fakes import act

BLOCK = re.compile(r'<script type="application/json" id="ocw-progress">(.*?)</script>', re.S)
CID = "upg-aaaa0101"


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def data_of(page):
    found = BLOCK.findall(page)
    assert len(found) == 1
    return json.loads(found[0])


def done(n):
    return [{"step": s, "at": "2026-12-03T22:%02d:00Z" % i, "seconds": 1.5 + i, "detail": {"path": "/opt/secret/place", "token": "tok-abc"}}
            for i, s in enumerate(act.STEP_ORDER[:n])]


def rows(page):
    return re.findall(r'<li class="(\w+)">.*?</span><span>(.*?) <span class="st">\((.*?)\)</span></span><span class="t">(.*?)</span></li>', page)


def test_the_page_lists_every_step_with_its_state_and_time():
    page = act.maintenance_html("upgrading", 1_700_000_000, 7, 9, 60, CID, steps=done(6), step="restarting", step_started_at="2026-12-03T22:07:31Z")
    r = rows(page)
    assert [x[1] for x in r] == [act.STEP_LABEL[s] for s in act.STEP_ORDER]
    assert [x[0] for x in r] == ["done"] * 6 + ["now"] + ["later"] * 2
    assert [x[2] for x in r] == ["done"] * 6 + ["in progress"] + ["waiting"] * 2          # the state is in words, not only a mark
    assert r[0][3] == "1.5 s" and r[5][3] == "6.5 s" and r[6][3] == "since 22:07:31 UTC" and r[7][3] == ""
    # how the list moves: no script. The refresh names "/" (no fragment): a refresh to an address with a fragment, which every
    # page of the application has, loads nothing in a browser, so the page would never change.
    assert '<meta http-equiv="refresh" content="5; url=/">' in page and 'content="5">' not in page
    assert "<script>" not in page and "<script src" not in page and "onload" not in page and "http" not in page.replace("http-equiv", "")


def test_the_data_block_carries_steps_times_and_the_reference_and_nothing_else():
    page = act.maintenance_html("backing_up", 1_700_000_000, 5, 9, 400, CID, steps=done(4), step="backup", step_started_at="2026-12-03T22:05:00Z")
    d = data_of(page)
    assert d == {"v": 1, "mode": "backing_up", "step": "backup", "step_no": 5, "step_total": 9, "expected_seconds": 400,
                 "started_at": "2023-11-14T22:13:20Z", "step_started_at": "2026-12-03T22:05:00Z", "reference": CID,
                 "steps_done": [{"step": s["step"], "at": s["at"], "seconds": s["seconds"]} for s in done(4)], "progress": None}
    assert "/opt/secret" not in page and "tok-abc" not in page                            # a step's details never reach the page


@pytest.mark.parametrize("mode", ["upgrading", "backing_up", "rolling_back", "restoring", "rolled_back", "restored", "needs_operator"])
def test_every_state_of_the_page_has_the_block_and_no_version(mode):
    page = act.maintenance_html(mode, 1_700_000_000, 7, 9, 60, CID, steps=done(6), step="restarting")
    assert data_of(page)["mode"] == mode
    assert not re.search(r"\b5\.\d+\.\d+\b", page)
    assert ("<ol class=\"steps\">" in page) == (mode != "needs_operator")                 # a stopped run shows what to do, not a moving list


def test_hostile_values_cannot_break_out_of_the_block_or_the_list():
    steps = [{"step": "backup", "at": "</script><script>alert(1)</script>", "seconds": "<b>"}, {"step": "</script>", "at": None, "seconds": 1},
             "not a dict", {"step": "staged", "at": "2026-12-03T22:00:00Z", "seconds": True}]
    page = act.maintenance_html("upgrading", 1_700_000_000, 7, 9, 60, "</script><img src=x>", steps=steps, step="</script>",
                                step_started_at="<script>x</script>")
    assert page.count("<script") == 1 and page.count("</script>") == 1 and "<img" not in page and "alert(1)" not in page
    d = data_of(page)
    assert d["reference"] is None and d["step"] is None and d["step_started_at"] is None
    assert d["steps_done"] == [{"step": "backup", "at": None, "seconds": None}, {"step": "staged", "at": "2026-12-03T22:00:00Z", "seconds": None}]


def test_without_steps_the_page_is_as_before_plus_an_empty_block():
    page = act.maintenance_html("upgrading", 1_700_000_000, 6, 9, 60)
    assert "<ol class=\"steps\">" not in page
    assert data_of(page)["steps_done"] == [] and data_of(page)["step"] is None


def test_a_real_run_writes_the_page_at_every_step_from_the_backup_on(m, monkeypatch):
    """The page an administrator's browser gets while the application is away moves through backup, switching, restarting and the
    health checks, each time with the steps before it marked done."""
    seen = []
    real = act.Updater.page

    def page(self, mode, step, expected=None):
        real(self, mode, step, expected)
        with open(self.cfg.maintenance_page, encoding="utf-8") as fh:
            seen.append(data_of(fh.read()))

    monkeypatch.setattr(act.Updater, "page", page)
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id=CID)) == "completed"
    # a page is also written when a step finishes (step null: it shows as done at once); the running steps come in order
    # (the backup's page is written again when its copy is complete and its check begins, and once more when the step's progress ends)
    running = [(d["mode"], d["step"]) for d in seen if d["step"]]
    assert running.count(("backing_up", "backup")) >= 2 and any((d.get("progress") or {}).get("stage") == "check" for d in seen)
    running = [r for k, r in enumerate(running) if k == 0 or r != running[k - 1]]
    assert running == [("backing_up", "backup"), ("upgrading", "switching"), ("upgrading", "restarting"), ("upgrading", "health_check")]
    order = act.STEP_ORDER
    for d in seen:
        if not d["step"]:
            assert d["steps_done"] and d["reference"] == CID
            continue
        assert d["reference"] == CID and d["step_started_at"]
        assert [s["step"] for s in d["steps_done"]] == order[:order.index(d["step"])]     # everything before the current step is done
        assert all(isinstance(s["seconds"], (int, float)) and s["at"] for s in d["steps_done"])
    assert all(d["expected_seconds"] == 0 for d in seen)                                  # no fixed estimate is ever written
    assert not (m.opt / "maintenance" / "active.html").exists()                           # and the page is gone when the run is over
    assert not (m.opt / "maintenance" / "active.html.tmp").exists()
