"""5.72.0 G11 and G14: an upgrade to 5.72.0 from 5.71.0, from 5.70.0 and from 5.69.0 (a skipped upgrade) leaves root's backup key file, the backup folder and
the backups byte for byte as they were; a rollback to the earlier version leaves them in place, unused, and that version is the one serving. There is no
schema change in 5.72.0, so the machine stands for each start version. Only systemd and the network are faked (updater_fakes.Machine). Check material
(backup-check.key, the check MACs, the check codes) is absent from the destination, the index, the backup set and the pre-upgrade copies (G14)."""
import hashlib
import json
import os

import pytest

import updater_fakes as uf
import ocw_backupkeys as bk

ACTOR = {"actor": "cli:admin", "actor_uid": 1000, "loginuid": "1000"}
START_VERSIONS = ["5.71.0", "5.70.0", "5.69.0"]
CHECK_SECRET = b"check-secret-0123456789abcdef-0123456789abcdef"
CODE = "ABCDE-FGHJK"
MAC = hashlib.sha256(CHECK_SECRET + CODE.encode()).hexdigest()      # what the app keeps in its state for a code (R2 L10: a real value to look for)


def _recipient():
    from server import age_lite as al
    try:
        al.probe()
    except al.PQUnavailable:
        pytest.skip("no ML-KEM in this Python's cryptography (the suite runs on 51.0.1)")
    return al.recipient_from_seed(os.urandom(32))


def _tree_hashes(*roots):
    out = {}
    for root in roots:
        for dp, _d, fs in os.walk(root):
            for f in fs:
                p = os.path.join(dp, f)
                out[p] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    return out


@pytest.fixture(params=START_VERSIONS)
def machine(request, tmp_path):
    m = uf.Machine(tmp_path / "machine", version=request.param)
    m.started_from = request.param
    updater = str(m.opt / "updater")
    m.store = bk.Store(updater, owner=None)
    m.dest = str(tmp_path / "backups")
    os.mkdir(m.dest, 0o700)
    m.store.add_key(_recipient(), "Cabinet", ACTOR)
    m.store.set_destination(m.dest, ACTOR, os.geteuid(), strict=False)
    m.names = ["ocw-backup-20261201T020000Z.tar.gz.age", "ocw-backup-20261202T020000Z.tar.gz.age"]
    for n in m.names:
        open(os.path.join(m.dest, n), "wb").write(os.urandom(2048))
        open(os.path.join(m.dest, n + ".sha256"), "w").write("%s  %s\n" % ("0" * 64, n))
    json.dump({"schema": 1, "backups": [{"name": n, "bytes": 2048, "sha256": "0" * 64, "created": "2026-12-01T02:00:00Z", "fingerprints": [], "stanzas": 1,
                                         "readback_ok": True, "result": "ok"} for n in m.names]}, open(os.path.join(m.dest, "backups-index.json"), "w"))
    open(str(m.data / "backup-check.key"), "wb").write(CHECK_SECRET)
    open(str(m.data / "backup-app-state.json"), "w").write(json.dumps({"schema": 1, "real_check_codes": {m.names[0]: {"salt": "00", "mac": MAC, "attempts": 0}}}))
    m.guarded = [updater + "/backup-keys.json", updater + "/backup-keys-history.jsonl", str(m.data / "backup-check.key"), str(m.data / "backup-app-state.json")]
    m.build_release("5.72.0")
    m.put_artifacts("5.72.0")
    m.host.schema_on_start["5.72.0"] = 18
    return m


def _snapshot(m):
    keys = str(m.opt / "updater" / "backup-keys.json")
    out = _tree_hashes(m.dest)
    for g in m.guarded + [keys]:                      # the key file, its history, the check secret and the app's state: none may change in an upgrade
        assert os.path.exists(g), g
        if os.path.isfile(g):
            out[g] = hashlib.sha256(open(g, "rb").read()).hexdigest()
    return out


def _nothing_secret_outside_the_app_state(m):
    """G14: the check secret and any code are not in the destination, the index or any pre-upgrade copy."""
    for root in (m.dest, str(m.data / "upgrade")):
        for dp, _d, fs in os.walk(root):
            for f in fs:
                if f in ("backup-check.key", "backup-app-state.json") or f.startswith("backup-app-state.json."):
                    raise AssertionError("%s found in %s" % (f, dp))
                blob = open(os.path.join(dp, f), "rb").read()
                assert CHECK_SECRET not in blob and CODE.encode() not in blob and MAC.encode() not in blob, os.path.join(dp, f)


def test_upgrade_to_5720_leaves_the_key_file_the_backups_and_the_index_untouched(machine):
    m = machine
    before = _snapshot(m)
    assert len(before) >= 6
    assert m.updater().apply(m.request("5.72.0", correlation_id="upg-bb720001")) == "completed"
    assert _snapshot(m) == before
    assert os.readlink(m.opt / "current") == "releases/5.72.0"
    _nothing_secret_outside_the_app_state(m)
    from server import backup_keys
    view, _seen = backup_keys.load(str(m.opt / "updater" / "backup-keys.json"), None, os.geteuid(), from_dir=str(m.root), validate=False)
    assert view.ok and view.destination == m.dest and len(view.keys) == 1


def test_rollback_to_the_earlier_version_leaves_them_in_place_unused_and_that_version_serving(machine):
    m = machine
    before = _snapshot(m)
    assert m.updater().apply(m.request("5.72.0", correlation_id="upg-bb720002")) == "completed"
    assert m.updater().rollback_action("cli:tester") == "rolled_back"
    assert os.readlink(m.opt / "current") == "releases/%s" % m.started_from
    assert m.host.serving["opa-compliance-wizard"] == m.started_from
    assert _snapshot(m) == before
    _nothing_secret_outside_the_app_state(m)


def test_a_failed_upgrade_rolls_back_and_leaves_them_in_place(machine):
    m = machine
    before = _snapshot(m)
    m.env["OCW_UPDATER_FAULT"] = "health_fail"
    assert m.updater().apply(m.request("5.72.0", correlation_id="upg-bb720003")) == "rolled_back"
    assert m.host.serving["opa-compliance-wizard"] == m.started_from
    assert _snapshot(m) == before


def test_the_pre_upgrade_copies_never_hold_check_material(machine):
    m = machine
    assert m.updater().apply(m.request("5.72.0", correlation_id="upg-bb720004")) == "completed"
    up = str(m.data / "upgrade")
    found = [os.path.join(dp, f) for dp, _d, fs in os.walk(up) for f in fs]
    assert not [p for p in found if "backup-check" in p or "backup-keys" in p or "backup-app-state" in p or p.endswith(".age")]
    _nothing_secret_outside_the_app_state(m)
