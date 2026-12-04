"""5.60.0: a restore replaces the archive AND its write-ahead files as one set.

SQLite keeps part of a database in two files beside it (`-wal`, the write-ahead log, and `-shm`, its index). They belong to one
generation of the main file. A `-wal` left beside a different main file is replayed onto it at the next open and damages it
("How To Corrupt An SQLite Database File": a mismatched write-ahead log). Both restore paths (the operator's `ocw-updater restore`
and the automatic restore after a damaged archive) therefore move the old main file with its `-wal` and `-shm`, check that neither
name is left, and only then put the backup in place. The backup itself must be one self-contained file.

The lab finding that led here (an archive that read "malformed" after an operator restore) was traced to the lab's deliberately
faulty old build, not to the restore: see the changelog. These tests pin what the restore must keep doing, and the two gaps found
while reading it (a link named `-wal` was not moved; nothing checked that the names were really gone).
"""
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

import updater_fakes as uf
import ocw_host
from updater_fakes import act

REPO = Path(__file__).resolve().parent.parent
SIDE = ("-wal", "-shm")


@pytest.fixture
def m(tmp_path):
    m = uf.Machine(tmp_path)
    conn = sqlite3.connect(m.db)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE big (id INTEGER PRIMARY KEY, who TEXT, blob TEXT)")
    conn.executemany("INSERT INTO big (who, blob) VALUES (?, ?)", [("u%d" % (i % 9), "x" * 300) for i in range(6000)])
    conn.commit()
    conn.close()
    return m


def _applied(m, version="5.47.0", cid="upg-ccdd0001"):
    m.build_release(version)
    m.put_artifacts(version)
    m.host.schema_on_start[version] = 10
    assert m.updater().apply(m.request(version, correlation_id=cid)) == "completed"


def _stale_side_files(m, tmp_path):
    """The -wal and -shm of ANOTHER generation of the archive, with committed pages in the log: what a server that died (or a
    failed start) leaves behind. Made from a copy, so the archive under test is not touched."""
    other = str(tmp_path / "other-generation.db")
    shutil.copyfile(m.db, other)
    conn = sqlite3.connect(other)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executemany("INSERT INTO big (who, blob) VALUES (?, ?)", [("later%d" % i, "y" * 300) for i in range(2000)])
    conn.execute("DELETE FROM big WHERE id % 3 = 0")
    conn.commit()
    stash = {ext: str(tmp_path / ("stale" + ext)) for ext in SIDE}
    for ext in SIDE:                                   # copied while the connection is open: the log is full, as after a kill
        shutil.copyfile(other + ext, stash[ext])
    conn.close()
    assert os.path.getsize(stash["-wal"]) > 100000
    return stash


def _at_first_start(m):
    """Records which archive files lie at the live path when the services are next started (the fake start opens the archive
    through SQLite, which tidies side files itself, so this is read just before)."""
    seen = []
    orig = m.host._start_unit

    def start(unit):
        if not seen:
            seen.append(sorted(n for n in os.listdir(m.data) if n in ("audit_store.db", "audit_store.db-wal", "audit_store.db-shm")))
        return orig(unit)
    m.host._start_unit = start
    return seen


def _in_use(real):
    """move_archive_aside as it goes when another program still has the archive open: the archive has a side file of its own, and a
    write-ahead log is back at its name as soon as the set has been moved."""
    def in_use(db, aside, move=os.replace):
        Path(db + "-shm").write_bytes(b"the side file of the archive in place")

        def mv(a, b):
            move(a, b)
            if a == db + "-shm":
                Path(db + "-wal").write_bytes(b"recreated by a program that still has the archive open")
        return real(db, aside, move=mv)
    return in_use


def _plant(m, stash, which):
    for ext in which:
        shutil.copyfile(stash[ext], m.db + ext)


def _sound_and_alone(m, rows):
    for ext in SIDE:
        assert not os.path.lexists(m.db + ext), "a %s was left beside the restored archive" % ext
    conn = sqlite3.connect(m.db)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT COUNT(*) FROM big").fetchone()[0] == rows
        assert conn.execute("SELECT COUNT(*) FROM big WHERE who LIKE 'later%'").fetchone()[0] == 0   # nothing replayed from the stale log
    finally:
        conn.close()


# --- the operator's restore -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("which", [("-wal",), ("-shm",), ("-wal", "-shm")])
def test_the_operator_restore_moves_stale_side_files_aside_with_the_archive(m, tmp_path, which):
    _applied(m)
    _plant(m, _stale_side_files(m, tmp_path), which)
    assert m.updater().restore_action("cli:tester") == "restored"
    _sound_and_alone(m, 6000)
    aside = str(m.data / m.read_state()["moved_aside"])
    assert os.path.exists(aside)
    for ext in which:                                  # moved, never deleted
        assert os.path.exists(aside + ext)


def test_the_operator_restore_moves_a_link_named_like_the_write_ahead_log(m, tmp_path):
    """A link is not followed and not left: SQLite would open whatever it points at as this archive's log."""
    _applied(m)
    os.symlink(str(tmp_path / "nowhere"), m.db + "-wal")
    assert m.updater().restore_action("cli:tester") == "restored"
    _sound_and_alone(m, 6000)
    assert not os.path.exists(tmp_path / "nowhere")


def test_the_operator_restore_is_not_done_while_another_program_still_has_the_archive_open(m, tmp_path, monkeypatch, capsys):
    """A write-ahead file that is back at its name right after it was moved: something still has the archive open. Nothing is
    replaced, the archive that was in place is in place again, and the run says so."""
    _applied(m)
    conn = sqlite3.connect(m.db)
    conn.execute("INSERT INTO events (who, what) VALUES ('later@example.com', 'after')")
    conn.commit()
    conn.close()
    monkeypatch.setattr(act, "move_archive_aside", _in_use(act.move_archive_aside))
    seen = _at_first_start(m)
    assert m.updater().restore_action("cli:tester") == "failed"
    assert seen == [["audit_store.db", "audit_store.db-shm"]]   # started on the archive that was in place and its own side file; no stray log
    st = m.read_state()
    assert st["result"] == "failed" and st["reason_code"] == "environment_unexpected"
    assert "The restore was not done" in st["reason_text"] and "another program has the archive open" in st["reason_text"]
    assert "restore --confirm RESTORE" in st["next_step"]
    assert not os.path.lexists(m.db + "-wal") and not os.path.exists(m.db + ".restoring")
    conn = sqlite3.connect(m.db)
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 51               # the archive that was in place, not the backup
    conn.close()
    assert m.host.units["opa-compliance-wizard"]["ActiveState"] == "active"
    assert not os.path.exists(m.opt / "maintenance" / "active.html")


def test_moving_the_archive_aside_puts_everything_back_when_a_move_fails(tmp_path):
    db, aside = str(tmp_path / "a.db"), str(tmp_path / "moved.db")
    for ext in ("",) + SIDE:
        Path(db + ext).write_text("mine" + ext)

    def mv(a, b):
        if a.endswith("-shm"):
            raise OSError(5, "Input/output error")
        os.replace(a, b)
    with pytest.raises(OSError):
        act.move_archive_aside(db, aside, move=mv)
    assert [Path(db + ext).read_text() for ext in ("",) + SIDE] == ["mine", "mine-wal", "mine-shm"]
    act.move_archive_aside(db, aside)
    assert not any(os.path.lexists(db + ext) for ext in ("",) + SIDE)
    assert [Path(aside + ext).read_text() for ext in ("",) + SIDE] == ["mine", "mine-wal", "mine-shm"]


def test_the_interrupted_operator_restore_puts_the_side_files_back_with_the_archive(m, tmp_path):
    _applied(m)
    _plant(m, {"-wal": __file__, "-shm": __file__}, SIDE)
    m.env["OCW_UPDATER_FAULT"] = "kill_at:restore_swap"
    with pytest.raises(act.Killed):
        m.updater().restore_action("cli:tester")
    assert not any(os.path.lexists(m.db + ext) for ext in ("",) + SIDE)      # the whole set is aside, nothing half-moved
    m.env.pop("OCW_UPDATER_FAULT")
    seen = _at_first_start(m)
    assert m.updater().resume() == "failed"
    assert seen == [["audit_store.db", "audit_store.db-shm", "audit_store.db-wal"]]     # and the whole set comes back


# --- the automatic restore --------------------------------------------------------------------------------------------------------

def _deep_run_with(m, monkeypatch, plant, cid):
    """An upgrade whose archive is damaged deep in the file right after the old version stopped; `plant` runs when the automatic
    restore is about to move the damaged archive aside (what lies beside it at that moment is what matters)."""
    real = act.move_archive_aside

    def planted(db, aside, move=os.replace):
        plant()
        return real(db, aside, move=move)
    if plant is not None:
        monkeypatch.setattr(act, "move_archive_aside", planted)
    m.quiet_app()
    m.env["OCW_UPDATER_FAULT"] = "deep_damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    return m.updater().apply(m.request("5.47.0", correlation_id=cid))


@pytest.mark.parametrize("which", [("-wal",), ("-shm",), ("-wal", "-shm")])
def test_the_automatic_restore_moves_stale_side_files_aside_with_the_damaged_archive(m, tmp_path, monkeypatch, which):
    stash = _stale_side_files(m, tmp_path)
    assert _deep_run_with(m, monkeypatch, lambda: _plant(m, stash, which), "upg-00005660") == "rolled_back"
    st = m.read_state()
    assert st["reason_code"] == "archive_restored" and st["archive"]["state"] == "restored"
    _sound_and_alone(m, 6000)
    aside = st["damaged_aside"]["to"]
    assert os.path.exists(aside)                       # the damaged copy is kept, with whatever lay beside it
    for ext in which:
        assert os.path.exists(aside + ext)


def test_the_automatic_restore_stops_for_an_operator_while_the_archive_is_still_open_elsewhere(m, tmp_path, monkeypatch):
    monkeypatch.setattr(act, "move_archive_aside", _in_use(act.move_archive_aside))
    assert _deep_run_with(m, monkeypatch, None, "upg-00005661") == "failed_needs_operator"
    st = m.read_state()
    assert st["reason_code"] == "archive_damaged" and "another program has the archive open" in st["operator_reason"]
    assert os.path.exists(m.db) and not os.path.lexists(m.db + "-wal") and not os.path.exists(m.db + ".restoring")
    assert m.host.units["opa-compliance-wizard"]["ActiveState"] != "active"          # nothing was started on the damaged archive


# --- the backup is one self-contained file ---------------------------------------------------------------------------------------

def test_the_backup_of_a_write_ahead_archive_is_one_file_with_everything_in_it(m, tmp_path):
    """The archive has committed pages only in its log (never folded in) while the backup is made: the copy still holds them, and
    no -wal or -shm is left beside the copy."""
    conn = sqlite3.connect(m.db)
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executemany("INSERT INTO big (who, blob) VALUES (?, ?)", [("inlog%d" % i, "z" * 300) for i in range(1500)])
    conn.commit()
    assert os.path.getsize(m.db + "-wal") > 100000
    dst = str(tmp_path / "copy.db")
    res = ocw_host.backup(m.db, dst)
    conn.close()
    assert res["ok"] and res["integrity_check"] == "ok"
    assert not os.path.lexists(dst + "-wal") and not os.path.lexists(dst + "-shm")
    alone = str(tmp_path / "alone" / "copy.db")        # the main file by itself, as the updater keeps it
    os.makedirs(os.path.dirname(alone))
    shutil.copyfile(dst, alone)
    chk = sqlite3.connect("file:%s?immutable=1" % alone, uri=True)
    assert chk.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert chk.execute("SELECT COUNT(*) FROM big").fetchone()[0] == 7500
    chk.close()


def test_a_copy_with_a_filled_write_ahead_log_beside_it_is_not_self_contained(m, tmp_path):
    stash = _stale_side_files(m, tmp_path)
    copy = str(tmp_path / "copy.db")
    shutil.copyfile(m.db, copy)
    assert ocw_host._side_files_pending(copy) == ""
    shutil.copyfile(stash["-wal"], copy + "-wal")
    shutil.copyfile(stash["-shm"], copy + "-shm")
    assert "write-ahead log with content" in ocw_host._side_files_pending(copy)
    assert os.path.exists(copy + "-wal")               # left for whoever looks into it
    os.unlink(copy + "-wal")
    Path(copy + "-wal").write_bytes(b"")
    assert ocw_host._side_files_pending(copy) == ""    # empty leftovers are removed
    assert not os.path.exists(copy + "-wal") and not os.path.exists(copy + "-shm")


# --- the manual steps ---------------------------------------------------------------------------------------------------------------

def test_the_manual_restore_steps_move_the_side_files_and_stop_if_one_is_left():
    doc = (REPO / "docs" / "troubleshooting.md").read_text(encoding="utf-8")
    steps = doc.split("## Restore a backup by hand", 1)[1].split("\n## ", 1)[0]
    move = next(ln for ln in steps.splitlines() if ln.startswith("sudo mkdir -p /root/ocw-damaged"))
    for name in ('"$D"/audit_store.db ', '"$D"/audit_store.db-wal', '"$D"/audit_store.db-shm'):
        assert name in move + " ", name
    assert steps.index("audit_store.db-wal") < steps.index("sudo install -o ocw")        # before the good file goes in
    assert "must print nothing" in steps and "do not go on" in steps
