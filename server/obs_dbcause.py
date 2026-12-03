"""5.59.0 (drill follow-up): why the archive database would not open or write.

SQLite says "unable to open database file" for a missing file, a file owned by another account, a read-only volume, a full disk and a
process out of open files; the 5.58.2 drill could not tell them apart. `diagnose()` checks them in a fixed order with plain stat and
access calls (it opens nothing, so it works when the process is out of file handles) and returns one `cause` from
obs_schema.DB_CAUSES plus a few facts (counts and a file mode, never a path or an account name). `cause_of_exception()` maps an
exception to a cause for the log's `cause` field. Standard library only.
"""
import errno
import os
import sqlite3

CAUSE_TEXT = {
    "missing": "The archive database file is missing, or the folder it lives in is.",
    "permission_denied": "The archive database exists but this server's account cannot read or write it (another account owns it, or its mode is too tight).",
    "folder_not_writable": "The folder holding the archive database cannot be written by this server's account, so SQLite cannot create its journal files.",
    "read_only_volume": "The volume holding the archive database is mounted read-only.",
    "out_of_files": "The server has run out of open files, so the archive database cannot be opened.",
    "disk_full": "The disk holding the archive database is full.",
    "corrupt": "The archive database file is damaged.",
    "locked": "The archive database is locked by another process, and this server waited its full time for the lock.",
    "unknown": "The archive database could not be opened for a reason this check could not tell.",
}
WHAT_TO_DO = {
    "missing": "Restore the database from a backup (Backups and restore in the hosting guide), or check that the data folder is mounted.",
    "permission_denied": "Give the service account ownership of the database file and its -wal and -shm files, then restart.",
    "folder_not_writable": "Make the data folder writable by the service account, then restart.",
    "read_only_volume": "Remount the volume read-write (check the disk for errors first), then restart.",
    "out_of_files": "Restart the service, and check what lowered its open-file limit (the unit's LimitNOFILE, a resource-limit tool).",
    "disk_full": "Free space on the data volume, then run the integrity check.",
    "corrupt": "Stop the service and restore the newest good backup (Backups and restore in the hosting guide).",
    "locked": "Find what else holds the database (a backup tool, a command-line session, a second copy of the app) and stop it.",
    "unknown": "Download the diagnostics file and send it to support with the reference.",
}


def _db_path():
    try:
        import audit_store
        return audit_store._audit_db_path()
    except Exception:
        return None


def _fd_pressure():
    """(open, limit) when the process is within 10% of its open-file limit, else None."""
    try:
        import audit_store
        limit, used = audit_store.file_limit(), audit_store.open_file_count()
    except Exception:
        return None
    if limit and used is not None and used >= 0.9 * limit:
        return used, limit
    return None


def _euid():
    return os.geteuid() if hasattr(os, "geteuid") else None


def diagnose(path=None):
    """Returns (cause, facts). `facts` has only numbers, booleans and a file mode."""
    path = path or _db_path()
    facts = {}
    press = _fd_pressure()
    if press:
        facts.update(open_files=press[0], file_limit=press[1])
        return "out_of_files", facts
    if not path or path == ":memory:":
        return "unknown", facts
    folder = os.path.dirname(path) or "."
    try:
        st = os.stat(path)
    except FileNotFoundError:
        facts["folder_exists"] = os.path.isdir(folder)
        return "missing", facts
    except PermissionError:
        facts["folder_searchable"] = False
        return "permission_denied", facts
    except OSError:
        return "unknown", facts
    facts["file_mode"] = "%04o" % (st.st_mode & 0o7777)
    euid = _euid()
    if euid is not None:
        facts["file_owner_is_service_account"] = (st.st_uid == euid)
    try:
        stv = os.statvfs(folder)
        if stv.f_flag & getattr(os, "ST_RDONLY", 1):
            return "read_only_volume", facts
        if stv.f_bavail == 0:
            facts["free_bytes"] = 0
            return "disk_full", facts
    except (OSError, AttributeError):
        pass
    if not (os.access(path, os.R_OK) and os.access(path, os.W_OK)):
        return "permission_denied", facts
    facts["folder_writable"] = os.access(folder, os.W_OK | os.X_OK)
    if not facts["folder_writable"]:
        return "folder_not_writable", facts
    return "unknown", facts


def cause_of_exception(exc):
    """The `cause` for an archive failure, or None when the exception is not about the archive."""
    text = str(exc).lower()
    if isinstance(exc, sqlite3.Error):
        if "locked" in text or "busy" in text:
            return "locked"
        if "malformed" in text or "not a database" in text or "corrupt" in text:
            return "corrupt"
        if "disk is full" in text or "database or disk is full" in text:
            return "disk_full"
        if "too many open files" in text:
            return "out_of_files"
        if "unable to open database file" in text or "readonly" in text or "read-only" in text:
            return diagnose()[0]
        return None
    if isinstance(exc, OSError):
        if exc.errno in (errno.EMFILE, errno.ENFILE):
            return "out_of_files"
        if exc.errno == errno.ENOSPC:
            return "disk_full"
        if exc.errno in (errno.EACCES, errno.EPERM) and _db_path() and str(getattr(exc, "filename", "") or "").startswith(_db_path() or "\0"):
            return "permission_denied"
    return None


def check_file(path=None):
    """5.59.0 (drill round 3): really OPENS the archive file and reads its first page, as this server's account (through SQLite: see below). The per-minute self-check
    uses it, because a file made unreadable (owned by root, mode 0000, as after a restore run with sudo) is not noticed by the connections
    the server already holds open, and the next restart would not start. Returns (ok, cause, facts); `facts` has the file mode and
    whether this account owns the file (never a path or an account name). It writes nothing and changes nothing."""
    path = path or _db_path()
    facts = {}
    if not path or path == ":memory:":
        return True, None, facts
    try:
        st = os.stat(path)
        facts["file_mode"] = "%04o" % (st.st_mode & 0o7777)
        euid = _euid()
        if euid is not None:
            facts["file_owner_is_service_account"] = (st.st_uid == euid)
    except FileNotFoundError:
        facts["folder_exists"] = os.path.isdir(os.path.dirname(path) or ".")
        return False, "missing", facts
    except OSError as exc:
        return False, ("permission_denied" if isinstance(exc, PermissionError) else "unknown"), facts
    # 5.59.2: the file is opened THROUGH SQLite, never with open()/os.open(). On POSIX, closing ANY descriptor of a file drops every
    # lock this process holds on that file (fcntl locks belong to the process, not the descriptor), SQLite's own included. 5.59.0
    # opened and closed the archive here every minute; that silently released the locks of the server's connections, and the next
    # process to open the archive (the updater's backup) then removed the write-ahead log under the running server (the damaged
    # archive of 2026-12-03). SQLite keeps its own descriptors until no lock is held, so a connection is safe. It is still a real
    # open(2) as this account, and reading the schema makes SQLite check the file header.
    conn = None
    try:
        uri = "file:%s?mode=rw" % path.replace("%", "%25").replace("?", "%3f").replace("#", "%23")
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.Error as exc:
        cause = cause_of_exception(exc)
        if cause == "locked":
            pass                                      # busy, so it opened: the lock check reports a long lock, not this one
        elif not os.access(path, os.R_OK):
            return False, "permission_denied", facts
        else:
            return False, (cause or "unknown"), facts
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    if not os.access(path, os.W_OK):
        return False, "permission_denied", facts      # readable but not writable: every write would fail
    for suffix in ("-wal", "-shm"):                   # the write-ahead files of an open database must be usable too
        side = path + suffix
        if os.path.exists(side) and not os.access(side, os.R_OK | os.W_OK):
            facts["side_file_not_usable"] = suffix[1:]
            return False, "permission_denied", facts
    return True, None, facts


def file_sentence(cause, facts):
    """The reading for a failed file check: the cause in plain words, with what is wrong with the file (owner and mode against this account)."""
    base = {
        "permission_denied": "The archive file cannot be read or written by this server's account",
        "missing": "The archive file is missing",
        "corrupt": "The archive file is not a valid database",
    }.get(cause) or "The archive file cannot be opened (%s)" % (cause or "unknown")
    bits = []
    if facts.get("file_owner_is_service_account") is False:
        bits.append("owned by another account")
    elif facts.get("file_owner_is_service_account") is True and cause == "permission_denied":
        bits.append("owned by this account")
    if facts.get("file_mode"):
        bits.append("mode %s" % facts["file_mode"])
    if facts.get("side_file_not_usable"):
        bits.append("its %s file cannot be used" % facts["side_file_not_usable"])
    return base + (" (%s)" % ", ".join(bits) if bits else "") + ". It is read by the next start and by every new connection."


def sentence(cause):
    return CAUSE_TEXT.get(cause, CAUSE_TEXT["unknown"])


def what_to_do(cause):
    return WHAT_TO_DO.get(cause, WHAT_TO_DO["unknown"])
