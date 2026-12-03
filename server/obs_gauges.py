"""5.59.0 System health, part 1: gauge readers, the 24-hour ring, trends and time-to-limit projections (spec 7.2).

Everything here reads the process's own counters. Nothing opens the archive database, makes a network call
or writes a file, so it is safe to run when the database is unavailable or the process is short of open files.
Standard library only. Python 3.9 compatible.

Interface for the 5.58.2 heartbeat and leak detector: that code can call `GaugeRing.add(name, value)` with its own
readings, or register a provider with `GaugeSampler.register(name, fn)`. The names used by this release are the keys
of `GAUGE_NAMES`.
"""
import collections
import os
import shutil
import stat
import threading
import time

try:  # not on Windows
    import resource
except ImportError:  # pragma: no cover
    resource = None

RING_SECONDS = 24 * 3600
SAMPLE_EVERY_S = 60
RING_MAX_POINTS = RING_SECONDS // SAMPLE_EVERY_S + 60

SHORT_WINDOW_S = 30 * 60
LONG_WINDOW_S = 6 * 3600
MIN_POINTS = 5
MIN_SPAN_S = 5 * 60

GAUGE_NAMES = (
    "open_fds", "fds_file", "fds_socket", "fds_pipe", "fds_database", "fds_other",
    "threads", "rss_bytes", "cpu_seconds", "db_connections",
    "db_size_bytes", "db_wal_size_bytes", "disk_free_bytes", "log_queue",
)


class GaugeRing(object):
    """One bounded series of (time, value) points per gauge, a point a minute, 24 hours."""

    def __init__(self, max_points=RING_MAX_POINTS):
        self._lock = threading.Lock()
        self._series = {}
        self._max = max_points

    def add(self, name, value, t=None):
        if value is None:
            return
        t = time.time() if t is None else t
        with self._lock:
            dq = self._series.get(name)
            if dq is None:
                dq = self._series[name] = collections.deque(maxlen=self._max)
            dq.append((float(t), float(value)))

    def series(self, name, window_s=None, now=None):
        now = time.time() if now is None else now
        with self._lock:
            dq = self._series.get(name)
            pts = list(dq) if dq else []
        if window_s is None:
            return pts
        cutoff = now - window_s
        return [p for p in pts if p[0] >= cutoff]

    def latest(self, name):
        with self._lock:
            dq = self._series.get(name)
            return dq[-1] if dq else None

    def names(self):
        with self._lock:
            return list(self._series)

    def sparkline(self, name, points=288, now=None):
        """The last 24 hours, thinned to at most `points` values (spec: 288 points at most)."""
        pts = self.series(name, RING_SECONDS, now)
        if len(pts) > points:
            step = len(pts) / float(points)
            pts = [pts[int(i * step)] for i in range(points)]
        return [round(v, 2) for _, v in pts]


# ---- least squares ---------------------------------------------------------------------------------
def slope_per_second(points):
    """Least-squares slope (units per second) of [(t, v), ...], or None when there are too few points or too short a span."""
    n = len(points)
    if n < MIN_POINTS:
        return None
    t0 = points[0][0]
    if points[-1][0] - t0 < MIN_SPAN_S:
        return None
    xs = [p[0] - t0 for p in points]
    ys = [p[1] for p in points]
    mx = sum(xs) / n
    my = sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    if den <= 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def _rising(points, slope, scale):
    """A slope counts as rising only when the rise over the window is material (not jitter):
    at least 3 units and at least 1% of `scale` (the limit, or the level when there is no limit)."""
    if slope is None or slope <= 0:
        return False
    span = points[-1][0] - points[0][0]
    rise = slope * span
    return rise >= 3 and rise >= 0.01 * max(scale, 1.0)


def trend_of(ring, name, now=None, limit=None):
    """'rising', 'steady' or 'falling' (None when there is not enough history)."""
    now = time.time() if now is None else now
    pts = ring.series(name, SHORT_WINDOW_S, now)
    slope = slope_per_second(pts)
    if slope is None:
        return None
    level = limit if limit else max((v for _, v in pts), default=1.0)
    if _rising(pts, slope, level):
        return "rising"
    if _rising([(t, -v) for t, v in pts], -slope, level):
        return "falling"
    return "steady"


def project_hours(ring, name, limit, now=None):
    """Hours until `name` reaches `limit` at the current rate, or None.

    Spec 7.2: a least-squares slope over the last 30 minutes and the last 6 hours; only when both rise does
    the item get a projection. The faster of the two slopes is used (early warning is the point).
    For the first half hour after a start the 6-hour window simply holds the same points as the short one."""
    now = time.time() if now is None else now
    if not limit or limit <= 0:
        return None
    short = ring.series(name, SHORT_WINDOW_S, now)
    long_ = ring.series(name, LONG_WINDOW_S, now)
    s1 = slope_per_second(short)
    s2 = slope_per_second(long_)
    if not (_rising(short, s1, limit) and _rising(long_, s2, limit)):
        return None
    current = short[-1][1]
    if current >= limit:
        return 0.0
    slope = max(s1, s2)
    return (limit - current) / slope / 3600.0


# ---- readers ---------------------------------------------------------------------------------------
def _fd_dir():
    for p in ("/proc/self/fd", "/dev/fd"):
        if os.path.isdir(p):
            return p
    return None


def read_fds():
    """(total, {kind: count}) of this process's open files, or (None, {}) where the OS offers no list.

    The directory listing itself holds one handle while it is read; it is not counted."""
    d = _fd_dir()
    if d is None:
        return None, {}
    try:
        names = os.listdir(d)
    except OSError:
        return None, {}
    kinds = {"file": 0, "socket": 0, "pipe": 0, "database": 0, "other": 0}
    total = 0
    for name in names:
        try:
            fd = int(name)
        except ValueError:
            continue
        try:
            mode = os.fstat(fd).st_mode
        except OSError:
            continue  # the listing's own handle, or one closed meanwhile
        total += 1
        if stat.S_ISSOCK(mode):
            kinds["socket"] += 1
        elif stat.S_ISFIFO(mode):
            kinds["pipe"] += 1
        elif stat.S_ISREG(mode):
            target = ""
            if d == "/proc/self/fd":
                try:
                    target = os.readlink(os.path.join(d, name))
                except OSError:
                    target = ""
            if target.endswith((".db", ".db-wal", ".db-shm", ".sqlite", "-wal", "-shm")):
                kinds["database"] += 1
            else:
                kinds["file"] += 1
        else:
            kinds["other"] += 1
    return total, kinds


def fd_limit():
    """The soft limit on open files, or None when there is none or the OS has no such limit."""
    if resource is None:
        return None
    try:
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (OSError, ValueError):
        return None
    if soft in (-1, getattr(resource, "RLIM_INFINITY", -1)) or soft > 10 ** 9:
        return None
    return int(soft)


def thread_count():
    """Live threads in this process (a function of its own so a test can fix the host-dependent reading)."""
    return threading.active_count()


def cpu_seconds():
    """CPU time this process has used (a function of its own so a test can fix the host-dependent reading)."""
    return time.process_time()


def read_rss_bytes():
    try:
        with open("/proc/self/statm") as fh:
            pages = int(fh.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError, AttributeError):
        pass
    if resource is not None:  # macOS: the peak, not the current value (the OS gives no cheaper reading)
        try:
            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            import sys
            return int(rss) if sys.platform == "darwin" else int(rss) * 1024
        except (OSError, ValueError):
            return None
    return None


def memory_limit_bytes():
    """The service's memory limit from its control group, when one is set (None otherwise)."""
    for p in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            with open(p) as fh:
                raw = fh.read().strip()
        except OSError:
            continue
        if raw.isdigit() and int(raw) < 2 ** 55:
            return int(raw)
    return None


def disk_reading(path):
    """(free, total, free_inodes, total_inodes) of the volume holding `path`; None entries when unreadable."""
    try:
        du = shutil.disk_usage(path)
        free, total = du.free, du.total
    except OSError:
        return None, None, None, None
    ifree = itotal = None
    if hasattr(os, "statvfs"):
        try:
            sv = os.statvfs(path)
            ifree, itotal = sv.f_favail, sv.f_files
        except OSError:
            pass
    return free, total, ifree, itotal


def file_size(path):
    try:
        return os.stat(path).st_size
    except OSError:
        return None


class GaugeSampler(object):
    """Reads every gauge once and puts the readings in the ring. Providers are plain callables returning a number
    (or None): the 5.58.2 heartbeat registers its own, a test registers fakes."""

    def __init__(self, ring, data_dir_fn=None, db_path_fn=None):
        self.ring = ring
        self._providers = {}
        self._data_dir_fn = data_dir_fn
        self._db_path_fn = db_path_fn
        self.last = {}

    def register(self, name, fn):
        self._providers[name] = fn

    def sample(self, now=None):
        now = time.time() if now is None else now
        readings = {}
        total, kinds = read_fds()
        if total is not None:
            readings["open_fds"] = total
            for k, v in kinds.items():
                readings["fds_" + k] = v
        readings["threads"] = thread_count()
        readings["rss_bytes"] = read_rss_bytes()
        try:
            readings["cpu_seconds"] = cpu_seconds()
        except OSError:
            pass
        if self._db_path_fn:
            try:
                p = self._db_path_fn()
                readings["db_size_bytes"] = file_size(p)
                readings["db_wal_size_bytes"] = file_size(p + "-wal") or 0
            except Exception:
                pass
        if self._data_dir_fn:
            try:
                readings["disk_free_bytes"] = disk_reading(self._data_dir_fn())[0]
            except Exception:
                pass
        for name, fn in list(self._providers.items()):
            try:
                readings[name] = fn()
            except Exception:
                readings[name] = None
        for name, value in readings.items():
            self.ring.add(name, value, now)
        self.last = {k: v for k, v in readings.items() if v is not None}
        return self.last
