#!/bin/sh
# -*- coding: utf-8 -*-
"true" '''\'
# ---------------------------------------------------------------------
# Polyglot launcher: this file is BOTH a shell script and a Python
# script. Run it as   ./omnilog_gui.py [...]   and this shell block
# picks the best Python on the host (python3 preferred, 2.6 minimum)
# and re-executes the file with it. When invoked with a python
# interpreter directly, Python parses this block as harmless strings.
# ---------------------------------------------------------------------
for p in python3 python2.7 python2.6 python2 python; do
    P=`command -v "$p" 2>/dev/null` || continue
    if "$P" -c "import sys; sys.exit(sys.version_info < (2, 6))" 2>/dev/null; then
        exec "$P" "$0" "$@"
    fi
done
echo "[ERR ] no usable python (need >= 2.6) found on this host" >&2
exit 2
'''
# =====================================================================
#  omnilog_gui.py  -  Web GUI for OmniLog Analyzer
# =====================================================================
#  Author : GTAC
#  Purpose: Single-file, Python3-STDLIB-ONLY web interface that wraps
#           the existing collector (collect.sh / fetch_logs.sh /
#           slice_logs.py). Drop it next to collect.sh on the
#           monitoring node and run:
#
#               python3 omnilog_gui.py
#
#           then open  http://<monitoring-node>:8088/  in a browser
#           ON YOUR DESKTOP (the server itself needs no browser), or
#           run fully inside the SSH terminal with:
#
#               python3 omnilog_gui.py --tui
#
#  Design rules (same as the collector):
#    * AIR-GAP SAFE  : zero third-party packages; pure stdlib.
#    * LOW PROD IMPACT: everything run on a remote server is
#                      READ-ONLY -- echo / test -d / find / grep /
#                      cp / scp (via fetch_logs.sh), tail -F (live
#                      tail), and a short-lived engine (filter_logs.py,
#                      analytics_agent.py, raw_slice.py) working inside
#                      its own `mktemp -d`, removed in a `finally:`.
#                      All of it under nice -n 10 + ionice -c3, so it
#                      loses to the production application. Nothing is
#                      installed; nothing is left running.
#                      See docs/NE-SAFETY.md for the full inventory.
#    * LOW LOCAL IMPACT: fetch & slice jobs run under `nice -n 10`
#                      (+ ionice idle class when available); searches
#                      are capped by hits / files / time.
#    * READ-ONLY     : never modifies remote state. Local config
#                      edits always write a timestamped .bak first.
#
#  Options:
#    --dir DIR     Collector directory (default: directory of this file)
#    --port N      Listen port             (default 8088)
#    --bind ADDR   Bind address            (default 0.0.0.0)
#    --token T     Fixed access token      (default: random per start)
#    --no-auth     Disable token auth (use only on a trusted host)
#    --tui         Interactive TERMINAL mode (menus in the SSH session;
#                  no web server, no browser anywhere)
# =====================================================================
from __future__ import print_function
import base64
import errno
import fnmatch
import gzip
import json
import multiprocessing
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timedelta

PY2 = sys.version_info[0] == 2
if PY2:
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer  # novermin
    from SocketServer import ThreadingMixIn  # novermin
    from urlparse import urlparse, parse_qs  # novermin
    from Cookie import SimpleCookie  # novermin
    from pipes import quote as shquote  # novermin
    input_func = raw_input            # noqa: F821  # novermin
    text_type = unicode               # noqa: F821  # novermin
else:
    from http.server import BaseHTTPRequestHandler, HTTPServer  # novermin
    from socketserver import ThreadingMixIn  # novermin
    from urllib.parse import urlparse, parse_qs  # novermin
    from http.cookies import SimpleCookie  # novermin
    from shlex import quote as shquote  # novermin
    input_func = input
    text_type = str

# Drop-privilege target: when the GUI runs as root (the "bind" service),
# subprocesses (filter/collect/discover/slice) are run AS this user so the
# heavy work and its output files stay owned by the normal account (alepo),
# not root. Set from --run-as. None = run subprocesses as the GUI's own user.
WORKER_USER = None

# HTTPS: set in main() when --cert is given; used for the Secure cookie flag
# and the printed URL scheme.
TLS_ENABLED = False


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # A client disconnecting mid-response (broken pipe / reset) is normal
        # with browsers, polling and SSH tunnels -- don't dump a traceback.
        exc = sys.exc_info()[1]
        if isinstance(exc, (socket.error, IOError)) and getattr(
                exc, "errno", None) in (errno.EPIPE, errno.ECONNRESET,
                                        errno.ECONNABORTED):
            return
        HTTPServer.handle_error(self, request, client_address)

# ---------------------------------------------------------------------
# Globals / paths
# ---------------------------------------------------------------------
APP_NAME = "OmniLog Analyzer"
VERSION = "2.9.8"
try:                        # build stamp = THIS file's own mtime, so the header
    BUILD = time.strftime(  # can prove exactly which copy is running on the server
        "%Y-%m-%d %H:%M",
        time.localtime(os.path.getmtime(os.path.abspath(__file__))))
except Exception:
    BUILD = ""

SCRIPT_DIR = None      # collector dir (collect.sh lives here)
CONFIG_DIR = None

# Analytics window cap (seconds): protects the production nodes -- the on-NE
# scan reads every diameter/server-log line in the window, so keep it short.
ANALYTICS_MAX_S = 30 * 60

# Auto-shutdown deadline (epoch). Extensible at runtime from the GUI popup /
# /api/extend, unlike the old fixed sleep. enabled=False -> no auto-shutdown.
DEADLINE_LOCK = threading.Lock()
DEADLINE = {"at": 0.0, "enabled": False}

# Running analytics engines, keyed by the client-supplied run id -- lets the
# Stop button kill the real process group (ssh + on-NE agent die with it).
APROC_LOCK = threading.Lock()
ANALYTICS_PROCS = {}
ANALYTICS_STOPPED = set()
ANALYTICS_TIMEOUT_S = 900   # watchdog: no analytics run may exceed 15 min
SEARCH_TIMEOUT_S = 1200     # watchdog: no remote search may exceed 20 min
TOKEN = None
AUTH_ENABLED = True

MAX_SEARCH_HITS = 1000
MAX_SEARCH_FILES = 20000
MAX_SEARCH_SECONDS = 60
MAX_VIEW_BYTES = 262144          # 256 KB per file-view request
MAX_GZ_VIEW_BYTES = 52428800     # refuse to decompress .gz beyond 50 MB
MAX_TAILS = 5
JOB_LINE_CAP = 8000

JOBS = {}
JOBS_LOCK = threading.Lock()
JOB_SEQ = [0]
TAILS = {}
TAILS_LOCK = threading.Lock()

EDITABLE_CONFIGS = ["inventory.txt", "catalog.conf", "symptoms.conf",
                    "slicer.conf", "local_env.conf", "hostnames.conf"]


# ---------------------------------------------------------------------
# Py2.6 / Py3 compat helpers (monitoring nodes can be RHEL 5/6 with only
# python 2.6 -- no argparse, no secrets, no shutil.which, no subprocess
# timeouts. Everything below works on both lines.)
# ---------------------------------------------------------------------
DEVNULL_R = open(os.devnull, "rb")
DEVNULL_W = open(os.devnull, "wb")
if PY2:
    POPEN_TEXT = {"universal_newlines": True}
else:
    POPEN_TEXT = {"universal_newlines": True, "errors": "replace"}


def to_bytes(s):
    if isinstance(s, bytes):
        return s
    return s.encode("utf-8", "replace")


def to_text(s):
    """bytes -> unicode (replace); harmless on text."""
    if isinstance(s, bytes):
        return s.decode("utf-8", "replace")
    return s


def which(prog):
    try:
        return shutil.which(prog)  # novermin
    except AttributeError:
        for d in os.environ.get("PATH", "").split(os.pathsep):
            p = os.path.join(d, prog)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
        return None


def disk_usage_tuf(path):
    """(total, used, free) on py2.6+ and py3."""
    try:
        du = shutil.disk_usage(path)  # novermin
        return du.total, du.used, du.free
    except AttributeError:
        st = os.statvfs(path)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        return total, total - free, free


def rand_token(nbytes=12):
    tok = base64.urlsafe_b64encode(os.urandom(nbytes))
    return to_text(tok).rstrip("=")


def const_eq(a, b):
    a, b = to_bytes(a), to_bytes(b)
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(bytearray(a), bytearray(b)):
        r |= x ^ y
    return r == 0


def makedirs_p(path):
    if not os.path.isdir(path):
        try:
            os.makedirs(path)
        except OSError:
            pass


def topen(path):
    """Text-ish open: py3 with errors=replace, py2 plain (str ops work)."""
    if PY2:
        return open(path, "r")
    return open(path, "r", errors="replace")  # novermin


def gz_topen(path):
    if PY2:
        return gzip.open(path, "rb")
    return gzip.open(path, "rt", errors="replace")  # novermin


def run_cmd(cmd, timeout=None):
    """(rc, merged-output). Manual timeout (py2 has none); kills on expiry."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                stdin=DEVNULL_R, **POPEN_TEXT)
    except OSError as e:
        return 127, str(e)
    timer = None
    if timeout:
        def _kill():
            try:
                proc.kill()
            except OSError:
                pass
        timer = threading.Timer(timeout, _kill)
        timer.daemon = True
        timer.start()
    try:
        out = proc.communicate()[0]
    finally:
        if timer:
            timer.cancel()
    return proc.returncode, out or ""


def kill_proc(proc):
    try:
        proc.terminate()
    except OSError:
        pass
    for _ in range(10):
        if proc.poll() is not None:
            return
        time.sleep(0.2)
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait()
    except OSError:
        pass


def find_py3():
    """python3 for slice_logs.py; None -> use gawk slicer instead."""
    for c in ("python3", "python3.11", "python3.9", "python3.6"):
        p = which(c)
        if p:
            return p
    if sys.version_info >= (3, 6):
        return sys.executable
    return None


def uprint(s):
    """print() that never dies on odd bytes/unicode (old terminals)."""
    if PY2 and isinstance(s, text_type):
        s = s.encode("utf-8", "replace")
    try:
        print(s)
    except UnicodeEncodeError:
        print(s.encode("ascii", "replace").decode("ascii"))


def nice_prefix():
    """Low-priority prefix for heavy LOCAL subprocesses (fetch/slice)."""
    pre = []
    if which("nice"):
        pre += ["nice", "-n", "10"]
    if which("ionice"):
        pre += ["ionice", "-c", "3"]
    return pre


MAX_JOBS = 32   # absolute safety cap on parallelism (protects the target host)


def ncpu():
    """Best-effort logical CPU count (>=1). Take the MAX of os.cpu_count(), the
    scheduler-affinity set, and /proc/cpuinfo so a container/odd report doesn't
    hide cores."""
    cands = []
    try:
        c = os.cpu_count()
        if c:
            cands.append(c)
    except Exception:                                # noqa: BLE001
        pass
    try:
        cands.append(len(os.sched_getaffinity(0)))   # py3.3+, Linux
    except (AttributeError, OSError):
        pass
    try:
        with open("/proc/cpuinfo") as f:
            n = sum(1 for ln in f if ln.startswith("processor"))
        if n:
            cands.append(n)
    except OSError:
        pass
    return max(cands) if cands else 1


def clamp_jobs(n):
    """Coerce requested parallelism to 1..MAX_JOBS. Deliberately NOT capped at
    the core count: the fetch stage is network-IO-bound, so parallel scp speeds
    things up even on a 1-core collector; the slice pool just time-shares cores
    beyond ncpu (harmless). The user's explicit choice wins, up to MAX_JOBS."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return 1
    return max(1, min(n, MAX_JOBS))


def default_jobs():
    """Default parallelism: ~30% of the logical cores (>=1) -- a conservative
    starting point that leaves the box headroom. The GUI control overrides it
    at runtime."""
    return max(1, int(round(ncpu() * 0.30)))


# --- Global parallelism budget (caps TOTAL workers across ALL users) ---------
# clamp_jobs bounds a SINGLE request (1..MAX_JOBS) but does nothing about five
# users each starting a job at once. WORKER_BUDGET is the aggregate cap: the sum
# of parallel CPU workers handed to slice/search/trace across every session never
# exceeds it; anything over queues until slots free. The prod-facing scp stage is
# bounded separately, per host, by FETCH_PER_HOST. Both are tunable (env override
# > config/local_env.conf > ncpu-derived default) and retunable live from Settings.
WORKER_BUDGET_MAX = 256


def _cfg_int(env_key, conf_key, default, lo, hi):
    """env var > local_env.conf > default, coerced into [lo, hi]."""
    raw = os.environ.get(env_key)
    if raw is None or str(raw).strip() == "":
        raw = parse_local_env().get(conf_key, "")
    try:
        n = int(str(raw).strip())
    except (TypeError, ValueError):
        n = default
    return max(lo, min(n, hi))


def worker_budget_cfg():
    """Aggregate worker cap across ALL sessions. Default: one slot per core."""
    return _cfg_int("OMNILOG_WORKER_BUDGET", "WORKER_BUDGET",
                    ncpu(), 1, WORKER_BUDGET_MAX)


def fetch_per_host():
    """Max concurrent scp PER production host (all sessions combined). Network/
    remote-IO bound, so it is small and independent of the collector's cores."""
    return _cfg_int("OMNILOG_FETCH_PER_HOST", "FETCH_PER_HOST", 3, 1, MAX_JOBS)


class WorkerBudget(object):
    """Process-wide cap on the TOTAL parallel CPU workers in use at once.

    Each heavy stage reserves up to its requested worker count via grant() before
    running and releases when done; a request that would push the total past the
    budget blocks (queues) until slots free. Deadlock-free: every stage makes
    exactly ONE reservation for its whole lifetime, never nested, so a waiter is
    always eventually served."""

    def __init__(self, total):
        self._cv = threading.Condition()
        # notify_all (py3) vs notifyAll (py2.6); the camelCase alias is gone in
        # py3.10+, the snake_case one is absent on old 2.6 -- bind whichever exists.
        self._notify_all = getattr(self._cv, "notify_all", None) or self._cv.notifyAll
        self._total = max(1, int(total))
        self._used = 0
        self._waiting = 0

    def snapshot(self):
        with self._cv:
            return {"total": self._total, "used": self._used,
                    "free": max(0, self._total - self._used),
                    "waiting": self._waiting}

    def set_total(self, n):
        n = max(1, min(int(n), WORKER_BUDGET_MAX))
        with self._cv:
            self._total = n
            self._notify_all()           # new headroom may admit queued waiters
        return n

    def _acquire(self, want):
        try:
            want = int(want)
        except (TypeError, ValueError):
            want = 1
        want = max(1, want)
        with self._cv:
            want = min(want, self._total)      # one stage can't exceed the whole budget
            self._waiting += 1
            try:
                while self._used + want > self._total:
                    self._cv.wait()
                    want = min(want, self._total)   # total may shrink while waiting
            finally:
                self._waiting -= 1
            self._used += want
            return want

    def _release(self, got):
        with self._cv:
            self._used = max(0, self._used - int(got or 0))
            self._notify_all()

    def grant(self, want):
        """`with BUDGET.grant(n) as g:` -- g is the granted worker count (1..n),
        reserved for the block and released on exit."""
        return _Grant(self, want)


class _Grant(object):
    def __init__(self, budget, want):
        self._b = budget
        self._want = want
        self.got = 0

    def __enter__(self):
        self.got = self._b._acquire(self._want)
        return self.got

    def __exit__(self, *exc):
        self._b._release(self.got)
        return False


def _budget_note(job, stage, want, got):
    """Tell the user when a stage was throttled (queued) by the shared budget."""
    if not job or got >= want:
        return
    s = BUDGET.snapshot()
    job.log("[INFO]  %s: granted %d of %d worker slots (budget %d, %d in use%s)."
            % (stage, got, want, s["total"], s["used"],
               (", %d job(s) queued" % s["waiting"]) if s["waiting"] else ""))


_CPU_PREV = [None]   # last (total, idle) jiffies sample from /proc/stat


def cpu_percent():
    """Whole-box CPU utilisation 0-100 (None if unavailable). Deltas against
    the previous sample so polling it is cheap; the first call samples twice
    ~120ms apart to seed."""
    def _read():
        try:
            with open("/proc/stat") as f:
                parts = f.readline().split()
            vals = [float(x) for x in parts[1:]]
            # idle ONLY (NOT iowait): during scp the box is busy waiting on
            # IO, which should read as utilisation, not idle.
            idle = vals[3]
            return sum(vals), idle
        except Exception:                            # noqa: BLE001
            return None
    cur = _read()
    if cur is None:
        return None
    prev = _CPU_PREV[0]
    if prev is None:
        time.sleep(0.12)
        prev, cur = cur, (_read() or cur)
    _CPU_PREV[0] = cur
    d_total = cur[0] - prev[0]
    d_idle = cur[1] - prev[1]
    if d_total <= 0:
        return 0.0
    return max(0.0, min(100.0, 100.0 * (1.0 - d_idle / d_total)))


def proc_rss():
    """Resident memory of THIS collector process (bytes), best-effort."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except Exception:
        pass
    try:
        import resource
        r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return r if sys.platform == "darwin" else r * 1024
    except Exception:
        return None


def loadavg1():
    try:
        return round(os.getloadavg()[0], 2)
    except (OSError, AttributeError):
        return None


# ---------------------------------------------------------------------
# Config parsers (mirror the bash parsers in collect.sh)
# ---------------------------------------------------------------------
def parse_local_env():
    out = {"CUSTOMER_NAME": "", "OUTPUT_ROOT": "", "LOG_RETENTION_DAYS": "",
           "SHOW_SYMPTOM_MODE": "", "WORKER_BUDGET": "", "FETCH_PER_HOST": "",
           "AUTO_DISCOVER_APPS": "",
           "SHOW_COLLECT_TAB": "", "SHOW_LOCALTRACE_TAB": "",
           "SHOW_ANALYTICS": ""}
    p = os.path.join(CONFIG_DIR, "local_env.conf")
    if not os.path.isfile(p):
        return out
    with topen(p) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            if k in out:
                out[k] = v
    return out


def output_root():
    env = parse_local_env()
    root = env["OUTPUT_ROOT"] or os.path.join(SCRIPT_DIR, "logs")
    return root


def subsearch_dir():
    """Persistent home for saved Subscriber Search comprehensive logs."""
    d = os.path.join(output_root(), "subsearches")
    if not os.path.isdir(d):
        try:
            os.makedirs(d); chown_worker(d)
        except OSError:
            pass
    return d


def rawlog_dir():
    """Persistent home for retrieved RAW supporting logs.

    One sub-folder per search ("bundle"), holding one .tar.gz per node --
    each tarball containing the window-sliced raw files plus a manifest.
    Kept OUT of subsearches/ so the saved-search list stays text-only and
    the (potentially large) raw bundles can be pruned independently."""
    d = os.path.join(output_root(), "rawlogs")
    if not os.path.isdir(d):
        try:
            os.makedirs(d); chown_worker(d)
        except OSError:
            pass
    return d


# Saved-result kinds that can be downloaded from the Overview dashboard.
# ONE table instead of three near-identical endpoints: adding a new saved-item
# kind means adding a row here, not another branch in do_GET.
def saved_kinds():
    return {"subsearch": {"dir": subsearch_dir, "ext": ".txt",
                          "mime": "text/plain"},
            "analytics": {"dir": analytics_dir, "ext": ".json",
                          "mime": "application/json"},
            "syshealth": {"dir": syshealth_dir, "ext": ".json",
                          "mime": "application/json"}}


def saved_file_path(kind, name):
    """Resolve ONE saved result to a real path, or "" if it does not exist.

    Guarded on all three axes: the kind must be known, the name is reduced to
    a basename (so "../../etc/passwd" cannot escape), and the extension must
    match that kind -- a saved search is always .txt, never .json."""
    spec = saved_kinds().get((kind or "").strip())
    if not spec:
        return ""
    name = os.path.basename(name or "")
    if not name or not name.endswith(spec["ext"]):
        return ""
    p = os.path.join(spec["dir"](), name)
    return p if os.path.isfile(p) else ""


def list_raw_bundles():
    """[{name, mtime, size, files}] newest first -- one entry per bundle."""
    out = []
    root = rawlog_dir()
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for nm in names:
        p = os.path.join(root, nm)
        if not os.path.isdir(p):
            continue
        size = 0
        files = []
        try:
            for fn in sorted(os.listdir(p)):
                fp = os.path.join(p, fn)
                if os.path.isfile(fp):
                    _sz = os.path.getsize(fp)
                    size += _sz
                    files.append({"name": fn, "size": _sz})
        except OSError:
            pass
        if not files:
            continue
        try:
            mt = os.path.getmtime(p)
        except OSError:
            mt = 0
        out.append({"name": nm, "mtime": mt, "size": size, "files": files})
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out


def raw_bundle_path(bundle, fname):
    """Resolve ONE file inside ONE bundle, basename-guarded both levels so a
    crafted name can never escape the rawlogs dir."""
    bundle = os.path.basename(bundle or "")
    fname = os.path.basename(fname or "")
    if not bundle or not fname:
        return ""
    p = os.path.join(rawlog_dir(), bundle, fname)
    return p if os.path.isfile(p) else ""


def delete_raw_bundle(bundle):
    """Remove ONE retrieved raw bundle (its whole folder)."""
    bundle = os.path.basename(bundle or "")
    if not bundle:
        return False
    p = os.path.join(rawlog_dir(), bundle)
    if not os.path.isdir(p):
        return False
    shutil.rmtree(p, ignore_errors=True)
    return not os.path.isdir(p)


def analytics_dir():
    """Persistent home for saved Analytics runs (one JSON per run)."""
    d = os.path.join(output_root(), "analytics")
    if not os.path.isdir(d):
        try:
            os.makedirs(d); chown_worker(d)
        except OSError:
            pass
    return d


def syshealth_dir():
    """Persistent home for saved System Health snapshots (one JSON per
    scan, taken from the Dashboard's System health panel -- same
    save/list/open/delete pattern as saved Subscriber Searches/Analytics)."""
    d = os.path.join(output_root(), "syshealth")
    if not os.path.isdir(d):
        try:
            os.makedirs(d); chown_worker(d)
        except OSError:
            pass
    return d


def save_syshealth(operator, payload):
    """Write one saved System Health snapshot; returns its filename."""
    stamp = time.strftime("%Y%m%d_%H%M%S")
    name = "SYSHEALTH_%s_%s.json" % (_safe_name(operator, "anon", 24), stamp)
    p = os.path.join(syshealth_dir(), name)
    with open(p, "w") as f:
        json.dump(payload, f)
    chown_worker(p)
    # Tiny .meta.json sidecar (same convention as analytics/subsearches) so
    # the dashboard list never has to load the full per-host payload.
    try:
        meta = {"operator": payload.get("operator") or operator or "",
                "hosts": len(payload.get("hosts") or []),
                "issues": payload.get("issues") or 0}
        mp = p[:-5] + ".meta.json"
        with open(mp, "w") as f:
            json.dump(meta, f)
        chown_worker(mp)
    except Exception:
        pass
    return name


def list_syshealth():
    d = syshealth_dir()
    out = []
    try:
        for fn in os.listdir(d):
            if fn.endswith(".json") and not fn.endswith(".meta.json"):
                try:
                    st = os.stat(os.path.join(d, fn))
                    rec = {"name": fn, "mtime": int(st.st_mtime),
                           "size": st.st_size}
                    mp = os.path.join(d, fn[:-5] + ".meta.json")
                    try:
                        with topen(mp) as mf:
                            rec.update(json.loads(mf.read()))
                    except Exception:
                        pass
                    out.append(rec)
                except OSError:
                    pass
    except OSError:
        pass
    out.sort(key=lambda r: -r["mtime"])
    return out


def save_analytics(operator, tfrom, payload):
    """Write one saved Analytics run; returns its filename. Named operator +
    window start + stamp so multi-user runs stay attributable (same convention
    as saved Subscriber Searches)."""
    stamp = time.strftime("%Y%m%d_%H%M%S")
    win = re.sub(r"[^0-9]", "", (tfrom or ""))[:14] or "window"
    # app names in the filename so saved runs are identifiable at a glance
    _apps = _safe_name("-".join(payload.get("apps") or []), "", 28)
    name = "ANALYTICS_%s_%s%s_%s.json" % (_safe_name(operator, "anon", 24),
                                          (_apps + "_") if _apps else "",
                                          win, stamp)
    p = os.path.join(analytics_dir(), name)
    with open(p, "w") as f:
        json.dump(payload, f)
    chown_worker(p)
    # Tiny .meta.json sidecar so the dashboard list never has to load the
    # (potentially large) result payloads.
    try:
        nodes = payload.get("nodes") or []
        meta = {"operator": payload.get("operator") or operator or "",
                "from": payload.get("from") or "",
                "to": payload.get("to") or "",
                "apps": payload.get("apps") or [],
                "nodes": len(nodes),
                "ok": sum(1 for x in nodes if x and x.get("ok")),
                # saved-search this analytics belongs to (the trace page's
                # "with Analytics" runs) -- deleting that search cascades here
                "link": payload.get("link") or ""}
        mp = p[:-5] + ".meta.json"
        with open(mp, "w") as f:
            json.dump(meta, f)
        chown_worker(mp)
    except Exception:
        pass
    return name


def list_analytics():
    d = analytics_dir()
    out = []
    try:
        for fn in os.listdir(d):
            if fn.endswith(".json") and not fn.endswith(".meta.json"):
                try:
                    st = os.stat(os.path.join(d, fn))
                    rec = {"name": fn, "mtime": int(st.st_mtime),
                           "size": st.st_size}
                    mp = os.path.join(d, fn[:-5] + ".meta.json")
                    try:
                        with topen(mp) as mf:
                            rec.update(json.loads(mf.read()))
                    except Exception:
                        # Save from before sidecars existed: backfill the
                        # meta ONCE from the payload so the dashboard
                        # columns (Window/Apps/Nodes/Operator) fill in.
                        try:
                            with topen(os.path.join(d, fn)) as pf:
                                _pl = json.loads(pf.read())
                            _nodes = _pl.get("nodes") or []
                            meta = {"operator": _pl.get("operator") or "",
                                    "from": _pl.get("from") or "",
                                    "to": _pl.get("to") or "",
                                    "apps": _pl.get("apps") or [],
                                    "nodes": len(_nodes),
                                    "ok": sum(1 for x in _nodes
                                              if x and x.get("ok"))}
                            rec.update(meta)
                            with open(mp, "w") as mf:
                                json.dump(meta, mf)
                            chown_worker(mp)
                        except Exception:
                            pass
                    out.append(rec)
                except OSError:
                    pass
    except OSError:
        pass
    out.sort(key=lambda r: -r["mtime"])
    return out


def _safe_name(s, fallback, maxlen=48):
    s = re.sub(r"[^0-9A-Za-z_.-]+", "_", (s or "").strip()).strip("_")
    return (s[:maxlen] or fallback)


def save_subsearch(operator, pattern, tfrom, tto, text, meta=None):
    """Write one saved search; returns its filename. Named by operator +
    subscriber + timestamp so multiple users' runs stay attributable. A .json
    sidecar carries the row metadata (key/date/msisdn/sessions/hosts) the
    Overview table shows."""
    op = _safe_name(operator, "anon", 24)
    sub = _safe_name(pattern, "sub", 32)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    # app names in the filename so saved runs are identifiable at a glance
    _apps = "-".join((meta or {}).get("apps") or [])
    _apps = _safe_name(_apps, "", 28)
    name = "SUBSEARCH_%s_%s%s_%s.txt" % (op, (_apps + "_") if _apps else "",
                                         sub, stamp)
    fp = os.path.join(subsearch_dir(), name)
    hdr = ("# Subscriber search (comprehensive logs)\n"
           "# operator   : %s\n# subscriber : %s\n# window     : %s .. %s\n"
           "# saved      : %s\n\n"
           % (op, pattern or "-", tfrom or "-", tto or "-",
              time.strftime("%Y-%m-%d %H:%M:%S")))
    f = open(fp, "w")
    try:
        f.write(hdr + to_text(text))
    finally:
        f.close()
    chown_worker(fp)
    meta = meta or {}
    md = {"key": stamp, "date": time.strftime("%Y-%m-%d %H:%M:%S"),
          "operator": op,
          "pattern": pattern or "",              # what was searched (Key: any id)
          "msisdn": (meta.get("msisdn") or ""),  # subscriber number resolved from logs
          "sessions": [s for s in (meta.get("sessions") or []) if s][:30],
          "hosts": [h for h in (meta.get("hosts") or []) if h],
          "apps": [a for a in (meta.get("apps") or []) if a],
          "from": tfrom or "", "to": tto or "", "file": name}
    try:
        jf = open(fp[:-4] + ".json", "w")
        jf.write(json.dumps(md))
        jf.close()
        chown_worker(fp[:-4] + ".json")
    except (IOError, OSError):
        pass
    return name


def list_subsearches():
    d = subsearch_dir()
    out = []
    try:
        names = os.listdir(d)
    except OSError:
        names = []
    for n in names:
        if not n.endswith(".txt"):
            continue
        p = os.path.join(d, n)
        try:
            st = os.stat(p)
        except OSError:
            continue
        rec = {"name": n, "mtime": int(st.st_mtime), "size": st.st_size,
               "key": "", "date": "", "pattern": "", "msisdn": "", "operator": "",
               "sessions": [], "hosts": [], "from": "", "to": ""}
        jp = p[:-4] + ".json"
        if os.path.isfile(jp):
            try:
                md = json.loads(open(jp).read())
                for k in ("key", "date", "pattern", "msisdn", "operator",
                          "sessions", "hosts", "from", "to"):
                    if k in md:
                        rec[k] = md[k]
                # older sidecars stored the searched value under 'msisdn'
                if not rec["pattern"] and md.get("msisdn"):
                    rec["pattern"] = md["msisdn"]
            except (IOError, OSError, ValueError):
                pass
        out.append(rec)
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out


def read_subsearch(name):
    # basename-only guard: never escape the subsearches dir.
    name = os.path.basename(name or "")
    if not name.endswith(".txt"):
        return ""
    p = os.path.join(subsearch_dir(), name)
    if not os.path.isfile(p):
        return ""
    f = open(p)
    try:
        return to_text(f.read())
    finally:
        f.close()


# Single process-wide budget instance. Created with a safe placeholder here at
# IMPORT time, because CONFIG_DIR is not resolved until main() runs -- reading
# config now would do os.path.join(None, ...) and crash the process on startup.
# main() calls BUDGET.set_total(worker_budget_cfg()) once CONFIG_DIR is known;
# the value can also be retuned live from Settings.
BUDGET = WorkerBudget(1)


def customer_name():
    return parse_local_env()["CUSTOMER_NAME"] or "default"


def logs_root():
    return os.path.join(output_root(), customer_name())


def list_mounts():
    """Real disk partitions (mount, size, free), biggest-free first -- so the
    operator can choose which disk collected logs are stored on. Pseudo
    filesystems (tmpfs/proc/sys/...) are filtered out."""
    out = []
    try:
        rc, txt = run_cmd(["df", "-P", "-k"], timeout=10)
        if rc != 0:
            return out
        for line in (txt or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 6:
                continue
            fs, blocks, _used, avail = parts[0], parts[1], parts[2], parts[3]
            mount = " ".join(parts[5:])
            if (fs in ("tmpfs", "devtmpfs", "overlay", "shm", "none")
                    or mount.startswith(("/proc", "/sys", "/dev", "/run", "/snap",
                                         "/boot"))):
                continue
            try:
                out.append({"mount": mount, "free": int(avail) * 1024,
                            "size": int(blocks) * 1024, "fs": fs})
            except ValueError:
                continue
    except Exception:
        pass
    seen = set(); uniq = []
    for m in sorted(out, key=lambda x: -x["free"]):
        if m["mount"] in seen:
            continue
        seen.add(m["mount"]); uniq.append(m)
    return uniq


def set_output_root(path):
    """Persist OUTPUT_ROOT (the base dir / partition collected logs are stored
    under) to local_env.conf. New runs go here; existing runs stay where they
    were collected."""
    path = (path or "").strip().rstrip("/")
    if not path or not path.startswith("/"):
        raise ValueError("absolute path required (e.g. /data/omnilogs)")
    p = os.path.join(CONFIG_DIR, "local_env.conf")
    lines = []; found = False
    if os.path.isfile(p):
        with topen(p) as f:
            for line in f:
                if re.match(r"\s*OUTPUT_ROOT\s*=", line):
                    lines.append('OUTPUT_ROOT="%s"\n' % path); found = True
                else:
                    lines.append(line)
    if not found:
        lines.append('OUTPUT_ROOT="%s"\n' % path)
    config_write("local_env.conf", "".join(lines))


# The keys that give this deployment its IDENTITY, as opposed to the UI
# toggles (SHOW_*, WORKER_BUDGET, ...) that Settings writes. Nothing works
# properly without these: an empty CUSTOMER_NAME silently collapses
# logs_root() to output_root()/ and collected runs lose their per-customer
# folder.
def _local_env_identity(customer="", ssh_user="", ssh_port=""):
    _c = (customer or "").strip() or "default"
    return [("CUSTOMER_NAME", _c),
            ("CUSTOMER_DISPLAY", _c),
            ("ENV", "prod"),
            ("DEFAULT_SSH_USER", (ssh_user or "").strip() or "alepo"),
            ("DEFAULT_SSH_PORT", str(ssh_port or "").strip() or "22"),
            ("OUTPUT_ROOT", os.path.join(SCRIPT_DIR, "logs")),
            ("LOG_RETENTION_DAYS", "7")]


def local_env_missing_identity():
    """Which identity keys are absent or empty right now. [] means healthy."""
    env = {}
    p = os.path.join(CONFIG_DIR, "local_env.conf")
    if os.path.isfile(p):
        try:
            with topen(p) as f:
                for line in f:
                    s = line.split("#", 1)[0].strip()
                    if "=" in s:
                        _k, _v = s.split("=", 1)
                        env[_k.strip()] = _v.strip().strip('"')
        except (IOError, OSError):
            pass
    out = []
    for k, _default in _local_env_identity():
        if not (env.get(k) or "").strip():
            out.append(k)
    return out


def ensure_local_env_identity(customer="", ssh_user="", ssh_port=""):
    """Guarantee local_env.conf carries the identity keys, adding ONLY what is
    missing and never touching a key that already has a value.

    This is deliberately key-level, not file-level. The earlier code only
    bootstrapped when the FILE was absent -- but every Settings toggle
    (set_local_env_flag / set_retention) happily creates local_env.conf from
    nothing to store its one key. So on a fresh node, touching any Setting
    before running "Set up new hosts" produced a file holding only e.g.
    SHOW_ANALYTICS=1; the later bootstrap then saw a file, skipped itself, and
    CUSTOMER_NAME / OUTPUT_ROOT were never written at all -- silently, because
    collect.sh only checked that the file existed.

    Returns the list of keys it added (empty if nothing was needed)."""
    p = os.path.join(CONFIG_DIR, "local_env.conf")
    lines = []
    have = {}
    if os.path.isfile(p):
        try:
            with topen(p) as f:
                for line in f:
                    lines.append(line if line.endswith("\n") else line + "\n")
                    s = line.split("#", 1)[0].strip()
                    if "=" in s:
                        _k, _v = s.split("=", 1)
                        have[_k.strip()] = _v.strip()
        except (IOError, OSError):
            pass
    # An explicitly supplied customer name replaces the "default" PLACEHOLDER
    # (which a Settings-toggle bootstrap may have written before the operator
    # ever got to name the site) but never a real name someone chose.
    _cust = (customer or "").strip()
    _placeholder = []
    if _cust and _cust != "default":
        for _k in ("CUSTOMER_NAME", "CUSTOMER_DISPLAY"):
            if (have.get(_k) or "").strip() == "default":
                _placeholder.append(_k)

    added = []
    for k, v in _local_env_identity(customer, ssh_user, ssh_port):
        if (have.get(k) or "").strip() and k not in _placeholder:
            continue                      # already set -- never overwrite
        if k in _placeholder:
            # overwrite the placeholder in place
            added.append(k)
            for _i, _ln in enumerate(lines):
                if re.match(r"\s*%s\s*=" % re.escape(k), _ln):
                    lines[_i] = "%s=%s\n" % (k, v)
                    break
            continue
        added.append(k)
        # A present-but-EMPTY line is replaced in place; a wholly absent key
        # is appended, so hand-written ordering/comments survive.
        if k in have:
            for _i, _ln in enumerate(lines):
                if re.match(r"\s*%s\s*=" % re.escape(k), _ln):
                    lines[_i] = "%s=%s\n" % (k, v)
                    break
        else:
            lines.append("%s=%s\n" % (k, v))
    if added:
        if not os.path.isfile(p):
            lines.insert(0, "# local_env.conf  -  identity of THIS customer "
                            "monitoring node\n")
        makedirs_p(CONFIG_DIR)
        config_write("local_env.conf", "".join(lines))
        try:
            chown_worker(p)
        except Exception:
            pass
    return added


def set_local_env_flag(key, value):
    """Set a simple KEY=value in local_env.conf (create or replace the line)."""
    # A Settings toggle must never be the thing that CREATES a local_env.conf
    # with nothing but its own key in it -- see ensure_local_env_identity().
    ensure_local_env_identity()
    p = os.path.join(CONFIG_DIR, "local_env.conf")
    lines = []; found = False
    if os.path.isfile(p):
        with topen(p) as f:
            for line in f:
                if re.match(r"\s*%s\s*=" % re.escape(key), line):
                    lines.append("%s=%s\n" % (key, value)); found = True
                else:
                    lines.append(line)
    if not found:
        lines.append("%s=%s\n" % (key, value))
    config_write("local_env.conf", "".join(lines))


def parse_inventory():
    """inventory.txt: Category|Server|Host|User|Port|RemotePath|Pattern[|Password]"""
    rows = []
    p = os.path.join(CONFIG_DIR, "inventory.txt")
    if not os.path.isfile(p):
        return rows
    with topen(p) as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [c.strip() for c in line.split("|")]
            if len(parts) < 7:
                continue
            rows.append({
                "category": parts[0], "server": parts[1], "host": parts[2],
                "user": parts[3], "port": parts[4] or "22",
                "path": parts[5], "pattern": parts[6],
                "password": parts[7] if len(parts) > 7 else ""
            })
    return rows


def parse_catalog():
    """catalog.conf: APP_ID|LOG_DIR|PATTERNS|OWNER|SUDO|ALIASES|NOTES|PROCESS_PATTERN

    PROCESS_PATTERN (field 8, optional) is a regex and may itself contain
    "|" (e.g. "pcrf|diameter") -- since "|" is also this file's field
    separator, everything from field 8 onward is rejoined with "|" rather
    than assumed to be exactly one more token. This is the reusable
    per-app "template" piece (see docs/APP-TEMPLATES.md): shared defaults
    that travel as-is to a new customer's copy of this file, with only
    the differing apps needing a one-line edit.
    """
    apps = []
    p = os.path.join(CONFIG_DIR, "catalog.conf")
    if not os.path.isfile(p):
        return apps
    with topen(p) as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [c.strip() for c in line.split("|")]
            if len(parts) < 3:
                continue
            apps.append({"app": parts[0], "log_dir": parts[1],
                         "patterns": parts[2],
                         "owner": parts[3] if len(parts) > 3 else "",
                         "sudo": parts[4] if len(parts) > 4 else "",
                         "aliases": parts[5] if len(parts) > 5 else "",
                         "notes": parts[6] if len(parts) > 6 else "",
                         "process_pattern":
                             "|".join(parts[7:]).strip()
                             if len(parts) > 7 else ""})
    return apps


def save_catalog_row(app_id, fields):
    """Add or update ONE app's line in catalog.conf, in place -- every
    other line (comments, section headers, blank lines, other apps) is
    left byte-for-byte untouched. This is the "friendlier template editor"
    write path: a structured save that still respects the hand-curated,
    heavily-commented file a full regenerate-from-scratch would flatten.
    """
    app_id = (app_id or "").strip().upper()
    if not app_id or not re.match(r"^[A-Z0-9_]+$", app_id):
        raise ValueError("app id must be letters/digits/underscore only")
    cols = [app_id,
            str(fields.get("log_dir") or ""),
            str(fields.get("patterns") or ""),
            str(fields.get("owner") or "alepo"),
            str(fields.get("sudo") or "no"),
            str(fields.get("aliases") or ""),
            str(fields.get("notes") or ""),
            str(fields.get("process_pattern") or "")]
    for _i, _v in enumerate(cols):
        if _i != 7 and "|" in _v:      # field 7 (process_pattern) may
            raise ValueError(          # legitimately contain "|" (regex
                "'|' not allowed in this field")  # alternation)
    while len(cols) > 3 and not cols[-1]:
        cols.pop()                     # trim empty trailing fields
    newline = " | ".join(cols)
    text = config_read("catalog.conf")
    lines = text.split("\n")
    out = []
    replaced = False
    for _l in lines:
        _stripped = _l.strip()
        if (not replaced and _stripped and not _stripped.startswith("#")
                and _stripped.split("|")[0].strip().upper() == app_id):
            out.append(newline)
            replaced = True
        else:
            out.append(_l)
    if not replaced:
        if out and out[-1].strip():
            out.append("")
        out.append(newline)
    config_write("catalog.conf", "\n".join(out))


def delete_catalog_row(app_id):
    """Remove one app's line from catalog.conf; everything else untouched."""
    app_id = (app_id or "").strip().upper()
    if not app_id:
        raise ValueError("app id required")
    text = config_read("catalog.conf")
    out = []
    removed = False
    for _l in text.split("\n"):
        _stripped = _l.strip()
        if (_stripped and not _stripped.startswith("#")
                and _stripped.split("|")[0].strip().upper() == app_id):
            removed = True
            continue
        out.append(_l)
    if removed:
        config_write("catalog.conf", "\n".join(out))
    return removed


# System Health's process-detection defaults -- used ONLY as a fallback for
# an app that has no PROCESS_PATTERN in catalog.conf (e.g. a brand new
# install whose catalog.conf predates this field, or a catalog.conf that
# genuinely doesn't need to override an app covered here). catalog.conf is
# the authoritative, per-deployment-editable copy; this dict just keeps
# today's exact behavior working with zero risk of regression during the
# migration to a template-driven config. See docs/APP-TEMPLATES.md.
_DEFAULT_PROCESS_PATTERNS = {
    "pcrf": "pcrf|diameter",
    "pcrf_ems": "liferay|\\bems\\b", "ems": "liferay|\\bems\\b",
    "facade": "facade", "ppc": "\\bppc\\b", "rm": "\\brm\\b",
    "rpm": "\\brpm\\b", "billing": "rbs", "rbs": "rbs",
    "aaa": "aaaserver", "aaa_ems": "aaaems"}


def default_process_pattern(app_id):
    """Fallback process regex for an app with no PROCESS_PATTERN in
    catalog.conf.

    Deliberately tolerant of how a given customer spells things: FFM_MGMT is
    matched as ffm[_. -]?mgmt, so ffm_mgmt / ffm-mgmt / ffm.mgmt / ffmmgmt /
    "ffm mgmt" all hit. The old fallback was a literal \\bAPP_ID\\b, which
    missed every deployment that used a different separator -- part of why so
    many apps reported "no matching process found" on a healthy host."""
    _a = (app_id or "").strip().lower()
    if not _a:
        return "__none__"
    parts = [p for p in re.split(r"[^a-z0-9]+", _a) if p]
    if not parts:
        return "__none__"
    return r"\b" + r"[_. -]?".join(re.escape(p) for p in parts) + r"\b"


def grep_prefilter(patterns):
    """A DELIBERATELY LOOSE `grep -E` alternation that cannot miss anything the
    Python patterns would match.

    The NE-side grep and Python's `re` are not the same engine: `grep -E` is
    POSIX ERE, which has no `(?:...)` and no guaranteed `\\b`. Handing it a
    Python regex silently dropped real processes (observed: AAG and KEYCLOAK
    vanished because `(?:\\baag\\b)` is not valid ERE).

    So the NE only ever gets plain literal alternation -- the most portable
    thing there is, identical on RHEL 6 and modern GNU grep -- and the precise
    decision is made by `re` on the collector. Over-matching here is harmless
    and intended: attribute_processes() narrows it down.

    Returns "" when a safe prefilter cannot be built, meaning "send
    everything" rather than risk filtering out the very process we want."""
    toks = []
    for pat in patterns:
        _p = pat or ""
        # Strip regex escape sequences FIRST. Without this, "\baag\b" yields
        # the literal token "baag" -- the 'b' of \b glued to the word -- which
        # matches nothing on the host, so the process is dropped before Python
        # ever sees it. \<letter> is a class/anchor (drop it); \<non-letter>
        # is an escaped literal (keep the character).
        _p = re.sub(r"\\([A-Za-z])", " ", _p)
        _p = re.sub(r"\\(.)", lambda m: m.group(1), _p)
        # Literal alphanumeric runs. The floor is 2, not 3, because real app
        # ids are that short (RM, PC): with a floor of 3, RM contributed no
        # token, which made the WHOLE prefilter bail out to "send everything"
        # for any inventory containing it. A short token over-matches, but
        # that is harmless -- Python narrows it afterwards.
        found = re.findall(r"[A-Za-z0-9_]{2,}", _p)
        if not found:
            return ""          # cannot prefilter safely -> do not filter
        for t in found:
            t = t.lower()
            if t not in toks:
                toks.append(t)
    if not toks:
        return ""
    return "|".join(toks)


# Executables that are OS/utility helpers, never an application itself. A
# process is attributed by WHAT IT IS (its executable), not by which paths
# happen to appear in its command line -- otherwise
# "logrotate --state /home/alepo/alp-scripts/pcrf/PCRFlogrotate.status"
# counts as a PCRF process, which is exactly what produced the phantom
# 0%-CPU/0%-MEM PID pairs under PCRF on every host.
_HELPER_EXES = set([
    # shells / wrappers
    "sh", "bash", "dash", "ksh", "zsh", "csh", "tcsh", "env", "nohup",
    "setsid", "su", "sudo", "runuser", "nice", "ionice", "time", "timeout",
    "xargs", "watch", "flock",
    # scheduling / rotation / init
    "cron", "crond", "anacron", "run-parts", "logrotate", "systemctl",
    "service", "initctl", "atd", "at",
    # text/file utilities
    "grep", "egrep", "fgrep", "sed", "awk", "gawk", "mawk", "cut", "sort",
    "uniq", "head", "tail", "cat", "tee", "wc", "tr", "find", "ls", "df",
    "du", "stat", "touch", "cp", "mv", "rm", "mkdir", "chmod", "chown",
    "gzip", "gunzip", "zcat", "bzip2", "tar", "zip", "unzip",
    # network/transfer/monitoring
    "ssh", "sshd", "scp", "sftp", "sftp-server", "rsync", "curl", "wget",
    "ping", "netstat", "ss", "tcpdump", "telnet", "nc",
    # process tools
    "ps", "top", "kill", "pkill", "pgrep", "sleep", "date", "echo", "printf",
    "which", "readlink", "basename", "dirname", "hostname", "uname",
    # this tool itself
    "omnilog_gui.py", "filter_logs.py", "analytics_agent.py", "raw_slice.py",
    "select_overlap.py", "subsearch.py", "collect.sh", "fetch_logs.sh"])

# Interpreters that legitimately RUN an application: the app identity lives in
# their arguments, so these must be matched on the full command line.
_RUNTIME_EXES = set([
    "java", "python", "python2", "python3", "node", "nodejs", "erl",
    "beam", "beam.smp", "ruby", "perl", "php", "mono", "dotnet", "gunicorn",
    "uwsgi", "supervisord"])


def process_exe(cmd):
    """Basename of the executable a process is actually running.

    Skips leading `VAR=value` assignments and wrapper invocations so that
    `/usr/bin/env java -jar app.jar` reports "java", not "env"."""
    toks = (cmd or "").strip().split()
    _skipwrap = set(["env", "nohup", "setsid", "nice", "ionice", "time",
                     "timeout", "sudo", "su", "runuser", "flock"])
    i = 0
    while i < len(toks):
        t = toks[i]
        if "=" in t and not t.startswith("/") and not t.startswith("-"):
            i += 1                     # VAR=value prefix
            continue
        base = os.path.basename(t)
        if base in _skipwrap:
            i += 1
            # Step over that wrapper's own options AND bare numeric arguments,
            # e.g. `nice -n 10 ...` and `timeout 598 /usr/sbin/tcpdump ...`.
            # Without the numeric case, exe resolved to "598" -- not a known
            # helper -- so a tcpdump capture counted as an application.
            while i < len(toks) and (toks[i].startswith("-")
                                     or toks[i].isdigit()
                                     or re.match(r"^\d+[smhd]$", toks[i])):
                i += 1
            continue
        return base
    return ""


def is_helper_process(cmd):
    """True when this process is an OS/utility helper rather than an app.

    Interpreters (java/python/node/...) are never helpers -- the application
    they run is identified from their arguments."""
    exe = process_exe(cmd)
    if not exe:
        return False
    if exe in _RUNTIME_EXES:
        return False
    if exe in _HELPER_EXES:
        return True
    # a bare shell script invoked directly (./AlepoPCRFLogRotate.sh)
    if exe.endswith(".sh"):
        return True
    return False


# Path components that say nothing about WHICH app owns a directory.
_GENERIC_PATH_PARTS = set([
    "", "home", "opt", "usr", "var", "srv", "data", "app", "apps", "local",
    "alepo", "logs", "log", "Logs", "Log", "logfiles", "tmp", "run"])


def install_path_signals(log_dir):
    """Turn an app's LOG DIRECTORY into path fragments that identify its
    processes, most specific first.

    This is the reliable, system-independent signal. Alepo apps are not named
    after their binaries -- they are `java`, `node`, `python`, `diameterd` --
    but every one of them carries its INSTALL PATH in argv:

        RPM   -> node /home/alepo/recharge-promotion-manager/app.js
        PMS   -> node /home/alepo/partner-management-system/.../app.js
        CGW   -> java -Dcatalina.base=/home/alepo/alepocgw/apache-tomcat-6.0.35/
        FFM_PYCORE -> /home/alepo/ffm/pycore/venv/bin/python ... gunicorn

    and the inventory already knows that path, RESOLVED for this host. So
    `/home/alepo/recharge-promotion-manager/logs` yields the fragment
    `recharge-promotion-manager`, which finds the process no matter what the
    customer called the app or where they installed it. Guessing from the app
    id could never do this: RPM's process contains no "rpm" at all.

    Returns [(regex, specificity), ...] -- specificity = how many path
    components the fragment spans, so a longer, more distinctive path beats a
    short generic one (`ffm/pycore` beats `ffm`).
    """
    parts = [p for p in re.split(r"[/\\]+", (log_dir or "").strip()) if p]
    # drop trailing log-ish components, then leading generic ones
    while parts and parts[-1].lower() in ("logs", "log", "logfiles", "data"):
        parts.pop()
    while parts and parts[0].lower() in _GENERIC_PATH_PARTS:
        parts.pop(0)
    if not parts:
        return []
    out = []
    # longest prefix first: ffm/management-console before ffm
    for n in range(len(parts), 0, -1):
        frag = "/".join(parts[:n])
        if n == 1 and frag.lower() in _GENERIC_PATH_PARTS:
            continue
        # Match as PATH segments: bounded by / or start/end, so "pc" cannot
        # match inside "pcrf" and "rm" cannot match inside "rpm".
        rx = r"(?:^|[/\s=])" + re.escape(frag) + r"(?:[/\s]|$)"
        try:
            out.append((re.compile(rx, re.I), n))
        except re.error:
            pass
    return out


# =====================================================================
#  Autonomous application discovery
# ---------------------------------------------------------------------
#  Works out what is RUNNING on a host without being told, matches it to
#  the catalog, and learns anything new. The point: a brand-new customer
#  with different install paths and app names should be understood on the
#  first scan, with no hand-editing.
# =====================================================================

# Where customer applications live. Anything outside these is OS/vendor.
_APP_PATH_ROOTS = ("/home/", "/opt/", "/usr/local/", "/srv/", "/data/",
                   "/apps/", "/app/")

# Directory names that never identify an application on their own.
_NON_APP_DIRS = set([
    "bin", "sbin", "lib", "lib64", "libexec", "conf", "config", "etc",
    "venv", "env", "jre", "jdk", "java", "node_modules", "share", "tmp",
    "temp", "work", "target", "build", "dist", "current", "releases",
    "webapps", "server", "standalone", "deploy", "scripts", "alp-scripts",
    # "/usr/local/<app>" -- "local" is the prefix, never the app
    "local", "usr", "opt", "srv", "var"])

# Language/runtime version managers and tool caches. These live under a user's
# home and look exactly like an application directory, but they are toolchain,
# not product -- ".nvm" produced a bogus "NVM" app, ".local" produced "LOCAL".
_TOOLCHAIN_DIRS = set([
    "nvm", "rvm", "rbenv", "pyenv", "nodenv", "jenv", "sdkman", "asdf",
    "cargo", "rustup", "go", "gopath", "npm", "yarn", "m2", "gradle",
    "ivy2", "cache", "config", "ssh", "gnupg", "pki", "docker", "vscode",
    "anaconda3", "miniconda3", "conda", "virtualenvs", "pip"])


def _is_toolchain_dir(name):
    """True for a version manager / tool cache directory, hidden or not."""
    n = (name or "").lstrip(".").lower()
    return n in _TOOLCHAIN_DIRS

# System services: real processes, but infrastructure rather than an Alepo
# application. Recognised so they are never mistaken for a customer app.
_SYSTEM_SERVICES = set([
    "systemd", "systemd-journal", "systemd-journald", "systemd-logind",
    "systemd-udevd", "rsyslogd", "auditd", "crond", "cron", "chronyd",
    "ntpd", "sshd", "dbus-daemon", "dbus", "polkitd", "irqbalance",
    "firewalld", "NetworkManager", "tuned", "lvmetad", "master",
    "mysqld", "mariadbd", "postgres", "mongod", "redis-server", "memcached",
    "nginx", "httpd", "apache2", "haproxy", "dockerd", "containerd",
    "beam.smp", "epmd", "zookeeper", "kafka", "collectd", "snmpd",
    "agetty", "login", "rpcbind", "rpc.statd", "gssproxy", "smartd",
    "abrtd", "atd", "ksmtuned", "vmtoolsd", "qemu-ga"])


def _etime_seconds(etime):
    """`ps` etime ([[DD-]HH:]MM:SS) -> seconds. -1 when unparseable."""
    s = (etime or "").strip()
    if not s:
        return -1
    days = 0
    if "-" in s:
        d, s = s.split("-", 1)
        try:
            days = int(d)
        except ValueError:
            return -1
    bits = s.split(":")
    try:
        bits = [int(x) for x in bits]
    except ValueError:
        return -1
    secs = 0
    for b in bits:
        secs = secs * 60 + b
    return days * 86400 + secs


_FILE_EXTS = ("jar", "war", "py", "js", "sh", "conf", "log", "pid", "properties",
              "xml", "yml", "yaml", "ini", "cfg", "json", "ser", "status")


def _trim_to_install_root(parts):
    """Path components -> the app's install directory.

    Walks DOWN and stops at the first component that belongs to the app's
    internals rather than its identity (bin/, venv/, conf/, a filename). That
    keeps sibling apps apart: /home/alepo/ffm/pycore and
    /home/alepo/ffm/management-console must not both collapse to
    /home/alepo/ffm, or two different applications look like one."""
    out = []
    for p in parts:
        low = p.lower()
        if low in _NON_APP_DIRS:
            break
        if "." in p and p.rsplit(".", 1)[-1].lower() in _FILE_EXTS:
            break
        out.append(p)
    while out and out[-1].lower() in _NON_APP_DIRS:
        out.pop()
    return out


def _app_path_from_cmd(cmd):
    """The application's INSTALL ROOT, inferred from a command line.

    Considers every path-like token under a customer application directory
    and returns the DEEPEST convincing install root -- deepest because it is
    the most specific: `/home/alepo/ffm/pycore` identifies an app,
    `/home/alepo/ffm` identifies a family.

    Returns "" for a pure system daemon (nothing under an app root)."""
    best = []
    for tok in (cmd or "").split():
        # -Dcatalina.base=/home/alepo/x   --config=/opt/y
        if "=" in tok:
            tok = tok.split("=", 1)[1]
        tok = tok.strip('"\'').rstrip(";,")
        if not tok.startswith("/"):
            continue
        if not tok.lower().startswith(_APP_PATH_ROOTS):
            continue
        parts = [p for p in tok.split("/") if p]
        # Prefix depth: /home/<user>/APP and /usr/local/APP are two levels
        # deep; /opt/APP, /srv/APP, /data/APP are one.
        low = tok.lower()
        pre = 2 if (low.startswith("/home/")
                    or low.startswith("/usr/local/")) else 1
        if len(parts) <= pre:
            continue
        tail = _trim_to_install_root(parts[pre:])
        if not tail:
            continue
        # A hidden or toolchain directory is infrastructure, not a product:
        # ~/.nvm/versions/node/... is Node itself, not an application.
        if tail[0].startswith(".") or _is_toolchain_dir(tail[0]):
            continue
        cand = parts[:pre] + tail
        if len(cand) > len(best):
            best = cand
    return ("/" + "/".join(best)) if best else ""


# Container/runtime directories that carry a version, not an app identity.
_VERSIONY = re.compile(
    r"^(apache-)?(tomcat|liferay(-portal)?|jboss|wildfly|jetty|jdk|jre|"
    r"node|python|erlang)?[-_.]?v?[0-9][0-9a-z.\-_]*$", re.I)


def _app_id_from_path(root):
    """Install path -> a catalog APP_ID (UPPER_SNAKE).

    Drops the /home/<user> or /opt prefix, discards versioned container
    directories (liferay-portal-5.2.3, tomcat-5.5.35, apache-tomcat-6.0.35)
    which describe the runtime rather than the app, and joins what is left --
    so /home/alepo/ffm/pycore becomes FFM_PYCORE, not PYCORE, and
    /home/alepo/alepopcrfems/liferay-portal-5.2.3/tomcat-5.5.35 becomes
    PCRFEMS rather than TOMCAT_5_5_35."""
    parts = [p for p in (root or "").split("/") if p]
    pre = 2 if (root or "").lower().startswith("/home/") else 1
    parts = parts[pre:] if len(parts) > pre else parts
    keep = [p for p in parts
            if not _VERSIONY.match(p) and p.lower() not in _NON_APP_DIRS]
    if not keep:
        keep = parts[:1]
    name = "_".join(keep[:3])
    name = re.sub(r"^alepo[-_]?", "", name, flags=re.I)   # alepocgw -> cgw
    name = re.sub(r"[-.\s]+", "_", name)
    name = re.sub(r"[^0-9A-Za-z_]", "", name)
    name = re.sub(r"_+", "_", name).strip("_")
    return name.upper()[:32]


def _consolidate_roots(roots):
    """Decide how deep each install root should be.

    Shallow is right most of the time -- `/home/alepo/partner-management-system`
    identifies the app; `.../apis-backend/apis` is its internal layout. But
    shallow is WRONG when one directory holds several apps:
    `/home/alepo/ffm` contains both `pycore` and `management-console`.

    So: group by the first component, and only descend a level for the groups
    that actually contain more than one distinct child. Returns
    {full_root: chosen_root}."""
    groups = {}
    for r in roots:
        parts = [p for p in r.split("/") if p]
        pre = 2 if r.lower().startswith("/home/") else 1
        if len(parts) <= pre:
            groups.setdefault(r, []).append((r, []))
            continue
        shallow = "/" + "/".join(parts[:pre + 1])
        groups.setdefault(shallow, []).append((r, parts[pre + 1:]))
    out = {}
    for shallow in groups:
        entries = groups[shallow]
        children = {}
        for _r, rest in entries:
            if rest:
                children[rest[0]] = True
        # more than one distinct child directory => these are sibling apps
        descend = len(children) > 1
        for _r, rest in entries:
            out[_r] = (shallow + "/" + rest[0]) if (descend and rest) else shallow
    return out


def _same_install(a, b):
    """True when two install paths refer to the same application (one is a
    path-prefix of the other) -- so a catalog entry recorded at
    `/home/alepo/alepopcrfems/liferay-portal-5.2.3/tomcat-5.5.35` still
    matches a discovery of `/home/alepo/alepopcrfems`."""
    a = (a or "").rstrip("/").lower()
    b = (b or "").rstrip("/").lower()
    if not a or not b:
        return False
    if a == b:
        return True
    lo, hi = (a, b) if len(a) < len(b) else (b, a)
    return hi.startswith(lo + "/")


def discover_apps_from_procs(rows, known_paths=None, min_uptime_s=300):
    """Identify the APPLICATIONS running on a host, from `ps` alone.

    `rows` = [[pid, ppid, stat, etime, pcpu, pmem, cmd], ...]
    `known_paths` = {install_root_lower: APP_ID} already in the catalog.

    Returns [{app, path, pid, cmd, exe, uptime_s, workers, confidence,
              known}] -- one entry per application, master process only.

    The rules are deliberately conservative, because a wrong auto-catalog
    entry is worse than a missing one:
      * must not be an OS helper (shell, logrotate, cron, ...)
      * must not be a known system service (mysqld, nginx, sshd, ...)
      * must have an install root under a customer app directory
      * must have been up longer than `min_uptime_s` (default 5 min), so
        transient jobs are never catalogued
      * must be a MASTER process (workers are folded into it)
    """
    known_paths = known_paths or {}
    cand = []
    for r in rows:
        if len(r) < 7:
            continue
        cmd = r[6]
        exe = process_exe(cmd)
        if not exe or is_helper_process(cmd):
            continue
        if exe in _SYSTEM_SERVICES or exe.startswith("["):
            continue
        root = _app_path_from_cmd(cmd)
        if not root:
            continue
        up = _etime_seconds(r[3])
        if up >= 0 and up < min_uptime_s:
            continue
        cand.append((r, root, exe, up))

    # Normalise depth across all candidates BEFORE grouping, so sibling apps
    # are separated and internal sub-directories are not mistaken for apps.
    _chosen = _consolidate_roots([c[1] for c in cand])
    cand = [(r, _chosen.get(root, root), exe, up) for r, root, exe, up in cand]

    # fold workers into their master, per install root
    bypath = {}
    for r, root, exe, up in cand:
        bypath.setdefault(root, []).append((r, exe, up))
    out = []
    for root in sorted(bypath):
        rows_here = [x[0] for x in bypath[root]]
        masters = collapse_to_parents(rows_here)
        pids_here = {}
        for r in rows_here:
            pids_here[r[0]] = True
        for m in masters:
            exe = process_exe(m[6])
            up = _etime_seconds(m[3])
            # prefix match, so a catalog path recorded deeper (or shallower)
            # than what we inferred still resolves to the same application
            known = known_paths.get(root.lower(), "")
            if not known:
                for _kp in known_paths:
                    if _same_install(_kp, root):
                        known = known_paths[_kp]
                        break
            # confidence: long uptime + real app path + an interpreter or a
            # dedicated binary all point the same way
            conf = 50
            if up > 86400:
                conf += 20
            elif up > 3600:
                conf += 10
            if exe in _RUNTIME_EXES:
                conf += 15          # java/python/node running something
            else:
                conf += 10          # a purpose-built binary (diameterd)
            if len(m) > 7 and m[7]:
                conf += 10          # has its own worker pool -> a service
            out.append({
                "app": known or _app_id_from_path(root),
                "path": root,
                "pid": m[0],
                "exe": exe,
                "cmd": m[6][:220],
                "uptime_s": up,
                "uptime": m[3],
                "workers": (m[7] if len(m) > 7 else 0),
                "confidence": min(conf, 99),
                "known": bool(known)})
    # One row per APPLICATION, not per master process. An app can legitimately
    # run several independent masters (FFM_PYCORE runs gunicorn AND celery);
    # for identifying and cataloguing apps that is still one app.
    merged = {}
    order = []
    for e in out:
        k = e["path"].lower()
        if k not in merged:
            merged[k] = e
            e["procs"] = 1
            order.append(k)
        else:
            m = merged[k]
            m["procs"] += 1
            m["workers"] = (m.get("workers") or 0) + (e.get("workers") or 0)
            if e["confidence"] > m["confidence"]:
                m["confidence"] = e["confidence"]
            if e["uptime_s"] > m["uptime_s"]:      # report the longest-lived
                m["uptime_s"] = e["uptime_s"]
                m["uptime"] = e["uptime"]
                m["pid"] = e["pid"]
                m["cmd"] = e["cmd"]
                m["exe"] = e["exe"]
    out = [merged[k] for k in order]
    out.sort(key=lambda x: (-x["confidence"], x["app"]))
    return out


def catalog_known_paths():
    """{install_root_lower: APP_ID} for every app this install already knows.

    Reads BOTH catalog.conf and inventory.txt. The inventory matters just as
    much: an app can be onboarded into the inventory without ever having a
    catalog row (AUDIT_TRAIL was exactly that), and consulting only the
    catalog made discovery think it was brand new -- so it "learned" a
    duplicate of an app already sitting in the table above it."""
    out = {}

    def _add(log_dir, app):
        d = (log_dir or "").strip()
        if not d or d.startswith("$") or not app:
            return
        parts = [p for p in re.split(r"[/\\]+", d) if p]
        while parts and parts[-1].lower() in ("logs", "log", "logfiles",
                                              "data"):
            parts.pop()
        if parts:
            out.setdefault("/" + "/".join(parts).lower(), app)

    for row in parse_catalog():
        _add(row.get("log_dir"), row.get("app"))
    for row in parse_inventory():
        _add(row.get("path"), row.get("category"))
    return out


def autolearn_apps(found, host=""):
    """Add genuinely NEW applications to catalog.conf.

    Only acts on high-confidence discoveries that do not already exist under
    any name. Every auto-added row is tagged in its NOTES column with the
    host and date it came from, so it is obvious in review and can be removed
    from Settings -> App Templates. config_write() backs the file up first.

    Returns the list of APP_IDs added."""
    existing = {}
    for row in parse_catalog():
        _a = (row.get("app") or "").strip().upper()
        if _a:
            existing[_a] = True
        for _al in (row.get("aliases") or "").split(","):
            _al = _al.strip().upper()
            if _al:
                existing[_al] = True
    # An app id that is really a generic filesystem word means the install
    # path was inferred wrongly -- never write these into the catalog.
    _bad_names = set([
        "LOCAL", "USR", "OPT", "SRV", "VAR", "HOME", "DATA", "APP", "APPS",
        "BIN", "SBIN", "LIB", "TMP", "TEMP", "WORK", "SHARE", "CACHE",
        "NVM", "RVM", "PYENV", "RBENV", "SDKMAN", "CONDA", "NPM", "YARN",
        "NODE", "PYTHON", "JAVA", "JRE", "JDK", "GO", "CARGO", "DOCKER"])

    added = []
    for f in found:
        if f.get("known"):
            continue
        app = (f.get("app") or "").strip().upper()
        if not app or app in existing or f.get("confidence", 0) < 70:
            continue
        if app in _bad_names:
            continue
        if not re.match(r"^[A-Z][A-Z0-9_]{1,31}$", app):
            continue
        # Belt and braces: never catalogue something living under a hidden or
        # toolchain directory, whatever the derived name looks like.
        _segs = [s for s in (f.get("path") or "").split("/") if s]
        if any(s.startswith(".") or _is_toolchain_dir(s) for s in _segs):
            continue
        try:
            save_catalog_row(app, {
                "log_dir": f["path"].rstrip("/") + "/logs",
                "patterns": "*.log",
                "owner": "alepo",
                "sudo": "no",
                "aliases": "",
                "notes": "auto-discovered %s on %s (pid %s, %s) - VERIFY "
                         "log dir and patterns" % (
                             time.strftime("%Y-%m-%d"), host or "?",
                             f.get("pid"), f.get("exe")),
                "process_pattern": ""})
        except (ValueError, IOError, OSError):
            continue
        existing[app] = True
        added.append(app)
        try:
            activity_log("DONE     #0 [discover] auto-added app %s from %s "
                         "(path %s)" % (app, host or "?", f["path"]))
        except Exception:
            pass
    return added


def collapse_to_parents(rows):
    """Reduce one app's processes to its MASTER process(es).

    A row is [pid, ppid, stat, etime, pcpu, pmem, cmd]. Multi-process apps are
    the norm here -- BillingApp forks 8 workers, gunicorn runs 15, celery 60 --
    and listing every worker buries the master and blows past the display cap
    (the reported BILLING rows were 8 workers with the real parent, pid 23066,
    pushed off the list entirely).

    A master is a process whose parent is NOT itself one of this app's
    processes. Each master carries `workers` = how many descendants it owns,
    so the fan-out is still visible without listing it.
    """
    if not rows:
        return rows
    pids = {}
    for r in rows:
        pids[r[0]] = r
    masters = []
    kids = {}
    for r in rows:
        ppid = r[1] if len(r) > 1 else "0"
        if ppid in pids and ppid != r[0]:
            kids[ppid] = kids.get(ppid, 0) + 1
        else:
            masters.append(r)
    if not masters:            # every row's parent is inside the set: keep all
        return rows
    # count the WHOLE subtree, not just direct children
    def _subtree(pid, seen=None):
        n = 0
        for r in rows:
            if len(r) > 1 and r[1] == pid and r[0] != pid:
                n += 1 + _subtree(r[0])
        return n
    out = []
    for m in masters:
        row = list(m)
        w = _subtree(m[0])
        if w:
            row.append(w)      # index 7 = worker count
        out.append(row)
    return out


def attribute_processes(cats, procs, pmap, logdirs=None):
    """Decide which ONE app owns each process.

    `procs` is [[pid, stat, etime, pcpu, pmem, cmd], ...] as returned by the
    NE. Returns (apps, ambiguous) where apps is [{app, procs}] in `cats`
    order.

    Why this exists: the NE used to run one grep per app over the whole
    process list, so a process matching two apps' patterns was reported under
    BOTH -- e.g. a PCRF_EMS JVM whose argv contains "pcrf" as well as "ems"
    appeared as both PCRF_EMS and PCRF with identical PID/CPU/MEM. A PID has
    exactly one owner, so the choice has to be made once, here.

    Ranking, most significant first:
      1. an app with an EXPLICIT catalog.conf PROCESS_PATTERN beats one
         relying on the generated fallback (the operator said so on purpose);
      2. the longer app id wins -- PCRF_EMS is more specific than PCRF, and
         this is exactly the observed collision;
      3. alphabetical, purely so the result is stable between scans.
    """
    logdirs = logdirs or {}
    compiled = []
    for c in cats:
        cl = re.sub(r"[^a-z0-9_.|-]", "", (c or "").lower())
        if not cl:
            continue
        explicit = pmap.get(cl)
        pat = explicit or default_process_pattern(cl)
        try:
            rx = re.compile(pat, re.I)
        except re.error:
            continue
        compiled.append({"app": c, "rx": rx, "explicit": bool(explicit),
                         "len": len(cl),
                         "paths": install_path_signals(logdirs.get(c) or "")})

    owned = {}
    helpers = {}          # app -> [helper rows], kept only as a fallback
    ambiguous = []
    claimed = {}          # pid -> True, so pass 2 cannot steal a process

    def _assign(pr, best, cmd):
        # A helper only MENTIONS the app's path (logrotate on its logs, a cron
        # wrapper, a shell script). It is not the application, so it is held
        # aside rather than listed as one.
        if is_helper_process(cmd):
            helpers.setdefault(best["app"], []).append(pr)
        else:
            owned.setdefault(best["app"], []).append(pr)
        claimed[pr[0]] = True

    # ---- pass 1: INSTALL-PATH matching only, for apps that have a path -----
    # The loose name pattern is deliberately NOT consulted here. It is what
    # made rabbitmq (`-sname rabbit@alepopcrf1`) and a tcpdump capture file
    # (`/home/PCAPS/PCRF1_....pcap`) count as PCRF processes: the substring
    # "pcrf" appears inside an unrelated hostname / filename. An install path
    # cannot do that -- it is matched as whole path segments.
    for pr in procs:
        cmd = pr[6] if len(pr) > 6 else ""
        hits = []
        for spec in compiled:
            if not spec["paths"]:
                continue
            for prx, depth in spec["paths"]:
                if prx.search(cmd):
                    _h = dict(spec)
                    _h["pscore"] = depth
                    hits.append(_h)
                    break
        if not hits:
            continue
        if len(hits) > 1:
            # deepest install path wins (ffm/pycore beats ffm)
            best = sorted(hits, key=lambda s: (-s["pscore"], -s["len"],
                                               s["app"]))[0]
            ambiguous.append({"pid": pr[0], "chose": best["app"],
                              "also": [h["app"] for h in hits
                                       if h["app"] != best["app"]],
                              "cmd": cmd[:120]})
        else:
            best = hits[0]
        _assign(pr, best, cmd)

    # ---- pass 2: name-pattern fallback, ONLY for apps still empty ----------
    # Covers apps with no usable install path in the inventory, and apps whose
    # process genuinely does not carry its path. Never steals a process pass 1
    # already attributed.
    _empty = [s for s in compiled
              if not owned.get(s["app"]) and not helpers.get(s["app"])]
    if _empty:
        for pr in procs:
            if claimed.get(pr[0]):
                continue
            cmd = pr[6] if len(pr) > 6 else ""
            hits = [s for s in _empty if s["rx"].search(cmd)]
            if not hits:
                continue
            best = sorted(hits, key=lambda s: (not s["explicit"], -s["len"],
                                               s["app"]))[0]
            if len(hits) > 1:
                ambiguous.append({"pid": pr[0], "chose": best["app"],
                                  "also": [h["app"] for h in hits
                                           if h["app"] != best["app"]],
                                  "cmd": cmd[:120]})
            _assign(pr, best, cmd)

    # Which apps resolved to the SAME install path? (e.g. FFM_MGMT and MGMTC
    # both point at .../ffm/management-console). Only one can own the process;
    # say so instead of reporting the other as simply "not found".
    _bypath = {}
    for s in compiled:
        if s["paths"]:
            _key = s["paths"][0][0].pattern
            _bypath.setdefault(_key, []).append(s["app"])

    apps = []
    for c in cats:
        rows = owned.get(c) or []
        used_helpers = False
        if not rows and helpers.get(c):
            # Safety net: if excluding helpers would leave this app with
            # NOTHING, show them anyway. An app genuinely launched through a
            # shell wrapper must never be reported as "not found" just
            # because of this rule -- flagged so the row is not mistaken for
            # the real daemon.
            rows = helpers[c]
            used_helpers = True
        # One row per master process, not one per worker.
        rows = collapse_to_parents(rows)
        # busiest first, same ordering the NE-side sort gave
        try:
            rows.sort(key=lambda r: float(r[4]), reverse=True)
        except (ValueError, IndexError):
            pass
        _e = {"app": c, "procs": rows[:8]}
        if used_helpers:
            _e["helper_only"] = True
        if not rows:
            for _spec in compiled:
                if _spec["app"] != c or not _spec["paths"]:
                    continue
                _peers = [a for a in _bypath.get(_spec["paths"][0][0].pattern, [])
                          if a != c and owned.get(a)]
                if _peers:
                    _e["same_path_as"] = _peers[0]
                break
        apps.append(_e)
    return apps, ambiguous


def app_process_patterns():
    """{app_id_lowercase: process-match regex} for System Health.

    Reads catalog.conf's PROCESS_PATTERN field (the template -- shared,
    reusable across every customer's deployment of this file) and layers
    the built-in defaults underneath for any app catalog.conf doesn't
    specify one for, so a fresh/partial catalog.conf never regresses
    process detection versus the old hardcoded dict.
    """
    out = dict(_DEFAULT_PROCESS_PATTERNS)
    for _row in parse_catalog():
        _pp = (_row.get("process_pattern") or "").strip()
        if not _pp:
            continue
        _app = (_row.get("app") or "").strip().lower()
        if _app:
            out[_app] = _pp
    return out


def write_symptoms(items):
    """Serialize the symptom list back to symptoms.conf -- the GUI editor's
    persistence. Same format parse_symptoms() reads."""
    out = ["# symptoms.conf - symptom-driven app bundles (managed from the GUI)",
           "# [ISSUE: label] / APPS=A,B / DIAGNOSTICS=free text", ""]
    for it in items:
        _lb = (it.get("label") or "").strip()
        if not _lb:
            continue
        out.append("[ISSUE: %s]" % _lb)
        out.append("APPS=%s" % ",".join(it.get("apps") or []))
        _dg = (it.get("diagnostics") or "").strip().replace("\n", " ")
        if _dg:
            out.append("DIAGNOSTICS=%s" % _dg)
        out.append("")
    config_write("symptoms.conf", "\n".join(out) + "\n")


def parse_symptoms():
    """symptoms.conf: [ISSUE: label] / APPS= / DIAGNOSTICS= (+continuations)"""
    out = []
    p = os.path.join(CONFIG_DIR, "symptoms.conf")
    if not os.path.isfile(p):
        return out
    cur = None
    last_key = None
    with topen(p) as f:
        for raw in f:
            line = raw.rstrip("\n")
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("[ISSUE:") and s.endswith("]"):
                cur = {"label": s[7:-1].strip(), "apps": [], "diagnostics": ""}
                out.append(cur)
                last_key = None
                continue
            if cur is None:
                continue
            if line[:1] in (" ", "\t") and last_key == "DIAGNOSTICS":
                cur["diagnostics"] = (cur["diagnostics"] + " " + s).strip()
                continue
            if "=" in s:
                k, v = s.split("=", 1)
                k = k.strip().upper()
                if k == "APPS":
                    cur["apps"] = [a.strip().upper() for a in v.split(",") if a.strip()]
                    last_key = "APPS"
                elif k == "DIAGNOSTICS":
                    cur["diagnostics"] = v.strip()
                    last_key = "DIAGNOSTICS"
    return out


def list_runs():
    """MANUAL_* / DIAG_* dirs under logs/<customer>/ newest first."""
    root = logs_root()
    runs = []
    if not os.path.isdir(root):
        return runs
    for name in os.listdir(root):
        full = os.path.join(root, name)
        if not os.path.isdir(full):
            continue
        if not name.startswith(("RUN_", "DIAG_", "MANUAL_")):
            continue
        size = 0
        nfiles = 0
        for dp, _dn, fns in os.walk(full):
            for fn in fns:
                try:
                    size += os.path.getsize(os.path.join(dp, fn))
                    nfiles += 1
                except OSError:
                    pass
        runs.append({"name": name, "mtime": int(os.path.getmtime(full)),
                     "size": size, "files": nfiles})
    runs.sort(key=lambda r: r["mtime"], reverse=True)
    return runs


def safe_run_path(run_name, rel=""):
    """Resolve a path strictly inside logs/<customer>/<run>. Anti-traversal."""
    root = os.path.realpath(logs_root())
    base = os.path.realpath(os.path.join(root, run_name))
    if not (base == root or base.startswith(root + os.sep)):
        raise ValueError("bad run")
    full = os.path.realpath(os.path.join(base, rel)) if rel else base
    if not (full == base or full.startswith(base + os.sep)):
        raise ValueError("bad path")
    return full


def list_filter_runs(run_name):
    """Past FILTER_*/ trace results that have a timeline, newest first. Used to
    re-open previously-filtered output. Scans BOTH the run top level AND one
    level inside each SLICE_*/ subset, because a trace run "within" a slice
    writes its FILTER_ dir inside that slice (run/SLICE_x/FILTER_y/) -- without
    descending we'd never list slice traces and Past results would look empty.
    The returned `rel` is always joinable from the top-level run dir."""
    out = []
    try:
        base = safe_run_path(run_name)
    except ValueError:
        return out
    if not os.path.isdir(base):
        return out

    def _add(rel_dir):
        tl = os.path.join(base, rel_dir, "FILTER_TIMELINE.txt")
        if not os.path.isfile(tl):
            return
        try:
            mt = int(os.path.getmtime(tl))
            sz = os.path.getsize(tl)
        except OSError:
            mt, sz = 0, 0
        rel_url = rel_dir.replace(os.sep, "/")
        out.append({"name": rel_url,
                    "rel": rel_url + "/FILTER_TIMELINE.txt",
                    "mtime": mt, "size": sz})

    for name in os.listdir(base):
        if name.startswith("FILTER_"):
            _add(name)
        elif name.startswith("SLICE_") and os.path.isdir(os.path.join(base, name)):
            try:
                subs = os.listdir(os.path.join(base, name))
            except OSError:
                continue
            for sub in subs:
                if sub.startswith("FILTER_"):
                    _add(os.path.join(name, sub))
    out.sort(key=lambda r: r["mtime"], reverse=True)
    return out


def do_delete(run_name, rel):
    """Delete a single file (rel given) or an entire run dir (rel empty) inside
    logs/<customer>/. Anti-traversal via safe_run_path; refuses to remove the
    logs root itself. Returns {ok, freed, deleted} or {ok:False, error}."""
    run_name = (run_name or "").strip().strip("/")
    if not run_name:
        return {"ok": False, "error": "no run specified"}
    root = os.path.realpath(logs_root())
    try:
        base = safe_run_path(run_name)
        target = safe_run_path(run_name, rel) if rel else base
    except ValueError:
        return {"ok": False, "error": "bad path"}
    target = os.path.realpath(target)
    if target == root:
        return {"ok": False, "error": "refusing to delete the logs root"}
    if not os.path.exists(target):
        return {"ok": False, "error": "not found"}
    # Best-effort freed-bytes tally for the response.
    freed = 0
    try:
        if os.path.isdir(target):
            for dp, _dn, fns in os.walk(target):
                for fn in fns:
                    try:
                        freed += os.path.getsize(os.path.join(dp, fn))
                    except OSError:
                        pass
        else:
            freed = os.path.getsize(target)
    except OSError:
        pass
    try:
        if os.path.isdir(target):
            shutil.rmtree(target, ignore_errors=True)
        else:
            os.remove(target)
    except OSError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "freed": freed, "deleted": rel or run_name}


def list_slice_runs(run_name):
    """SLICE_*/ subdirs inside a run (time-narrowed copies), newest first.
    Used so a Subscriber Trace can run over a small pre-sliced subset
    instead of the whole run."""
    out = []
    try:
        base = safe_run_path(run_name)
    except ValueError:
        return out
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base), reverse=True):
        if not name.startswith("SLICE_"):
            continue
        d = os.path.join(base, name)
        if not os.path.isdir(d):
            continue
        # Count only the files a trace will actually scan, mirroring
        # filter_logs.discover_files: skip prior FILTER_/SLICE_ output, hidden
        # files, .filter companions and editor/temp junk. Without this the
        # dropdown shows a raw os.walk count (e.g. "20 files") while the trace
        # reports a smaller "scanning 17 file(s)", which looks like skipped files.
        nfiles = 0
        for _dp, _dn, fns in os.walk(d):
            _dn[:] = [x for x in _dn
                      if not (x.startswith("FILTER_") or x.startswith("SLICE_"))]
            for fn in fns:
                if fn.startswith("."):
                    continue
                if fn == "FILTER_SUMMARY.txt" or fn.endswith(".filter"):
                    continue
                if fn.endswith((".swp", ".swo", ".swx", ".tmp", ".part", "~")):
                    continue
                nfiles += 1
        try:
            mt = int(os.path.getmtime(d))
        except OSError:
            mt = 0
        out.append({"name": name, "files": nfiles, "mtime": mt})
    out.sort(key=lambda r: r["mtime"], reverse=True)
    return out


# ---------------------------------------------------------------------
# Background jobs (collect / slice / preflight / prune / setup)
# ---------------------------------------------------------------------
ACTIVITY_LOCK = threading.Lock()


def activity_path():
    return os.path.join(SCRIPT_DIR, "activity.log")


def activity_log(msg):
    """Append a timestamped line to the persistent activity log. Survives GUI
    restarts (unlike the in-memory job list). Best-effort; never raises."""
    try:
        line = "%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S %z"), to_text(msg))
        p = activity_path()
        with ACTIVITY_LOCK:
            with open(p, "a") as f:
                f.write(line)
        chown_worker(p)
    except Exception:
        pass


def read_activity(limit=500):
    """Most-recent persistent activity lines, newest first."""
    try:
        with topen(activity_path()) as f:
            lines = [l.rstrip("\n") for l in f if l.strip()]
    except (IOError, OSError):
        return []
    return list(reversed(lines[-limit:]))


class Job:
    def __init__(self, kind, title):
        with JOBS_LOCK:
            JOB_SEQ[0] += 1
            self.id = JOB_SEQ[0]
        self.kind = kind
        self.title = title
        self.status = "running"
        self.rc = None
        self.started = time.time()
        self.ended = None
        self.lines = []
        self.lock = threading.Lock()
        self.procs = set()
        self.stop_flag = False
        with JOBS_LOCK:
            JOBS[self.id] = self
        activity_log("START    #%d [%s] %s" % (self.id, self.kind, self.title))

    def log(self, line):
        line = to_text(line)
        with self.lock:
            self.lines.append(line)
            if len(self.lines) > JOB_LINE_CAP:
                del self.lines[:len(self.lines) - JOB_LINE_CAP]

    def finish(self, status, rc=None):
        self.status = status
        self.rc = rc
        self.ended = time.time()
        dur = int((self.ended - self.started) if self.started else 0)
        activity_log("%-8s #%d [%s] %s  (rc=%s, %ds)"
                     % (status.upper(), self.id, self.kind, self.title,
                        "-" if rc is None else rc, dur))

    def stop(self):
        self.stop_flag = True
        for p in list(self.procs):
            try:
                p.terminate()
            except OSError:
                pass

    def run_proc(self, cmd, cwd=None, label=None):
        """Run a subprocess, streaming output into the job log. Returns rc."""
        if label:
            self.log("$ " + label)
        cmd = worker_cmd(cmd)
        try:
            p = subprocess.Popen(cmd, cwd=cwd or SCRIPT_DIR,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT,
                                 stdin=DEVNULL_R, **POPEN_TEXT)
        except OSError as e:
            self.log("[ERR ] cannot start: %s" % e)
            return 127
        self.procs.add(p)
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        try:
            for line in iter(p.stdout.readline, ""):
                self.log(ansi.sub("", to_text(line).rstrip("\n")))
                if self.stop_flag:
                    p.terminate()
        finally:
            p.wait()
            self.procs.discard(p)
        return p.returncode


def _is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def chown_worker(path):
    """When the GUI runs as root with a --run-as worker, give files it writes
    in-process (config, inventory.txt, discovered_rows.json, backups) to that
    user, so later writes as that user (CLI or dropped subprocesses) don't hit
    'permission denied'."""
    if not WORKER_USER or not _is_root():
        return
    try:
        import pwd
        pw = pwd.getpwnam(WORKER_USER)
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except Exception:
        pass


def worker_cmd(cmd):
    """If the GUI runs as root and --run-as was given, wrap CMD so it runs as
    that unprivileged user. Portable across OEL6 (old runuser/su) and modern
    distros: both accept `<runner> <user> -s /bin/sh -c '<quoted cmd>'`."""
    if not WORKER_USER or not _is_root():
        return cmd
    runner = which("runuser") or which("su")
    if not runner:
        return cmd
    quoted = " ".join(shquote(c) for c in cmd)
    return [runner, WORKER_USER, "-s", "/bin/sh", "-c", quoted]


def spawn(kind, title, fn, *args):
    job = Job(kind, title)

    def runner():
        try:
            fn(job, *args)
        except Exception as e:                       # noqa: BLE001
            job.log("[ERR ] internal error: %r" % e)
            job.finish("failed", 1)
        else:
            if job.status == "running":
                job.finish("done", 0)
    t = threading.Thread(target=runner)
    t.daemon = True          # py2-compatible (Thread(daemon=) is py3.3+)
    t.start()
    return job


def window_stamp(start_ts, end_ts):
    """Replicates collect.sh _run_window_stamp()."""
    sd, st = start_ts.split(" ")
    ed, et = end_ts.split(" ")
    if sd == ed:
        return "%s_%s-%s" % (sd.replace("-", ""), st.replace(":", ""),
                             et.replace(":", ""))
    return "%s_%s-%s_%s" % (sd.replace("-", ""), st.replace(":", ""),
                            ed.replace("-", ""), et.replace(":", ""))


def collector_identity(operator, ip):
    """Who ran a collection -- for a distinct, readable run name. There is no
    login, so: the typed Operator name first; else a reverse-DNS hostname of the
    connecting IP; else the IP. Best-effort, sanitised to [A-Za-z0-9_-].
    NOTE: through a jump host / SSH tunnel the connecting IP (hence the hostname)
    is the jump host's or this node's, not the user's laptop -- so the typed
    Operator name is the only thing that reliably separates users there."""
    who = (operator or "").strip()
    if not who and ip:
        try:
            socket.setdefaulttimeout(1.5)
            who = socket.gethostbyaddr(ip)[0].split(".")[0]
        except Exception:
            who = ""
        finally:
            try:
                socket.setdefaulttimeout(None)
            except Exception:
                pass
    if not who:
        who = ip or "user"
    who = re.sub(r"[^A-Za-z0-9_-]+", "-", who.replace(".", "-")).strip("-_")
    return who[:24] or "user"


def _tree_bytes(root):
    total = 0
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            try:
                total += os.path.getsize(os.path.join(dp, fn))
            except OSError:
                pass
    return total


def compress_raw_logs(job, run_dir, jobs=1):
    """Gzip the raw fetched logs in place to save disk: the active (non-rotated)
    logs arrive uncompressed and dominate the run size (already-rotated segments
    come as .gz). Slice/filter output and small metadata are left alone; the whole
    pipeline -- slice, trace, file viewer -- reads .gz transparently, so nothing
    downstream changes. Runs the system gzip in parallel (one per --jobs)."""
    with BUDGET.grant(jobs) as g:
        n = max(1, int(g or 1))
        sh = ("find %s -type d \\( -name 'SLICE_*' -o -name 'FILTER_*' \\) -prune -o "
              "-type f ! -name '*.gz' ! -name '*.txt' ! -name '*.json' ! -name '*.filter' "
              "-print0 | xargs -0 -r -P %d gzip -f" % (shquote(run_dir), n))
        before = _tree_bytes(run_dir)
        job.log("[INFO]  Compressing raw logs (gzip x%d) to save disk..." % n)
        rc = job.run_proc(["bash", "-c", sh], label="gzip raw logs")
        after = _tree_bytes(run_dir)
    if rc == 0 and after < before:
        job.log("[ OK ]  Raw logs compressed: %s -> %s (saved %s)."
                % (fmt_bytes(before), fmt_bytes(after), fmt_bytes(before - after)))
    elif rc == 0:
        job.log("[ OK ]  Raw logs already compressed.")
    else:
        job.log("[WARN]  Compression rc=%s -- logs left as-is." % rc)


def job_collect(job, mode, cats, symptom_label, diagnostics,
                start_ts, end_ts, tbc, servers=None,
                pad_before=1, pad_after=1, jobs=1, who=""):
    servers = servers or {}
    fetch = os.path.join(SCRIPT_DIR, "fetch_logs.sh")
    if not os.path.isfile(fetch):
        job.log("[ERR ] fetch_logs.sh not found in %s" % SCRIPT_DIR)
        job.finish("failed", 2)
        return
    stamp = window_stamp(start_ts, end_ts)
    who = re.sub(r"[^A-Za-z0-9_-]+", "-", (who or "user").replace(".", "-")).strip("-_") or "user"
    if mode == "symptom":
        slug = re.sub(r"[^a-z0-9]+", "_", symptom_label.lower()).strip("_")
        run_name = "DIAG_%s_%s_%s" % (who, stamp, slug)
    else:
        run_name = "RUN_%s_%s" % (who, stamp)
    out_root = os.path.join(logs_root(), run_name)
    if os.path.isdir(out_root):           # parallel run with same window
        n = 2
        while os.path.isdir("%s_%d" % (out_root, n)):
            n += 1
        out_root = "%s_%d" % (out_root, n)
    makedirs_p(out_root)
    # These dirs are created IN the (root) GUI process, so hand them to the
    # worker now -- otherwise the dropped-privilege fetch can't mkdir the
    # per-host subdirs inside them ("Permission denied").
    chown_worker(out_root)
    job.log("[INFO]  Window : %s  ->  %s" % (start_ts, end_ts))
    job.log("[INFO]  Output : %s" % out_root)
    job.log("[INFO]  Apps   : %s" % ", ".join(cats))
    job.log("[INFO]  Remote side runs ONLY find+scp (no grep on prod).")
    fph = fetch_per_host()
    if (jobs or 1) > 1:
        job.log("[INFO]  Parallel scp per host capped at %d (prod-facing limit)." % fph)
    results = {}
    for cat in cats:
        if job.stop_flag:
            break
        cat_dir = os.path.join(out_root, cat)
        makedirs_p(cat_dir)
        chown_worker(cat_dir)
        # str = single instance, list = checked subset, missing/ALL = every
        # instance of the category (one fetch pass per selected instance).
        _sv = servers.get(cat) or "ALL"
        srv_list = _sv if isinstance(_sv, list) else [_sv]
        _rcs = []
        # Hand the fetch a known-good Python for the content selector
        # (select_overlap.py runs on py2.6/2.7/3). On NEs with no python3 on
        # PATH this stops fetch_logs.sh from skipping the filter and copying the
        # WHOLE window. Passed via `env` so it survives the runuser/su worker
        # wrapper, which resets the environment.
        _py = find_py3() or sys.executable
        for srv in srv_list:
            if job.stop_flag:
                break
            cmd = ["env", "OMNILOG_PY=" + _py] + nice_prefix() + \
                  ["bash", fetch, "-t", cat, "-s", srv,
                   "-d", start_ts, "-e", end_ts, "-o", cat_dir,
                   "-B", str(pad_before), "-b", str(pad_after)]
            fj = min(int(jobs or 1), fph)
            if fj > 1:
                cmd += ["-j", str(fj)]
            # NOTE: file selection is now by real content timestamps
            # (fetch_logs.sh + select_overlap.py), so the old "-T / include
            # live log" switch is obsolete -- the live file is always
            # considered and kept only if its content overlaps the window.
            job.log("")
            job.log("=== Category %s  (instance: %s) ===" % (cat, srv))
            rc = job.run_proc(cmd, label="fetch_logs.sh -t %s -s %s" % (cat, srv))
            _rcs.append(rc)
        # per-category verdict across the selected instances:
        # any hard failure > any partial > ok; "no files" only if ALL were 4.
        _bad = [r for r in _rcs if r not in (0, 2, 4)]
        if not _rcs:
            results[cat] = 1
        elif _bad:
            results[cat] = _bad[0]
        elif 2 in _rcs:
            results[cat] = 2
        elif all(r == 4 for r in _rcs):
            results[cat] = 4
        else:
            results[cat] = 0
    ok = [c for c, rc in results.items() if rc == 0]
    partial = [c for c, rc in results.items() if rc == 2]
    nofiles = [c for c, rc in results.items() if rc == 4]
    failed = [c for c, rc in results.items() if rc not in (0, 2, 4)]
    job.log("")
    job.log("[INFO]  Summary: ok=%s partial=%s no_files=%s failed=%s" %
            (ok or "-", partial or "-", nofiles or "-", failed or "-"))
    if ok or partial:
        job.log("")
        job.log("[INFO]  Auto-slice with the same window (local only)...")
        rc = run_slicer(job, out_root, start_ts, end_ts, jobs)
        if rc == 0:
            job.log("[ OK ]  Slice complete.")
        elif rc == 3:
            job.log("[WARN]  Slice produced no output for this window.")
        else:
            job.log("[WARN]  Slice rc=%s (whole files are still in place)." % rc)
        # Compress the raw fetched logs to save disk (active logs arrive
        # uncompressed). Done AFTER slicing so the slice ran on plaintext (fast);
        # trace / re-slice / file viewer all read .gz transparently.
        if not job.stop_flag:
            compress_raw_logs(job, out_root, jobs)
    if mode == "symptom" and diagnostics:
        try:
            with open(os.path.join(out_root, "SUGGESTED_DIAGNOSTICS.txt"),
                      "wb") as f:
                f.write(to_bytes(
                    "Symptom : %s\nApps    : %s\nWindow  : %s -> %s\n\n"
                    "Manual diagnostics checklist:\n%s\n"
                    % (symptom_label, ", ".join(cats),
                       start_ts, end_ts, diagnostics)))
            job.log("[ OK ]  SUGGESTED_DIAGNOSTICS.txt written.")
        except OSError as e:
            job.log("[WARN]  could not write diagnostics file: %s" % e)
    if job.stop_flag:
        job.finish("stopped", 130)
    elif failed and not (ok or partial):
        job.finish("failed", 1)
    else:
        job.finish("done", 0)
    job.log("")
    job.log("[ OK ]  Run dir: %s" % run_name)


def compress_slice(job, run_dir, jobs=1):
    """gzip the plain log files in the most-recently-written SLICE_* dir under
    run_dir. FILTER_* output and already-compressed/text/.filter files are left
    as-is. filter_logs reads .gz transparently, so this is purely a disk saver
    -- diameter/PCRF slices are 100s of MB uncompressed."""
    try:
        slices = [os.path.join(run_dir, d) for d in os.listdir(run_dir)
                  if d.startswith("SLICE_")
                  and os.path.isdir(os.path.join(run_dir, d))]
    except OSError:
        return
    if not slices:
        return
    newest = max(slices, key=lambda p: os.path.getmtime(p))
    n = max(1, min(int(jobs or 1), 8))
    sh = ("find %s -type d -name 'FILTER_*' -prune -o "
          "-type f ! -name '*.gz' ! -name '*.txt' ! -name '*.json' "
          "! -name '*.filter' -print0 | xargs -0 -r -P %d gzip -f"
          % (shquote(newest), n))
    job.log("[INFO]  Compressing slice %s (gzip x%d) to save disk..."
            % (os.path.basename(newest), n))
    job.run_proc(["bash", "-c", sh], label="gzip slice")


def run_slicer(job, run_dir, from_ts, to_ts, jobs=1):
    slicer = os.path.join(SCRIPT_DIR, "slice_logs.py")
    conf = os.path.join(CONFIG_DIR, "slicer.conf")
    py3 = find_py3()
    # Reserve worker slots from the shared budget (queues if the box is busy);
    # use the GRANTED count for --jobs so total parallelism stays within budget.
    with BUDGET.grant(jobs) as g:
        _budget_note(job, "slice", jobs, g)
        jflag = ["--jobs", str(g)] if (g and g > 1) else []
        if py3 and os.path.isfile(slicer):
            cmd = nice_prefix() + [py3, slicer, "--run-dir", run_dir,
                                   "--from", from_ts, "--to", to_ts,
                                   "--config", conf] + jflag
            rc = job.run_proc(cmd, label="slice_logs.py --run-dir %s"
                              % os.path.basename(run_dir))
        else:
            sh = os.path.join(SCRIPT_DIR, "slice_logs.sh")
            if os.path.isfile(sh) and which("gawk"):
                cmd = nice_prefix() + ["bash", sh, "--run-dir", run_dir,
                                       "--from", from_ts, "--to", to_ts,
                                       "--config", conf] + jflag
                rc = job.run_proc(cmd, label="slice_logs.sh (gawk backend)")
            else:
                job.log("[WARN]  no slicer backend found")
                return 4
        # Compress the slice we just produced (diameter/PCRF slices are 100s of
        # MB plain). filter_logs reads .gz transparently, so this only saves disk.
        if rc in (0, 3):
            compress_slice(job, run_dir, g)
    return rc


def job_slice(job, run_name, from_ts, to_ts, jobs=1):
    run_dir = safe_run_path(run_name)
    job.log("[INFO]  Re-slicing %s : %s -> %s" % (run_name, from_ts, to_ts))
    rc = run_slicer(job, run_dir, from_ts, to_ts, jobs)
    job.finish("done" if rc in (0, 3) else "failed", rc)


def job_filter(job, run_name, msisdn, session, thread, correlate, scope="",
               app="", tfrom="", tto="", tcorr=None, match=None, jobs=1):
    """Run filter_logs.py over a run, streaming progress into the job log.
    Output (per-file .filter + FILTER_TIMELINE.txt) lands under the run dir.
    Runs as the worker user (see worker_cmd) when the GUI is root."""
    run_dir = safe_run_path(run_name)
    py = find_py3() or sys.executable
    script = os.path.join(SCRIPT_DIR, "filter_logs.py")
    if not os.path.isfile(script):
        job.log("[ERR ] filter_logs.py not found in %s" % SCRIPT_DIR)
        job.finish("failed", 2)
        return
    cmd = [py, script, run_dir, "--config",
           os.path.join(CONFIG_DIR, "filters.conf")]
    for v in msisdn:
        cmd += ["--msisdn", v]
    for v in session:
        cmd += ["--session", v]
    for v in thread:
        cmd += ["--thread", v]
    for v in (match or []):
        cmd += ["--match", v]
    if correlate:
        cmd += ["--correlate"]
    if scope:
        cmd += ["--scope", scope]
    if app:
        cmd += ["--app", app]
    if tfrom:
        cmd += ["--from", tfrom]
    if tto:
        cmd += ["--to", tto]
    if tcorr is not None:
        cmd += ["--time-correlate", str(tcorr)]
    job.log("[INFO]  Filtering %s (msisdn=%s session=%s thread=%s correlate=%s facade_window=%s scope=%s app=%s from=%s to=%s)"
            % (run_name, msisdn, session, thread, correlate,
               ("off" if tcorr is None else ("exact" if tcorr == 0 else "+/-%ss" % tcorr)),
               scope or "all",
               app or "all", tfrom or "-", tto or "-"))
    # Reserve worker slots from the shared budget (queues if the box is busy).
    with BUDGET.grant(jobs) as g:
        _budget_note(job, "trace", jobs, g)
        cmd2 = cmd + (["--jobs", str(g)] if (g and g > 1) else [])
        rc = job.run_proc(cmd2, label="filter_logs.py")
    # 0 = matches, 3 = ran fine but no matches; both are "done".
    job.finish("done" if rc in (0, 3) else "failed", rc)


def job_ssh_config(job, password="", host=""):
    """Push the isolated key + verify SSH login and log paths -- WITHOUT
    sshpass (same PTY push as 'Set up new hosts'). When a password is given the
    key is pushed (PTY, used once, never stored); with no password it's a
    read-only verify of already-keyed hosts. If `host` is given ONLY that host
    is touched; blank = every distinct host in inventory."""
    rows = parse_inventory()
    host = (host or "").strip()
    if host:
        rows = [r for r in rows if r["host"] == host]
        if not rows:
            # Not in inventory yet -> still allow keying it (login verify only,
            # no paths to check). Use sensible SSH defaults.
            rows = [{"category": "-", "server": "-", "host": host,
                     "user": "alepo", "port": "22", "path": "",
                     "pattern": "", "password": ""}]
            job.log("[INFO]  %s is not in inventory -- will push the key and "
                    "verify login only (no log paths to check)." % host)
    if not rows:
        job.log("[ERR ] inventory is empty -- add hosts, or use 'Set up new "
                "hosts' for first-time onboarding from IPs.")
        job.finish("failed", 2); return

    # Distinct (host, user, port) so we key/verify each host once.
    seen = {}
    distinct = []
    for r in rows:
        k = "%s@%s:%s" % (r["user"], r["host"], r["port"])
        if k not in seen:
            seen[k] = 1
            distinct.append((r["host"], r["user"], r["port"]))
    job.log("[INFO]  Configure SSH -- scope: %s"
            % (host if host else "all %d inventory host(s)" % len(distinct)))

    # ---- key push (only when a password is supplied) ----
    if password:
        keypath, pub = ensure_logcollect_key(customer_name())
        if not pub:
            job.log("[ERR ] could not create/read the keypair -- is "
                    "ssh-keygen installed?")
            job.finish("failed", 2); return
        job.log("[INFO]  Pushing key over a PTY (no sshpass needed)...")
        for (h, u, p) in distinct:
            if job.stop_flag:
                break
            try:
                ok, tr = ssh_push_key_pty(h, u, p, password, pub)
            except Exception as e:                   # noqa: BLE001
                ok, tr = False, repr(e)
            if ok:
                job.log("  [ OK ]  key installed on %s" % h)
            else:
                tail = (" ".join((tr or "").split()))[-160:]
                job.log("  [ERR ] key push failed on %s -- wrong password or "
                        "host unreachable. %s" % (h, tail))
    else:
        job.log("[INFO]  No password given -- read-only verify (no key push). "
                "Already-keyed hosts will pass; a new host needs a password.")

    # ---- verify key login + log paths ----
    job.log("")
    job.log("  %-10s %-14s %-16s %-4s %s"
            % ("APP", "SERVER", "HOST", "SSH", "LOG DIR"))
    ok_host = {}
    for (h, u, p) in distinct:
        if job.stop_flag:
            break
        wok, _ = ssh_key_works(h, u, p)
        ok_host[h] = wok
    ok_n = bad_n = 0
    for r in rows:
        if job.stop_flag:
            break
        h = r["host"]
        wok = ok_host.get(h, False)
        dir_mark = "-"
        if wok and r["path"]:
            q = r["path"].replace('"', '\\"')
            rc, _ = ssh_run(r, 'p="%s"; test -d "$p"' % q, timeout=40)
            dir_mark = "+" if rc == 0 else "x"
        good = wok and dir_mark in ("+", "-")
        ok_n += 1 if good else 0
        bad_n += 0 if good else 1
        job.log("  %-10s %-14s %-16s  %s   %s %s"
                % (r["category"], r["server"], h, "+" if wok else "x",
                   dir_mark, r["path"]))
    job.log("")
    job.log("[%s]  Configure SSH done: %d ok, %d with problem(s)"
            % (" OK " if bad_n == 0 else "WARN", ok_n, bad_n))
    job.finish("done", 0 if bad_n == 0 else 1)


_STRICT_HKC = [None]


def strict_hkc():
    """accept-new needs OpenSSH >= 7.6; old clients reject the option."""
    if _STRICT_HKC[0] is None:
        try:
            rc = run_cmd(["ssh", "-o", "StrictHostKeyChecking=accept-new",
                          "-G", "localhost"], timeout=10)[0]
            _STRICT_HKC[0] = "accept-new" if rc == 0 else "no"
        except OSError:
            _STRICT_HKC[0] = "no"
    return _STRICT_HKC[0]


def ssh_base_opts(row):
    key = os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")
    # ConnectTimeout only bounds the TCP connect; the handshake can still stall
    # on a slow sshd (UseDNS reverse lookup, GSSAPI). Disable GSSAPI and give
    # the connect a realistic budget so slow hosts aren't killed mid-auth.
    opts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
            "-o", "GSSAPIAuthentication=no",
            "-o", "StrictHostKeyChecking=" + strict_hkc(),
            "-o", "ServerAliveInterval=15", "-p", str(row["port"] or 22)]
    if os.path.isfile(key):
        opts = ["-i", key] + opts
    return opts


def ensure_logcollect_key(customer="default"):
    """Make sure the isolated keypair exists at SCRIPT_DIR/.ssh/id_logcollect,
    generating it (ed25519, falling back to rsa-4096 on old OpenSSH) if not.
    Returns (key_path, pub_text) or (None, None) on failure. Mirrors the
    generation collect.sh does, so the GUI can push without sshpass."""
    kdir = os.path.join(SCRIPT_DIR, ".ssh")
    key = os.path.join(kdir, "id_logcollect")
    pub = key + ".pub"
    if not os.path.isfile(key) or not os.path.isfile(pub):
        try:
            makedirs_p(kdir)
            os.chmod(kdir, 0o700)
        except OSError:
            pass
        comment = "logcollect@%s-monitoring" % (customer or "default")
        rc = 1
        if which("ssh-keygen"):
            rc = subprocess.call(
                ["ssh-keygen", "-t", "ed25519", "-f", key, "-N", "", "-q",
                 "-C", comment],
                stdout=open(os.devnull, "w"), stderr=subprocess.STDOUT)
            if rc != 0 or not os.path.isfile(key):
                subprocess.call(
                    ["ssh-keygen", "-t", "rsa", "-b", "4096", "-f", key,
                     "-N", "", "-q", "-C", comment],
                    stdout=open(os.devnull, "w"), stderr=subprocess.STDOUT)
        if not os.path.isfile(key) or not os.path.isfile(pub):
            return None, None
        try:
            os.chmod(key, 0o600)
        except OSError:
            pass
        chown_worker(kdir); chown_worker(key); chown_worker(pub)
    try:
        return key, open(pub).read().strip()
    except OSError:
        return key, None


def ssh_push_key_pty(host, user, port, password, pubkey, timeout=30):
    """Install pubkey on user@host by answering the SSH password prompt over
    an allocated PTY -- no sshpass needed (pure stdlib). The public key is
    embedded in the remote command so ssh's stdin stays free and we only feed
    the password. Returns (ok, transcript). Never blocks past `timeout`."""
    import pty
    import select
    safe = pubkey.strip().replace("'", "'\\''")
    remote = ("umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; "
              "grep -qF '%s' ~/.ssh/authorized_keys 2>/dev/null || "
              "printf '%%s\\n' '%s' >> ~/.ssh/authorized_keys; "
              "chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys; "
              "echo __OMNILOG_KEY_OK__" % (safe, safe))
    argv = ["ssh", "-p", str(port or 22),
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "ConnectTimeout=15", "-o", "LogLevel=ERROR",
            "%s@%s" % (user, host), remote]
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(argv[0], argv)
        except Exception:
            os._exit(127)
    buf = b""
    sent = False
    ok = False
    deadline = time.time() + timeout
    try:
        while True:
            if time.time() > deadline:
                break
            try:
                r, _, _ = select.select([fd], [], [], 1.0)
            except OSError:
                break
            if fd not in r:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            low = buf.lower()
            if not sent and b"password" in low:
                os.write(fd, (password + "\n").encode("utf-8"))
                sent = True
                buf = b""
            elif b"__omnilog_key_ok__" in low:
                ok = True
                break
            elif b"permission denied" in low or b"authentication fail" in low:
                break
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    return ok, buf.decode("utf-8", "replace")


def ssh_key_works(host, user, port, connect_timeout=20, wall_timeout=60):
    """(ok, detail). True if the isolated key logs into user@host
    passwordlessly. Runs AS THE WORKER USER (worker_cmd) -- the key is owned
    by that user, and OpenSSH refuses a private key owned by neither root nor
    the calling uid ("bad ownership/modes"), so probing as root would always
    fail. This is the same identity discovery + collect.sh use.

    ConnectTimeout bounds the TCP connect; `wall_timeout` (the run_cmd kill
    timer) must be GENEROUS because some sshd configs stall the *handshake*
    well past connect -- e.g. UseDNS doing a slow reverse lookup, or GSSAPI --
    which ConnectTimeout does NOT cover. Too tight a wall_timeout kills a
    perfectly good login mid-auth (shows up as rc=-9 / no output). BatchMode +
    stdin=/dev/null still guarantee it can never block on a prompt."""
    key = os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")
    argv = ["ssh"]
    if os.path.isfile(key):
        argv += ["-i", key]
    argv += ["-o", "BatchMode=yes",
             "-o", "ConnectTimeout=%d" % connect_timeout,
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "GSSAPIAuthentication=no",
             "-o", "PreferredAuthentications=publickey",
             "-o", "LogLevel=ERROR",
             "-p", str(port or 22), "%s@%s" % (user, host),
             "echo __OMNILOG_SSH_OK__"]
    rc, out = run_cmd(worker_cmd(argv), timeout=wall_timeout)
    out = out or ""
    ok = (rc == 0 and "__OMNILOG_SSH_OK__" in out)
    return ok, out.strip()


def job_preflight(job, host=""):
    """B3: probe inventory hosts + verify their log dirs. Read-only. If `host`
    is given, only that host's rows are checked (blank = every host)."""
    rows = parse_inventory()
    host = (host or "").strip()
    if host:
        rows = [r for r in rows if r["host"] == host]
        if not rows:
            job.log("[ERR ] no inventory rows for host %s" % host)
            job.finish("failed", 2)
            return
    if not rows:
        job.log("[ERR ] inventory.txt is empty -- run setup first")
        job.finish("failed", 2)
        return
    job.log("[INFO]  Pre-flight: %d inventory rows. Remote commands are" % len(rows))
    job.log("[INFO]  limited to `echo OK` and `test -d <dir>` (read-only).")
    job.log("")
    job.log("  %-10s %-12s %-16s %-5s %s" %
            ("APP", "SERVER", "HOST", "SSH", "LOG DIR"))
    ok_n = bad_n = 0
    probed = {}
    for r in rows:
        if job.stop_flag:
            break
        hostkey = "%s@%s:%s" % (r["user"], r["host"], r["port"])
        if hostkey in probed:
            ssh_ok = probed[hostkey]
        else:
            rc = run_cmd(worker_cmd(["ssh"] + ssh_base_opts(r) +
                         ["%s@%s" % (r["user"], r["host"]), "echo OK"]),
                         timeout=40)[0]
            ssh_ok = (rc == 0)
            probed[hostkey] = ssh_ok
        dir_mark = "-"
        if ssh_ok:
            path = r["path"]
            # If the path holds $VARs let the remote login shell expand it,
            # then test. Still read-only.
            q = path.replace('"', '\\"')
            rc = run_cmd(worker_cmd(["ssh"] + ssh_base_opts(r) +
                         ["%s@%s" % (r["user"], r["host"]),
                          'p="%s"; test -d "$p"' % q]),
                         timeout=40)[0]
            dir_mark = "+" if rc == 0 else "x"
        mark = "+" if ssh_ok else "x"
        good = ssh_ok and dir_mark == "+"
        ok_n += 1 if good else 0
        bad_n += 0 if good else 1
        job.log("  %-10s %-12s %-16s  %s    %s %s" %
                (r["category"], r["server"], r["host"], mark,
                 dir_mark, r["path"]))
    job.log("")
    job.log("[%s]  Pre-flight done: %d ok, %d with problems"
            % (" OK " if bad_n == 0 else "WARN", ok_n, bad_n))
    job.finish("done", 0 if bad_n == 0 else 1)


# A hostname is ONE token. Everything a remote shell prints around the real
# answer -- "/etc/bashrc: line 95: PROMPT_COMMAND: readonly variable", MOTD
# lines, "-bash: warning: ..." -- carries a space, a slash or a colon, so a
# charset check separates the answer from the noise without having to predict
# what any given customer's login scripts emit.
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


def valid_hostname(name):
    """True if `name` could actually be a hostname (not shell noise)."""
    name = (name or "").strip()
    if not name or name.endswith("."):
        return False
    return bool(_HOSTNAME_RE.match(name))


def clean_hostname(text):
    """Pull the hostname out of a merged stdout+stderr capture; "" if none.

    run_cmd() folds stderr into stdout, so `ssh host 'hostname -s'` comes back
    with whatever the remote login scripts wrote first. Taking line 1 therefore
    captured '/etc/bashrc: line 95: PROMPT_COMMAND: readonly variable' as the
    server's name on hosts with a noisy bashrc, and `2>/dev/null` cannot help:
    that noise is emitted by the shell BEFORE our command runs.

    Takes the LAST line that looks like a hostname -- the command's own output
    comes after the startup noise, so scanning from the end is what picks the
    answer rather than the warning."""
    found = ""
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if valid_hostname(ln):
            found = ln
    return found


def parse_hostnames():
    """{ip: hostname} from config/hostnames.conf, if it exists (generated by the
    'Resolve hostnames' action). Used to show servers by hostname, not just IP."""
    out = {}
    p = os.path.join(CONFIG_DIR, "hostnames.conf")
    try:
        with topen(p) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line or "|" not in line:
                    continue
                ip, name = line.split("|", 1)
                ip, name = ip.strip(), name.strip()
                # Skip garbage a previous build may have stored, so an install
                # that already captured shell noise repairs itself on restart
                # instead of showing "/etc/bashrc: line 95: ..." as a server.
                if ip and valid_hostname(name):
                    out[ip] = name
    except (IOError, OSError):
        pass
    return out


def save_hostnames(mapping, merge=True):
    """Write {ip: hostname} to config/hostnames.conf; returns entries stored.

    Discovery already runs `hostname -s` on every box it visits, so this map
    costs nothing extra -- and persisting it is what lets the whole UI name a
    server instead of showing an invented PCRF1/PCRF2 label. Before this, the
    map was thrown away at the end of discovery and the operator had to know
    to press 'Resolve hostnames' separately for any name to appear anywhere.

    merge=True keeps hosts this pass did not visit: discovering two of five
    hosts must not blank the other three."""
    if not mapping:
        return 0
    cur = parse_hostnames() if merge else {}
    for ip in mapping:
        name = (mapping[ip] or "").strip()
        # Defence in depth: whatever the caller thinks it captured, only a
        # real hostname is allowed to reach the file.
        if ip and valid_hostname(name):
            cur[ip] = name
    if not cur:
        return 0
    lines = ["# host(IP)|hostname  -- written by discovery and by "
             "'Resolve hostnames'\n",
             "# %s\n" % time.strftime("%Y-%m-%d %H:%M:%S %z")]
    for ip in sorted(cur):
        lines.append("%s|%s\n" % (ip, cur[ip]))
    try:
        f = open(os.path.join(CONFIG_DIR, "hostnames.conf"), "wb")
        try:
            f.write(to_bytes("".join(lines)))
        finally:
            f.close()
        chown_worker(os.path.join(CONFIG_DIR, "hostnames.conf"))
    except (IOError, OSError):
        return 0
    return len(cur)


def job_resolve_hostnames(job):
    """SSH each distinct inventory host, run `hostname -f`, and write the
    IP -> hostname map to config/hostnames.conf. Read-only on the hosts; the map
    is then used to label servers by hostname across the UI."""
    rows = parse_inventory()
    if not rows:
        job.log("[ERR ] inventory.txt is empty -- run setup first")
        job.finish("failed", 2)
        return
    seen = {}
    order = []
    for r in rows:
        if r["host"] not in seen:
            seen[r["host"]] = r
            order.append(r["host"])
    job.log("[INFO]  Resolving hostnames for %d host(s) via `hostname -f` (read-only)." % len(order))
    job.log("")
    out = {}
    for host in order:
        if job.stop_flag:
            break
        r = seen[host]
        rc, txt = run_cmd(worker_cmd(["ssh"] + ssh_base_opts(r) +
                          ["%s@%s" % (r["user"], host),
                           "hostname -f 2>/dev/null || hostname"]), timeout=40)
        # Same extractor discovery uses. The old filter here only rejected
        # lines containing a space, which let through anything else a login
        # script printed.
        name = clean_hostname(txt) if rc == 0 else ""
        if name:
            out[host] = name
            job.log("  %-16s -> %s" % (host, name))
        else:
            job.log("  %-16s -> (unresolved, rc=%s)" % (host, rc))
    # Same writer discovery uses -- one place that knows the file format.
    # Merging means a host that resolved last time but timed out on this pass
    # keeps its known name instead of silently reverting to a bare IP.
    stored = save_hostnames(out)
    if stored or not out:
        job.log("")
        job.log("[ OK ]  Resolved %d/%d host(s); config/hostnames.conf now "
                "holds %d name(s)." % (len(out), len(order), stored))
        job.finish("done", 0 if out else 1)
    else:
        job.log("[ERR ] could not write config/hostnames.conf")
        job.finish("failed", 2)


def job_prune(job, dry):
    env = parse_local_env()
    days_s = env["LOG_RETENTION_DAYS"]
    if not days_s.isdigit() or int(days_s) == 0:
        job.log("[WARN]  Retention disabled (LOG_RETENTION_DAYS not set).")
        job.finish("done", 0)
        return
    days = int(days_s)
    root = logs_root()
    cutoff = time.time() - days * 86400
    victims = []
    if os.path.isdir(root):
        for name in sorted(os.listdir(root)):
            full = os.path.join(root, name)
            if os.path.isdir(full) and \
               name.startswith(("RUN_", "DIAG_", "MANUAL_")) and \
               os.path.getmtime(full) < cutoff:
                victims.append(full)
    if not victims:
        job.log("[ OK ]  Nothing older than %d days. Nothing to prune." % days)
        job.finish("done", 0)
        return
    for v in victims:
        if dry:
            job.log("[DRY ]  would remove: %s" % os.path.basename(v))
        else:
            job.log("[INFO]  rm -rf %s" % os.path.basename(v))
            shutil.rmtree(v, ignore_errors=True)
    job.log("[ OK ]  %s %d run dir(s) older than %d days."
            % ("Would prune" if dry else "Pruned", len(victims), days))
    job.finish("done", 0)


def job_setup_json(job, text):
    collect = os.path.join(SCRIPT_DIR, "collect.sh")
    tmp = os.path.join(SCRIPT_DIR, ".gui_inventory_upload.json")
    with open(tmp, "wb") as f:
        f.write(to_bytes(text))
    job.log("[INFO]  Running ./collect.sh setup %s" % os.path.basename(tmp))
    rc = job.run_proc(["bash", collect, "setup", tmp],
                      label="collect.sh setup <uploaded.json>")
    try:
        os.unlink(tmp)
    except OSError:
        pass
    job.finish("done" if rc == 0 else "failed", rc)


# ---------------------------------------------------------------------
# Auto-discovery: which apps run on a host + where they write logs.
# Remote commands are READ-ONLY and tiny:  env / test -d / ls|head /
# find -maxdepth 3 (app dir only) / head -c 8K on small config files.
# Log CONTENT is never read remotely.
# ---------------------------------------------------------------------
SKIP_HOME_VARS = set(["HOME", "JAVA_HOME", "JRE_HOME", "JDK_HOME",
                      "ANT_HOME", "M2_HOME", "MAVEN_HOME", "GRADLE_HOME",
                      "JMX_HOME", "PYTHONHOME", "GOROOT", "GOHOME",
                      "CATALINA_HOME", "GROOVY_HOME", "SCALA_HOME",
                      "NODE_HOME"])


def catalog_alias_map():
    """{APP_ID or ALIAS: APP_ID}, {APP_ID: default patterns} from catalog.conf"""
    amap, pats = {}, {}
    p = os.path.join(CONFIG_DIR, "catalog.conf")
    if not os.path.isfile(p):
        return amap, pats
    with topen(p) as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [c.strip() for c in line.split("|")]
            if len(parts) < 3:
                continue
            app = parts[0].upper()
            amap[app] = app
            pats[app] = parts[2]
            if len(parts) > 5:
                for al in parts[5].split(","):
                    al = al.strip().upper()
                    if al:
                        amap.setdefault(al, app)
    return amap, pats


def resolve_ems_app_id(app_id, prefix, path, host_prefixes):
    """A bare EMS portal (EMS_HOME) is the *same* Liferay build for AAA and
    PCRF, so its category must be inferred from context, not the var name:
      1) an explicit path marker (alepoaaaems / alepopcrfems) wins;
      2) otherwise the app co-located on the host decides --
         PCRF on the box -> PCRF_EMS, AAA on the box -> AAA_EMS.
    Anything already specific (AAA_EMS / PCRF_EMS) is left untouched."""
    is_generic = (str(app_id).upper() == "EMS" or str(prefix).upper() == "EMS")
    if not is_generic:
        return app_id
    low = (path or "").lower()
    if "alepopcrfems" in low or "pcrfems" in low:
        return "PCRF_EMS"
    if "alepoaaaems" in low or "aaaems" in low:
        return "AAA_EMS"
    hp = set(p.upper() for p in (host_prefixes or []))
    if "PCRF" in hp:
        return "PCRF_EMS"
    if "AAA" in hp:
        return "AAA_EMS"
    return app_id


def ssh_run(row, remote_cmd, timeout=45):
    # worker_cmd: run AS the key-owning user (the isolated key is owned by the
    # worker, and OpenSSH refuses a key owned by neither root nor the caller).
    # When the GUI isn't root this is a no-op. Generous timeout: a slow sshd
    # handshake (UseDNS) must not be killed mid-auth (that was the rc=-9).
    cmd = ["ssh"] + ssh_base_opts(row) + \
          ["%s@%s" % (row["user"], row["host"]), remote_cmd]
    rc, out = run_cmd(worker_cmd(cmd), timeout=timeout)
    return rc, to_text(out)


def label_instances(proposals, host_hostname):
    """Give every discovered row a Server label; returns the same list.

    Named after the box it runs on (alepopcrf1), not an invented PCRF1/PCRF2.
    The old scheme dug a number out of the hostname and fell back to counting,
    which went wrong in three ways an operator then had to untangle by hand:

      * hostnames carrying no number (pcrf-primary / pcrf-standby) were
        numbered in the order their IPs happened to be typed, so the same box
        came back as PCRF1 one day and PCRF2 the next;
      * the trailing-digit rule fired on the HOST's number, so one box called
        alepoapp02 running three apps produced PCRF2, AAA2 and RM2 when there
        was exactly one of each;
      * alepopcrf04 became PCRF4, which is not what the customer calls it.

    The hostname is what the engineer recognises, and discovery already has it
    from the `hostname -s` it runs on every box.

    Uniqueness is PER APPLICATION, not global: one box legitimately runs PCRF
    and AAA, and both rows should say alepopcrf1. Counting is the fallback for
    a host whose name never came back, so a row always ends up with a label.
    """
    counts = {}
    used = {}
    for p in proposals:
        cat = p["category"]
        taken = used.setdefault(cat, set())
        label = (host_hostname.get(p["host"], "") or "").split(".")[0]
        # The label is also used as a directory name (<label>_<host>), so a
        # value carrying a slash or a space would scatter a collection across
        # nested folders. valid_hostname() rules those out.
        if not valid_hostname(label):
            label = ""
        if not label or label in taken:
            counts[cat] = counts.get(cat, 0) + 1
            label = "%s%d" % (cat, counts[cat])
            while label in taken:
                counts[cat] += 1
                label = "%s%d" % (cat, counts[cat])
        taken.add(label)
        p["server"] = label
    return proposals


def job_discover(job, hosts, user, port):
    amap, pats = catalog_alias_map()
    proposals = []
    host_hostname = {}   # host IP -> real short hostname (for Server labels)
    job.log("[INFO]  Discovery is READ-ONLY: env / /proc open-file list / "
            "test -d / ls / find -maxdepth 3 / head on small configs.")
    job.log("[INFO]  Log dir resolution order: 1) .log files the RUNNING app")
    job.log("[INFO]  holds open  2) app log configs (pcrflog.conf, log.conf,")
    job.log("[INFO]  *log*.conf, log4j*, logback*)  3) logs/ dir convention.")
    for host in hosts:
        if job.stop_flag:
            break
        row = {"user": user, "host": host, "port": str(port)}
        job.log("")
        job.log("=== %s ===" % host)
        # Login shell so .bash_profile exports (PCRF_HOME etc.) are loaded.
        rc, out = ssh_run(row, "bash -lc env 2>/dev/null || env")
        if rc != 0:
            job.log("[ERR ]  ssh failed (rc=%s) -- key not installed? "
                    "run ./collect.sh ssh-config first" % rc)
            continue
        # Real hostname of this box -> used to label its inventory rows
        # (alepopcrf04 -> PCRF4) instead of a sequential PCRF1/PCRF2.
        rc_h, hn = ssh_run(row, "hostname -s 2>/dev/null || hostname 2>/dev/null")
        host_hostname[host] = clean_hostname(hn) if rc_h == 0 else ""
        if host_hostname[host]:
            job.log("  hostname: %s" % host_hostname[host])
        else:
            job.log("  hostname: (could not read one -- this instance will be "
                    "numbered instead)")
        envmap = {}
        for line in out.splitlines():
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.strip())
            if m:
                envmap[m.group(1)] = m.group(2)
        homes = []
        for var in sorted(envmap.keys()):
            if not var.endswith("_HOME") or var.upper() in SKIP_HOME_VARS:
                continue
            path = envmap[var].rstrip("/")
            if not path.startswith("/"):
                continue
            prefix = var.upper()[:-5]
            homes.append((var, prefix, amap.get(prefix), path))
        if not homes:
            job.log("[WARN]  no *_HOME vars in login env (check .bash_profile)")
            continue
        # All app prefixes on THIS host -- used to disambiguate a bare EMS
        # portal (EMS_HOME) into PCRF_EMS or AAA_EMS by co-location.
        host_prefixes = set(p for (_v, p, _a, _pa) in homes)
        for var, prefix, app, path in homes:
            shown = resolve_ems_app_id(app or prefix, prefix, path,
                                       host_prefixes)
            note = ""
            if shown != (app or prefix):
                note = "  (EMS resolved by co-located %s)" % (
                    "PCRF" if shown == "PCRF_EMS" else "AAA")
            job.log("  %-16s -> %-10s %s%s"
                    % (var, shown if app or note else prefix
                       + " (not in catalog)", path, note))
        # ---- one /proc sweep per host: which .log files do the RUNNING
        # apps hold open right now? (readable only for our own user's
        # processes -- which is exactly the Alepo apps; pure readlink)
        proc_logs = []
        pscan = ('for d in /proc/[0-9]*; do '
                 'c=`tr "\\0" " " < "$d/cmdline" 2>/dev/null`; '
                 '[ -n "$c" ] || continue; '
                 'for f in "$d"/fd/*; do l=`readlink "$f" 2>/dev/null`; '
                 'case "$l" in *.log|*.log.*) echo "OPENLOG|$c|$l";; esac; '
                 'done; done 2>/dev/null | head -80')
        rc2, pout = ssh_run(row, pscan, timeout=50)
        for line in pout.splitlines():
            if line.startswith("OPENLOG|"):
                parts = line.split("|", 2)
                if len(parts) == 3 and parts[2].startswith("/"):
                    proc_logs.append((parts[1], parts[2]))
        if proc_logs:
            job.log("      (%d open .log file(s) found on running processes)"
                    % len(proc_logs))
        for var, prefix, app, home in homes:
            app_id = resolve_ems_app_id(app or prefix, prefix, home,
                                        host_prefixes)
            # Ambiguous EMS: EMS_HOME present but no path marker and no
            # co-located PCRF/AAA to decide. Don't guess -- propose it as a
            # plain "EMS" row and tell the operator to set the category.
            if str(app_id).upper() == "EMS":
                job.log("  [!] EMS_HOME at %s but cannot tell AAA vs PCRF "
                        "(no alepoaaaems/alepopcrfems marker, no PCRF/AAA on "
                        "this host). Proposing as 'EMS' -- set the category "
                        "(AAA_EMS / PCRF_EMS) before saving." % home)
            logdir, source, samples = None, "", []
            # ---- strategy 1: the running app's own open .log files
            dir_votes = {}
            for cmdline, lp in proc_logs:
                if (home + "/") in (cmdline + " ") or home in cmdline or \
                        lp.startswith(home + "/"):
                    d = os.path.dirname(lp)
                    dir_votes[d] = dir_votes.get(d, 0) + 1
                    samples.append(os.path.basename(lp))
            if dir_votes:
                best, bestn = None, -1
                for d in dir_votes:
                    if dir_votes[d] > bestn:
                        best, bestn = d, dir_votes[d]
                logdir = best
                source = "live process"
            # ---- probe: conventional dirs + app log config files
            qh = home.replace('"', '\\"')
            probe = (
                'for s in logs Logs log; do if [ -d "{h}/$s" ]; then '
                'echo "DIR {h}/$s"; ls -t "{h}/$s" 2>/dev/null | head -3 '
                '| sed "s,^,F ,"; fi; done; '
                'find "{h}" -maxdepth 3 \\( -name "pcrflog.conf" '
                '-o -name "log.conf" -o -name "*log*.conf" '
                '-o -name "log4j*.properties" -o -name "log4j*.xml" '
                '-o -name "logback*.xml" -o -name "logging.properties" '
                '\\) 2>/dev/null | head -5 | sed "s,^,C ,"').format(h=qh)
            rc3, out3 = ssh_run(row, probe)
            conv_dirs, conv_samples, confs = [], [], []
            for line in out3.splitlines():
                if line.startswith("DIR "):
                    conv_dirs.append(line[4:].strip())
                elif line.startswith("F "):
                    conv_samples.append(line[2:].strip())
                elif line.startswith("C "):
                    confs.append(line[2:].strip())
            # ---- strategy 2: parse the app's log config(s)
            if not logdir and confs:
                job.log("      %s: reading %d log config(s): %s"
                        % (app_id, len(confs),
                           ", ".join([os.path.basename(c) for c in confs])))
                cat_cmd = "; ".join(['head -c 8192 "%s" 2>/dev/null'
                                     % c.replace('"', '\\"')
                                     for c in confs[:4]])
                rc4, conf_txt = ssh_run(row, cat_cmd)
                cand = []
                # absolute paths and $VAR-prefixed paths
                for mm in re.finditer(
                        r"(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|/[A-Za-z0-9_.-]+)"
                        r"(/[A-Za-z0-9_.-]+)*", conf_txt):
                    token = mm.group(0)
                    if token.startswith("$"):
                        vm = re.match(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(.*)$",
                                      token)
                        if not vm or vm.group(1) not in envmap:
                            continue
                        token = envmap[vm.group(1)].rstrip("/") + vm.group(2)
                    if not token.startswith("/"):
                        continue
                    base = os.path.basename(token)
                    if token.endswith(".log"):
                        d = os.path.dirname(token)
                    elif re.search(r"log", base, re.I) and "." not in base:
                        d = token
                    else:
                        continue
                    if d and d != "/" and d not in cand:
                        cand.append(d)
                if cand:
                    chk = "; ".join(['[ -d "%s" ] && echo "OKDIR|%s"'
                                     % (d.replace('"', '\\"'), d)
                                     for d in cand[:6]])
                    rc5, out5 = ssh_run(row, chk)
                    for line in out5.splitlines():
                        if line.startswith("OKDIR|"):
                            logdir = line.split("|", 1)[1]
                            source = "log config"
                            break
            # ---- strategy 3: logs/ dir convention
            if not logdir and conv_dirs:
                logdir = conv_dirs[0]
                source = "logs/ convention"
            # only merge filenames seen in the dir we actually chose
            if source == "logs/ convention":
                samples = conv_samples
            elif source != "live process":
                samples = []
            if not logdir:
                job.log("  [?] %-10s no log dir found under %s "
                        "(no open logs, no usable config, no logs/ subdir)"
                        % (app_id, home))
                continue
            # ---- merge observed real filenames into the fetch pattern so
            # files like Result.log / Watchdog.log are never missed
            base_p = pats.get(app_id, "*.log")
            parts = [p.strip() for p in base_p.split(",") if p.strip()]
            seen_b = []
            for s in samples:
                b = s
                while re.search(r"\.(\d+|gz)$", b):
                    b = re.sub(r"\.(\d+|gz)$", "", b)
                # generalize dates / long counters so one observed file
                # becomes a reusable glob (EDR_X_20260612_143738_00004.log
                # -> EDR_X_*.log ; catalina.2026-05-12.log -> catalina.*.log)
                b = re.sub(r"\d{5,}", "*", b)
                b = re.sub(r"\d{4}[-_]?\d{2}[-_]?\d{2}", "*", b)
                b = re.sub(r"\*([._-]\*)+", "*", b)
                b = re.sub(r"\*{2,}", "*", b)
                if not b or b in seen_b:
                    continue
                seen_b.append(b)
                hit = False
                for pp in parts:
                    if fnmatch.fnmatch(b, pp):
                        hit = True
                        break
                if not hit and len(parts) < 8:
                    parts.append(b)
            pattern = ",".join(parts)
            proposals.append({
                "category": app_id, "server": "", "host": host,
                "user": user, "port": str(port), "path": logdir,
                "pattern": pattern, "password": "",
                "known": (app_id in amap)})
            ex = ""
            if samples:
                ex = "   (e.g. " + ", ".join(samples[:3]) + ")"
            job.log("  [+] %-10s %s   <- %s%s" % (app_id, logdir, source, ex))
    # Name each instance after its box; see label_instances() for why.
    label_instances(proposals, host_hostname)
    # Persist the hostnames so the UI can show them straight after setup,
    # without the operator having to run 'Resolve hostnames' as a second step.
    _hn = save_hostnames(host_hostname)
    if _hn:
        job.log("")
        job.log("[ OK ]  Recorded %d hostname(s) in config/hostnames.conf"
                % _hn)
    job.log("")
    job.log("[INFO]  Proposed inventory rows: %d" % len(proposals))
    for p in proposals:
        job.log("  %s|%s|%s|%s|%s|%s|%s"
                % (p["category"], p["server"], p["host"], p["user"],
                   p["port"], p["path"], p["pattern"]))
        if not p["known"]:
            job.log("      ^ '%s' is not in catalog.conf -- rename or accept"
                    % p["category"])
    drp = os.path.join(CONFIG_DIR, "discovered_rows.json")
    f = open(drp, "w")
    try:
        json.dump(proposals, f, indent=1)
    finally:
        f.close()
    chown_worker(drp)
    job.log("")
    job.log("[ OK ]  Saved proposals to config/discovered_rows.json")
    job.log("[NEXT]  Review above, then APPLY to merge into inventory.txt")
    # No job.finish() here: the spawn() runner finishes the job as 'done'.
    # Leaving it unfinished lets job_setup_hosts() chain discover -> apply
    # inside one job.
    return len(proposals)


def job_setup_hosts(job, hosts, user, port, password="", customer=""):
    """One-shot setup straight from IPs (GUI 'Set up new hosts'):
      0) FIRST-TIME bootstrap: if config/local_env.conf is missing (brand-new
         server), create it so the rest of the chain has a customer identity;
      1) generate the isolated key on THIS node and push it to each IP
         (sshpass with the supplied password, via collect.sh ssh-config);
      2) discover the apps running on those hosts;
      3) merge the discovered rows into inventory.txt.
    The whole thing is one job so the operator just gives IPs (+ the host
    password once) and ends up with a populated inventory."""
    cs = os.path.join(SCRIPT_DIR, "collect.sh")
    if not os.path.isfile(cs):
        job.log("[ERR ] collect.sh not found in %s" % SCRIPT_DIR)
        job.finish("failed", 2); return
    hosts = [h.strip() for h in hosts if h.strip()]
    if not hosts:
        job.log("[ERR ] no host IPs given"); job.finish("failed", 2); return
    # Step 0: make sure local_env.conf carries this deployment's identity, so
    # ssh-config's require_local_env() passes AND collected runs get their
    # per-customer folder.
    #
    # This is KEY-level, not file-level. It used to be `if not isfile(...)`,
    # which broke on any node where a Settings toggle had already created
    # local_env.conf to hold its single key: the bootstrap saw a file, skipped
    # itself, and CUSTOMER_NAME/OUTPUT_ROOT were never written -- silently.
    lenv = os.path.join(CONFIG_DIR, "local_env.conf")
    _existed = os.path.isfile(lenv)
    try:
        _added = ensure_local_env_identity(customer, user, port)
    except (IOError, OSError) as e:
        job.log("[ERR ] could not write local_env.conf: %s" % e)
        job.finish("failed", 2); return
    if _added and not _existed:
        job.log("[INFO]  First-time setup: created config/local_env.conf "
                "(customer=%s)" % ((customer or "").strip() or "default"))
    elif _added:
        job.log("[INFO]  config/local_env.conf existed but was missing %s "
                "-- filled in now (customer=%s)"
                % (", ".join(_added), (customer or "").strip() or "default"))
    targets = ["%s@%s:%s" % (user, h, port) for h in hosts]
    job.log("=== Step 1/3: push SSH key to %d host(s) ===" % len(hosts))
    rc = 0
    if password and not which("sshpass"):
        # Fresh node with no sshpass: push the key ourselves over a PTY (pure
        # stdlib -- no extra package, never hangs). Generate the keypair first
        # if it's missing, then answer the password prompt per host.
        job.log("[INFO]  sshpass not installed -- pushing the key over a PTY "
                "instead (no extra package needed).")
        keypath, pub = ensure_logcollect_key(customer)
        if not pub:
            job.log("[ERR ] could not create/read keypair at %s -- is "
                    "ssh-keygen installed?"
                    % os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect"))
            job.finish("failed", 2); return
        ok_n = 0
        for h in hosts:
            job.log("[INFO]  Pushing key to %s@%s:%s ..." % (user, h, port))
            try:
                ok, tr = ssh_push_key_pty(h, user, port, password, pub)
            except Exception as e:                   # noqa: BLE001
                ok, tr = False, repr(e)
            if ok:
                job.log("[ OK ]  Key installed on %s" % h)
                ok_n += 1
            else:
                tail = (" ".join(tr.split()))[-160:] if tr else ""
                job.log("[ERR ] Key push failed for %s -- wrong password or "
                        "host unreachable. %s" % (h, tail))
        if ok_n == 0:
            job.log("[ERR ] key push failed on every host; discovery skipped.")
            job.finish("failed", 2); return
    else:
        cmd = ["bash", cs, "ssh-config", "--yes"]
        passfile = None
        if password:
            import tempfile
            fd, passfile = tempfile.mkstemp(prefix="omnilog_pw_")
            try:
                os.write(fd, (password + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            try:
                os.chmod(passfile, 0o600)
            except OSError:
                pass
            chown_worker(passfile)
            cmd.append("--pass-file=" + passfile)
        else:
            job.log("[WARN]  No password given -- only hosts that already "
                    "trust the key will verify; brand-new hosts need the "
                    "password.")
        cmd += targets
        try:
            rc = job.run_proc(cmd,
                              label="collect.sh ssh-config (key push to IPs)")
        finally:
            if passfile:
                try:
                    os.remove(passfile)
                except OSError:
                    pass
    if rc != 0:
        job.log("[ERR ] key push failed (rc=%s). Fix SSH/password and retry; "
                "discovery skipped." % rc)
        job.finish("failed", rc); return
    # Gate: only continue if the key actually works. collect.sh ssh-config
    # exits 0 even when verification fails, so check reachability ourselves --
    # otherwise discovery just errors out (rc=-9) on an unkeyed host.
    job.log("")
    job.log("=== Verifying key login before discovery ===")
    reachable = []
    fail_detail = {}
    for h in hosts:
        ok, detail = ssh_key_works(h, user, port)
        if ok:
            reachable.append(h)
        else:
            fail_detail[h] = detail
    if not reachable:
        job.log("[ERR ] SSH key is NOT working on any host yet -- stopping "
                "here (not running discovery).")
        for h in hosts:
            d = (" ".join(fail_detail.get(h, "").split()))[-200:]
            job.log("        %s: %s" % (h, d or "(no output -- unreachable / "
                                             "connection refused / timeout)"))
        job.log("        Common causes: remote sshd StrictModes (home or "
                "~/.ssh too open), publickey disabled, or host unreachable. "
                "Fix and run 'Set up new hosts' again.")
        job.finish("failed", 2); return
    if len(reachable) < len(hosts):
        skipped = [h for h in hosts if h not in reachable]
        job.log("[WARN]  Key works on %d/%d host(s). Skipping (not keyed): %s"
                % (len(reachable), len(hosts), ", ".join(skipped)))
    else:
        job.log("[ OK ]  Key verified on all %d host(s)." % len(hosts))
    job.log("")
    job.log("=== Step 2/3: discover apps on %d host(s) ===" % len(reachable))
    try:
        job_discover(job, reachable, user, port)
    except Exception as e:                       # noqa: BLE001
        job.log("[ERR ] discovery failed: %r" % e)
        job.finish("failed", 1); return
    job.log("")
    job.log("=== Step 3/3: merge discovered rows into inventory.txt ===")
    try:
        added, updated, total = apply_discovered()
        job.log("[ OK ]  Merged %d new + %d updated of %d discovered row(s)."
                % (added, updated, total))
        job.log("[DONE]  Setup complete -- review Servers & Apps, then Collect.")
    except Exception as e:                        # noqa: BLE001
        job.log("[ERR ] merge failed: %r" % e)
        job.finish("failed", 1); return


def apply_discovered():
    p = os.path.join(CONFIG_DIR, "discovered_rows.json")
    if not os.path.isfile(p):
        raise ValueError("no discovery results yet -- run discovery first")
    with open(p, "r") as f:
        new_rows = json.load(f)
    rows = parse_inventory()
    # One app instance per (Category, Host, Port). Re-running discovery
    # REFRESHES that row's path/pattern in place instead of appending a
    # second generation. The old key was (Category, Host, Path): when a
    # later discovery found the SAME app on the SAME host at a corrected
    # path, the key differed, so the stale row was kept AND the new one
    # appended under a renamed Server label (PCRF -> PCRF1) -- that is
    # what produced the duplicate rows.
    index = {}
    for i, r in enumerate(rows):
        index[(r["category"], r["host"], r.get("port") or "22")] = i
    # Labels only need to be unique WITHIN an application. Globally unique
    # was wrong the moment instances are named after their host: one box runs
    # PCRF and AAA, and both rows should carry its hostname.
    labels = {}
    for r in rows:
        labels.setdefault(r["category"], set()).add(r["server"])
    added = 0
    updated = 0
    for nr in new_rows:
        fields = dict((c, str(nr.get(c, ""))) for c in
                      ("category", "server", "host", "user", "port",
                       "path", "pattern", "password"))
        fields["port"] = fields["port"] or "22"
        key = (fields["category"], fields["host"], fields["port"])
        if key in index:
            # Refresh the existing row in place. Keep its Server label so
            # collection output dirs stay stable, but pull in the freshly
            # discovered path/pattern (and user/password if provided).
            cur = rows[index[key]]
            changed = False
            # A label is normally left alone -- it names the collected run
            # folder and keys saved searches, so renaming it orphans both.
            # The exception is a label that is not a usable name at all: an
            # earlier build could store captured shell noise here, and such a
            # row would try to write a collection into "/etc/bashrc: line
            # 95..._<host>". Nobody typed that, so replacing it loses nothing.
            if not valid_hostname(cur.get("server", "")) and fields["server"]:
                cur["server"] = fields["server"]
                changed = True
            for c in ("path", "pattern", "user", "password"):
                if fields[c] and fields[c] != cur.get(c, ""):
                    cur[c] = fields[c]
                    changed = True
            if changed:
                updated += 1
            continue
        # New (Category, Host, Port): assign a Server label unique to this app.
        _taken = labels.setdefault(fields["category"], set())
        if not fields["server"] or fields["server"] in _taken:
            n = 1
            while "%s%d" % (fields["category"], n) in _taken:
                n += 1
            fields["server"] = "%s%d" % (fields["category"], n)
        _taken.add(fields["server"])
        rows.append(fields)
        index[key] = len(rows) - 1
        added += 1
    save_inventory(rows)
    return added, updated, len(new_rows)


# ---------------------------------------------------------------------
# Search (100% local on the monitoring node)
# ---------------------------------------------------------------------
def open_text(path):
    if path.endswith(".gz"):
        if os.path.getsize(path) > MAX_GZ_VIEW_BYTES:
            return None
        return gz_topen(path)
    return topen(path)


_SG = {}   # read-only search context for parallel workers (fork-inherited)


def _search_one(item):
    """Scan one file; return its hits (capped per-file at _SG['cap'])."""
    full, rel = item
    pat = _SG["pat"]
    cap = _SG["cap"]
    out = []
    try:
        fh = open_text(full)
    except OSError:
        return out
    if fh is None:
        return out
    try:
        for i, line in enumerate(fh, 1):
            if pat.search(line):
                out.append({"file": rel, "line": i,
                            "text": to_text(line.rstrip("\n")[:500])})
                if len(out) >= cap:
                    break
    except (OSError, EOFError):
        pass
    finally:
        fh.close()
    return out


def do_search(run_name, query, use_regex, icase, apps, host_sub,
              name_glob, slices_only, max_hits, jobs=1):
    base = safe_run_path(run_name)
    flags = re.IGNORECASE if icase else 0
    pat = re.compile(query if use_regex else re.escape(query), flags)
    t0 = time.time()
    truncated = False
    # 1) Walk once to collect candidate files (cheap), applying the filters.
    cand = []
    for dp, dns, fns in os.walk(base):
        rel_dir = os.path.relpath(dp, base)
        top = rel_dir.split(os.sep)[0] if rel_dir != "." else ""
        if slices_only and "SLICE_" not in dp and \
           not any(d.startswith("SLICE_") for d in dns):
            # allow descent: SLICE dirs live at run root; skip non-slice trees
            if rel_dir != "." and "SLICE_" not in rel_dir:
                dns[:] = [d for d in dns if d.startswith("SLICE_")]
                continue
        if apps and top and not top.startswith("SLICE_") and top not in apps:
            dns[:] = []
            continue
        for fn in fns:
            if name_glob and not fnmatch.fnmatch(fn, name_glob):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, base)
            if host_sub and host_sub.lower() not in rel.lower():
                continue
            cand.append((full, rel))
            if len(cand) >= MAX_SEARCH_FILES:
                truncated = True
                break
        if truncated:
            break
    files_scanned = len(cand)
    # 2) Scan candidates -- in parallel (CPU-bound regex) when jobs>1. imap
    #    keeps file order so results match the sequential path; we stop early
    #    once max_hits or the time budget is reached.
    _SG["pat"] = pat
    _SG["cap"] = max_hits
    hits = []

    def _seq():
        h = []
        for item in cand:
            h.extend(_search_one(item))
            if len(h) >= max_hits or time.time() - t0 > MAX_SEARCH_SECONDS:
                break
        return h

    # Search runs IN the GUI process; gate its pool through the shared budget so
    # several users searching at once cannot oversubscribe the box (queues if full).
    with BUDGET.grant(jobs) as g:
        n = min(g, len(cand)) if cand else 1
        if n > 1:
            try:
                pool = multiprocessing.Pool(processes=n)
                try:
                    for res in pool.imap(_search_one, cand):
                        hits.extend(res)
                        if len(hits) >= max_hits or \
                           time.time() - t0 > MAX_SEARCH_SECONDS:
                            break
                finally:
                    pool.terminate()
                    pool.join()
            except OSError:
                hits = _seq()          # fork failed -> sequential fallback
        else:
            hits = _seq()
    if len(hits) >= max_hits:
        truncated = True
        hits = hits[:max_hits]
    return {"hits": hits, "files_scanned": files_scanned,
            "truncated": truncated, "elapsed": round(time.time() - t0, 2)}


def file_view(run_name, rel, offset):
    full = safe_run_path(run_name, rel)
    if not os.path.isfile(full):
        raise ValueError("not a file")
    if full.endswith(".gz"):
        if os.path.getsize(full) > MAX_GZ_VIEW_BYTES:
            return {"error": ".gz too large to view inline (>50MB); "
                             "download or slice it instead"}
        f = gz_topen(full)
        try:
            data = f.read()
        finally:
            f.close()
        data = to_text(data)
        total = len(data)
        if offset < 0:
            offset = max(0, total - MAX_VIEW_BYTES)
        chunk = data[offset:offset + MAX_VIEW_BYTES]
        return {"total": total, "offset": offset, "text": chunk,
                "eof": offset + len(chunk) >= total}
    total = os.path.getsize(full)
    if offset < 0:
        offset = max(0, total - MAX_VIEW_BYTES)
    with open(full, "rb") as f:
        f.seek(offset)
        raw = f.read(MAX_VIEW_BYTES)
    return {"total": total, "offset": offset,
            "text": raw.decode("utf-8", "replace"),
            "eof": offset + len(raw) >= total}


def file_tree(run_name):
    base = safe_run_path(run_name)
    out = []
    count = 0
    for dp, dns, fns in os.walk(base):
        dns.sort()
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, base)
            try:
                size = os.path.getsize(full)
            except OSError:
                size = 0
            out.append({"rel": rel, "size": size})
            count += 1
            if count >= 5000:
                return {"files": out, "truncated": True}
    return {"files": out, "truncated": False}


# ---------------------------------------------------------------------
# Live tail (remote `tail -F` only -- negligible remote CPU)
# ---------------------------------------------------------------------
def build_tail_cmd(row, lines, pats=None):
    """Tail the NEWEST file matching each selected log pattern, following several
    at once (e.g. diameter.log + PCRF_*.log). `pats` is the operator's subset of
    the row's patterns; empty/None = all of them.

    Only `tail -F` (plus the stdbuf/ls plumbing) ever runs on the production
    host -- grep/search stays in the browser, so prod keeps the documented
    "find + scp + tail only" footprint and sees no extra load."""
    path = row["path"].rstrip("/")
    allpats = [p.strip() for p in row["pattern"].split(",") if p.strip()] or ["*.log"]
    if pats:
        sel = [p for p in pats if p in allpats] or allpats
    else:
        sel = allpats
    # Single-quote each pattern in the `for` list: no injection and no premature
    # glob expansion there; `ls -1t -- $pat` (unquoted) then expands the glob to
    # that pattern's newest file. tail -F follows all of them (with ==> headers).
    pat_list = " ".join("'" + p.replace("'", "'\\''") + "'" for p in sel)
    qpath = path.replace('"', '\\"')
    # stdbuf -oL forces line-buffered output so `tail -F` (and the grep, if any)
    # flush each new line immediately instead of parking it in a block buffer --
    # that block buffering is exactly what makes a piped tail look "stuck" / not
    # continuous. If the host has no stdbuf (old busybox) SB stays empty and we
    # fall back to plain tail, which is still line-buffered on most systems.
    head = (
        'cd "%s" 2>/dev/null || { echo "__ERR__ cannot cd %s"; exit 1; }; '
        'SB=""; command -v stdbuf >/dev/null 2>&1 && stdbuf -oL true 2>/dev/null && SB="stdbuf -oL"; '
        'fl=""; for pat in %s; do '
        'n=$(ls -1t -- $pat 2>/dev/null | head -1); '
        '[ -n "$n" ] && fl="$fl $n"; done; '
        'if [ -z "$fl" ]; then echo "__ERR__ no file matches the selected log(s)"; exit 1; fi; '
        'echo "__FILE__$fl"; '
        % (qpath, qpath, pat_list))
    remote = head + ("exec $SB tail -n %d -F -- $fl" % lines)
    # -tt forces a remote PTY: when the GUI kills the local ssh on Stop, the PTY
    # hangup delivers SIGHUP to the remote `tail -F` so it dies too instead of
    # orphaning on the server. Any login banner the PTY prints is dropped on the
    # client until the __FILE__ marker.
    cmd = ["ssh", "-tt"] + ssh_base_opts(row) + \
          ["%s@%s" % (row["user"], row["host"]), remote]
    if row.get("password") and which("sshpass"):
        cmd = ["sshpass", "-p", row["password"]] + cmd
    # Run as the unprivileged worker (same identity/key/known_hosts as collect)
    # when the service is root, so live-tail uses the distributed alepo key.
    return worker_cmd(cmd)


# ---------------------------------------------------------------------
# Config file access (whitelisted, backup-first)
# ---------------------------------------------------------------------
def config_read(name):
    if name not in EDITABLE_CONFIGS:
        raise ValueError("not editable")
    p = os.path.join(CONFIG_DIR, name)
    if not os.path.isfile(p):
        return ""
    with topen(p) as f:
        return f.read()


def config_write(name, text):
    if name not in EDITABLE_CONFIGS:
        raise ValueError("not editable")
    p = os.path.join(CONFIG_DIR, name)
    if os.path.isfile(p):
        bak = p + ".bak." + datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(p, bak)
        chown_worker(bak)
    with open(p, "wb") as f:
        f.write(to_bytes(text))
    chown_worker(p)


def save_inventory(rows):
    header = ("# inventory.txt - generated by omnilog_gui.py\n"
              "# Category|Server|Host|User|Port|RemotePath|FilePattern[|Password]\n")
    lines = [header]
    for r in rows:
        cols = [r.get("category", ""), r.get("server", ""), r.get("host", ""),
                r.get("user", ""), str(r.get("port", "22")),
                r.get("path", ""), r.get("pattern", "")]
        if r.get("password"):
            cols.append(r["password"])
        if not all(cols[:7]):
            raise ValueError("row with empty required field: %r" % cols)
        if any("|" in c for c in cols):
            raise ValueError("'|' not allowed inside a field")
        lines.append("|".join(cols) + "\n")
    config_write("inventory.txt", "".join(lines))


def set_retention(days):
    # Same reasoning as set_local_env_flag(): never let a Settings write be
    # what creates an identity-less local_env.conf.
    ensure_local_env_identity()
    p = os.path.join(CONFIG_DIR, "local_env.conf")
    lines = []
    found = False
    if os.path.isfile(p):
        with topen(p) as f:
            for line in f:
                if re.match(r"\s*LOG_RETENTION_DAYS\s*=", line):
                    lines.append("LOG_RETENTION_DAYS=%d\n" % days)
                    found = True
                else:
                    lines.append(line)
    if not found:
        lines.append("LOG_RETENTION_DAYS=%d\n" % days)
    config_write("local_env.conf", "".join(lines))


# ---------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------
def json_bytes(obj):
    return to_bytes(json.dumps(obj))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "OmniLogGUI/" + VERSION

    # ---- plumbing ----------------------------------------------------
    def log_message(self, fmt, *args):   # quiet access log
        pass

    def finish(self):
        # Clients (browser tabs, the SSH tunnel, polling requests) routinely
        # hang up before we finish writing -> EPIPE/ECONNRESET on flush. That
        # is harmless; swallow it so the log isn't spammed with tracebacks.
        try:
            BaseHTTPRequestHandler.finish(self)
        except (socket.error, IOError) as e:
            if getattr(e, "errno", None) not in (
                    errno.EPIPE, errno.ECONNRESET, errno.ECONNABORTED, None):
                raise

    def _send(self, code, body, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra:
            for k, v in extra:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json_bytes(obj))

    def _body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 8 * 1024 * 1024:
            raise ValueError("body too large")
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def _authed(self):
        if not AUTH_ENABLED:
            return True
        c = SimpleCookie(self.headers.get("Cookie") or "")
        if "omnilog" in c and const_eq(c["omnilog"].value, TOKEN):
            return True
        return False

    # ---- routing -----------------------------------------------------
    def do_GET(self):
        try:
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path == "/" or u.path == "/index.html":
                nocache = [("Cache-Control", "no-store, must-revalidate")]
                if not self._authed():
                    self._send(200, to_bytes(LOGIN_PAGE), "text/html", nocache)
                else:
                    self._send(200, to_bytes(PAGE), "text/html", nocache)
                return
            if not self._authed():
                self._json({"error": "auth"}, 401)
                return
            if u.path == "/api/state":
                self._json(self.state())
            elif u.path == "/api/cpu":
                _bs = BUDGET.snapshot()
                self._json({"ncpu": ncpu(), "cpu_pct": cpu_percent(),
                            "load1": loadavg1(), "rss": proc_rss(),
                            "default_jobs": clamp_jobs(default_jobs()),
                            "worker_budget": _bs["total"],
                            "workers_used": _bs["used"],
                            "workers_waiting": _bs["waiting"],
                            "fetch_per_host": fetch_per_host()})
            elif u.path == "/api/deadline":
                # Auto-shutdown countdown for the "extend session?" popup.
                with DEADLINE_LOCK:
                    _en = DEADLINE["enabled"]
                    _left = int(max(0, DEADLINE["at"] - time.time())) if _en else 0
                self._json({"enabled": _en, "seconds_left": _left})
            elif u.path == "/api/runs":
                self._json({"runs": list_runs()})
            elif u.path == "/api/filters":
                self._json({"filters": list_filter_runs(q["run"][0])})
            elif u.path == "/api/subsearch/list":
                self._json({"searches": list_subsearches()})
            elif u.path == "/api/subsearch/get":
                self._json({"text": read_subsearch(q["name"][0])})
            elif u.path == "/api/syshealth/list":
                self._json({"syshealth": list_syshealth()})
            elif u.path == "/api/syshealth/get":
                _nm = os.path.basename(q["name"][0])
                _p = os.path.join(syshealth_dir(), _nm)
                if not (_nm.endswith(".json") and os.path.isfile(_p)):
                    self._json({"error": "not found"}, 404)
                else:
                    with topen(_p) as _f:
                        self._json({"syshealth": json.loads(_f.read())})
            elif u.path == "/api/analytics/list":
                self._json({"analytics": list_analytics()})
            elif u.path == "/api/analytics/get":
                _nm = os.path.basename(q["name"][0])
                _p = os.path.join(analytics_dir(), _nm)
                if not (_nm.endswith(".json") and os.path.isfile(_p)):
                    self._json({"error": "not found"}, 404)
                else:
                    with topen(_p) as _f:
                        self._json({"analytics": json.loads(_f.read())})
            elif u.path == "/api/slices":
                self._json({"slices": list_slice_runs(q["run"][0])})
            elif u.path == "/api/tree":
                self._json(file_tree(q["run"][0]))
            elif u.path == "/api/file":
                off = int(q.get("offset", ["-1"])[0])
                self._json(file_view(q["run"][0], q["rel"][0], off))
            elif u.path == "/api/download":
                self.download(q["run"][0], q["rel"][0])
            elif u.path == "/api/jobs":
                self.jobs_list()
            elif u.path == "/api/activity":
                self._json({"activity": read_activity(
                    int((q.get("limit", ["500"])[0]) or 500))})
            elif u.path.startswith("/api/job/"):
                self.job_detail(u.path, q)
            elif u.path == "/api/config":
                self._json({"name": q["name"][0],
                            "text": config_read(q["name"][0])})
            elif u.path == "/api/templates":
                self._json({"apps": parse_catalog()})
            elif u.path == "/api/saved/download":
                # ONE saved result (search / analytics / system health),
                # streamed straight from disk -- so a huge saved search
                # downloads without being read into memory or the DOM.
                _sp = saved_file_path(q.get("kind", [""])[0],
                                      q.get("name", [""])[0])
                if not _sp:
                    self._json({"error": "not found"}, 404)
                else:
                    _mime = saved_kinds()[q["kind"][0]]["mime"]
                    self.send_response(200)
                    self.send_header("Content-Type", _mime)
                    self.send_header("Content-Length",
                                     str(os.path.getsize(_sp)))
                    self.send_header("Content-Disposition",
                                     'attachment; filename="%s"'
                                     % os.path.basename(_sp).replace('"', ""))
                    self.end_headers()
                    _f = open(_sp, "rb")
                    try:
                        shutil.copyfileobj(_f, self.wfile)
                    finally:
                        _f.close()
            elif u.path == "/api/saved/bundle":
                # SEVERAL saved results as one .tar.gz -- the dashboard's
                # "Download selected", for handing a whole investigation to
                # someone else or attaching it to a ticket.
                _kind = q.get("kind", [""])[0]
                _names = [n for n in (q.get("names", [""])[0] or "").split(",")
                          if n.strip()]
                _paths = []
                for _n in _names:
                    _p = saved_file_path(_kind, _n.strip())
                    if _p:
                        _paths.append(_p)
                if not _paths:
                    self._json({"error": "nothing to download"}, 404)
                else:
                    _tmpf = tempfile.NamedTemporaryFile(suffix=".tar.gz",
                                                        delete=False)
                    _tmp = _tmpf.name
                    _tmpf.close()
                    try:
                        _tf = tarfile.open(_tmp, "w:gz")
                        try:
                            for _p in _paths:
                                _tf.add(_p, arcname=os.path.basename(_p))
                        finally:
                            _tf.close()
                        _dlname = "OmniLog_%s_%s.tar.gz" % (
                            _kind, time.strftime("%Y%m%d_%H%M%S"))
                        self.send_response(200)
                        self.send_header("Content-Type", "application/gzip")
                        self.send_header("Content-Length",
                                         str(os.path.getsize(_tmp)))
                        self.send_header("Content-Disposition",
                                         'attachment; filename="%s"' % _dlname)
                        self.end_headers()
                        _f = open(_tmp, "rb")
                        try:
                            shutil.copyfileobj(_f, self.wfile)
                        finally:
                            _f.close()
                    finally:
                        try:
                            os.unlink(_tmp)
                        except OSError:
                            pass
            elif u.path == "/api/rawlogs":
                self._json({"bundles": list_raw_bundles()})
            elif u.path == "/api/rawlogs/download":
                # Stream ONE node's tarball straight from disk -- never read a
                # multi-MB archive into memory or hand it through JSON.
                _p = raw_bundle_path(q.get("bundle", [""])[0],
                                     q.get("file", [""])[0])
                if not _p:
                    self._json({"error": "not found"}, 404)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Length", str(os.path.getsize(_p)))
                    self.send_header("Content-Disposition",
                                     'attachment; filename="%s"'
                                     % os.path.basename(_p).replace('"', ""))
                    self.end_headers()
                    _fh = open(_p, "rb")
                    try:
                        shutil.copyfileobj(_fh, self.wfile)
                    finally:
                        _fh.close()
            elif u.path == "/api/tail/stream":
                self.tail_stream(q)
            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:                      # noqa: BLE001
            try:
                self._json({"error": str(e)}, 400)
            except Exception:
                pass

    def do_POST(self):
        try:
            u = urlparse(self.path)
            if u.path == "/api/login":
                b = self._body_json()
                if AUTH_ENABLED and not const_eq(str(b.get("token", "")), TOKEN):
                    self._json({"ok": False}, 401)
                    return
                cookie = ("omnilog=%s; Path=/; HttpOnly; SameSite=Strict" % TOKEN
                          ) + ("; Secure" if TLS_ENABLED else "")
                self._send(200, json_bytes({"ok": True}),
                           extra=[("Set-Cookie", cookie)])
                return
            if not self._authed():
                self._json({"error": "auth"}, 401)
                return
            b = self._body_json()
            if u.path == "/api/collect":
                self.api_collect(b)
            elif u.path == "/api/slice":
                job = spawn("slice", "Re-slice %s" % b["run"], job_slice,
                            b["run"], b["from"], b["to"],
                            clamp_jobs(b.get("jobs", 1)))
                self._json({"job": job.id})
            elif u.path == "/api/filter":
                run = b["run"]
                msisdn = [x.strip() for x in (b.get("msisdn") or "").replace(",", " ").split() if x.strip()]
                session = [x.strip() for x in (b.get("session") or "").split(",") if x.strip()]
                thread = [x.strip() for x in (b.get("thread") or "").replace(",", " ").split() if x.strip()]
                # Match is a REGEX (filter_logs --match). Strip optional
                # wrapping /slashes/ so `/TotalTime=1\d{3}/` works here the
                # same as in Subscriber Search.
                _mt = (b.get("match") or "").strip()
                if _mt and (_mt.startswith("/") or _mt.endswith("/")):
                    _mt = _mt.strip("/")
                match = [_mt] if _mt else []
                if not (msisdn or session or thread or match):
                    raise ValueError("enter an MSISDN, Session-Id, thread, or Match text to filter on")
                scope = (b.get("scope") or "").strip()
                app = (b.get("app") or "").strip()
                tfrom = (b.get("from") or "").strip()
                tto = (b.get("to") or "").strip()
                tcorr = None   # None = off; 0 = exact FACADE bracket; N = +/- N s pad
                if b.get("tcorr") not in (None, ""):
                    try:
                        tcorr = max(0, min(int(b.get("tcorr")), 600))
                    except (TypeError, ValueError):
                        tcorr = None
                seed = (("MSISDN " + ", ".join(msisdn)) if msisdn else
                        ("Session-Id " + ", ".join(session)) if session else
                        ("thread " + ", ".join(thread)) if thread else
                        ("match '%s'" % match[0]) if match else "all lines")
                job = spawn("filter", "Trace %s in %s" % (seed, run), job_filter,
                            run, msisdn, session, thread,
                            bool(b.get("correlate")), scope, app, tfrom, tto,
                            tcorr, match, clamp_jobs(b.get("jobs", 1)))
                self._json({"job": job.id})
            elif u.path == "/api/preflight":
                _ph = (b.get("host") or "").strip()
                job = spawn("preflight",
                            "Health check (%s)" % (_ph or "all hosts"),
                            job_preflight, _ph)
                self._json({"job": job.id})
            elif u.path == "/api/resolve-hostnames":
                job = spawn("hostnames", "Resolve hostnames (all inventory hosts)",
                            job_resolve_hostnames)
                self._json({"job": job.id})
            elif u.path == "/api/prune":
                job = spawn("prune", "Retention prune%s"
                            % (" (dry-run)" if b.get("dry") else ""),
                            job_prune, bool(b.get("dry")))
                self._json({"job": job.id})
            elif u.path == "/api/delete":
                # Synchronous: delete one file (rel) or a whole run (no rel).
                self._json(do_delete(b.get("run") or "", b.get("rel") or ""))
            elif u.path == "/api/setup-json":
                json.loads(b["text"])  # syntax pre-check
                job = spawn("setup", "Inventory import (JSON)",
                            job_setup_json, b["text"])
                self._json({"job": job.id})
            elif u.path == "/api/ssh-config":
                _ch = (b.get("host") or "").strip()
                job = spawn("ssh-config",
                            "SSH key push + verify (%s)" % (_ch or "all hosts"),
                            job_ssh_config, b.get("password") or "", _ch)
                self._json({"job": job.id})
            elif u.path == "/api/setup-hosts":
                hosts = [h.strip() for h in (
                    (b.get("hosts") or "").replace(",", " ").split()
                    if isinstance(b.get("hosts"), str)
                    else (b.get("hosts") or [])) if h.strip()]
                if not hosts:
                    raise ValueError("give at least one host IP")
                job = spawn("setup",
                            "Set up hosts %s (key + discover + apply)"
                            % ", ".join(hosts[:4]),
                            job_setup_hosts, hosts,
                            b.get("user") or "alepo",
                            int(b.get("port") or 22),
                            b.get("password") or "",
                            (b.get("customer") or "").strip())
                self._json({"job": job.id})
            elif u.path == "/api/search":
                _sres = do_search(
                    b["run"], b["q"], bool(b.get("regex")),
                    bool(b.get("icase", True)), b.get("apps") or [],
                    (b.get("host") or "").strip(),
                    (b.get("glob") or "").strip(),
                    bool(b.get("slices_only")),
                    min(int(b.get("max", 500)), MAX_SEARCH_HITS),
                    clamp_jobs(b.get("jobs", 1)))
                try:
                    _n = len(_sres.get("hits") or [])
                    activity_log("DONE     #0 [search] '%s' in %s - %d hit%s%s"
                                 % ((b.get("q") or "").strip()[:80],
                                    b.get("run") or "?", _n,
                                    "" if _n == 1 else "s",
                                    ", truncated" if _sres.get("truncated") else ""))
                except Exception:
                    pass
                self._json(_sres)
            elif u.path == "/api/inventory":
                save_inventory(b["rows"])
                self._json({"ok": True})
            elif u.path == "/api/discover":
                hosts = [h.strip() for h in b.get("hosts", []) if h.strip()]
                if not hosts:
                    raise ValueError("no hosts given")
                _hs = ", ".join(hosts[:4]) + (
                    " +%d more" % (len(hosts) - 4) if len(hosts) > 4 else "")
                job = spawn("discover",
                            "Discover apps on %s" % _hs,
                            job_discover, hosts,
                            b.get("user") or "alepo",
                            int(b.get("port") or 22))
                self._json({"job": job.id})
            elif u.path == "/api/discover/apply":
                added, updated, total = apply_discovered()
                self._json({"ok": True, "added": added,
                            "updated": updated, "total": total})
            elif u.path == "/api/config":
                config_write(b["name"], b["text"])
                self._json({"ok": True})
            elif u.path == "/api/templates/save":
                save_catalog_row(b.get("app") or "", b)
                self._json({"ok": True, "apps": parse_catalog()})
            elif u.path == "/api/rawlogs/delete":
                self._json({"ok": delete_raw_bundle(b.get("name") or ""),
                            "bundles": list_raw_bundles()})
            elif u.path == "/api/templates/delete":
                delete_catalog_row(b.get("app") or "")
                self._json({"ok": True, "apps": parse_catalog()})
            elif u.path == "/api/retention":
                set_retention(int(b["days"]))
                self._json({"ok": True})
            elif u.path == "/api/set-storage":
                try:
                    set_output_root(b.get("root") or "")
                    try:
                        makedirs_p(logs_root())
                        chown_worker(logs_root())
                    except OSError:
                        pass
                    self._json({"ok": True, "root": output_root()})
                except ValueError as e:
                    self._json({"ok": False, "error": str(e)}, 400)
            elif u.path == "/api/set-symptom":
                set_local_env_flag("SHOW_SYMPTOM_MODE",
                                   "1" if b.get("show") else "0")
                self._json({"ok": True})
            elif u.path == "/api/set-autodiscover":
                set_local_env_flag("AUTO_DISCOVER_APPS",
                                   "1" if b.get("on") else "0")
                self._json({"ok": True})
            elif u.path == "/api/set-limits":
                try:
                    if b.get("worker_budget") is not None:
                        wb = max(1, min(int(b["worker_budget"]), WORKER_BUDGET_MAX))
                        set_local_env_flag("WORKER_BUDGET", str(wb))
                        BUDGET.set_total(wb)             # apply live to running server
                    if b.get("fetch_per_host") is not None:
                        fp = max(1, min(int(b["fetch_per_host"]), MAX_JOBS))
                        set_local_env_flag("FETCH_PER_HOST", str(fp))
                    _bs = BUDGET.snapshot()
                    self._json({"ok": True, "worker_budget": _bs["total"],
                                "fetch_per_host": fetch_per_host()})
                except (TypeError, ValueError) as e:
                    self._json({"ok": False, "error": str(e)}, 400)
            elif u.path == "/api/subsearch/save":
                _txt = b.get("text") or ""
                if not to_text(_txt).strip():
                    self._json({"error": "nothing to save"}, 400); return
                _nm = save_subsearch(b.get("operator"), b.get("pattern"),
                                     b.get("from"), b.get("to"), _txt, b.get("meta"))
                self._json({"name": _nm})
            elif u.path == "/api/subsearch/delete":
                _nm = os.path.basename(b.get("name") or "")
                if not _nm.endswith(".txt"):
                    self._json({"error": "bad name"}, 400); return
                _dir = subsearch_dir()
                _ok = False
                for _p in (os.path.join(_dir, _nm), os.path.join(_dir, _nm[:-4] + ".json")):
                    try:
                        if os.path.isfile(_p):
                            os.remove(_p); _ok = True
                    except OSError:
                        pass
                # CASCADE: also remove analytics saved by this search's
                # "with Analytics" run (linked via the meta sidecar).
                try:
                    _d2 = analytics_dir()
                    for _fn in os.listdir(_d2):
                        if not _fn.endswith(".meta.json"):
                            continue
                        try:
                            with topen(os.path.join(_d2, _fn)) as _mf:
                                _mm = json.loads(_mf.read())
                        except Exception:
                            continue
                        if (_mm.get("link") or "") != _nm:
                            continue
                        _base = _fn[:-10]                # strip ".meta.json"
                        for _rm in (_fn, _base + ".json"):
                            try:
                                os.remove(os.path.join(_d2, _rm))
                            except OSError:
                                pass
                        activity_log("DONE     #0 [analytics] deleted %s "
                                     "(linked to deleted search %s)"
                                     % (_base + ".json", _nm))
                except Exception:
                    pass
                self._json({"ok": _ok})
            elif u.path == "/api/subsearch/targets":
                # Resolve the selected apps+servers to the concrete NE targets so
                # the UI can show one live status row per node.
                apps = [str(a).strip() for a in (b.get("apps") or []) if str(a).strip()]
                _servers = b.get("servers") or {}
                _hm = parse_hostnames()
                _tg = []
                for _r in parse_inventory():
                    if _r["category"] not in apps:
                        continue
                    _sel = _servers.get(_r["category"])
                    if _sel:
                        # single instance (str) or a CHECKED SUBSET (list)
                        if isinstance(_sel, list):
                            if _r["server"] not in _sel:
                                continue
                        elif _sel != _r["server"]:
                            continue
                    # Show the real box in the status row. The stored label
                    # stays the selection key -- only what the operator reads
                    # changes, so saved searches keep working.
                    _hn = (_hm.get(_r["host"], "") or "").split(".")[0]
                    _tg.append({"category": _r["category"], "server": _r["server"],
                                "host": _r["host"], "path": _r["path"],
                                "hostname": _hn,
                                "label": "%s / %s" % (_r["category"],
                                                      _hn or _r["server"]
                                                      or _r["host"] or "local")})
                self._json({"targets": _tg})
            elif u.path == "/api/subsearch":
                pat = (b.get("pattern") or "").strip()
                apps = [str(a).strip() for a in (b.get("apps") or []) if str(a).strip()]
                # Optional single-node scope: the UI drives one node per request
                # (live per-node rows), so it pins the host here.
                _hostf = (b.get("host") or "").strip()
                # Raw-grep mode: an arbitrary pattern (text or /regex/) matched on
                # the line, returning matching lines only (no correlation).
                _match = (b.get("match") or "").strip()
                _filef = (b.get("filefilter") or "").strip()
                if not (pat or _match) or not apps:
                    self._json({"error": "need a subscriber pattern OR a match pattern, and >=1 application"}, 400)
                    return
                # The Match field is ALWAYS a regular expression (same as the
                # local Trace 'Match' field / filter_logs --match). Optional
                # wrapping /slashes/ are stripped. So `TotalTime=1[0-9]{3}\b`,
                # `/TotalTime=1[0-9]{3}\b/` and `TotalTime=1[0-9]{3}\b/` all work.
                _match_rx = ""
                if _match:
                    _m = _match.strip()
                    if _m.startswith("/") or _m.endswith("/"):
                        _m = _m.strip("/")
                    _match_rx = _m
                _sub = os.path.join(SCRIPT_DIR, "subsearch.py")
                _eng = os.path.join(SCRIPT_DIR, "filter_logs.py")
                _cfg = os.path.join(CONFIG_DIR, "filters.conf")
                _key = os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")
                _base = os.path.join(output_root(), "_subsearch_%d" % int(time.time() * 1000))
                _out = os.path.join(_base, "r")
                _cmd = [sys.executable, _sub, "--engine", _eng, "--config", _cfg,
                        "--out", _out, "--tcorr", "2"]
                if pat:
                    _cmd += ["--pattern", pat]
                if _match_rx:
                    _cmd += ["--match", _match_rx]
                if _filef:
                    _cmd += ["--only-file", _filef]
                if b.get("from"):
                    _cmd += ["--from", str(b.get("from"))]
                if b.get("to"):
                    _cmd += ["--to", str(b.get("to"))]
                if os.path.isfile(_key):
                    _cmd += ["--ssh-key", _key]
                # Opt-in raw-log retrieval: window-slice the matched raw files
                # ON the NE and pull them back gzipped, for offline analysis.
                # Off by default so a normal trace stays as light as it is now.
                # The GUI drives ONE node per request, so the client sends a
                # shared `rawid` for the whole search -- every node's tarball
                # then lands in the SAME bundle folder instead of one folder
                # per node.
                _rawname = ""
                if b.get("raw"):
                    _rawname = re.sub(r"[^0-9A-Za-z_.-]", "",
                                      str(b.get("rawid") or ""))[:64]
                    if not _rawname:
                        _rawname = "RAW_%s_%s" % (
                            re.sub(r"[^0-9A-Za-z_.-]", "_",
                                   str(b.get("operator") or "anon"))[:24],
                            time.strftime("%Y%m%d_%H%M%S"))
                    _cmd += ["--raw-out", os.path.join(rawlog_dir(), _rawname),
                             "--raw-slicer", os.path.join(SCRIPT_DIR, "raw_slice.py")]
                # Route each selected app to its NE: run LOCALLY if the log dir is
                # on this node, else run the engine ON the remote NE over SSH.
                _servers = b.get("servers") or {}
                _n = 0
                _targets = []
                _tgt_host = _tgt_user = _tgt_port = ""
                for _r in parse_inventory():
                    if _r["category"] not in apps:
                        continue
                    _sel = _servers.get(_r["category"])
                    if _sel:
                        if isinstance(_sel, list):
                            if _r["server"] not in _sel:
                                continue
                        elif _sel != _r["server"]:
                            continue
                    if _hostf and _r["host"] != _hostf:
                        continue
                    if _r["path"] and os.path.isdir(_r["path"]):
                        _cmd += ["--local", _r["path"]]; _n += 1
                        _targets.append("local:%s (%s)" % (_r["category"], _r["path"]))
                    elif _r["host"]:
                        _cmd += ["--ne", "%s,%s,%s,%s,%s" % (_r["host"], _r["user"], _r["port"], _r["path"], _r["pattern"])]
                        _n += 1
                        _targets.append("ne:%s@%s:%s" % (_r["category"], _r["host"], _r["path"]))
                        _tgt_host, _tgt_user, _tgt_port = (_r["host"],
                                                           _r["user"], _r["port"])
                if _n == 0:
                    self._json({"error": "no inventory targets for the selected app(s); set up hosts first"}, 400)
                    return
                # register the run (same registry as Analytics) so the live
                # NE-resource readout works for searches too
                _rid = re.sub(r"[^0-9A-Za-z_.-]", "",
                              str(b.get("rid") or ""))[:48]
                _dn = open(os.devnull, "w")
                try:
                    _sp = subprocess.Popen(_cmd, stdout=_dn, stderr=_dn,
                                           preexec_fn=(os.setsid if hasattr(os, "setsid") else None))
                    if _rid:
                        with APROC_LOCK:
                            ANALYTICS_PROCS[_rid] = {"p": _sp,
                                                     "host": _tgt_host,
                                                     "user": _tgt_user or "alepo",
                                                     "port": _tgt_port or "22"}
                            ANALYTICS_STOPPED.discard(_rid)

                    def _kill_s(_pp=_sp):
                        try:
                            os.killpg(os.getpgid(_pp.pid), signal.SIGKILL)
                        except Exception:
                            try:
                                _pp.kill()
                            except Exception:
                                pass
                    _swd = threading.Timer(SEARCH_TIMEOUT_S, _kill_s)
                    _swd.daemon = True
                    _swd.start()
                    try:
                        _rc = _sp.wait()
                    finally:
                        _swd.cancel()
                        if _rid:
                            with APROC_LOCK:
                                ANALYTICS_PROCS.pop(_rid, None)
                finally:
                    _dn.close()
                with APROC_LOCK:
                    _was_stopped = _rid in ANALYTICS_STOPPED
                    ANALYTICS_STOPPED.discard(_rid)
                if _was_stopped:
                    self._json({"error": "stopped by user"}, 400)
                    return
                if _rc is not None and _rc < 0:
                    self._json({"error": "stopped: exceeded the %d-minute "
                                         "search watchdog -- narrow the window "
                                         "or the pattern"
                                % (SEARCH_TIMEOUT_S // 60)}, 400)
                    return
                _mp = os.path.join(_out, "MERGED_TIMELINE.txt")
                if os.path.isfile(_mp):
                    _txt = to_text(topen(_mp).read())
                else:
                    _txt = "(no result -- check pattern / window / apps; rc=%d)\ntargets: %s" % (_rc, ", ".join(_targets))
                try:
                    shutil.rmtree(_base)
                except OSError:
                    pass
                # Report what raw evidence (if any) landed for THIS node, so the
                # UI can show a per-node size and enable the bundle download.
                _rawinfo = None
                if _rawname:
                    _rb = os.path.join(rawlog_dir(), _rawname)
                    _rf = []
                    _rsz = 0
                    try:
                        for _fn in sorted(os.listdir(_rb)):
                            _fp = os.path.join(_rb, _fn)
                            if os.path.isfile(_fp):
                                _s = os.path.getsize(_fp)
                                _rsz += _s
                                _rf.append({"name": _fn, "size": _s})
                    except OSError:
                        pass
                    _rawinfo = {"bundle": _rawname, "files": _rf, "size": _rsz}
                self._json({"text": _txt, "raw": _rawinfo})
            elif u.path == "/api/analytics":
                # Server-side enforcement of the Settings toggle (the UI hides
                # the buttons, but the API must refuse too).
                if parse_local_env()["SHOW_ANALYTICS"].strip().lower() in (
                        "0", "false", "no", "off"):
                    self._json({"error": "Analytics is disabled "
                                         "(Settings -> Trace pages)"}, 403)
                    return
                # Per-node analytics over a SHORT window: EXT STATS metric
                # series (ET/IT/LT/TotalQTime/TotalTime/ProcessTime) and
                # Result-Code counts from the diameter logs, error/exception
                # occurrences from the app SERVER logs. Window is capped at
                # 30 min (ANALYTICS_MAX_S) to keep the load on the production
                # nodes low. One node per request -- the UI fans out, exactly
                # like Remote Log Trace.
                def _pdt(s):
                    for _fm in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
                        try:
                            return time.mktime(time.strptime(s, _fm))
                        except ValueError:
                            pass
                    return None
                _f = (b.get("from") or "").strip().replace("T", " ")
                _t = (b.get("to") or "").strip().replace("T", " ")
                _fe, _te = _pdt(_f), _pdt(_t)
                if _fe is None or _te is None:
                    self._json({"error": "bad From/To (want YYYY-MM-DD HH:MM[:SS])"}, 400)
                    return
                if _te <= _fe:
                    self._json({"error": "To must be after From"}, 400)
                    return
                if _te - _fe > ANALYTICS_MAX_S + 1:
                    self._json({"error": "analytics window is capped at %d minutes to "
                                         "protect the production nodes -- narrow From/To"
                                         % (ANALYTICS_MAX_S // 60)}, 400)
                    return
                apps = [str(a).strip() for a in (b.get("apps") or []) if str(a).strip()]
                if not apps:
                    self._json({"error": "select at least one application"}, 400)
                    return
                _hostf = (b.get("host") or "").strip()
                _servers = b.get("servers") or {}
                _sub = os.path.join(SCRIPT_DIR, "subsearch.py")
                _agent = os.path.join(SCRIPT_DIR, "analytics_agent.py")
                if not os.path.isfile(_agent):
                    self._json({"error": "analytics_agent.py not found next to the "
                                         "GUI -- redeploy it"}, 400)
                    return
                _key = os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")
                _cmd = [sys.executable, _sub, "--analytics", "--agent", _agent,
                        "--from", _f, "--to", _t, "--max-err", "5000"]
                if os.path.isfile(_key):
                    _cmd += ["--ssh-key", _key]
                _n = 0
                _tgt_host = _tgt_user = _tgt_port = ""
                for _r in parse_inventory():
                    if _r["category"] not in apps:
                        continue
                    _sel = _servers.get(_r["category"])
                    if _sel:
                        # single instance (str) or a CHECKED SUBSET (list)
                        if isinstance(_sel, list):
                            if _r["server"] not in _sel:
                                continue
                        elif _sel != _r["server"]:
                            continue
                    if _hostf and _r["host"] != _hostf:
                        continue
                    if _r["path"] and os.path.isdir(_r["path"]):
                        _cmd += ["--local", _r["path"]]; _n += 1
                    elif _r["host"]:
                        _cmd += ["--ne", "%s,%s,%s,%s,%s" % (_r["host"], _r["user"],
                                 _r["port"], _r["path"], _r["pattern"])]
                        _n += 1
                        _tgt_host, _tgt_user, _tgt_port = (_r["host"],
                                                           _r["user"], _r["port"])
                if _n == 0:
                    self._json({"error": "no inventory targets for the selected "
                                         "app(s); set up hosts first"}, 400)
                    return
                _rid = re.sub(r"[^0-9A-Za-z_.-]", "", str(b.get("rid") or ""))[:48]
                # One slot from the shared worker budget (queues when the box
                # is busy) -- several engineers running Analytics at once
                # cannot stampede the production NEs.
                with BUDGET.grant(1):
                    _p = subprocess.Popen(_cmd, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE,
                                          preexec_fn=(os.setsid if hasattr(os, "setsid") else None))
                    if _rid:
                        with APROC_LOCK:
                            ANALYTICS_PROCS[_rid] = {
                                "p": _p, "host": _tgt_host,
                                "user": _tgt_user or "alepo",
                                "port": _tgt_port or "22"}
                            ANALYTICS_STOPPED.discard(_rid)

                    def _kill_run(_pp=_p):
                        try:
                            os.killpg(os.getpgid(_pp.pid), signal.SIGKILL)
                        except Exception:
                            try:
                                _pp.kill()
                            except Exception:
                                pass
                    _wd = threading.Timer(ANALYTICS_TIMEOUT_S, _kill_run)
                    _wd.daemon = True
                    _wd.start()
                    try:
                        _o, _e = _p.communicate()
                    finally:
                        _wd.cancel()
                        if _rid:
                            with APROC_LOCK:
                                ANALYTICS_PROCS.pop(_rid, None)
                with APROC_LOCK:
                    _was_stopped = _rid in ANALYTICS_STOPPED
                    ANALYTICS_STOPPED.discard(_rid)
                if _was_stopped:
                    self._json({"error": "stopped by user"}, 400)
                    return
                try:
                    _j = json.loads(to_text(_o) or "")
                except ValueError:
                    # NB: ASCII ONLY in these format strings -- on a py2 GUI,
                    # %-formatting a non-ASCII byte string with unicode args
                    # raises UnicodeDecodeError ('ascii' codec / 0xe2).
                    activity_log("FAIL     #0 [analytics] %s%s %s..%s - engine "
                                 "returned no data (rc=%d)"
                                 % (",".join(apps),
                                    (" @" + _hostf) if _hostf else "",
                                    _f, _t, _p.returncode))
                    if _p.returncode in (-9, -15, 137, 143):
                        self._json({"error": "killed by the %d-minute safety "
                                    "watchdog -- the node's window files were too "
                                    "heavy to scan in time. Make sure the LATEST "
                                    "analytics_agent.py is deployed on the collector "
                                    "(open a finished node's 'details' to see the "
                                    "agent version and per-file scan times), then "
                                    "narrow From/To." % (ANALYTICS_TIMEOUT_S // 60)},
                                   400)
                        return
                    self._json({"error": "analytics engine returned no data (rc=%d): %s"
                                % (_p.returncode, to_text(_e).strip()[-300:])}, 400)
                    return
                _nl = _j.get("nodes") or []
                activity_log("DONE     #0 [analytics] %s%s %s..%s - %d/%d node(s) ok"
                             % (",".join(apps),
                                (" @" + _hostf) if _hostf else "",
                                _f, _t,
                                sum(1 for x in _nl if x.get("ok")), len(_nl)))
                self._json(_j)
            elif u.path == "/api/analytics/stop":
                # Kill a running analytics engine (whole process group: the
                # local subsearch, its ssh sessions and thus the on-NE agent).
                _rid = re.sub(r"[^0-9A-Za-z_.-]", "",
                              str(b.get("rid") or ""))[:48]
                with APROC_LOCK:
                    _en = ANALYTICS_PROCS.get(_rid)
                    if _en is not None:
                        ANALYTICS_STOPPED.add(_rid)
                _pp = _en["p"] if _en else None
                if _pp is None:
                    self._json({"ok": False, "error": "not running"})
                    return
                try:
                    os.killpg(os.getpgid(_pp.pid), signal.SIGTERM)
                except Exception:
                    try:
                        _pp.terminate()
                    except Exception:
                        pass
                activity_log("DONE     #0 [analytics] stopped by user (rid=%s)" % _rid)
                self._json({"ok": True})
            elif u.path == "/api/syshealth":
                # System health snapshot of ONE inventory host (the System
                # health tab fans out in parallel): identity, two-sample CPU
                # with mode split, memory, processes (+top contributors by
                # CPU/mem), disks, tcp connection states, dmesg/messages
                # errors. Read-only commands, ~2s on the NE.
                _h = str(b.get("host") or "").strip()
                _row = None
                _cats = []
                _logdirs = {}
                for _r in parse_inventory():
                    if _r["host"] == _h:
                        if _row is None:
                            _row = _r
                        _c0 = (_r.get("category") or "").strip()
                        if _c0 and _c0 not in _cats:
                            _cats.append(_c0)
                        # RESOLVED log path for this app ON THIS HOST -- the
                        # install-path signal used to find its processes.
                        if _c0 and _r.get("path") and _c0 not in _logdirs:
                            _logdirs[_c0] = _r["path"]
                if _row is None:
                    self._json({"error": "host not in inventory"}, 400)
                    return
                # sar analyses a specific day-of-month's rotated file
                # (/var/log/sa/sa<DD>, classic sysstat naming -- no
                # month/year in the name, so only whatever the host's
                # own retention window still has on disk, typically
                # 7-28 days, is reachable). Default: the host's "today".
                _sarday_raw = str(b.get("sar_day") or "").strip()
                _sarday_fmt = (_sarday_raw.zfill(2)
                               if re.match(r"^([1-9]|[12][0-9]|3[01])$",
                                           _sarday_raw) else None)
                # plain digits (embedded inside an already-double-quoted
                # shell string below) or the live command substitution
                _sar_day_expr = _sarday_fmt if _sarday_fmt else "$(date +%d)"
                _scr = (
                    "echo @@ID; hostname 2>/dev/null; uname -r 2>/dev/null; "
                    "(cat /etc/redhat-release 2>/dev/null || grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'\"' -f2) | head -1; "
                    "uptime 2>/dev/null | sed 's/^ *//'; date '+%Y-%m-%d %H:%M:%S'; "
                    "echo @@CPU; (nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo); "
                    "cat /proc/loadavg 2>/dev/null; "
                    "A=$(head -1 /proc/stat); sleep 0.6; B=$(head -1 /proc/stat); "
                    "printf '%s\\n%s\\n' \"$A\" \"$B\" | awk "
                    "'NR==1{u1=$2+$3;s1=$4;i1=$5;w1=$6;for(j=2;j<=NF;j++)t1+=$j}"
                    "NR==2{u2=$2+$3;s2=$4;i2=$5;w2=$6;for(j=2;j<=NF;j++)t2+=$j;"
                    "d=t2-t1;if(d<=0)d=1;printf \"%.1f %.1f %.1f %.1f\\n\","
                    "(u2-u1)*100/d,(s2-s1)*100/d,(w2-w1)*100/d,(i2-i1)*100/d}'; "
                    # make/model/rated speed from the first core's block only
                    # (all cores are identical on real/virtual hardware, and
                    # this avoids a wall of duplicate lines) -- current MHz
                    # is also captured so throttling vs the rated speed in
                    # the model string is visible without a manual SSH.
                    # NOTE: this section marker must stay AFTER the CPU
                    # section's 3 lines (nproc, loadavg, stat-delta) are
                    # fully emitted -- inserting it in between silently
                    # steals the stat-delta line into @@CPUINFO's bucket
                    # instead, which is exactly what happened in v2.7.69
                    # and made the CPU pie chart vanish (cpu.idle stayed
                    # unset) without any visible error.
                    "echo @@CPUINFO; awk -F': ' '/^model name/{if(!m)m=$2} "
                    "/^vendor_id/{if(!v)v=$2} /^cpu MHz/{if(!c)c=$2} "
                    "END{print m\"|\"v\"|\"c}' /proc/cpuinfo 2>/dev/null; "
                    "echo @@MEM; free -m 2>/dev/null | awk "
                    "'/^Mem:/{c=$6; if(c==\"\")c=$5; a=$7; if(a==\"\")a=\"-\"; print $2\" \"$3\" \"$4\" \"c\" \"a} /^Swap:/{print $2\" \"$3}'; "
                    "echo @@PS; ps -e -o stat= 2>/dev/null | awk "
                    "'{n++;s=substr($1,1,1);if(s==\"R\")r++;if(s==\"Z\")z++}END{print n\" \"r+0\" \"z+0}'; "
                    "echo @@TOPC; ps -e -o pcpu=,pmem=,rss=,pid=,comm= 2>/dev/null | sort -rn | head -5; "
                    "echo @@TOPM; ps -e -o pmem=,pcpu=,rss=,pid=,comm= 2>/dev/null | sort -rn | head -5; "
                    "echo @@DF; df -P 2>/dev/null | awk 'NR>1 && $1 ~ /^\\// "
                    "{gsub(\"%\",\"\",$5); print $5\" \"$4\" \"$6}'; "
                    "echo @@NET; (ss -ant 2>/dev/null || netstat -ant 2>/dev/null) | "
                    "awk 'NR>1{s=$1; if(s==\"tcp\"||s==\"tcp6\")s=$6; c[s]++} END{for(k in c) print c[k]\" \"k}' | sort -rn | head -8; "
                    "echo @@SAR; if command -v sar >/dev/null 2>&1; then "
                    "echo \"##SARVER $(sar -V 2>&1 | head -1)\"; "
                    "SARF=\"/var/log/sa/sa" + _sar_day_expr + "\"; "
                    "echo \"##SARDAY $SARF\"; "
                    "if [ -r \"$SARF\" ]; then "
                    "(sar -A -p -f \"$SARF\" 2>/dev/null || "
                    "sar -A -f \"$SARF\" 2>/dev/null); "
                    "else echo __NOFILE__; fi; else echo __NOSAR__; fi; "
                    "echo @@DMESG; ( dmesg -T --level=err,crit,alert,emerg 2>/dev/null "
                    "|| dmesg 2>/dev/null | grep -iE 'error|fail|panic|oom|segfault' | "
                    "awk -v bt=\"$(awk '/^btime/{print $2}' /proc/stat)\" "
                    "'{if(match($0,/^\\[ *[0-9]+\\.[0-9]+\\]/)){"
                    "t=substr($0,RSTART+1,RLENGTH-2)+0;r=substr($0,RLENGTH+1);"
                    "printf \"[%s]%s\\n\",strftime(\"%Y-%m-%d %H:%M:%S\",bt+t),r}"
                    "else print}' ) | tail -60; "
                    "echo @@MSG; if [ -r /var/log/messages ]; then "
                    "tail -n 3000 /var/log/messages 2>/dev/null | "
                    "grep -iE 'error|fail|panic|oom|segfault' | tail -60; "
                    "else echo __NOREAD__; fi; echo @@END")
                # per-app process check: match this host's inventory apps
                # against the process table (pid, state, uptime, cpu, mem, cmd)
                # Patterns come from catalog.conf's PROCESS_PATTERN template
                # field (falling back to built-in defaults) -- see
                # app_process_patterns() and docs/APP-TEMPLATES.md. This
                # means a customer whose PCRF build uses a different process
                # name, say, only needs a one-line catalog.conf edit, not a
                # code change.
                _pmap = app_process_patterns()
                # ONE regex covering every app, so the NE runs a single grep
                # instead of one per app. Attribution (which app owns which
                # PID) is then decided ONCE, on the collector -- see
                # attribute_processes(). Doing it per-app in shell is what
                # produced the same PID under two apps: each grep ran over the
                # whole process list independently, so a PCRF_EMS JVM whose
                # argv contains both "ems" and "pcrf" was reported twice.
                _pspecs = []
                for _c in _cats:
                    _cl = re.sub(r"[^a-z0-9_.|-]", "", _c.lower())
                    if not _cl:
                        continue
                    _explicit = _pmap.get(_cl)
                    _pspecs.append((_c, _explicit or default_process_pattern(_cl),
                                    bool(_explicit)))
                # Loose LITERAL prefilter for the NE (portable ERE), not the
                # real regex -- see grep_prefilter(). Empty => no filtering.
                # MUST also cover the install-path fragments, otherwise a
                # process like "node /home/alepo/recharge-promotion-manager/
                # app.js" (no "rpm" anywhere) is filtered out on the NE before
                # the collector can match it by path.
                _prepats = [_s[1] for _s in _pspecs]
                for _c in _cats:
                    for _d in re.split(r"[/\\]+", _logdirs.get(_c) or ""):
                        if _d and _d.lower() not in _GENERIC_PATH_PARTS:
                            _prepats.append(_d)
                _combined = grep_prefilter(_prepats)
                _combined = _combined.replace("'", "")
                _NOISE = ("grep|@@|omnilog|analytics_agent|filter_logs"
                          "|fetch_logs|sshd|scp |tail -|ps -eo|ps auxww"
                          "|tcpdump|timeout |logrotate")
                _apps_scr = (
                    "echo @@APPS; "
                    # NOTE: plain keyword columns (no "=" empty-header custom
                    # labels) -- some ps builds (RHEL 6.9 procps included)
                    # don't guarantee a separating space between adjacent
                    # zero-width-header columns, so pid+stat can run together
                    # (e.g. "419Ssl"), silently failing the isdigit() check
                    # downstream for every single process. Rebuilding via awk
                    # (same technique as the auxww fallback below) sidesteps
                    # that entirely: real headers get real column spacing.
                    # PPID is captured so a multi-process app (gunicorn/celery
                    # workers, BillingApp forks) can be collapsed to its
                    # master -- see collapse_to_parents().
                    "PSL=$(ps -eo pid,ppid,stat,etime,pcpu,pmem,args 2>/dev/null | "
                    "awk 'NR>1{c=\"\";for(j=7;j<=NF;j++)c=c\" \"$j; "
                    "print $1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6 c}'); "
                    "if [ -z \"$PSL\" ]; then "
                    "PSL=$(ps auxww 2>/dev/null | awk 'NR>1{c=\"\";"
                    "for(j=11;j<=NF;j++)c=c\" \"$j; "
                    "print $2\" 0 \"$8\" \"$9\" \"$3\" \"$4 c}'); fi; "
                    "echo \"##DIAG $(printf '%s\\n' \"$PSL\" | wc -l)\"; ")
                # NOTE: built as a SEPARATE % expression and concatenated. If
                # the format were applied to the block above instead, that
                # block's own literal printf '%s\n' would be treated as a
                # placeholder and eat an argument (TypeError at scan time).
                _apps_scr += (
                    # Noise-filter ONCE, then reuse -- previously every
                    # per-app grep repeated this same exclusion list.
                    "CLEAN=$(printf '%%s\\n' \"$PSL\" | grep -viE '%(noise)s'); "
                    % {"noise": _NOISE})
                if _combined:
                    _apps_scr += (
                        # Candidate lines (loose literal prefilter, ERE-safe).
                        "printf '%%s\\n' \"$CLEAN\" | grep -iE '%(pat)s' | "
                        "sort -k5 -rn | head -400 | cut -c1-220 | "
                        "sed 's/^/##PROC /'; "
                        # The biggest processes matching NOTHING. This is what
                        # makes an unrecognised app actionable: the operator
                        # sees the real JVM and can add a pattern in
                        # Settings -> App Templates, with no code change.
                        # Also feeds autonomous discovery, which by definition
                        # looks at processes matching NO known app -- so this
                        # cannot be a token sample of 8.
                        "printf '%%s\\n' \"$CLEAN\" | grep -viE '%(pat)s' | "
                        "sort -k6 -rn | head -60 | cut -c1-220 | "
                        "sed 's/^/##OTHER /'; "
                        % {"pat": _combined})
                else:
                    # No safe prefilter: send the busiest processes unfiltered
                    # rather than risk dropping the one that matters.
                    _apps_scr += (
                        "printf '%s\\n' \"$CLEAN\" | sort -k5 -rn | head -400 | "
                        "cut -c1-220 | sed 's/^/##PROC /'; ")
                _apps_scr += (
                    # Raw sample regardless of matching, unchanged.
                    "printf '%s\\n' \"$CLEAN\" | head -5 | cut -c1-200 | "
                    "sed 's/^/##SAMPLE /'; ")
                _scr = _scr.replace("echo @@END", _apps_scr + "echo @@END")
                _key = os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")
                _sc = ["ssh", "-p", _row["port"] or "22",
                       "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
                       "-o", "StrictHostKeyChecking=no",
                       "-o", "UserKnownHostsFile=/dev/null",
                       "-o", "LogLevel=ERROR"]
                if os.path.isfile(_key):
                    _sc += ["-i", _key, "-o", "IdentitiesOnly=yes"]
                _sc += ["%s@%s" % (_row["user"] or "alepo", _h), _scr]
                _po = subprocess.Popen(_sc, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
                _kt = threading.Timer(25, lambda: _po.kill())
                _kt.daemon = True
                _kt.start()
                _so, _se2 = _po.communicate()
                _kt.cancel()
                _txt = to_text(_so)
                if "@@END" not in _txt:
                    activity_log("FAIL     #0 [syshealth] %s unreachable" % _h)
                    self._json({"error": "unreachable: %s"
                                % (to_text(_se2).strip()[-160:] or "ssh failed")}, 400)
                    return
                activity_log("DONE     #0 [syshealth] %s snapshot" % _h)
                sec = {}
                curk = None
                for _l in _txt.split("\n"):
                    if _l.startswith("@@"):
                        curk = _l.strip()[2:]
                        sec[curk] = []
                    elif curk:
                        sec[curk].append(_l.rstrip())
                def _sl(k):
                    return [x for x in sec.get(k, []) if x.strip()]
                def _recent7(lines):
                    # keep only entries younger than 7 days; both stamp styles
                    # ([YYYY-MM-DD HH:MM:SS] from our fallback converter and
                    # [Day Mon d HH:MM:SS YYYY] from dmesg -T). Lines without a
                    # parseable stamp are kept - their age cannot be judged.
                    _cut = time.time() - 7 * 86400
                    _keep = []
                    for _x in lines:
                        _t = None
                        _m1 = re.match(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\]", _x)
                        if _m1:
                            try:
                                _t = time.mktime(time.strptime(
                                    _m1.group(1), "%Y-%m-%d %H:%M:%S"))
                            except Exception:
                                _t = None
                        else:
                            _m2 = re.match(
                                r"\[\w\w\w (\w\w\w\s+\d+ \d\d:\d\d:\d\d \d{4})\]", _x)
                            if _m2:
                                try:
                                    _t = time.mktime(time.strptime(
                                        _m2.group(1), "%b %d %H:%M:%S %Y"))
                                except Exception:
                                    _t = None
                        if _t is None or _t >= _cut:
                            _keep.append(_x)
                    return _keep
                _id = _sl("ID")
                _cp = _sl("CPU")
                _ci = _sl("CPUINFO")
                _me = _sl("MEM")
                _pp = _sl("PS")
                # Exact-time recovery for dmesg lines with NO timestamp at
                # all (kernel ring buffer not tagged -- printk_time off, a
                # common RHEL 6 default): find the SAME line in
                # /var/log/messages, which rsyslog stamps with its own
                # receipt time regardless of whether the kernel included
                # one, and borrow that. Lines that already have a bracket
                # (native `dmesg -T`, or our btime+offset awk conversion
                # above) are left untouched -- they're already exact.
                _msg_all = _sl("MSG")
                _host_now = _id[4] if len(_id) > 4 else ""
                def _tag_dmesg_time(_dlines, _mlines, _now):
                    if _mlines == ["__NOREAD__"]:
                        _mlines = []
                    _yr = (_now.split("-")[0] if _now
                           else str(time.localtime().tm_year))
                    _out2 = []
                    for _dl in _dlines:
                        if _dl.lstrip().startswith("["):
                            _out2.append(_dl)
                            continue
                        _sig = _dl.strip()[:40]
                        _hit = None
                        if _sig:
                            for _ml in _mlines:
                                if _sig in _ml:
                                    _mm = re.match(
                                        r"^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)\b",
                                        _ml.strip())
                                    if _mm:
                                        try:
                                            _tt = time.strptime(
                                                "%s %s" % (_yr, _mm.group(1)),
                                                "%Y %b %d %H:%M:%S")
                                            _hit = time.strftime(
                                                "%Y-%m-%d %H:%M:%S", _tt)
                                        except Exception:
                                            _hit = None
                                    break
                        if _hit:
                            _out2.append("[%s] (via syslog)%s" % (_hit, _dl))
                        else:
                            _out2.append("[timestamp unavailable]%s" % _dl)
                    return _out2
                _dm_tagged = _tag_dmesg_time(_sl("DMESG"), _msg_all, _host_now)
                # sar historical analysis: parse today's `sar -A` output
                # (one round-trip, read-only) and reduce it to peak/worst
                # values per category instead of dumping the raw table --
                # column NAMES (not fixed positions) drive the parse since
                # RHEL 6 vs RHEL 7+ sysstat differ in exact column sets
                # (e.g. %steal / kbavail only exist on the newer one).
                # NOTE: set([...]) not {...} -- this file must stay Python
                # 2.6-compatible (RHEL 6 boxes like this one); the bare
                # {...} set-literal syntax doesn't exist until 2.7.
                _SARKEYS = set([
                    "CPU", "%user", "%nice", "%system", "%iowait", "%steal",
                    "%idle", "kbmemfree", "kbavail", "kbmemused", "%memused",
                    "kbbuffers", "kbcached", "kbcommit", "%commit",
                    "kbactive", "kbinact", "kbdirty", "kbswpfree",
                    "kbswpused", "%swpused", "kbswpcad", "runq-sz",
                    "plist-sz", "ldavg-1", "ldavg-5", "ldavg-15", "blocked",
                    "DEV", "tps", "rd_sec/s", "wr_sec/s", "rkB/s", "wkB/s",
                    "avgrq-sz", "avgqu-sz", "await", "r_await", "w_await",
                    "svctm", "%util",
                    "IFACE", "rxpck/s", "txpck/s", "rxkB/s", "txkB/s",
                    "rxcmp/s", "txcmp/s", "rxmcst/s", "rxerr/s", "txerr/s",
                    "coll/s", "rxdrop/s", "txdrop/s", "txcarr/s", "rxfram/s",
                    "rxfifo/s", "txfifo/s", "%ifutil"])
                def _sar_kind(cols):
                    _s = set(cols)
                    if "CPU" in _s:
                        return "cpu"
                    if "kbswpused" in _s:
                        return "swap"
                    if "kbmemfree" in _s or "kbmemused" in _s:
                        return "mem"
                    if "ldavg-1" in _s:
                        return "load"
                    if "DEV" in _s and "tps" in _s:
                        return "disk"
                    if "IFACE" in _s and "rxerr/s" in _s:
                        return "neterr"
                    if "IFACE" in _s:
                        return "net"
                    return None
                # cpu/disk/net/neterr rows have a real label column (CPU id,
                # device, interface) as their first value; mem/swap/load
                # rows do NOT -- there's nothing to key on, it's one
                # whole-system snapshot per line. Must branch on this or
                # the label vs. first-metric column get conflated.
                _LABELED_KINDS = set(["cpu", "disk", "net", "neterr"])
                def _strip_time_idx(_tk):
                    # both the header row and every data row lead with the
                    # same "HH:MM:SS [AM|PM]" stamp -- strip the identical
                    # number of tokens from BOTH, or column names end up
                    # off-by-one from their values (the original bug: every
                    # field was shifted one column over).
                    _i = 0
                    if _i < len(_tk) and re.match(
                            r"^\d{1,2}:\d\d:\d\d$", _tk[_i]):
                        _i += 1
                        if _i < len(_tk) and _tk[_i] in ("AM", "PM"):
                            _i += 1
                    return _i
                def _num(_t):
                    if _t == "-":
                        return True  # sar sometimes prints "-" for N/A
                    try:
                        float(_t)
                        return True
                    except ValueError:
                        return False
                def _headerish(_rest):
                    # `sar -A` runs MANY reports back to back (cpu, mem,
                    # swap, load, disk, net, plus ones we don't parse at
                    # all -- paging, context-switches/s, TTY, run-queue,
                    # inode/file-handle counts, ...). A header row's
                    # columns are all names (>=2 non-numeric tokens); a
                    # data row has at most ONE non-numeric token (the
                    # device/CPU/interface label), the rest are numbers.
                    # This is what a section switch looks like regardless
                    # of whether we recognise its keywords or not.
                    return sum(1 for _t in _rest if not _num(_t)) >= 2
                def _parse_sar(_lines):
                    _rows = {"cpu": [], "mem": [], "swap": [], "load": [],
                             "disk": [], "net": [], "neterr": []}
                    _ck = None
                    _cc = []
                    for _raw in _lines:
                        _l = _raw.strip()
                        if not _l or _l.startswith("Linux") or \
                                _l.startswith("Average"):
                            continue
                        _tk = _l.split()
                        _ti = _strip_time_idx(_tk)
                        _rest = _tk[_ti:]
                        if not _rest:
                            continue
                        if _headerish(_rest):
                            # A section boundary -- recognised (cpu/mem/
                            # swap/load/disk/net) or not. Either way this
                            # is NOT a data row for whatever section came
                            # before it; a report we don't know about must
                            # reset _ck to None so its data rows are
                            # skipped instead of silently miscounted into
                            # the previous section (that mismatch is what
                            # produced impossible values like >100%
                            # %iowait/%swpused and sample counts far above
                            # what a day's sar intervals could ever be).
                            if any(_t in _SARKEYS for _t in _tk):
                                _cc = _rest
                                _ck = _sar_kind(_tk)
                            else:
                                _ck = None
                                _cc = []
                            continue
                        if _ck is None or not _cc:
                            continue
                        _row = {"time": " ".join(_tk[:_ti]) or "?",
                                "label": ""}
                        if _ck in _LABELED_KINDS:
                            if len(_rest) < 2:
                                continue
                            # Disk device names (sda, dev8-0, ...) are shown
                            # uppercase in the GUI (SDA) -- standard display
                            # convention on this dashboard; CPU core ids and
                            # network interface names (eth0) are left as-is,
                            # since those keep their normal lowercase form.
                            _row["label"] = (_rest[0].upper()
                                              if _ck == "disk" else _rest[0])
                            for _nm, _v in zip(_cc[1:], _rest[1:]):
                                _row[_nm] = _v
                        else:
                            for _nm, _v in zip(_cc, _rest):
                                _row[_nm] = _v
                        _rows[_ck].append(_row)
                    return _rows
                # Defense-in-depth: a percentage field showing outside
                # [0,100] is definitionally bad data (a parsing mismatch,
                # not a real reading) -- treat it as unparseable rather
                # than display an impossible number. The section-boundary
                # fix above should prevent this at the source, but this
                # keeps a future sysstat quirk from producing nonsense.
                _PCTKEYS = set(["%iowait", "%idle", "%user", "%nice",
                                "%system", "%steal", "%memused", "%commit",
                                "%swpused", "%util", "%ifutil"])
                def _f(_row, _key):
                    try:
                        _v = float(_row.get(_key))
                    except (TypeError, ValueError):
                        return None
                    if _key in _PCTKEYS and (_v < 0 or _v > 100):
                        return None
                    return _v
                def _disk_await(_dv, _vbucket):
                    # sysstat's disk report column NAME changes by version:
                    # sysstat <12 (RHEL 6/7/8-class, "legacy"/"mid" buckets)
                    # reports one combined "await"; sysstat >=12 (RHEL9+,
                    # "new" bucket) splits it into r_await/w_await instead.
                    # Branch on the detected bucket, but still fall back to
                    # whichever field is actually present in case a host's
                    # reported version doesn't match its real column set.
                    if _vbucket == "new":
                        _ra, _wa = _f(_dv, "r_await"), _f(_dv, "w_await")
                        if _ra is not None or _wa is not None:
                            return max(_ra or 0, _wa or 0)
                        return _f(_dv, "await")
                    _aw = _f(_dv, "await")
                    if _aw is None:
                        _ra, _wa = _f(_dv, "r_await"), _f(_dv, "w_await")
                        if _ra is not None or _wa is not None:
                            return max(_ra or 0, _wa or 0)
                    return _aw
                def _avg(_rows, _key):
                    _vals = [v for v in (_f(r, _key) for r in _rows)
                             if v is not None]
                    return (sum(_vals) / len(_vals)) if _vals else None
                def _over(_rows, _key, _thresh):
                    # persistence, not just a single peak -- one 30s blip
                    # reads very differently from "elevated all day".
                    return sum(1 for r in _rows
                               if (_f(r, _key) or 0) > _thresh)
                def _over_phrase(_over_n, _n, _thresh):
                    # "saturated in 0/102 samples" reads as a confusing
                    # claim -- a zero count needs its own sentence, not the
                    # same X/Y fraction phrasing used for a real occurrence.
                    if _over_n > 0:
                        return ("above %d%% in %d of %d samples"
                                % (_thresh, _over_n, _n))
                    return "stayed at or below %d%% throughout (%d samples)" \
                        % (_thresh, _n)
                def _hm(_t):
                    # "12:10:01 AM" / "12:10:01" -> "12:10 AM" / "12:10",
                    # trims the seconds so times read cleanly show side by side.
                    return re.sub(r"(\d+:\d+):\d+", r"\1", _t or "") or "-"
                def _sar_disk_series(_disk_rows, _cap=150):
                    # %util over time, per device, for the line-chart in the
                    # GUI -- NOT just the single busiest device (that's what
                    # the summary card already shows). A full day can be
                    # thousands of samples per device (see the earlier
                    # section-boundary bug write-up) so this is downsampled
                    # to a fixed point budget per device via simple striding
                    # -- good enough for a "shape over the day" chart, and
                    # cheap (no numpy on a py2.6 box).
                    _bydev = {}
                    for _r in _disk_rows:
                        _bydev.setdefault(_r["label"], []).append(_r)
                    _out = {}
                    for _dev, _rs in _bydev.items():
                        _n = len(_rs)
                        if _n == 0:
                            continue
                        _step = max(1, _n // _cap)
                        _pts = []
                        _idx = 0
                        while _idx < _n:
                            _r = _rs[_idx]
                            _u = _f(_r, "%util")
                            if _u is not None:
                                _pts.append([_hm(_r["time"]), round(_u, 1)])
                            _idx += _step
                        if _pts:
                            _out[_dev] = _pts
                    return _out
                def _sar_summary(_rows, _ncpu, _vbucket):
                    _s = {}
                    if _rows["cpu"]:
                        _n = len(_rows["cpu"])
                        _wio = max(_rows["cpu"], key=lambda r: _f(r, "%iowait") or -1)
                        # NOTE: min()'s default= kwarg is Python 3.4+ only --
                        # this file must stay 2.6-compatible, so filter+guard
                        # instead of relying on it.
                        _idlc = [r for r in _rows["cpu"]
                                 if _f(r, "%idle") is not None]
                        _idl = (min(_idlc, key=lambda r: _f(r, "%idle"))
                                if _idlc else None)
                        _s["cpu"] = {
                            "n": _n,
                            "iowait": _f(_wio, "%iowait"), "iowait_t": _wio["time"],
                            "iowait_avg": _avg(_rows["cpu"], "%iowait"),
                            "iowait_over": _over(_rows["cpu"], "%iowait", 20),
                            "idle_min": _f(_idl, "%idle") if _idl else None,
                            "idle_t": _idl["time"] if _idl else "",
                            "warn": (_f(_wio, "%iowait") or 0) > 20 or
                                    (_idl and (_f(_idl, "%idle") or 100) < 5)}
                    if _rows["mem"]:
                        _mm = max(_rows["mem"], key=lambda r: _f(r, "%memused") or -1)
                        _s["mem"] = {"memused": _f(_mm, "%memused"),
                                     "memused_t": _mm["time"],
                                     "memused_avg": _avg(_rows["mem"], "%memused"),
                                     "warn": (_f(_mm, "%memused") or 0) > 90}
                    if _rows["swap"]:
                        _sw = max(_rows["swap"], key=lambda r: _f(r, "%swpused") or -1)
                        _s["swap"] = {"swpused": _f(_sw, "%swpused"),
                                      "swpused_t": _sw["time"],
                                      "warn": (_f(_sw, "%swpused") or 0) > 5}
                    if _rows["load"]:
                        _ld = max(_rows["load"], key=lambda r: _f(r, "ldavg-5") or -1)
                        _v5 = _f(_ld, "ldavg-5")
                        _s["load"] = {"ldavg5": _v5, "ldavg5_t": _ld["time"],
                                      "ldavg5_avg": _avg(_rows["load"], "ldavg-5"),
                                      "ncpu": _ncpu,
                                      "warn": bool(_ncpu and _v5 and
                                                   _v5 > _ncpu * 1.5)}
                    if _rows["disk"]:
                        _dv = max(_rows["disk"], key=lambda r: _f(r, "%util") or -1)
                        _awv = _disk_await(_dv, _vbucket)
                        _util_over = _over(_rows["disk"], "%util", 80)
                        _s["disk"] = {"dev": _dv["label"],
                                      "util": _f(_dv, "%util"),
                                      "util_avg": _avg(_rows["disk"], "%util"),
                                      "util_over": _util_over,
                                      "n": len(_rows["disk"]),
                                      "await": _awv,
                                      "util_t": _dv["time"],
                                      "warn": (_f(_dv, "%util") or 0) > 80 or
                                              (_awv or 0) > 50}
                    _errsum = 0.0
                    for _r in _rows["neterr"]:
                        for _k3 in ("rxerr/s", "txerr/s", "coll/s"):
                            _errsum += _f(_r, _k3) or 0.0
                    if _rows["neterr"] or _rows["net"]:
                        _s["net"] = {"errsum": round(_errsum, 2),
                                     "warn": _errsum > 0}
                    # time window actually covered, so a "peak" can be read
                    # in context (a peak from a 10-min sample vs. a 3-hour
                    # gap in data means very different confidence levels).
                    for _kk in ("cpu", "mem", "disk", "load"):
                        if _rows[_kk]:
                            _s["window"] = {"from": _hm(_rows[_kk][0]["time"]),
                                             "to": _hm(_rows[_kk][-1]["time"])}
                            break
                    # cheap correlation hint: iowait and disk saturation
                    # spiking at (about) the same time strongly suggests
                    # the CPU wait IS the disk, not something else -- call
                    # that out explicitly rather than making the reader
                    # notice two separate numbers line up.
                    if _s.get("cpu", {}).get("warn") and _s.get("disk", {}).get("warn") \
                            and _s["cpu"]["iowait_t"] == _s["disk"]["util_t"]:
                        _s["correlation"] = ("CPU I/O wait peak coincides with "
                                             "the disk %s utilization peak -- "
                                             "likely disk-bound, not CPU-bound"
                                             % _s["disk"]["dev"])
                    # one-line verdict: worst finding first, else nominal.
                    _bad = []
                    if _s.get("disk", {}).get("warn"):
                        _bad.append("disk %s heavily utilized (%.0f%% busy, "
                                     "avg response time %.0fms)"
                                    % (_s["disk"]["dev"], _s["disk"]["util"] or 0,
                                       _s["disk"]["await"] or 0))
                    if _s.get("cpu", {}).get("warn"):
                        _bad.append("CPU I/O wait elevated (peak %.0f%%, %s)"
                                    % (_s["cpu"]["iowait"] or 0,
                                       _over_phrase(_s["cpu"]["iowait_over"],
                                                    _s["cpu"]["n"], 20)))
                    if _s.get("mem", {}).get("warn"):
                        _bad.append("memory pressure (peak %.0f%% used)"
                                    % (_s["mem"]["memused"] or 0))
                    if _s.get("swap", {}).get("warn"):
                        _bad.append("swapping (peak %.0f%% swap used)"
                                    % (_s["swap"]["swpused"] or 0))
                    if _s.get("load", {}).get("warn"):
                        _bad.append("load average high (%.1f vs %s cores)"
                                    % (_s["load"]["ldavg5"] or 0, _ncpu or "?"))
                    if _s.get("net", {}).get("warn"):
                        _bad.append("network errors/collisions seen (%.1f/s total)"
                                    % _s["net"]["errsum"])
                    _s["verdict"] = _bad if _bad else ["nominal"]
                    return _s
                _sar_raw0 = _sl("SAR")
                # pull the "##SARVER <sar -V output>" marker line out (it's
                # metadata, not a data row) and use it to pick which sysstat
                # generation's column layout to expect -- see _disk_await().
                _sar_ver = ""
                _sar_file = ""
                _sar_raw = []
                for _l in _sar_raw0:
                    if _l.startswith("##SARVER "):
                        _sar_ver = _l[9:].strip()
                    elif _l.startswith("##SARDAY "):
                        _sar_file = _l[9:].strip()
                    else:
                        _sar_raw.append(_l)
                _vm = re.search(r"(\d+)\.(\d+)", _sar_ver)
                if _vm:
                    _maj = int(_vm.group(1))
                    _sar_vbucket = ("legacy" if _maj < 10 else
                                     ("mid" if _maj < 12 else "new"))
                else:
                    _sar_vbucket = "mid"  # unknown -- assume the common case
                _sar_daylabel = (_sarday_fmt or "today")
                if _sar_raw == ["__NOSAR__"] or not _sar_raw0:
                    out_sar = {"unavailable": "sysstat (sar) not installed"}
                elif _sar_raw == ["__NOFILE__"]:
                    out_sar = {"unavailable":
                               "no sar data for day %s (%s -- outside this "
                               "host's sysstat retention window, or that "
                               "day hasn't happened yet)"
                               % (_sar_daylabel, _sar_file or "?")}
                else:
                    _ncpu2 = None
                    try:
                        _ncpu2 = int(_cp[0])
                    except (IndexError, ValueError):
                        pass
                    _sar_rows = _parse_sar(_sar_raw)
                    out_sar = _sar_summary(_sar_rows, _ncpu2, _sar_vbucket)
                    out_sar["day"] = _sar_daylabel
                    out_sar["file"] = _sar_file
                    out_sar["ver"] = _sar_ver or "unknown"
                    out_sar["disk_series"] = _sar_disk_series(
                        _sar_rows["disk"])
                out = {"ok": True, "host": _h,
                       "id": {"hostname": _id[0] if _id else _h,
                              "kernel": _id[1] if len(_id) > 1 else "",
                              "os": _id[2] if len(_id) > 2 else "",
                              "uptime": _id[3] if len(_id) > 3 else "",
                              "now": _id[4] if len(_id) > 4 else ""},
                       "cpu": {}, "mem": {}, "procs": {},
                       "topc": [], "topm": [], "disks": [], "net": [],
                       "apps": [], "apps_sample": [], "apps_other": [],
                       "apps_ambiguous": [], "discovered": [],
                       "apps_learned": [], "sar": out_sar,
                       "dmesg": _recent7(_dm_tagged)[:60], "messages": []}
                try:
                    out["cpu"]["ncpu"] = int(_cp[0])
                    out["cpu"]["load"] = _cp[1].split()[:3]
                    _m = [float(x) for x in _cp[2].split()[:4]]
                    out["cpu"]["user"], out["cpu"]["sys"] = _m[0], _m[1]
                    out["cpu"]["wait"], out["cpu"]["idle"] = _m[2], _m[3]
                except (IndexError, ValueError):
                    pass
                try:
                    _cparts = (_ci[0] if _ci else "").split("|")
                    _model = _cparts[0].strip() if len(_cparts) > 0 else ""
                    _vend = _cparts[1].strip() if len(_cparts) > 1 else ""
                    _mhz = _cparts[2].strip() if len(_cparts) > 2 else ""
                    _vmap = {"GenuineIntel": "Intel", "AuthenticAMD": "AMD"}
                    if _model:
                        out["cpu"]["model"] = _model
                        out["cpu"]["vendor"] = _vmap.get(_vend, _vend)
                        try:
                            out["cpu"]["mhz"] = round(float(_mhz), 0)
                        except (TypeError, ValueError):
                            pass
                except (IndexError, ValueError):
                    pass
                try:
                    _mm = [x for x in _me[0].split()]
                    out["mem"] = {"total": int(_mm[0]), "used": int(_mm[1]),
                                  "free": int(_mm[2]), "cache": int(_mm[3]),
                                  "avail": (int(_mm[4]) if _mm[4].isdigit() else None)}
                    if len(_me) > 1:
                        _sw = _me[1].split()
                        out["mem"]["swap_t"] = int(_sw[0])
                        out["mem"]["swap_u"] = int(_sw[1])
                except (IndexError, ValueError):
                    pass
                try:
                    _pt = _pp[0].split()
                    out["procs"] = {"total": int(_pt[0]),
                                    "running": int(_pt[1]),
                                    "zombie": int(_pt[2])}
                except (IndexError, ValueError):
                    pass
                for _k2, _dst in (("TOPC", "topc"), ("TOPM", "topm")):
                    for _l in _sl(_k2)[:5]:
                        _p2 = _l.split(None, 4)   # pcpu pmem rss PID comm
                        if len(_p2) == 5:
                            out[_dst].append(_p2)
                for _l in _sl("DF"):
                    _p2 = _l.split(None, 2)
                    if len(_p2) == 3 and _p2[0].isdigit():
                        out["disks"].append([int(_p2[0]), _p2[1], _p2[2]])
                for _l in _sl("NET"):
                    _p2 = _l.split(None, 1)
                    if len(_p2) == 2 and _p2[0].isdigit():
                        out["net"].append([int(_p2[0]), _p2[1]])
                _cand = []
                for _l in _sl("APPS"):
                    if _l.startswith("##DIAG"):
                        try:
                            out["apps_ps"] = int(_l.split()[1])
                        except (IndexError, ValueError):
                            pass
                    elif _l.startswith("##SAMPLE "):
                        # raw ps line(s), independent of whether any category
                        # matched -- proves what the host's ps actually
                        # returns (e.g. a shared JVM with no app name in argv)
                        out["apps_sample"].append(_l[9:])
                    elif _l.startswith("##OTHER "):
                        # biggest processes matching NO app pattern: the
                        # evidence an operator needs to add a pattern for an
                        # app the tool did not recognise on THIS system.
                        _p3 = _l[8:].split(None, 6)
                        if len(_p3) == 7 and _p3[0].isdigit():
                            out["apps_other"].append(_p3)
                    elif _l.startswith("##PROC "):
                        # pid ppid stat etime pcpu pmem cmd
                        _p2 = _l[7:].split(None, 6)
                        if len(_p2) == 7 and _p2[0].isdigit():
                            _cand.append(_p2)
                # One PID -> one app, decided here rather than by N independent
                # greps on the NE (which double-reported overlapping matches).
                out["apps"], out["apps_ambiguous"] = attribute_processes(
                    _cats, _cand, _pmap, _logdirs)
                # ---- autonomous discovery -------------------------------
                # Judge what is actually RUNNING, independent of what this
                # install happens to have configured, and learn anything new.
                # Runs over matched AND unmatched processes, because a
                # brand-new app matches nothing by definition.
                try:
                    _known = catalog_known_paths()
                    out["discovered"] = discover_apps_from_procs(
                        _cand + out["apps_other"], _known)
                    # Detection always runs (it costs nothing extra and makes
                    # the scan honest); only WRITING to the catalog is gated.
                    _new = [d for d in out["discovered"] if not d["known"]]
                    if _new and parse_local_env()["AUTO_DISCOVER_APPS"] \
                            .strip().lower() not in ("0", "false", "no", "off"):
                        out["apps_learned"] = autolearn_apps(_new, _h)
                except Exception:
                    # Discovery is additive -- never let it break a health scan.
                    out["discovered"] = []
                    out["apps_learned"] = []
                _ms = _msg_all
                if _ms == ["__NOREAD__"]:
                    out["messages_noread"] = True
                else:
                    out["messages"] = _ms[:60]
                self._json(out)
            elif u.path == "/api/analytics/stat":
                # Live resource readout for a RUNNING analytics scan: overall
                # NE CPU (two /proc/stat samples) + the agent process's CPU%
                # and RSS -- so the operator can SEE what the scan costs the
                # production node while it runs.
                _rid = re.sub(r"[^0-9A-Za-z_.-]", "",
                              str(b.get("rid") or ""))[:48]
                with APROC_LOCK:
                    _en = ANALYTICS_PROCS.get(_rid)
                if not _en:
                    self._json({"running": False})
                    return
                _script = (
                    "A=$(head -1 /proc/stat); sleep 0.4; B=$(head -1 /proc/stat); "
                    "C=$(printf '%s\\n%s\\n' \"$A\" \"$B\" | awk "
                    "'NR==1{for(i=2;i<=NF;i++)t1+=$i;i1=$5}"
                    "NR==2{for(i=2;i<=NF;i++)t2+=$i;i2=$5;"
                    "if(t2>t1)printf \"%.0f\",(1-(i2-i1)/(t2-t1))*100}'); "
                    "P=$(ps -eo pcpu=,rss=,args= 2>/dev/null | "
                    "awk '/analytics_agent\\.py|omnilog_an\\.|filter_logs\\.py|omnilog_ss\\./&&!/awk/"
                    "{c+=$1;r+=$2;f=1}END{if(f)printf \"%.1f %d\",c,r}'); "
                    "echo \"STAT|$C|$P\"")
                if _en.get("host"):
                    _key = os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")
                    _sc = ["ssh", "-p", _en.get("port") or "22",
                           "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                           "-o", "StrictHostKeyChecking=no",
                           "-o", "UserKnownHostsFile=/dev/null",
                           "-o", "LogLevel=ERROR"]
                    if os.path.isfile(_key):
                        _sc += ["-i", _key, "-o", "IdentitiesOnly=yes"]
                    _sc += ["%s@%s" % (_en.get("user") or "alepo", _en["host"]),
                            _script]
                else:                       # local log dir -> stat this node
                    _sc = ["sh", "-c", _script]
                try:
                    _po = subprocess.Popen(_sc, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE)
                    _so, _se2 = _po.communicate()
                    _cpu = _ac = _rss = None
                    for _l2 in to_text(_so).split("\n"):
                        if not _l2.startswith("STAT|"):
                            continue
                        _f2 = _l2.split("|")
                        if len(_f2) >= 2 and _f2[1].strip():
                            _cpu = int(float(_f2[1]))
                        if len(_f2) >= 3 and _f2[2].strip():
                            _q2 = _f2[2].split()
                            if len(_q2) >= 2:
                                _ac = float(_q2[0])
                                _rss = int(_q2[1])
                        break
                    self._json({"running": True, "cpu": _cpu, "agent_cpu": _ac,
                                "agent_mem_mb": (int(round(_rss / 1024.0))
                                                 if _rss is not None else None)})
                except Exception as _e3:
                    self._json({"running": True, "error": str(_e3)})
            elif u.path == "/api/syshealth/save":
                if not (b.get("hosts") or []):
                    self._json({"error": "nothing to save"}, 400)
                    return
                _nm = save_syshealth(b.get("operator"), b)
                activity_log("DONE     #0 [syshealth] saved %s" % _nm)
                self._json({"name": _nm})
            elif u.path == "/api/syshealth/delete":
                _nm = os.path.basename(b.get("name") or "")
                if not _nm.endswith(".json"):
                    self._json({"error": "bad name"}, 400)
                    return
                try:
                    os.remove(os.path.join(syshealth_dir(), _nm))
                    _ok = True
                except OSError:
                    _ok = False
                try:
                    os.remove(os.path.join(syshealth_dir(),
                                           _nm[:-5] + ".meta.json"))
                except OSError:
                    pass
                if _ok:
                    activity_log("DONE     #0 [syshealth] deleted saved %s" % _nm)
                self._json({"ok": _ok})
            elif u.path == "/api/analytics/save":
                if not (b.get("nodes") or []):
                    self._json({"error": "nothing to save"}, 400)
                    return
                _nm = save_analytics(b.get("operator"), b.get("from"), b)
                activity_log("DONE     #0 [analytics] saved %s" % _nm)
                self._json({"name": _nm})
            elif u.path == "/api/analytics/delete":
                _nm = os.path.basename(b.get("name") or "")
                if not _nm.endswith(".json"):
                    self._json({"error": "bad name"}, 400)
                    return
                try:
                    os.remove(os.path.join(analytics_dir(), _nm))
                    _ok = True
                except OSError:
                    _ok = False
                try:
                    os.remove(os.path.join(analytics_dir(),
                                           _nm[:-5] + ".meta.json"))
                except OSError:
                    pass
                if _ok:
                    activity_log("DONE     #0 [analytics] deleted saved %s" % _nm)
                self._json({"ok": _ok})
            elif u.path == "/api/extend":
                # Extend the auto-shutdown deadline (the GUI popup's buttons).
                try:
                    _mins = max(1, min(int(b.get("minutes", 30)), 240))
                except (TypeError, ValueError):
                    self._json({"error": "bad minutes"}, 400)
                    return
                with DEADLINE_LOCK:
                    if not DEADLINE["enabled"]:
                        self._json({"error": "auto-shutdown is not enabled"}, 400)
                        return
                    # extend from NOW (or the current deadline if later), but
                    # never park the service more than 12h out in one go.
                    DEADLINE["at"] = min(max(DEADLINE["at"], time.time()) + _mins * 60,
                                         time.time() + 12 * 3600)
                    _left = int(DEADLINE["at"] - time.time())
                sys.stdout.write("[INFO] auto-shutdown extended by %d min (%ds left)\n"
                                 % (_mins, _left))
                sys.stdout.flush()
                self._json({"ok": True, "seconds_left": _left})
            elif u.path == "/api/symptoms/save":
                # GUI symptom editor: add or update one symptom bundle.
                _lb = str(b.get("label") or "").strip()[:80]
                _ap = [str(a).strip().upper() for a in (b.get("apps") or [])
                       if str(a).strip()]
                if not _lb or not _ap:
                    self._json({"error": "need a name and at least one "
                                         "application"}, 400)
                    return
                _dg = str(b.get("diagnostics") or "").strip()[:500]
                _old = str(b.get("old_label") or "").strip()
                items = parse_symptoms()
                items = [x for x in items
                         if x["label"] not in (_lb, _old or _lb)]
                items.append({"label": _lb, "apps": _ap, "diagnostics": _dg})
                write_symptoms(items)
                activity_log("DONE     #0 [symptoms] saved '%s' (apps: %s)"
                             % (_lb, ",".join(_ap)))
                self._json({"ok": True, "symptoms": parse_symptoms()})
            elif u.path == "/api/symptoms/delete":
                _lb = str(b.get("label") or "").strip()
                items = [x for x in parse_symptoms() if x["label"] != _lb]
                write_symptoms(items)
                activity_log("DONE     #0 [symptoms] deleted '%s'" % _lb)
                self._json({"ok": True, "symptoms": parse_symptoms()})
            elif u.path == "/api/set-tabs":
                # Server-wide visibility of the "Collect Logs Locally" /
                # "Trace in Local Logs" sub-tabs (persisted in local_env.conf,
                # same mechanism as the Symptom-mode toggle).
                if "collect" in b:
                    set_local_env_flag("SHOW_COLLECT_TAB",
                                       "1" if b.get("collect") else "0")
                if "localtrace" in b:
                    set_local_env_flag("SHOW_LOCALTRACE_TAB",
                                       "1" if b.get("localtrace") else "0")
                if "analytics" in b:
                    set_local_env_flag("SHOW_ANALYTICS",
                                       "1" if b.get("analytics") else "0")
                self._json({"ok": True})
            elif u.path.startswith("/api/job/") and u.path.endswith("/stop"):
                jid = int(u.path.split("/")[3])
                with JOBS_LOCK:
                    job = JOBS.get(jid)
                if job:
                    job.stop()
                self._json({"ok": True})
            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:                      # noqa: BLE001
            try:
                self._json({"error": str(e)}, 400)
            except Exception:
                pass

    # ---- endpoint impls ----------------------------------------------
    def state(self):
        env = parse_local_env()
        root = output_root()
        disk = None
        try:
            dpath = root if os.path.isdir(root) else SCRIPT_DIR
            t_, u_, f_ = disk_usage_tuf(dpath)
            disk = {"total": t_, "free": f_, "used": u_, "path": dpath}
        except OSError:
            pass
        inv = parse_inventory()
        hostmap = parse_hostnames()
        for r in inv:
            r["hostname"] = hostmap.get(r["host"], "")
        with TAILS_LOCK:
            ntails = len(TAILS)
        # Window defaults are computed from the SERVER (monitoring node) clock,
        # not the browser's, so they match the customer/app-server timezone the
        # window is interpreted in -- regardless of the engineer's laptop tz.
        _now = time.time()
        def _wt(ep):
            return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ep))
        return {
            "app": APP_NAME, "version": VERSION, "build": BUILD,
            # Distinguish "no config at all" from "config present but
            # incomplete" -- the second used to masquerade as the first, which
            # sent people looking for a file that was sitting right there.
            "customer": env["CUSTOMER_NAME"] or (
                "(setup not finished)"
                if os.path.isfile(os.path.join(CONFIG_DIR, "local_env.conf"))
                else "(local_env.conf missing)"),
            "env_missing": local_env_missing_identity(),
            "retention_days": env["LOG_RETENTION_DAYS"],
            # Symptom-driven mode is OFF unless explicitly enabled. It is an
            # advanced workflow most operators never use, and it appears in two
            # places (Collection AND Analytics) -- so it opts IN, not out.
            "show_symptom": env["SHOW_SYMPTOM_MODE"].strip().lower()
                            in ("1", "true", "yes", "on"),
            # Autonomous app discovery: ON unless explicitly disabled. Learning
            # what is running is the default behaviour; writing new apps into
            # the catalog can be turned off here without losing detection.
            "auto_discover": env["AUTO_DISCOVER_APPS"].strip().lower()
                             not in ("0", "false", "no", "off"),
            # Optional pages, server-wide. All OPT-IN: a fresh install shows
            # only the core workflow (Trace Remotely + System Health), and an
            # engineer switches on what their team actually uses. Previously
            # these defaulted ON, so every new install started cluttered with
            # features most operators never touch.
            #   SHOW_COLLECT_TAB=1     -> "Collect Logs Locally"
            #   SHOW_LOCALTRACE_TAB=1  -> "Trace in Local Logs"
            #   SHOW_ANALYTICS=1       -> Analytics everywhere (mode button in
            #                             Trace Remotely, the panels under
            #                             trace results, dashboard panel)
            "show_collect_tab": env["SHOW_COLLECT_TAB"].strip().lower()
                                in ("1", "true", "yes", "on"),
            "show_localtrace_tab": env["SHOW_LOCALTRACE_TAB"].strip().lower()
                                   in ("1", "true", "yes", "on"),
            "show_analytics": env["SHOW_ANALYTICS"].strip().lower()
                              in ("1", "true", "yes", "on"),
            "script_dir": SCRIPT_DIR,
            "server_now": _wt(_now),
            "server_now_s": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(_now)),
            "win_from": _wt(_now - 600),
            "win_to": _wt(_now),
            "server_tz": time.strftime("%Z %z"),
            "inventory": inv,
            "categories": sorted(set(r["category"] for r in inv)),
            "symptoms": parse_symptoms(),
            "runs": list_runs(),
            "disk": disk,
            "tails": ntails,
            "output_root": output_root(),
            "mounts": list_mounts(),
            "collect_sh": os.path.isfile(os.path.join(SCRIPT_DIR, "collect.sh")),
            "ssh_key": os.path.isfile(
                os.path.join(SCRIPT_DIR, ".ssh", "id_logcollect")),
        }

    def api_collect(self, b):
        mode = b.get("mode", "manual")
        start_ts, end_ts = b["start"], b["end"]
        for ts in (start_ts, end_ts):
            if not re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$", ts):
                raise ValueError("bad timestamp %r (want YYYY-MM-DD HH:MM)" % ts)
        inv_cats = set(r["category"] for r in parse_inventory())
        symptom_label, diags = "", ""
        if mode == "symptom":
            symptom_label = b["symptom"]
            sym = next((s for s in parse_symptoms()
                        if s["label"] == symptom_label), None)
            if not sym:
                raise ValueError("unknown symptom")
            diags = sym["diagnostics"]
            cats = [a for a in sym["apps"] if a in inv_cats]
            if not cats:
                raise ValueError("none of this symptom's apps are in inventory")
        else:
            cats = [c for c in b.get("categories", []) if c in inv_cats]
            if not cats:
                raise ValueError("no valid categories selected")
        # Optional per-category instance selection; default ALL. Accepts a
        # single name (str) or a CHECKED SUBSET (list) from the chips.
        _srv_in = b.get("servers") or {}
        inv_srv = {}
        for r in parse_inventory():
            inv_srv.setdefault(r["category"], set()).add(r["server"])
        servers = {}
        for c in cats:
            v = _srv_in.get(c)
            if isinstance(v, list):
                vv = [x for x in v if x in inv_srv.get(c, set())]
                if vv and len(vv) < len(inv_srv.get(c, set())):
                    servers[c] = vv
            elif v and v != "ALL" and v in inv_srv.get(c, set()):
                servers[c] = v
        # No single-collection lock -- the server is multi-threaded and each
        # job runs independently, so you can run several collections/traces/
        # searches at once (watch them all in the Activity tab). Run dirs are
        # made unique in job_collect so parallel runs never collide.
        def _pad(v, dflt):
            try:
                n = int(v)
                return n if 0 <= n <= 120 else dflt
            except (TypeError, ValueError):
                return dflt
        pad_before = _pad(b.get("pad_before"), 1)
        pad_after = _pad(b.get("pad_after"), 1)
        jobs = clamp_jobs(b.get("jobs", 1))
        try:
            win = " %s..%s" % (str(start_ts)[11:16], str(end_ts)[11:16])
        except Exception:
            win = ""
        # Tag the run with WHO ran it so two users collecting the same window get
        # distinct, identifiable runs (no login -> see collector_identity()).
        who = collector_identity(b.get("operator"),
                                 self.client_address[0] if self.client_address else "")
        job = spawn("collect", "Collect %s%s (%s)" %
                    (",".join(cats), win, mode), job_collect, mode, cats,
                    symptom_label, diags, start_ts, end_ts,
                    bool(b.get("tbc", True)), servers, pad_before, pad_after,
                    jobs, who)
        self._json({"job": job.id})

    def jobs_list(self):
        with JOBS_LOCK:
            js = sorted(JOBS.values(), key=lambda j: j.id, reverse=True)
            out = [{"id": j.id, "kind": j.kind, "title": j.title,
                    "status": j.status, "rc": j.rc,
                    "started": int(j.started),
                    "ended": int(j.ended) if j.ended else None}
                   for j in js[:50]]
        self._json({"jobs": out})

    def job_detail(self, path, q):
        jid = int(path.split("/")[3])
        since = int(q.get("since", ["0"])[0])
        with JOBS_LOCK:
            job = JOBS.get(jid)
        if not job:
            self._json({"error": "no such job"}, 404)
            return
        with job.lock:
            lines = job.lines[since:]
            total = len(job.lines)
        self._json({"id": job.id, "title": job.title, "status": job.status,
                    "rc": job.rc, "lines": lines, "total": total})

    def download(self, run, rel):
        full = safe_run_path(run, rel)
        if not os.path.isfile(full):
            self._json({"error": "not a file"}, 404)
            return
        size = os.path.getsize(full)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition",
                         'attachment; filename="%s"'
                         % os.path.basename(full).replace('"', ""))
        self.end_headers()
        with open(full, "rb") as f:
            shutil.copyfileobj(f, self.wfile)

    def tail_stream(self, q):
        """Server-Sent Events: remote `tail -F` piped to the browser."""
        idx = int(q["row"][0])
        lines = min(int(q.get("lines", ["100"])[0]), 1000)
        pats = [p for p in (q.get("files", [""])[0]).split(",") if p.strip()]
        rows = parse_inventory()
        if idx < 0 or idx >= len(rows):
            self._json({"error": "bad row"}, 400)
            return
        row = rows[idx]
        with TAILS_LOCK:
            if len(TAILS) >= MAX_TAILS:
                self._json({"error": "max %d concurrent tails" % MAX_TAILS}, 429)
                return
        cmd = build_tail_cmd(row, lines, pats)
        try:
            # UNbuffered raw bytes so we can select() on the fd. Fixes two bugs:
            # (1) a blocking readline() on an IDLE tail never returns, so when the
            # browser hit Stop the server never noticed the client was gone -- the
            # SSE connection stayed open (the GUI eventually hangs as browser
            # connections pile up) and the ssh + remote tail were never killed;
            # (2) block buffering meant a low-volume log never streamed at all.
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT,
                                    stdin=DEVNULL_R, bufsize=0)
        except OSError as e:
            self._json({"error": "cannot start ssh: %s" % e}, 500)
            return
        tid = "%s-%s" % (proc.pid, int(time.time()))
        with TAILS_LOCK:
            TAILS[tid] = proc
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        def _emit(s):
            self.wfile.write(to_bytes(s))
            self.wfile.flush()

        try:
            _emit("data: __INFO__ tailing %s@%s:%s (%s)\n\n"
                  % (row["user"], row["host"], row["path"],
                     ",".join(pats) if pats else row["pattern"]))
            fd = proc.stdout.fileno()
            buf = b""
            while True:
                r, _, _ = select.select([fd], [], [], 5)
                if r:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break                      # EOF: ssh exited
                    buf += chunk
                    while b"\n" in buf:
                        ln, buf = buf.split(b"\n", 1)
                        _emit("data: %s\n\n"
                              % ln.decode("utf-8", "replace").rstrip("\r"))
                else:
                    # Idle: this heartbeat comment is also a dead-client probe.
                    # If the browser stopped the tail, this write raises and we
                    # fall to `finally`, killing ssh (and the remote tail, which
                    # gets SIGHUP from the -tt PTY hangup) within ~5s.
                    _emit(": ping\n\n")
                    if proc.poll() is not None:
                        break
            rc = proc.wait()
            _emit("data: __END__ ssh exited rc=%s\n\n" % rc)
        except (IOError, OSError):
            pass                                   # browser disconnected
        finally:
            kill_proc(proc)
            with TAILS_LOCK:
                TAILS.pop(tid, None)


# ---------------------------------------------------------------------
# Frontend (embedded single page)
# ---------------------------------------------------------------------
LOGIN_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>OmniLog Analyzer - login</title><style>
*{box-sizing:border-box}
body{background:#11161d;color:#dde3ea;font-family:system-ui,sans-serif;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#1a212b;padding:32px 40px;border-radius:10px;
border:1px solid #2c3644;min-width:320px;max-width:92vw}
input{background:#0f141b;color:#dde3ea;border:1px solid #2c3644;
border-radius:6px;padding:10px;width:100%;font-size:14px}
button{margin-top:12px;background:#2f81f7;color:#fff;border:0;
border-radius:6px;padding:10px 18px;font-size:14px;cursor:pointer;width:100%}
h2{margin:0 0 4px;font-size:22px} p{color:#8b97a5;font-size:13px;margin:4px 0 16px}
.err{color:#ff7b72;font-size:13px;margin-top:8px;display:none}
</style></head><body><div class="card">
<h2>OmniLog Analyzer</h2>
<p>Enter the access token printed on the server console.</p>
<input id="tok" type="password" placeholder="access token" autofocus>
<button onclick="go()">Open console</button>
<div class="err" id="err">Wrong token.</div>
<script>
async function go(){
  const r=await fetch('/api/login',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token:document.getElementById('tok').value})});
  if(r.ok) location.reload(); else document.getElementById('err').style.display='block';
}
document.getElementById('tok').addEventListener('keydown',e=>{if(e.key==='Enter')go()});
</script></div></body></html>"""

PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OmniLog Analyzer</title>
<style>
:root{--bg:#11161d;--panel:#1a212b;--line:#2c3644;--fg:#dde3ea;--mut:#8b97a5;
--inbg:#0f141b;--hover:#202a36;--acc:#2f81f7;--ok:#3fb950;--warn:#d29922;--err:#ff7b72;
--scheme:dark;--cal:invert(1)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font-family:system-ui,-apple-system,Segoe UI,sans-serif;font-size:14px}
header{display:flex;align-items:center;gap:18px;padding:12px 18px;
background:var(--panel);border-bottom:3px solid var(--acc);
box-shadow:0 2px 8px rgba(0,0,0,.22);font-weight:600;
flex-wrap:nowrap;overflow-x:auto;justify-content:space-between}
header h1{font-size:16px;margin:0;font-weight:800;white-space:nowrap;flex-shrink:0}
header .sub{color:var(--mut);font-size:12px}
nav{display:flex;gap:4px;padding:8px 14px;background:var(--bg);
border-bottom:2px solid var(--line);flex-wrap:wrap}
nav button{background:transparent;color:var(--mut);border:0;padding:8px 14px;
border-radius:6px 6px 0 0;cursor:pointer;font-size:14px;font-weight:600}
nav button.act{background:var(--panel);color:var(--fg);font-weight:700;
box-shadow:inset 0 -3px 0 var(--acc),0 1px 3px rgba(0,0,0,.18)}
main{padding:18px;max-width:1500px;margin:0 auto}
.tab{display:none}.tab.act{display:block}
#subnav{padding:3px 22px;background:var(--panel);border-bottom:1px solid var(--line)}
#subnav button{font-size:12.5px;padding:5px 12px;font-weight:600}
#subnav button.act{box-shadow:inset 0 -2px 0 var(--acc)}
.modesel button{font-size:12.5px;padding:5px 12px;font-weight:600}
.modesel button.act{box-shadow:inset 0 -2px 0 var(--acc);font-weight:700}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:14px 18px;min-width:170px;flex:1 1 170px}
.card .k{color:var(--mut);font-size:12px;text-transform:uppercase;
letter-spacing:.4px}.card .v{font-size:20px;margin-top:4px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:16px;margin-bottom:16px}
.panel h3{margin:0 0 12px;font-size:14px;color:var(--fg)}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--mut);text-align:left;font-weight:500;padding:6px 8px;
border-bottom:1px solid var(--line)}
td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
tr:hover td{background:var(--hover)}
/* Recent-runs table: fixed columns so the row aligns under its headers instead
   of the first column absorbing all the slack (which left a big gap). */
table.runs{table-layout:fixed}
table.runs th:nth-child(1),table.runs td:nth-child(1){width:46%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
table.runs th:nth-child(2),table.runs td:nth-child(2){width:8%}
table.runs th:nth-child(3),table.runs td:nth-child(3){width:10%}
table.runs th:nth-child(4),table.runs td:nth-child(4){width:22%}
table.runs th:nth-child(5),table.runs td:nth-child(5){width:14%;text-align:right;white-space:nowrap}
/* Saved-searches table: auto layout so columns size to content (no scrollbar,
   no collapsed Date). Date stays on one compact line; the long Session-Id wraps. */
table.stbl{table-layout:auto;width:100%;border-collapse:collapse}
table.stbl th,table.stbl td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
table.stbl th{color:var(--mut);font-weight:600}
table.stbl td:nth-child(1),table.stbl th:nth-child(1){white-space:nowrap;font-size:12px}
table.stbl td:nth-child(4){word-break:break-all}
input,select,textarea{background:var(--inbg);color:var(--fg);
border:1px solid var(--line);border-radius:6px;padding:7px 9px;font-size:13px}
input[type=checkbox]{accent-color:var(--acc)}
/* native date/time popup follows the theme; icon stays visible on dark */
/* color-scheme alone themes BOTH the popup panel and the picker icon:
   dark -> white icon, light -> dark icon. No invert filter (that would
   double-invert the already-white icon back to black on dark themes). */
input[type=date],input[type=datetime-local],input[type=time]{color-scheme:var(--scheme,dark)}
input[type=date]::-webkit-calendar-picker-indicator,
input[type=datetime-local]::-webkit-calendar-picker-indicator,
input[type=time]::-webkit-calendar-picker-indicator{cursor:pointer;opacity:1}
textarea{font-family:ui-monospace,Consolas,monospace;width:100%}
/* Field-NAME labels (Key, From, To, Match, Operator, ...) are bold; the
   typed values stay normal. Targets only labels directly beside a field. */
.row>.lbl:has(+ input),.row>.lbl:has(+ select){font-weight:700}
button.btn{background:var(--acc);color:#fff;border:0;border-radius:6px;
padding:8px 14px;cursor:pointer;font-size:13px}
button.btn.sec{background:var(--line);color:var(--fg)}
button.btn.danger{background:#8957e5}
button.btn:disabled{opacity:.5;cursor:default}
/* Pressed feedback on every button, on every page: a quick depress on :active,
   plus a short 'pressed' flash class set by a global click listener so even
   fast taps show that the button registered. */
button,nav button,.chip{transition:transform .04s ease,filter .12s ease,background .12s ease}
button:active,nav button:active,.chip:active{transform:translateY(1px)}
button.btn:active{filter:brightness(.88)}
button.pressed,nav button.pressed,.chip.pressed{filter:brightness(.8)}
/* Selected theme swatch in Settings */
.theme-btn.sel{outline:2px solid var(--acc);outline-offset:1px;font-weight:600}
.theme-btn.sel::before{content:'\2713 '}
/* Delete affordances in the file tree and the recent-runs list */
.tree .del{cursor:pointer;opacity:.45;margin-right:6px}
.tree .del:hover{opacity:1}
a.del-link{color:var(--err);cursor:pointer}
a.del-link:hover{text-decoration:underline}
/* Download is a neutral action, so it must NOT borrow the red used for
   delete -- red/amber/green stay reserved for health status and destructive
   actions throughout this GUI. */
a.dl-link{color:var(--acc);cursor:pointer}
a.dl-link:hover{text-decoration:underline}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.lbl{color:var(--mut);font-size:12px}
pre.out{background:var(--inbg);border:1px solid var(--line);border-radius:8px;
padding:12px;max-height:480px;overflow:auto;font-size:12px;line-height:1.5;
white-space:pre-wrap;word-break:break-all;
font-family:ui-monospace,Consolas,monospace}
.ok{color:var(--ok)}.warn{color:var(--warn)}.err{color:var(--err)}
.mut{color:var(--mut)}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px}
.b-run{background:#1f3b2d;color:var(--ok)}.b-done{background:#26303c;color:var(--mut)}
.b-fail{background:#3b2222;color:var(--err)}
.split{display:flex;gap:14px}.split>.left{width:34%;min-width:280px}
.split>.right{flex:1;min-width:0}
.tree{max-height:520px;overflow:auto;font-size:12px;
font-family:ui-monospace,Consolas,monospace}
.tree div{padding:2px 6px;cursor:pointer;border-radius:4px;
white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tree div:hover{background:var(--hover)}.tree div.sel{background:var(--acc);color:#fff}
.hit-file{color:var(--acc);cursor:pointer}
mark{background:#7c5800;color:#fff;border-radius:2px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{border:1px solid var(--line);border-radius:14px;padding:3px 10px;
cursor:pointer;font-size:12px;color:var(--mut)}
.chip.on{background:var(--acc);color:#fff;border-color:var(--acc);font-weight:600}
.chip .ck{color:#fff;font-weight:700}
.note{font-size:12px;color:var(--mut);margin-top:6px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media(max-width:1000px){.grid2{grid-template-columns:1fr}.split{flex-direction:column}
.split>.left{width:100%}}
.ihelp{display:inline-flex;align-items:center;justify-content:center;width:15px;height:15px;
 border:1px solid var(--mut);border-radius:50%;color:var(--mut);font-size:10px;font-weight:700;
 font-style:italic;line-height:1;cursor:help;margin-left:5px;vertical-align:middle;user-select:none}
.ihelp:hover{border-color:var(--fg);color:var(--fg)}
table.sortable thead th{cursor:pointer;user-select:none;white-space:nowrap}
table.sortable thead th:hover{color:var(--fg)}
table.sortable thead th::after{content:attr(data-arrow);color:var(--mut);font-size:10px}
.hmeta{font-size:12px;color:var(--fg);font-weight:400;font-variant-numeric:tabular-nums;white-space:nowrap;flex-shrink:0}
.hmeta b{font-weight:700}   /* the label part (Customer:, CPU:, ...) is bold; the value stays normal */
.hmeta input{font-size:12px}
.tailwin{margin-top:12px}.tailwin:first-child{margin-top:0}
.tailwin-h{font-weight:700;font-size:12px;padding:5px 2px;color:var(--fg);border-top:1px solid var(--line)}
.tailwin-b{margin:0}
/* "Download PDF" on System health = the browser's own print-to-PDF, no
   server-side PDF library needed (this tool is stdlib-only / air-gapped).
   Hide everything except the System health panel and expand it, whatever
   its on-screen collapsed/expanded state was. */
@media print{
 body *{visibility:hidden}
 #sys-panel,#sys-panel *{visibility:visible}
 #sys-panel{position:absolute;left:0;top:0;width:100%;box-shadow:none;border:none}
 #sys-panel button,#sys-panel input,#sys-viewing a{display:none!important}
 #sys-body{display:block!important}
 .panel{break-inside:avoid-page;margin-bottom:10px;border:1px solid #ccc}
 *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}
</style>
<script>/* Re-apply the saved theme BEFORE the body renders so a full-page Refresh
   keeps your theme with no flash and no dependency on later script init. */
(function(){try{var t=JSON.parse(localStorage.getItem('omnilog_theme'));
 if(t&&t.bg){var r=document.documentElement.style,K=['bg','panel','line','fg','mut','inbg','hover','acc'],i;
  for(i=0;i<K.length;i++){if(t[K[i]])r.setProperty('--'+K[i],t[K[i]]);}
  var h=(''+t.bg).replace('#',''),
      L=(parseInt(h.substr(0,2),16)*0.299+parseInt(h.substr(2,2),16)*0.587+parseInt(h.substr(4,2),16)*0.114)>140;
  r.setProperty('--scheme',L?'light':'dark');r.setProperty('--cal',L?'invert(0)':'invert(1)');r.setProperty('color-scheme',L?'light':'dark');}
}catch(e){}})();</script>
</head><body>
<header>
  <h1>OmniLog Analyzer</h1>
  <span class="hmeta" id="hd-cust"></span>
  <span class="hmeta" id="hd-disk"></span>
  <span class="hmeta" id="hd-clock" title="Current local time on the app-server" style="margin-left:14px"></span>
  <span class="hmeta" id="hd-cpu" title="Live CPU usage of this collector node (all cores)" style="margin-left:14px"></span>
  <span class="hmeta" id="hd-jobs-wrap" title="Parallel workers used by Collect, Slice, Search and Trace. Defaults to ~30% of this node's cores; change it any time — it applies to the next run."
    style="margin-left:14px"><b>Parallel jobs:</b>
    <input id="hd-jobs" type="number" min="1" value="" oninput="setJobs(this.value)"
      style="width:54px;background:var(--panel,#111);color:var(--fg);border:1px solid var(--line,#333);border-radius:4px;padding:2px 4px">
    <span id="hd-jobs-h"></span></span>
  <span class="hmeta" id="hd-run" style="margin-left:14px;cursor:pointer;display:none"
    onclick="show('jobs')" title="Jobs running right now — click to watch them. Collections, traces and searches all run in parallel; switching tabs never stops or clears them."></span>
  <span class="hmeta" style="margin-left:14px"
    title="Your name/ID — set ONCE here, stamped automatically on collections, saved searches and analytics so every run stays attributable per user."><b>Operator:</b>
    <input id="hd-operator" placeholder="your name" oninput="opSave(this.value)"
      style="width:110px;background:var(--panel,#111);color:var(--fg);border:1px solid var(--line,#333);border-radius:4px;padding:2px 6px"></span>
  <button class="btn sec" style="margin-left:12px" onclick="resetView(this)"
    title="Refresh — reload the page and clear everything (tab selections, Search, live tail, output panes)" aria-label="Refresh">&#x21bb;</button>
  <button id="settings-btn" class="btn sec" style="margin-left:6px" onclick="toggleSettings()"
    title="Settings / background theme">&#9881; Settings</button>
</header>
<div id="settings" style="display:none;position:fixed;top:54px;right:14px;z-index:50;
  background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px;
  box-shadow:0 8px 24px rgba(0,0,0,.4)">
  <div class="lbl" style="margin-bottom:6px">Theme &middot; dark</div>
  <div class="row" style="flex-wrap:wrap;gap:6px">
    <button class="btn sec theme-btn" data-theme="dark" onclick="setTheme('dark')">Dark</button>
    <button class="btn sec theme-btn" data-theme="midnight" onclick="setTheme('midnight')">Midnight</button>
    <button class="btn sec theme-btn" data-theme="slate" onclick="setTheme('slate')">Slate</button>
    <button class="btn sec theme-btn" data-theme="ocean" onclick="setTheme('ocean')">Ocean</button>
    <button class="btn sec theme-btn" data-theme="dracula" onclick="setTheme('dracula')">Dracula</button>
    <button class="btn sec theme-btn" data-theme="nord" onclick="setTheme('nord')">Nord</button>
    <button class="btn sec theme-btn" data-theme="forest" onclick="setTheme('forest')">Forest</button>
    <button class="btn sec theme-btn" data-theme="rose" onclick="setTheme('rose')">Ros&eacute;</button>
    <button class="btn sec theme-btn" data-theme="ember" onclick="setTheme('ember')">Ember</button>
  </div>
  <div class="lbl" style="margin:10px 0 6px">Theme &middot; light</div>
  <div class="row" style="flex-wrap:wrap;gap:6px">
    <button class="btn sec theme-btn" data-theme="light" onclick="setTheme('light')">Light</button>
    <button class="btn sec theme-btn" data-theme="paper" onclick="setTheme('paper')">Paper</button>
    <button class="btn sec theme-btn" data-theme="solar" onclick="setTheme('solar')">Solarized</button>
    <button class="btn sec theme-btn" data-theme="snow" onclick="setTheme('snow')">Snow</button>
    <button class="btn sec theme-btn" data-theme="mint" onclick="setTheme('mint')">Mint</button>
  </div>
  <div class="row" style="margin-top:8px">
    <span class="lbl">Custom bg</span>
    <input type="color" id="bg-color" value="#11161d" onchange="setBg(this.value)">
    <button class="btn sec" onclick="setTheme('dark')">Reset</button>
  </div>
  <div class="lbl" style="margin:12px 0 6px;border-top:1px solid var(--line);padding-top:10px">Symptom-driven mode <span class="mut">(off by default)</span></div>
  <label class="lbl" style="display:block" title="Adds a Symptom picker that selects a whole bundle of applications at once (e.g. 'Recharge failure' = FACADE + PCRF_EMS + PPC + RM). Affects BOTH Collect Logs Locally and Analytics. Leave off unless your team uses symptom bundles."><input type="checkbox" id="set-symptom" onchange="setSymptom(this.checked)"> Enable <b>Symptom</b> selection (Collection + Analytics)</label>
  <div class="lbl" style="margin:12px 0 6px;border-top:1px solid var(--line);padding-top:10px">Application discovery</div>
  <label class="lbl" style="display:block" title="During a System Health scan, work out which applications are actually running on each host from their processes and install paths - independent of what is configured. Apps not already in the catalog are added automatically, tagged 'auto-discovered' so they are easy to review or remove in App Templates."><input type="checkbox" id="set-autodisc" onchange="setAutoDiscover(this.checked)"> <b>Learn new applications</b> automatically and add them to the catalog</label>
  <div class="lbl mut" style="margin:2px 0 0 20px">Detection always runs; this controls whether unknown apps are written to <code>catalog.conf</code>.</div>
  <div class="lbl" style="margin:12px 0 6px;border-top:1px solid var(--line);padding-top:10px">Trace pages <span class="mut">(server-wide, all users)</span></div>
  <label class="lbl" style="display:block"><input type="checkbox" id="set-tab-collect" onchange="setTabVis()"> Show <b>Collect Logs Locally</b></label>
  <label class="lbl" style="display:block"><input type="checkbox" id="set-tab-filter" onchange="setTabVis()"> Show <b>Trace in Local Logs</b></label>
  <label class="lbl" style="display:block" title="Analytics everywhere: the Analytics mode in Trace Remotely, the charts under Remote Log Trace and Trace in Local Logs results, and the dashboard panel."><input type="checkbox" id="set-tab-analytics" onchange="setTabVis()"> Enable <b>Analytics</b> (all pages)</label>
  <div class="lbl" style="margin:12px 0 6px;border-top:1px solid var(--line);padding-top:10px">Help &amp; tools</div>
  <div class="row" style="flex-wrap:wrap;gap:6px">
    <button class="btn sec" onclick="show('jobs');toggleSettings()">Activity log&hellip;</button>
    <button class="btn sec" onclick="show('help');toggleSettings()">How to use&hellip;</button>
    <button class="btn sec" onclick="show('maint');toggleSettings()">Maintenance&hellip;</button>
    <button class="btn sec" onclick="show('cfg');toggleSettings()">Edit config files&hellip;</button>
  </div>
  <div class="lbl" style="margin:12px 0 6px;border-top:1px solid var(--line);padding-top:10px">Disabled pages <span class="mut">(hidden from the top bar)</span></div>
  <div class="row" style="flex-wrap:wrap;gap:6px">
    <button class="btn sec" onclick="show('tail');toggleSettings()">Live Logs&hellip;</button>
    <button class="btn sec" onclick="show('browse');toggleSettings()">Search&hellip;</button>
  </div>
  <div class="lbl" style="margin:12px 0 6px;border-top:1px solid var(--line);padding-top:10px">Concurrency limits <span class="mut">(all users combined)</span></div>
  <div class="row" style="flex-wrap:wrap;gap:8px;align-items:center">
    <span class="lbl" title="Maximum total parallel workers across EVERY session for slice / search / trace. Jobs beyond this queue until slots free. Default: one per core.">Worker budget</span>
    <input id="lim-budget" type="number" min="1" max="256" style="width:74px">
    <span class="lbl mut" id="lim-used" style="min-width:96px"></span>
    <span class="lbl" title="Maximum simultaneous scp per production host, across all users — protects the live NEs. Network-bound, so kept small and independent of cores.">scp / host</span>
    <input id="lim-fetch" type="number" min="1" max="32" style="width:64px">
    <button class="btn sec" onclick="saveLimits(this)">Apply</button>
    <span class="note" id="lim-stat"></span>
  </div>
  <div class="lbl" style="margin:10px 0 0;border-top:1px solid var(--line);padding-top:10px;word-break:break-all">Version: <span id="set-ver" class="mut"></span><br>Collector directory:<br><span id="set-dir" class="mut"></span></div>
</div>
<!-- Auto-shutdown "extend session?" popup: shown when the service timeout
     (--shutdown-after) is 10 min away; buttons extend the deadline live. -->
<div id="dl-modal" style="display:none;position:fixed;left:0;top:0;right:0;bottom:0;z-index:99;background:rgba(0,0,0,.55)">
  <div style="max-width:460px;margin:18vh auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px;box-shadow:0 12px 40px rgba(0,0,0,.5)">
    <h3 style="margin:0 0 6px">&#9200; Service auto-shutdown approaching</h3>
    <div class="lbl" style="margin-bottom:12px">This OmniLog service will stop in <b id="dl-left" style="color:var(--warn)">--:--</b> (security timeout). Extend the session?</div>
    <div class="row" style="gap:8px">
      <button class="btn" onclick="dlExtend(15)">+15 min</button>
      <button class="btn" onclick="dlExtend(30)">+30 min</button>
      <button class="btn" onclick="dlExtend(60)">+60 min</button>
      <button class="btn sec" style="margin-left:auto" onclick="dlDismiss()">Dismiss</button>
    </div>
    <div class="lbl mut" id="dl-note" style="margin-top:8px"></div>
  </div>
</div>
<!-- Symptom editor: define/edit the app bundles used by Analytics (analyse)
     and Log collection (fetch). Persisted to config/symptoms.conf. -->
<div id="sym-modal" style="display:none;position:fixed;left:0;top:0;right:0;bottom:0;z-index:97;background:rgba(0,0,0,.55)" onclick="if(event.target===this)symClose()">
  <div style="max-width:660px;margin:8vh auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px;box-shadow:0 12px 40px rgba(0,0,0,.5);max-height:82vh;overflow:auto">
    <div class="row"><h3 style="margin:0">Configure symptoms</h3>
      <button class="btn sec" style="margin-left:auto" onclick="symClose()">Close</button></div>
    <div class="lbl" style="margin:2px 0 10px">A symptom is a named bundle of applications for one known issue. Pick it in <b>Analytics</b> to analyse those apps, or in <b>Log collection</b> to fetch their logs &mdash; no app-by-app selection needed.</div>
    <table class="stbl"><thead><tr><th>Symptom</th><th>Applications</th><th></th></tr></thead>
    <tbody id="sym-list"></tbody></table>
    <div class="lbl" style="margin:14px 0 6px;border-top:1px solid var(--line);padding-top:10px"><b id="sym-formtitle">Add a symptom</b></div>
    <div class="row"><span class="lbl">Name</span>
      <input id="sym-label" placeholder="e.g. Recharge failure" style="min-width:280px"></div>
    <div class="lbl" style="margin:6px 0 4px">Applications</div>
    <div class="chips" id="sym-apps"></div>
    <div class="row" style="margin-top:6px"><span class="lbl">Diagnostics hint</span>
      <input id="sym-diag" placeholder="what to look for / next steps (optional)" style="flex:1;min-width:280px"></div>
    <div class="row" style="margin-top:8px">
      <button class="btn" onclick="symSave()">Save symptom</button>
      <button class="btn sec" onclick="symFormReset()">New / clear</button>
      <span class="lbl" id="sym-stat" style="margin-left:10px"></span>
    </div>
  </div>
</div>
<nav id="nav"></nav>
<nav id="subnav" style="display:none;margin-top:-4px"></nav>
<main>

<!-- ============ DASHBOARD ============ -->
<section class="tab" id="tab-dash">
  <div style="margin:-2px 0 10px;text-align:right"><a class="lbl" style="cursor:pointer;text-decoration:underline" onclick="show('help')">How to use &rarr;</a></div>
  <div class="cards" id="dash-cards"></div>
  <div class="panel">
    <div class="row"><h3 style="margin:0">Saved searches</h3>
      <span style="margin-left:auto">
      <button class="btn sec" id="dash-ss-dl" style="display:none" title="Download the ticked searches as one .tar.gz" onclick="dashDlSel('ss')">Download selected</button>
      <button class="btn sec" id="dash-ss-del" style="color:var(--err);display:none" onclick="dashDelSel('ss')">Delete selected</button>
      <button class="btn sec" onclick="renderSavedSearches()">Refresh</button></span></div>
    <div class="lbl" style="margin:2px 0 8px">Click a row to re-open its comprehensive log in Trace &rsaquo; Trace Remotely.</div>
    <table class="stbl"><thead><tr><th style="width:26px"><input type="checkbox" id="dash-ss-all" title="select all" onclick="dashSelAll('ss',this.checked)"></th><th>Date</th><th>Key</th><th>MSISDN</th><th>Session-Id</th><th>Hostname</th><th>Operator</th><th></th></tr></thead>
    <tbody id="dash-searches"></tbody></table>
  </div>
  <div class="panel" id="dash-ana-panel">
    <div class="row"><h3 style="margin:0">Saved analytics</h3>
      <span style="margin-left:auto">
      <button class="btn sec" id="dash-ana-dl" style="display:none" title="Download the ticked analytics runs as one .tar.gz" onclick="dashDlSel('ana')">Download selected</button>
      <button class="btn sec" id="dash-ana-del" style="color:var(--err);display:none" onclick="dashDelSel('ana')">Delete selected</button>
      <button class="btn sec" onclick="renderSavedAnalytics()">Refresh</button></span></div>
    <div class="lbl" style="margin:2px 0 8px">Click a row to re-open it in Trace &rsaquo; Trace Remotely &rsaquo; Analytics.</div>
    <table class="stbl"><thead><tr><th style="width:26px"><input type="checkbox" id="dash-ana-all" title="select all" onclick="dashSelAll('ana',this.checked)"></th><th>Date</th><th>Window</th><th>Applications</th><th>Nodes ok</th><th>Operator</th><th></th></tr></thead>
    <tbody id="dash-analytics"></tbody></table>
  </div>
  <div class="panel" id="dash-collected">
    <h3>Collected Logs</h3>
    <table class="runs sortable" data-sortkey="runs"><thead><tr><th>Collection</th><th>Files</th><th>Size</th><th>Date</th><th></th></tr></thead>
    <tbody id="dash-runs"></tbody></table>
    <div id="dash-pager" class="row" style="margin-top:10px;align-items:center;gap:10px"></div>
  </div>
  <div class="note" id="dash-warn"></div>
</section>

<!-- ============ SYSTEM HEALTH ============ -->
<!-- Hidden from the top tab bar (same convention as Search/Live Logs):
     reached only via the "System health" card on the Overview dashboard. -->
<section class="tab" id="tab-syshealth">
  <div style="margin:-2px 0 10px"><a class="lbl" style="cursor:pointer;text-decoration:underline" onclick="show('dash')">&larr; Back to Overview</a></div>
  <div class="panel" id="sys-panel">
    <div class="row" style="flex-wrap:wrap;gap:6px"><h3 style="margin:0">System health</h3>
      <button class="btn" style="margin-left:14px" onclick="sysScan()">Scan all servers</button>
      <button class="btn sec" id="sys-fold-btn" onclick="sysFold()">&#9650; Collapse</button>
      <button class="btn sec" onclick="saveSysHealth()">Save</button>
      <button class="btn sec" onclick="printSysHealth()">Download PDF</button>
      <span class="lbl" id="sys-stat" style="margin-left:10px"></span></div>
    <div id="sys-viewing" class="note" style="display:none;margin-top:6px"></div>
    <div id="sys-body">
    <div class="lbl" title="One quick read-only SSH per host: identity, CPU (two-sample) with mode split, memory, processes and top contributors, disks, TCP connection states, dmesg + /var/log/messages errors.">Live snapshot of every server &mdash; CPU, memory, processes, disks, connections and system errors, with spike flags.</div>
    <div id="sys-out"></div>
    </div>
  </div>
  <div class="panel" id="dash-sh-panel">
    <div class="row"><h3 style="margin:0">Saved system health</h3>
      <span style="margin-left:auto">
      <button class="btn sec" id="dash-sh-dl" style="display:none" title="Download the ticked snapshots as one .tar.gz" onclick="dashDlSel('sh')">Download selected</button>
      <button class="btn sec" id="dash-sh-del" style="color:var(--err);display:none" onclick="dashDelSel('sh')">Delete selected</button>
      <button class="btn sec" onclick="renderSavedSysHealth()">Refresh</button></span></div>
    <div class="lbl" style="margin:2px 0 8px">Click a row to view that saved snapshot above (read-only; scan again for live data).</div>
    <table class="stbl"><thead><tr><th style="width:26px"><input type="checkbox" id="dash-sh-all" title="select all" onclick="dashSelAll('sh',this.checked)"></th><th>Date</th><th>Hosts</th><th>Issues</th><th>Operator</th><th></th></tr></thead>
    <tbody id="dash-syshealth"></tbody></table>
  </div>
</section>

<!-- ============ HOW TO USE ============ -->
<section class="tab" id="tab-help">
  <div class="lbl" style="margin:-2px 0 14px">A complete, start-to-finish guide. Read it top to bottom the first time and you'll be able to run the collector on your own &mdash; the tabs across the top are in the same order you'll use them.</div>

  <div class="panel">
    <h3>What this tool does</h3>
    <div class="lbl">OmniLog Analyzer pulls Alepo application logs off the production hosts, trims them to the time window you ask for, and lets you trace one subscriber, search the text, or watch a log live &mdash; all from this browser, running on the monitoring node. On the production servers it only ever runs <code>find</code>, <code>scp</code> and <code>tail -F</code>: it never edits, restarts or processes anything there. Every heavy step (slicing, searching, filtering) happens on this monitoring node.</div>
    <div class="lbl" style="margin-top:10px"><b>The top bar, left to right:</b> the <b>Customer</b>; <b>Free space in /home</b> on this node; <b>Local Time</b> &mdash; <i>every</i> time you read or type in this tool is the <b>app-server's</b> local time, never your laptop's; the live <b>CPU</b> / load / memory of this node; and <b>Parallel jobs</b> &mdash; how many workers Collect, Slice, Search and Trace use (defaults to about 30% of the cores; raise it to go faster). <b>Refresh</b> reloads everything and clears all panes and the Search tab; <b>Settings</b> holds themes, the Activity log, this guide, Maintenance and the config-file editor. The small build tag beside the title shows which version is running.</div>
  </div>

  <div class="panel">
    <h3>1 &middot; Servers &amp; Apps &mdash; one-time setup</h3>
    <div class="lbl">Do this once per environment, before collecting anything.</div>
    <ol class="lbl" style="margin:8px 0 0 18px;line-height:1.8">
      <li>Open <b>Servers &amp; Apps</b>.</li>
      <li>Under <b>Set up new hosts</b>, enter the host IPs (space- or comma-separated), the SSH user (usually <code>alepo</code>) and port, and the password <i>once</i>; press <b>Set up hosts</b>. The tool pushes its own isolated SSH key &mdash; the password is used once and never stored, and every later login uses the key.</li>
      <li>It then <b>auto-discovers</b> each host: which Alepo apps are installed, their log directories, and the filenames they write. The proposed rows fill the inventory table.</li>
      <li>Review the table (App, Server label, Host, path, file patterns), fix anything wrong, and press <b>Save</b>.</li>
      <li>Optionally press <b>Resolve hostnames</b> so servers show by name instead of bare IP.</li>
    </ol>
    <div class="lbl" style="margin-top:10px">Re-run discovery whenever the apps change. The file patterns here are the same globs the other tabs offer you (e.g. <code>diameter.log</code>, <code>PCRF_*.log</code>); a pattern that no longer matches a real file on the host simply returns nothing.</div>
  </div>

  <div class="panel">
    <h3>2 &middot; Log collection &mdash; pull a time window</h3>
    <ol class="lbl" style="margin:8px 0 0 18px;line-height:1.8">
      <li>Open <b>Log collection</b> and leave <b>Select an app</b> selected.</li>
      <li>Tick the <b>applications</b> you need. For a recharge problem pick FACADE, PCRF_EMS, PPC, RM and RPM together; for a policy / data-session issue pick PCRF.</li>
      <li>Set <b>From</b> and <b>To</b> around the event. <b>Keep the window tight</b> &mdash; the diameter log alone is ~100&nbsp;MB per rotated piece, so a few minutes is usually plenty.</li>
      <li><b>Buffer before / after</b> adds a minute or two on each side so a log that rotated right at the edge is still caught; the slice then trims back to your exact From/To.</li>
      <li>Press <b>Start collection</b>. Files are copied (only <code>find</code>+<code>scp</code> on the host), cut to your window by the timestamps <i>inside</i> each file (not the file date, so a recompressed old <code>.gz</code> can't fool it) and gzipped. The finished run appears under <b>Recent collection runs</b>.</li>
      <li><b>Download</b> saves the matching files to your laptop; <b>Clear</b> resets the form.</li>
    </ol>
    <div class="lbl" style="margin-top:10px"><b>Symptom-driven mode</b> (turn it on under Settings): instead of picking apps, choose a known symptom such as &ldquo;Recharge failure&rdquo; and the tool collects the right bundle of apps for you.</div>
    <div class="lbl" style="margin-top:8px"><b>Re-slice a previous collection:</b> narrow a run you already collected to a tighter window, locally and with no re-fetch &mdash; pick the run, set From/To, press <b>Slice</b>.</div>
  </div>

  <div class="panel">
    <h3>3 &middot; Subscriber Trace &mdash; follow one subscriber</h3>
    <ol class="lbl" style="margin:8px 0 0 18px;line-height:1.8">
      <li>Open <b>Subscriber Trace</b> and pick the collected <b>run</b>.</li>
      <li>Type the <b>MSISDN</b> (or a <b>Session-Id</b>, a <b>thread</b>, or free-text <b>Match</b>). The MSISDN is found even where diameter writes it as ASCII-in-hex, so you never have to convert it.</li>
      <li>The trace automatically pulls the subscriber's linked sessions (correlation) and the recharge apps (PCRF_EMS / PPC / RM / RPM) that carry no MSISDN &mdash; matched by the time of the subscriber's FACADE activity. You don't have to set anything for that.</li>
      <li>Press <b>Trace</b>.</li>
    </ol>
    <div class="lbl" style="margin-top:10px">You get every line for that subscriber, grouped per application and in time order. <b>PCRF is shown as a transaction:</b> for each Session-Id you see the diameter <b>Request</b> (CC-Request), then the complete <b>PCRF policy / server log</b> for that thread (including the reply AVPs), then the diameter <b>Answer</b> (CC-Answer). Everything is saved under the run &mdash; a merged timeline plus a per-file copy of every match.</div>
    <div class="lbl" style="margin-top:10px"><b>Analytics</b> (button at the top of Trace Remotely): per-PCRF-instance health for a window of up to <b>30 minutes</b> &mdash; error/exception occurrences (time + count) from the app server logs, TotalTime / ProcessTime / TotalQTime and ET / IT / LT charts from the diameter <code>[EXT STATS]</code> lines, and a Result-Code count table. Only a small JSON summary ever leaves the NE, and the scan runs under nice/ionice.</div>
  </div>

  <div class="panel">
    <h3>4 &middot; Search &mdash; text hunt across a run</h3>
    <ol class="lbl" style="margin:8px 0 0 18px;line-height:1.8">
      <li>On the <b>Overview</b> dashboard, click <b>open</b> next to a run &mdash; that opens the run in Search. (Search isn't a top tab; you reach it from a run.)</li>
      <li>Type plain text, or wrap a regular expression in slashes, e.g. <code>/error.*timeout/</code>.</li>
      <li>Optionally narrow by <b>app</b>, <b>host / path</b> or <b>filename</b>, and tick case-insensitive if needed.</li>
      <li>Press <b>Search</b>. It scans the whole run in parallel and lists the hits; click any hit to open that file in the viewer on the right.</li>
    </ol>
    <div class="lbl" style="margin-top:10px">Use Search when you don't have an MSISDN &mdash; chase an error string, a Session-Id, an IP, a SQL statement, anything.</div>
  </div>

  <div class="panel">
    <h3>5 &middot; Live Logs &mdash; watch a log in real time</h3>
    <ol class="lbl" style="margin:8px 0 0 18px;line-height:1.8">
      <li>Open <b>Live Logs</b> (under Settings &rarr; Disabled pages). Pick a <b>host</b> and an <b>application</b>; that app's <b>log file(s)</b> appear as chips &mdash; tick the ones to follow.</li>
      <li>Choose how many <b>last lines</b> to show first, then press <b>Start tail</b> (it turns into <b>Stop tail</b>).</li>
      <li>Type in <b>Grep</b> to show only matching lines &mdash; it accepts a regex and filters in your browser, so the host still only runs <code>tail -F</code>. <b>Auto-scroll</b> keeps the newest line in view.</li>
      <li>Press <b>Stop tail</b> when finished; that also stops the <code>tail</code> process on the server.</li>
    </ol>
  </div>

  <div class="panel">
    <h3>6 &middot; Activity, Settings &amp; Maintenance</h3>
    <div class="lbl"><b>Activity</b> (Settings &rarr; Activity log) is a timestamped event log of everything done &mdash; each collection, trace, search, discovery and hostname-resolve, with the MSISDN or host it was for and the result. It survives a service restart.</div>
    <div class="lbl" style="margin-top:8px"><b>Settings</b> holds the theme picker, the default Parallel-jobs value, and buttons for this guide, the Activity log, Maintenance and the config-file editor.</div>
    <div class="lbl" style="margin-top:8px"><b>Maintenance</b> lets you run a <b>health check</b> (verifies the SSH keys and log paths on the hosts), a <b>retention prune</b> (delete old runs to reclaim space &mdash; do a dry-run first), and choose where runs are stored.</div>
  </div>

  <div class="panel">
    <h3>Good to know</h3>
    <ul class="lbl" style="margin:8px 0 0 18px;line-height:1.8">
      <li><b>All times are the app-server's local time</b> (shown top-right), never your laptop's.</li>
      <li>On the production hosts only <code>find</code>, <code>scp</code> and <code>tail -F</code> ever run &mdash; nothing is changed, searched or restarted there.</li>
      <li><b>Big window = big download.</b> Pick the smallest window that covers the event, then re-slice locally if you need to zoom in.</li>
      <li>You can run several collections, traces and searches at the same time &mdash; raise <b>Parallel jobs</b> to use more cores.</li>
      <li>After a redeploy, check that the <b>build tag</b> beside the title matches the file you copied; if it doesn't, the service is still running the old file.</li>
    </ul>
  </div>
</section>

<!-- ============ COLLECT ============ -->
<section class="tab" id="tab-collect">  <div class="panel">
    <h3 title="Runs are tagged with the Operator name from the top-right of the page.">New collection</h3>
    <div class="row">
      <label><input type="radio" name="cmode" value="manual" checked
        onchange="modeSwap()"> Select an app</label>
      <label id="c-symmode"><input type="radio" name="cmode" value="symptom"
        onchange="modeSwap()"> Symptom-driven</label>
    </div>
    <div id="c-manual">      <div class="chips" id="c-cats"></div>
      <div id="c-servers" style="margin-top:8px"></div>
    </div>
    <div id="c-symptom" style="display:none">
      <div class="row"><select id="c-symsel" onchange="symInfo()"></select></div>
      <div class="note" id="c-syminfo"></div>
    </div>
    <div class="row" style="margin-top:14px">
      <span class="lbl">From</span><input type="datetime-local" step="1" id="c-from">
      <span class="lbl">To</span><input type="datetime-local" step="1" id="c-to">      <span class="lbl" id="c-tz" style="margin-left:6px"></span>
    </div>
    <div class="row">
      <span class="lbl">Buffer before (min)</span>
      <input type="number" id="c-padb" value="1" min="0" max="120" style="width:70px">
      <span class="lbl">Buffer after (min)</span>
      <input type="number" id="c-pada" value="1" min="0" max="120" style="width:70px">    </div>
    <div class="row">
      <button class="btn" id="c-go" onclick="startCollect()">Start collection</button>
      <button class="btn danger" id="c-stop" style="display:none">Stop</button>
      <button class="btn sec" onclick="clearOut('c-out')">Clear</button>
      <span class="lbl" id="c-status" style="margin-left:auto"></span>
    </div>
    <pre class="out" id="c-out" style="display:none"></pre>
  </div>
  <div class="panel">
    <h3>Re-slice a previous collection</h3>
    <div class="row">
      <select id="s-run"></select>
      <span class="lbl">From</span><input type="datetime-local" step="1" id="s-from">
      <span class="lbl">To</span><input type="datetime-local" step="1" id="s-to">
      <button class="btn sec" onclick="startSlice()">Slice</button>
      <button class="btn sec" onclick="dlPane('s-out','slice')">Download</button>
      <button class="btn sec" onclick="clearOut('s-out')">Clear</button>
      <span class="lbl" id="s-status" style="margin-left:auto"></span>
    </div>
    <div class="lbl" id="s-tz" style="margin-bottom:6px"></div>
    <pre class="out" id="s-out" style="display:none"></pre>
  </div>
</section>

<!-- ============ MAINTENANCE (opened from Settings) ============ -->
<section class="tab" id="tab-maint">
  <div class="panel">
    <h3>Maintenance</h3>
    <div class="row">
      <span class="lbl">Storage location:</span>
      <input id="st-root" style="min-width:300px" placeholder="/data/omnilogs">
      <button class="btn sec" onclick="saveStorage()">Save</button>
      <span class="lbl">disk/partition where collected logs are stored.</span>
    </div>
    <div class="row">
      <span class="lbl">Detected disks:</span>
      <select id="st-mounts" onchange="if(this.value){$('st-root').value=this.value.replace(/\/+$/,'')+'/omnilogs'}"><option value="">(pick a partition)</option></select>
      <span class="lbl">Pick a partition to fill the path. All runs are stored here and stay searchable; existing runs remain where they were collected.</span>
    </div>
    <div class="row">
      <button class="btn" onclick="startPreflight()">Run health check</button>
      <span class="lbl">SSH-probes every host and verifies log-path access &mdash; read-only; nothing on the hosts is changed.</span>
    </div>
    <div class="row">
      <span class="lbl">Retention (days):</span>
      <input id="ret-days" type="number" min="0" style="width:80px">
      <button class="btn sec" onclick="saveRetention()">Save</button>
      <span class="lbl">Collected runs older than this become eligible for deletion (0 = keep indefinitely).</span>
    </div>
    <div class="row">
      <button class="btn sec" onclick="prune(true)">Preview (dry run)</button>
      <button class="btn danger" onclick="prune(false)">Purge expired runs</button>
      <span class="lbl">Permanently removes RUN_/DIAG_/MANUAL_ runs older than the retention period.</span>
    </div>
  </div>
</section>

<!-- ============ SUBSCRIBER SEARCH (distributed) ============ -->
<section class="tab" id="tab-subsearch">
  <div class="row modesel" id="ss-modesel" style="margin:0 0 10px;gap:6px">
    <button class="btn sec act" id="ssm-trace" onclick="ssMode('trace')">Remote Log Trace</button>
    <button class="btn sec" id="ssm-ana" onclick="ssMode('ana')">Analytics</button>
  </div>
  <div id="ss-view-trace">
  <div class="panel">
    <h3>Remote Log Trace</h3>
    <div class="row">
      <span class="lbl" title="The value to trace: an MSISDN, a Session-Id, or any user id. Leave blank to use Match / grep instead.">Key</span>
      <input id="ss-pat" placeholder="MSISDN / Session-Id / any id" style="min-width:240px">
    </div>
    <div class="row" style="margin-top:6px">
      <span class="lbl">From</span><input id="ss-from" type="datetime-local" step="1">
      <span class="lbl" style="margin-left:10px">To</span><input id="ss-to" type="datetime-local" step="1">
      <span class="lbl" id="ss-tz" style="margin-left:6px"></span>
    </div>
    <div class="row" style="margin-top:6px">
      <span class="lbl" title="Grep across the selected app's window files and return the matching lines, time-sorted (no correlation). Matched as a REGULAR EXPRESSION (wrapping slashes optional), e.g. TotalTime=1[0-9]{3}\b for TotalTime 1000-1999. Leave Key blank when using this.">Match / grep</span>
      <input id="ss-match" placeholder="e.g. TotalTime=9   or   /CC-Answer.*5[0-9][0-9][0-9]/" style="min-width:260px">
      <span class="lbl" style="margin-left:10px" title="Optional: restrict the grep to one file family, e.g. diameter.log">in file</span>
      <input id="ss-file" placeholder="diameter.log (optional)" style="width:160px">
    </div>
    <div class="lbl" style="margin:8px 0 4px" title="Each selected application is searched on its own NE.">Applications</div>
    <div class="chips" id="ss-apps"><span class="mut">loading apps…</span></div>
    <div id="ss-servers" style="margin-top:6px"></div>
    <div class="row" style="margin-top:8px">
      <button class="btn" id="ss-run" onclick="doSubSearch()">Search</button>
      <button class="btn sec" id="ss-stopall" style="display:none;color:var(--err)" onclick="ssStopAll()" title="Kill the running searches (the on-NE engines are terminated too)">Stop</button>
      <button class="btn sec" onclick="clearSubSearch()">Clear</button>
      <label class="lbl" id="ss-withana-w" style="margin-left:10px" title="After the trace, also run the full-window Analytics for the same window and instances — the WHOLE node's health (charts, TPS, errors, Result-Codes), not just this subscriber. Window capped at 30 min."><input type="checkbox" id="ss-withana" autocomplete="off"> with Analytics</label>
      <label class="lbl" id="ss-withraw-w" style="margin-left:10px" title="Also bring back the RAW log files behind these matches, for offline analysis in your own tools. Only the files that actually matched are taken, and only the lines inside your From/To window — sliced ON the NE and gzipped, so the link stays light. Download them from 'Raw supporting logs' below."><input type="checkbox" id="ss-withraw" autocomplete="off"> retrieve raw logs</label>
      <span class="lbl" id="ss-stat" style="margin-left:10px"></span>
    </div>
    <div class="lbl" id="ss-nodes-lbl" style="margin:10px 0 2px;display:none">Search status <span class="mut">(per node)</span></div>
    <div id="ss-nodes"></div>
  </div>
  <div class="panel" id="ss-rawpanel">
    <div class="row"><h3 style="margin:0">Raw supporting logs</h3>
      <button class="btn sec" style="margin-left:auto" onclick="rawLoad()">Refresh list</button></div>
    <div class="lbl" style="margin:2px 0 8px">The original, unfiltered log lines behind your matches &mdash; window-sliced and gzipped
      per node, for offline analysis. Tick <b>retrieve raw logs</b> before a search to produce a bundle.</div>
    <div id="ss-rawlist"><span class="mut">no raw logs retrieved yet</span></div>
  </div>
  <div class="panel">
    <div class="row"><h3 style="margin:0">Comprehensive logs</h3>
      <button class="btn sec" id="ss-dl" style="margin-left:auto" onclick="downloadSubSearch()" disabled>Download</button>
      <button class="btn sec" onclick="clearSubSearch()">Clear</button></div>
    <div class="row">
      <span class="lbl">Past searches</span>
      <select id="ss-past" style="min-width:300px">
        <option value="">(select a saved search to re-open)</option></select>
      <button class="btn sec" onclick="loadPastSubSearch()">Open</button>
      <button class="btn sec" onclick="refreshPastSubSearch()">Refresh list</button>
    </div>
    <div class="lbl" id="ss-tlpath" style="margin:4px 0"></div>
    <div class="row">
      <span class="lbl">Show From</span><input type="datetime-local" step="1" id="ss-tlfrom">
      <span class="lbl">To</span><input type="datetime-local" step="1" id="ss-tlto">
      <button class="btn sec" onclick="ssApplyTime()">Apply</button>
      <button class="btn sec" onclick="ssAllTime()">All</button>
      <span class="lbl" id="ss-count"></span>
    </div>
    <pre class="out" id="ss-out" style="display:none;max-height:520px"></pre>
  </div>
  <div class="panel" id="ss-analytics" style="display:none"></div>
  </div><!-- /ss-view-trace -->

  <!-- ============ ANALYTICS (per PCRF instance) ============ -->
  <div id="ss-view-ana" style="display:none">
  <div class="panel">
    <h3>Analytics</h3>
    <div class="row">
      <span class="lbl">From</span><input id="ana-from" type="datetime-local" step="1">
      <span class="lbl" style="margin-left:10px">To</span><input id="ana-to" type="datetime-local" step="1">
      <button class="btn sec" onclick="anaQuick(5)">Last 5 min</button>
      <button class="btn sec" onclick="anaQuick(15)">Last 15 min</button>
      <button class="btn sec" onclick="anaQuick(30)">Last 30 min</button>
    </div>
    <div class="row" style="margin-top:6px" id="ana-sym-row">
      <span class="lbl" title="A symptom is a named bundle of applications (e.g. 'Recharge failure' = FACADE + PCRF_EMS + PPC + RM). Picking one selects its apps below.">Symptom</span>
      <select id="ana-sym" onchange="anaSymPick()" style="min-width:240px">
        <option value="">(manual app selection)</option></select>
      <button class="btn sec" onclick="symEdit()">Configure symptoms&hellip;</button>
      <span class="lbl mut" id="ana-sym-info"></span>
    </div>
    <div class="lbl" style="margin:8px 0 4px" title="Each selected instance is analysed on its own NE.">Applications</div>
    <div class="chips" id="ana-apps"><span class="mut">loading apps&hellip;</span></div>
    <div id="ana-servers" style="margin-top:6px"></div>
    <div class="row" style="margin-top:8px">
      <button class="btn" id="ana-run" onclick="doAnalytics()">Run analytics</button>
      <button class="btn sec" id="ana-stop" style="display:none;color:var(--err)" onclick="anaStopAll()" title="Kill the running scans (the on-NE agents are terminated too)">Stop</button>
      <button class="btn sec" onclick="clearAnalytics()">Clear</button>
      <span class="lbl" id="ana-stat" style="margin-left:10px"></span>
    </div>
    <div class="row" style="margin-top:8px">
      <span class="lbl">Past analytics</span>
      <select id="ana-past" style="min-width:300px">
        <option value="">(select a saved analytics to re-open)</option></select>
      <button class="btn sec" onclick="loadPastAnalytics()">Open</button>
      <button class="btn sec" onclick="refreshAnaPast()">Refresh list</button>
      <button class="btn sec" onclick="delPastAnalytics()">Delete</button>
    </div>
  </div>
  <div id="ana-out"></div>
  </div><!-- /ss-view-ana -->
</section>

<!-- ============ FILTER ============ -->
<section class="tab" id="tab-filter">
  <div class="panel">
    <h3>Subscriber Trace</h3>
    <div class="row">
      <span class="lbl">Run:</span><select id="f-run"></select>
      <span class="lbl">Within</span>
      <select id="f-slice" title="Trace the whole run, or just a time-sliced subset (faster)">
        <option value="">whole run</option></select>
      <span class="lbl">App</span><select id="f-app"><option value="">All apps</option></select>
      <span class="lbl">Instance/host</span>
      <select id="f-scope"><option value="">All instances</option></select>
    </div>
    <div class="row">
      <span class="lbl">From</span><input type="datetime-local" step="1" id="f-from">
      <span class="lbl">To</span><input type="datetime-local" step="1" id="f-to">
    </div>
    <div class="row">
      <span class="lbl">MSISDN</span><input id="f-msisdn" placeholder="243901425332" style="width:170px">
      <span class="lbl">Session-Id</span><input id="f-session" placeholder="host;n;n" style="flex:1;min-width:180px">
      <span class="lbl">Thread</span><input id="f-thread" placeholder="Dispatch#5 / 0x.." style="width:130px">
      <span class="lbl" title="Free text, or /regex/, matched on the log line. Examples: 'ResponseStatusCode : 5' (any 5xx) or '500'; also 'error', 'Failed', 'internalError'. Request grouping returns the whole failed transaction, not just the matched line.">Match</span><input id="f-match" placeholder="ResponseStatusCode : 5  /  error" style="width:200px">
      <button class="btn" id="f-go" onclick="startFilter()">Trace</button>
      <button class="btn sec" id="f-stop" onclick="" style="display:none">Stop</button>
      <button class="btn sec" onclick="clearTrace()">Clear</button>
      <span class="lbl" id="f-status" style="margin-left:6px"></span>
    </div>
    <div class="row">
      <span class="lbl">Past results</span>
      <select id="f-past" style="min-width:240px">
        <option value="">(select a previous trace to re-open)</option></select>
      <button class="btn sec" onclick="loadPastFilter()">Open</button>
      <button class="btn sec" onclick="refreshPastFilters()">Refresh list</button>
    </div>
    <pre class="out" id="f-out" style="display:none;max-height:240px"></pre>
  </div>
  <div class="panel">
    <div class="row"><h3 style="margin:0">Comprehensive logs</h3>
      <button class="btn sec" style="margin-left:auto" onclick="downloadTimeline()">Download</button>
      <button class="btn sec" onclick="clearOut('f-tl')">Clear</button></div>
    <div class="lbl" id="f-tlpath" style="margin:4px 0"></div>
    <div class="row">
      <span class="lbl">Show From</span><input type="datetime-local" step="1" id="f-tlfrom">
      <span class="lbl">To</span><input type="datetime-local" step="1" id="f-tlto">
      <button class="btn sec" onclick="tlApplyTime()">Apply</button>
      <button class="btn sec" onclick="tlAllTime()">All</button>
      <span class="lbl" id="f-tlcount"></span>
    </div>
    <pre class="out" id="f-tl" style="display:none;max-height:520px"></pre>
  </div>
  <div class="panel" id="f-analytics" style="display:none"></div>
</section>

<!-- ============ BROWSE & SEARCH ============ -->
<section class="tab" id="tab-browse">  <div class="panel">
    <div class="row">
      <span class="lbl">Run:</span>
      <select id="b-run" onchange="loadTree()"></select>
      <input id="b-q" placeholder="text or pattern to find…" style="flex:1;min-width:220px">
      <label title="Treat your text as a regular expression (e.g. recharge|topup) instead of a literal string."><input type="checkbox" id="b-regex"> Use regex</label>
      <label title="Case-sensitive when on; off matches Error and error alike."><input type="checkbox" id="b-case"> Case-sensitive</label>
      <button class="btn" onclick="doSearch()">Search</button>
    </div>
    <div class="row">
      <span class="lbl">App:</span><div class="chips" id="b-apps"></div>
      <span class="lbl" title="Restrict to files whose path contains this text, e.g. PCRF4.">Path contains</span><input id="b-host" style="width:140px">
      <span class="lbl" title="Restrict to files whose name matches this wildcard, e.g. *.log* or diameter*.">Filename pattern</span><input id="b-glob" placeholder="*.log*" style="width:120px">
      <label class="lbl" title="Search only the time-sliced subset (SLICE_*), not the whole collected files — much faster."><input type="checkbox" id="b-slices"> Sliced output only</label>
      <span class="lbl" title="Stop after this many matching lines, so a broad search stays fast.">Max results</span><input id="b-max" type="number" value="300" style="width:80px">
    </div>
    <div class="note" id="b-stat"></div>
  </div>
  <div class="split">
    <div class="left panel"><h3>Files</h3><div class="tree" id="b-tree"></div></div>
    <div class="right panel">
      <h3 id="b-vtitle">Viewer</h3>
      <div class="row" id="b-vbar" style="display:none">
        <button class="btn sec" onclick="viewChunk(0)">Head</button>
        <button class="btn sec" onclick="viewChunk(-1)">Tail</button>
        <a id="b-dl" class="btn sec" style="text-decoration:none;color:#fff">Download</a>
        <span class="lbl" id="b-vinfo"></span>
      </div>
      <pre class="out" id="b-view" style="max-height:560px">select a file or run a search</pre>
    </div>
  </div>
</section>

<!-- ============ LIVE TAIL ============ -->
<section class="tab" id="tab-tail">  <div class="panel">
    <h3>Live tail</h3>
    <div class="row">
      <span class="lbl">Host</span><select id="t-host" onchange="tailHostChange()"></select>
      <span class="lbl">Application</span><select id="t-app" onchange="tailAppChange()" disabled></select>
      <span class="lbl">last</span>
      <input id="t-lines" type="number" value="100" style="width:70px">
      <span class="lbl">lines</span>
      <button class="btn" id="t-go" onclick="tailToggle()">Start tail</button>
      <label class="lbl"><input type="checkbox" id="t-scroll" checked> auto-scroll</label>
    </div>
    <div class="row">
      <span class="lbl">Log file(s)</span>
      <div class="chips" id="t-files"><span class="mut">select a host and application first</span></div>
    </div>
    <div class="row">
      <span class="lbl">Grep</span>
      <input id="t-filter" placeholder="show only matching lines &mdash; regex ok, e.g. ERROR|243901139284" style="flex:1">      <span class="lbl" id="t-count"></span>
    </div>
    <div id="t-panes"></div>
  </div>
</section>

<!-- ============ INVENTORY ============ -->
<section class="tab" id="tab-inv">  <div class="panel">
    <h3>Set up new hosts &mdash; just give the IPs (key push &rarr; discover &rarr; inventory)</h3>
    <div class="row">
      <span class="lbl">Host IPs</span>
      <input id="su-hosts" style="flex:1;min-width:240px" placeholder="172.200.200.60, 172.200.200.61, 172.200.200.62">
      <span class="lbl">user</span><input id="su-user" value="alepo" style="width:90px">
      <span class="lbl">port</span><input id="su-port" value="22" style="width:60px">
    </div>
    <div class="row">
      <span class="lbl" title="Site/customer name for this monitoring node, stored in config/local_env.conf. Used when that file is created, and to replace the 'default' placeholder if setup was only partially completed earlier. An existing real name is never overwritten.">Customer <span id="su-cust-note" class="mut"></span></span>
      <input id="su-customer" placeholder="e.g. drc-prod" style="width:220px">
    </div>
    <div class="row">
      <span class="lbl">Host password</span>
      <input type="password" id="su-pass" placeholder="(used once to push the key, not stored)" style="width:260px">
      <button class="btn" onclick="setupHosts()">Set up these hosts</button>
      <button class="btn sec" onclick="dlPane('su-out','setup')">Download</button>
      <button class="btn sec" onclick="clearOut('su-out')">Clear</button>
      <span class="lbl" id="su-status" style="margin-left:auto"></span>
    </div>
    <pre class="out" id="su-out" style="display:none"></pre>
  </div>
  <div class="panel">
    <h3>Logs inventory</h3>
    <table><thead><tr><th>App</th><th title="This deployment&#39;s label for the instance. It keys saved searches and the collected run folder (&lt;label&gt;_&lt;host&gt;), so changing it renames future output.">Instance</th><th title="Read-only: the box&#39;s own hostname, learned during discovery.">Hostname</th><th>Host</th><th>User</th>
      <th>Port</th><th>Remote path</th><th>Pattern</th><th></th></tr></thead>
      <tbody id="i-rows"></tbody></table>
    <div class="row" style="margin-top:10px">
      <button class="btn sec" onclick="invAdd()">+ Add row</button>
      <button class="btn" onclick="invSave()">Save inventory</button>
      <button class="btn sec" onclick="startResolveHostnames()">Resolve hostnames</button>      <span class="lbl">a timestamped .bak is written before every save</span>
    </div>
  </div>
  <div class="panel">
    <h3>Auto-discover apps &amp; log paths from servers (read-only: env + log configs)</h3>
    <div class="row">
      <span class="lbl">Hosts (comma)</span>
      <input id="d-hosts" style="flex:1;min-width:240px" placeholder="172.200.200.60, 172.200.200.61">
      <span class="lbl">user</span><input id="d-user" value="alepo" style="width:90px">
      <span class="lbl">port</span><input id="d-port" value="22" style="width:60px">
    </div>
    <div class="row">
      <button class="btn" onclick="discover()">Discover (preview)</button>
      <button class="btn sec" onclick="discoverApply()">Apply last discovery to inventory</button>
      <button class="btn sec" onclick="dlPane('d-out','discover')">Download</button>
      <button class="btn sec" onclick="clearOut('d-out')">Clear</button>
      <span class="lbl">needs the SSH key already distributed (ssh-config)</span>
    </div>
    <pre class="out" id="d-out" style="display:none"></pre>
  </div>
  <div class="panel">
    <h3>Import inventory JSON (runs <code>collect.sh setup</code>)</h3>
    <div class="row">
      <input type="file" id="i-file" accept=".json,application/json" onchange="loadInvFile(event)">
      <button class="btn sec" onclick="loadInvSample()">Load sample</button>
      <span class="lbl">upload a .json, paste below, or load the sample and edit</span>
    </div>
    <textarea id="i-json" rows="12" spellcheck="false"
      placeholder='upload or paste inventory JSON, or click "Load sample"'></textarea>
    <div class="row" style="margin-top:8px">
      <button class="btn" onclick="setupJson()">Import &amp; run setup</button>
      <button class="btn sec" onclick="dlPane('i-out','setup')">Download</button>
      <button class="btn sec" onclick="clearOut('i-out')">Clear</button>
      <span class="lbl">apps[] optional &mdash; an IP-only host is filled in by discovery</span>
    </div>
    <pre class="out" id="i-out" style="display:none"></pre>
  </div>
  <div class="panel">
    <h3>Configure SSH (push key + verify paths)</h3>
    <div class="row">
      <span class="lbl">Host IP</span>
      <input id="x-host" placeholder="(optional) one IP — blank = all hosts" style="width:240px">
      <span class="lbl">Password</span>
      <input type="password" id="x-pass" placeholder="(only for first key push)" style="width:200px">
      <button class="btn" onclick="sshConfig()">Push key &amp; verify</button>
      <button class="btn sec" onclick="verifyPaths()">Verify only (read-only)</button>
      <button class="btn sec" onclick="dlPane('x-out','ssh-config')">Download</button>
      <button class="btn sec" onclick="clearOut('x-out')">Clear</button>
    </div>
    <span class="lbl">Pushes the isolated key (over a PTY &mdash; <b>no <code>sshpass</code> needed</b>) and verifies login + log paths. Enter a <b>Host IP</b> to target just that one host; leave it blank to do every host in the inventory. The password is only needed to key a new host, used once and never stored.</span>
    <pre class="out" id="x-out" style="display:none"></pre>
  </div>
</section>

<!-- ============ CONFIGS ============ -->
<section class="tab" id="tab-cfg">
  <div class="panel">
    <h3>App Templates</h3>
    <div class="lbl" style="margin:-2px 0 10px">Each app's shared definition (log path, file patterns, System Health process match) is <b>one template</b> in <code>catalog.conf</code>, reused across every deployment of this file — edit a field here for just the app(s) that need to differ, no code change needed. Saving writes a timestamped backup, same as the raw editor below.</div>
    <div id="tpl-cards" style="display:flex;flex-wrap:wrap;gap:12px"></div>
    <button class="btn sec" style="margin-top:10px" onclick="tplAddNew()">+ Add app template</button>
  </div>
  <div class="panel">
    <h3>Configuration files</h3>
    <div class="row">
      <select id="g-name" onchange="cfgLoad()">
        <option>catalog.conf</option><option>symptoms.conf</option>
        <option>slicer.conf</option><option>local_env.conf</option>
        <option>inventory.txt</option>
      </select>
      <button class="btn" onclick="cfgSave()">Save (with .bak)</button>
    </div>
    <textarea id="g-text" rows="26" spellcheck="false"></textarea>
  </div>
</section>

<!-- ============ JOBS ============ -->
<section class="tab" id="tab-jobs">
  <div class="lbl" style="margin:-2px 0 12px">Every run, live and past. <b>Jobs</b> is this session's live output; the <b>event log</b> below is the saved record of what was collected, traced, searched, discovered and resolved.</div>
  <div class="split">
    <div class="left panel"><h3>Jobs</h3>
      <table><thead><tr><th>#</th><th>Title</th><th>Status</th></tr></thead>
      <tbody id="j-rows"></tbody></table></div>
    <div class="right panel">
      <div class="row"><h3 id="j-title" style="margin:0">Output</h3>
        <button class="btn sec" style="margin-left:auto" onclick="dlPane('j-out','job')">Download</button>
        <button class="btn sec" onclick="clearOut('j-out')">Clear</button>
        <button class="btn danger" id="j-stop" style="display:none"
          onclick="jobStop()">Stop job</button></div>
      <pre class="out" id="j-out" style="max-height:600px"></pre>
    </div>
  </div>
  <div class="panel">
    <div class="row"><h3 style="margin:0">Activity &mdash; event log</h3>
      <span class="lbl">most recent first &middot; persists across restarts</span>
      <input id="act-q" placeholder="filter events&hellip;" style="margin-left:auto;width:220px" oninput="renderActivity()">
      <button class="btn sec" onclick="refreshActivity()">Refresh</button>
    </div>
    <div style="max-height:400px;overflow:auto;margin-top:8px">
      <table class="sortable" data-sortkey="activity">
        <thead><tr><th>When</th><th>Action</th><th>Details</th><th>Result</th></tr></thead>
        <tbody id="act-rows"><tr><td colspan="4" class="mut">loading&hellip;</td></tr></tbody>
      </table>
    </div>
  </div>
</section>
</main>

<script>
"use strict";
let ST=null, selCats=new Set(), selApps=new Set(), ssCats=new Set();
let curJob=null, jobTimer=null, jobSeen=0;
let curView=null, tailES=null, tailLines=[], tailOn=false, tailStatus='', tailWatch=null, tailFileSeen=false;
const $=id=>document.getElementById(id);
const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
/* esc() is for TEXT nodes -- it leaves a double quote alone, which is fine
   between tags and wrong inside an attribute. Use escA for attribute values
   built from data (paths, hostnames), where one quote would end the
   attribute early and swallow the rest of the tag. */
const escA=s=>esc(String(s==null?'':s)).replace(/"/g,'&quot;');
const fmtB=n=>{if(n==null)return'-';const u=['B','KB','MB','GB','TB'];let i=0;
 while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
// One canonical date format across the whole tool: YYYY-MM-DD HH:MM:SS.
const _p2=n=>String(n).padStart(2,'0');
const fmtT=t=>{const d=new Date(t*1000);return d.getFullYear()+'-'+_p2(d.getMonth()+1)+'-'+_p2(d.getDate())+
 ' '+_p2(d.getHours())+':'+_p2(d.getMinutes())+':'+_p2(d.getSeconds());};
/* ONE Operator name for the whole GUI (top-right header field, persisted per
   browser): stamped on collections, saved searches and saved analytics. */
function opName(){return (($('hd-operator')||{}).value||'').trim();}
function opSave(v){try{localStorage.setItem('omnilog_op',(v||'').trim());}catch(e){}}
async function api(path,opts){const r=await fetch(path,opts);
 if(r.status===401){location.reload();throw new Error('auth')}
 const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j}
async function post(path,body){return api(path,{method:'POST',
 headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})}

/* ---------- tabs ---------- */
const TABS=[['dash','Overview'],['trace','Trace'],['inv','Servers & Apps']];
// The three subscriber workflows now live UNDER one "Trace" tab.
const SUBTABS=[['subsearch','Trace Remotely'],['collect','Collect Logs Locally'],
 ['filter','Trace in Local Logs']];
const _TRACE={subsearch:1,collect:1,filter:1};
let _sub='subsearch';
/* 'browse' (Search) and 'tail' (Live Logs) are hidden from the tab bar; Search opens
   when you click "open" on a run from the Overview dashboard (openRun -> show('browse')),
   and both are reachable under Settings -> Disabled pages. */
/* 'cfg' (Configuration) is reachable from the Settings (gear) menu, not the tab bar */
// Sub-tab visibility is a server-wide setting (Settings -> Trace pages):
// SHOW_COLLECT_TAB / SHOW_LOCALTRACE_TAB in local_env.conf.
function _visSub(k){return k==='collect'?!!(ST&&ST.show_collect_tab)
 :k==='filter'?!!(ST&&ST.show_localtrace_tab):true;}
function nav(){
 $('nav').innerHTML=TABS.map(([k,l])=>
  `<button id="nb-${k}" onclick="show('${k}')">${l}</button>`).join('');
 const sn=$('subnav');if(sn)sn.innerHTML=SUBTABS.filter(([k])=>_visSub(k)).map(([k,l])=>
  `<button id="sb-${k}" onclick="showSub('${k}')">${l}</button>`).join('');
}
function show(k){
 // A Trace sub-page id (e.g. from openRun) routes through the Trace tab.
 if(_TRACE[k]){_sub=k;k='trace';}
 document.querySelectorAll('.tab').forEach(s=>s.classList.remove('act'));
 TABS.forEach(([t])=>{const b=$('nb-'+t);if(b)b.classList.toggle('act',t===k)});
 const sn=$('subnav');
 if(k==='trace'){ if(sn)sn.style.display=''; showSub(_sub); }
 else{ if(sn)sn.style.display='none'; const sec=$('tab-'+k);if(sec)sec.classList.add('act'); }
 if(k==='jobs'){refreshJobs();refreshActivity();} if(k==='cfg'&&!$('g-text').value)cfgLoad();
 if(k==='cfg')tplLoad();
}
function showSub(k){
 _sub=k;
 SUBTABS.forEach(([t])=>{const sec=$('tab-'+t);if(sec)sec.classList.toggle('act',t===k);
  const b=$('sb-'+t);if(b)b.classList.toggle('act',t===k);});
 if(k==='subsearch'){refreshPastSubSearch();rawLoad();}
}
let ACT=[];
async function refreshActivity(){try{const j=await api('/api/activity?limit=500');
 ACT=(j.activity||[]).map(parseActivity);renderActivity();}catch(e){}}
function ACT_LABEL(k){const M={collect:'Collect',filter:'Trace',slice:'Re-slice',
 discover:'Discover',hostnames:'Resolve names',preflight:'Health check',
 prune:'Prune',setup:'Setup','ssh-config':'SSH setup',search:'Search',
 analytics:'Analytics',syshealth:'System health'};return M[k]||k;}
function parseActivity(line){
 // "<date> <time> <tz>  <STATUS> #<id> [<kind>] <detail> (rc=<n>, <s>s)"
 const m=line.match(/^(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)\s+(?:[+\-]\d{4}\s+)?(\S+)\s+#(\d+)\s+\[([^\]]+)\]\s+(.*)$/);
 if(!m)return{when:'',date:'',ts:0,action:'',detail:line,result:'',status:''};
 let rest=m[6],rc='',dur='';const rm=rest.match(/\s*\(rc=(-?\d+),\s*(\d+)s\)\s*$/);
 if(rm){rc=rm[1];dur=rm[2];rest=rest.slice(0,rm.index);}
 const status=m[3];
 const result=(status==='START')?'started'
   :(rc==='0'?('done'+(dur?' · '+dur+'s':'')):
     ((status==='FAIL'||(rc&&rc!=='0'))?('failed'+(rc?' rc='+rc:'')):status.toLowerCase()));
 return{when:m[2],date:m[1],ts:(Date.parse(m[1]+'T'+m[2])||0),
   action:ACT_LABEL(m[5]),detail:rest.trim(),result:result,status:status};
}
function renderActivity(){const tb=$('act-rows');if(!tb)return;
 const q=(($('act-q')&&$('act-q').value)||'').toLowerCase();
 const rows=ACT.filter(r=>!q||(r.action+' '+r.detail+' '+r.result).toLowerCase().includes(q));
 tb.innerHTML=rows.map(r=>{
   const cls=/fail/.test(r.result)?' style="color:#e06c6c"':(r.result.indexOf('done')===0?' class="mut"':'');
   return '<tr><td class="mut" data-sort="'+r.ts+'">'+esc((r.date?r.date+' ':'')+r.when)+'</td>'
     +'<td>'+esc(r.action)+'</td><td>'+esc(r.detail)+'</td>'
     +'<td'+cls+'>'+esc(r.result)+'</td></tr>';}).join('')
   ||'<tr><td colspan="4" class="mut">no activity recorded yet</td></tr>';
 reapplySorts();}

/* ---------- sortable tables: click a column header to sort; remembered per table ---------- */
function _sortKey(t){return 'sort:'+(t.getAttribute('data-sortkey')||t.className||'t');}
function applySort(t){
 var pref=null;try{pref=JSON.parse(localStorage.getItem(_sortKey(t))||'null')}catch(e){}
 var head=t.tHead&&t.tHead.rows[0];
 if(head){for(var i=0;i<head.cells.length;i++)head.cells[i].setAttribute('data-arrow',(pref&&pref.col===i)?(pref.dir<0?' ▼':' ▲'):'');}
 if(!pref)return; var tb=t.tBodies[0]; if(!tb||tb.rows.length<2)return;
 var rows=[].slice.call(tb.rows), ci=pref.col, dir=pref.dir;
 function v(r){var c=r.cells[ci]; if(!c)return ''; return (c.getAttribute('data-sort')||c.textContent||'').trim();}
 rows.sort(function(a,b){var x=v(a),y=v(b);
   var nx=parseFloat(x.replace(/[^0-9.\-]/g,'')),ny=parseFloat(y.replace(/[^0-9.\-]/g,''));
   var c=(!isNaN(nx)&&!isNaN(ny)&&/[0-9]/.test(x)&&/[0-9]/.test(y))?(nx-ny):x.localeCompare(y);
   return dir<0?-c:c;});
 for(var k=0;k<rows.length;k++)tb.appendChild(rows[k]);
}
function reapplySorts(){var ts=document.querySelectorAll('table.sortable');for(var i=0;i<ts.length;i++)applySort(ts[i]);}
document.addEventListener('click',function(e){
 var th=e.target&&e.target.closest&&e.target.closest('table.sortable thead th'); if(!th)return;
 var t=th.closest('table'),tr=th.parentElement,ci=[].indexOf.call(tr.cells,th);
 var pref=null;try{pref=JSON.parse(localStorage.getItem(_sortKey(t))||'null')}catch(e){}
 var dir=(pref&&pref.col===ci&&pref.dir>0)?-1:1;
 localStorage.setItem(_sortKey(t),JSON.stringify({col:ci,dir})); applySort(t);
});

/* Warn when config/local_env.conf is present but missing identity keys --
   the failure mode that otherwise shows up much later as collected runs
   landing outside their customer folder. */
function envBanner(missing){
 let el=$('env-warn');
 if(!missing||!missing.length){if(el)el.style.display='none';return;}
 if(!el){
  el=document.createElement('div');el.id='env-warn';
  el.style.cssText='margin:0 0 10px;padding:8px 12px;border-radius:6px;'+
   'background:rgba(210,153,34,.12);border:1px solid var(--warn);'+
   'color:var(--fg);font-size:13px';
  const m=document.querySelector('main');
  if(m)m.insertBefore(el,m.firstChild);else return;
 }
 el.style.display='';
 el.innerHTML='&#9888; <b>Setup incomplete:</b> <code>config/local_env.conf</code> '+
  'exists but is missing '+missing.map(esc).join(', ')+'. '+
  'Collected runs will not get their per-customer folder. '+
  'Fix it by running <b>Servers &amp; Apps &rsaquo; Set up new hosts</b> '+
  '(it fills in whatever is missing), or edit the file under '+
  '<b>Settings &rsaquo; Edit config files</b>.';
}
/* ---------- state ---------- */
async function refresh(){ST=await api('/api/state');
 if($('set-ver'))$('set-ver').textContent='v'+(ST.version||'?')+(ST.build?(' · built '+ST.build):'');
 $('hd-cust').innerHTML='<b>Customer:</b> '+esc(ST.customer);
 // An incomplete local_env.conf is silent damage: collected runs quietly lose
 // their per-customer folder. Say so, on every page, until it is fixed.
 envBanner(ST.env_missing||[]);
 // Symptom mode opts IN (default off) and governs Analytics as well as
 // Collection -- one switch, both places. Done here rather than in
 // renderCollect() because the Collect tab may be hidden entirely.
 if($('set-symptom'))$('set-symptom').checked=(ST.show_symptom===true);
 if($('set-autodisc'))$('set-autodisc').checked=(ST.auto_discover!==false);
 const _asr=$('ana-sym-row');
 if(_asr)_asr.style.display=(ST.show_symptom?'':'none');
 if($('set-dir'))$('set-dir').textContent=ST.script_dir||'';
 if(ST.disk){var _dk=ST.disk;$('hd-disk').innerHTML='<b>Free space:</b> '+fmtB(_dk.free)+(_dk.total?' / '+fmtB(_dk.total):'');$('hd-disk').title='Free / total on the storage partition'+(_dk.path?' ('+_dk.path+')':'');}else{$('hd-disk').innerHTML='';$('hd-disk').title='';}
 if($('set-tab-collect'))$('set-tab-collect').checked=(ST.show_collect_tab===true);
 if($('set-tab-filter'))$('set-tab-filter').checked=(ST.show_localtrace_tab===true);
 // Analytics toggle: hides/shows the mode selector in Trace Remotely, the
 // dashboard panel, and (via renderStatsInto) the analytics charts under the
 // Remote Log Trace and Trace in Local Logs results.
 if($('set-tab-analytics'))$('set-tab-analytics').checked=(ST.show_analytics===true);
 const _anaOn=(ST.show_analytics===true);
 const _mrow=$('ss-modesel');if(_mrow)_mrow.style.display=_anaOn?'':'none';
 const _dap=$('dash-ana-panel');if(_dap)_dap.style.display=_anaOn?'':'none';
 const _wa=$('ss-withana-w');if(_wa)_wa.style.display=_anaOn?'':'none';
 if(!_anaOn){const _av=$('ss-view-ana');
  if(_av&&_av.style.display!=='none')ssMode('trace');
  ['ss-analytics','f-analytics'].forEach(function(b){
   const e2=$(b);if(e2){e2.style.display='none';e2.innerHTML='';}});}
 else{Object.keys(_tvText||{}).forEach(function(b){const e2=_tvText[b];
  if(e2&&e2.text)renderStatsInto(e2.text,b,e2.win);});}
 // The "Parallel jobs" header knob drives Collect and Trace-in-Local-Logs:
 // when BOTH pages are hidden (Settings -> Trace pages) nothing consumes it,
 // so it disappears too (remote trace/analytics manage their own budget).
 const _hj=$('hd-jobs-wrap');
 if(_hj)_hj.style.display=(ST.show_collect_tab||ST.show_localtrace_tab)?'':'none';
 // Re-render the Trace sub-tab bar ONLY when the visibility flags changed
 // (nav() rebuilds the buttons, which would otherwise drop the act classes).
 const _tf=(ST.show_collect_tab?'1':'0')+(ST.show_localtrace_tab?'1':'0');
 if(_tf!==_lastTabFlags){
  let _curTop=null;TABS.forEach(([k])=>{const b=$('nb-'+k);if(b&&b.classList.contains('act'))_curTop=k;});
  _lastTabFlags=_tf;nav();
  if(!_visSub(_sub))_sub='subsearch';
  if(_curTop){const b=$('nb-'+_curTop);if(b)b.classList.add('act');
   if(_curTop==='trace')showSub(_sub);}
 }
 renderDash();renderCollect();renderSubApps();renderRuns();renderInv();renderTailSel();renderStorage();renderSavedSearches();renderSavedAnalytics();renderSavedSysHealth();reapplySorts();
 if(ST.server_now_s){_clk={base:Date.parse(ST.server_now_s.replace(' ','T')),
   t0:Date.now(),tz:ST.server_tz||''};tickClock();}}
let _lastTabFlags='';
let _clk=null;
function tickClock(){if(!_clk||!$('hd-clock'))return;
 const d=new Date(_clk.base+(Date.now()-_clk.t0)),p=n=>String(n).padStart(2,'0');
 const tz=(_clk.tz||'').replace(/[+\-]\d{4}/,'').trim();   // drop the +0100 offset, keep WAT
 $('hd-clock').innerHTML='<b>Local Time:</b> '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds())+(tz?'  '+tz:'');}
/* ---------- CPU meter + ONE global parallelism knob (_jobs) ---------- */
/* _jobs drives Collect, Slice, Search and Trace. Defaults to ~30% of cores
   (from /api/cpu); the header field changes it live, applied to the next run. */
let _ncpu=null,_defJobs=null,_jobs=1;
function coresLbl(n){return (n==null?'?':n)+' core'+(n===1?'':'s');}
function setJobs(v){
 let n=parseInt(v,10); if(!n||n<1)n=1; if(n>32)n=32; _jobs=n;
 const el=$('hd-jobs'); if(el&&String(el.value)!==String(n))el.value=n;
 const h=$('hd-jobs-h');
 if(h)h.textContent='of '+coresLbl(_ncpu)+(_ncpu?' (~'+Math.round(n/_ncpu*100)+'% CPU)':'');}
function syncJobsHints(){setJobs(_jobs);}
async function tickCpu(){
 let c;try{c=await api('/api/cpu')}catch(e){return}
 if(c.ncpu){_ncpu=c.ncpu;
  if(_defJobs==null){_defJobs=c.default_jobs||Math.max(1,Math.round(c.ncpu*0.3));
   _jobs=_defJobs;const j=$('hd-jobs');if(j&&!j.value)j.value=_jobs;setJobs(_jobs);}}
 const el=$('hd-cpu');if(!el)return;
 const p=(c.cpu_pct==null?null:Math.round(c.cpu_pct));
 el.innerHTML='<b>CPU:</b> '+(p==null?'—':p+'%')+(c.load1!=null?'  ·  Load '+c.load1:'')+(c.rss?'  ·  Mem '+fmtB(c.rss):'');
 el.title='This collector node — '+coresLbl(c.ncpu)+', 1-min load average, and resident memory used by this collector process.';
 el.style.color=(p!=null&&p>=85?'var(--err,#d16a6a)':'');   // uniform with the ribbon; only flag a critical >85%
 updateLimits(c);}
/* ---------- clear / reset ---------- */
function clearOut(id){const e=$(id);if(e){e.textContent='';e.style.display='none'}}
/* ----- Copy-to-clipboard for every output pane, on every page ----- */
function copyPane(elOrId,btn){
 const el=(typeof elOrId==='string')?$(elOrId):elOrId; if(!el)return;
 const txt=(el.value!=null&&el.tagName==='TEXTAREA')?el.value:(el.textContent||'');
 const flash=(msg)=>{if(btn){const t=btn.getAttribute('data-lbl')||btn.textContent;
   btn.setAttribute('data-lbl',t);btn.textContent=msg;setTimeout(()=>{btn.textContent=t;},1100);}};
 if(!txt.trim()){flash('Empty');return;}
 const fallback=()=>{try{const ta=document.createElement('textarea');ta.value=txt;
   ta.style.position='fixed';ta.style.left='-9999px';document.body.appendChild(ta);
   ta.focus();ta.select();const ok=document.execCommand('copy');document.body.removeChild(ta);
   flash(ok?'Copied!':'Copy failed');}catch(e){flash('Copy failed');}};
 // navigator.clipboard needs a secure context (https/localhost); the GUI is
 // usually plain http on an IP, so fall back to execCommand there.
 if(navigator.clipboard&&navigator.clipboard.writeText)
  navigator.clipboard.writeText(txt).then(()=>flash('Copied!'),fallback);
 else fallback();}
function refreshCopyButtons(){
 const panes=document.querySelectorAll('pre.out, textarea.out');
 for(let k=0;k<panes.length;k++){const pre=panes[k];
  let b=pre._copybtn;
  if(!b){b=document.createElement('button');b.type='button';b.className='btn sec';
   b.textContent='Copy';
   b.style.cssText='font-size:11px;padding:2px 8px;margin:0 0 4px 6px;float:right';
   b.onclick=function(ev){ev.preventDefault();copyPane(pre,b);};
   pre.parentNode.insertBefore(b,pre);pre._copybtn=b;}
  const has=((pre.value!=null&&pre.tagName==='TEXTAREA')?pre.value:(pre.textContent||'')).trim().length>0;
  let vis=has; try{vis=has&&getComputedStyle(pre).display!=='none';}catch(e){}
  b.style.display=vis?'':'none';}}
function dlPane(id,name){const e=$(id);if(!e||!e.textContent.trim()){alert('nothing to download yet');return}
 const b=new Blob([e.textContent],{type:'text/plain'});const a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download=(name||id)+'_'+Date.now()+'.txt';
 document.body.appendChild(a);a.click();
 setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},200);}
function resetView(btn){
 // TRUE browser refresh: stop any live tail first (so the remote tail is torn
 // down cleanly), then reload the whole page from the server. The page is
 // served with Cache-Control: no-store, so this re-fetches fresh HTML and wipes
 // ALL client state -- tab selections, the Search query/results, the live tail,
 // every output pane -- not just the server-side state.
 try{if(typeof tailStop==='function')tailStop(true)}catch(e){}
 if(btn){btn.disabled=true;btn.innerHTML='&#x21bb;';}
 location.reload();
}
/* ---------- settings / theme ---------- */
const THEMES={
 dark:    {bg:'#11161d',panel:'#1a212b',line:'#2c3644',fg:'#dde3ea',mut:'#8b97a5',inbg:'#0f141b',hover:'#202a36',acc:'#2f81f7'},
 midnight:{bg:'#05080d',panel:'#0d1320',line:'#1c2740',fg:'#cdd6e4',mut:'#6b7787',inbg:'#070b12',hover:'#10182a',acc:'#00b4d8'},
 slate:   {bg:'#23272f',panel:'#2d323c',line:'#444b58',fg:'#e7eaef',mut:'#9aa3b0',inbg:'#1b1f26',hover:'#343a45',acc:'#8b9bb4'},
 ocean:   {bg:'#0a1e26',panel:'#0f3038',line:'#1d4a55',fg:'#d7ecf2',mut:'#7fa6b0',inbg:'#08171d',hover:'#143a44',acc:'#19c3aa'},
 light:   {bg:'#eef1f5',panel:'#ffffff',line:'#d3d9e2',fg:'#1b2430',mut:'#5b6b7c',inbg:'#ffffff',hover:'#f0f3f7',acc:'#2f6fdb'},
 dracula: {bg:'#282a36',panel:'#343746',line:'#44475a',fg:'#f8f8f2',mut:'#9aa0b8',inbg:'#21222c',hover:'#3c3f51',acc:'#bd93f9'},
 nord:    {bg:'#2e3440',panel:'#3b4252',line:'#4c566a',fg:'#eceff4',mut:'#9aa5b8',inbg:'#272c38',hover:'#434c5e',acc:'#88c0d0'},
 forest:  {bg:'#0e1f17',panel:'#15301f',line:'#23492f',fg:'#d8efdf',mut:'#80ab8f',inbg:'#0a1812',hover:'#173b26',acc:'#34d399'},
 rose:    {bg:'#1f1620',panel:'#2c1f2e',line:'#48354f',fg:'#f3e3ef',mut:'#b394a8',inbg:'#181016',hover:'#382640',acc:'#f472b6'},
 ember:   {bg:'#1d1410',panel:'#2b1f18',line:'#4d3424',fg:'#f5e6da',mut:'#b89a86',inbg:'#150d09',hover:'#3a2719',acc:'#fb923c'},
 paper:   {bg:'#f4ecd8',panel:'#fffdf5',line:'#ddd0b0',fg:'#3b3022',mut:'#7a6a52',inbg:'#fffdf5',hover:'#efe6cf',acc:'#b5651d'},
 solar:   {bg:'#fdf6e3',panel:'#faf3df',line:'#e3dcc4',fg:'#46545a',mut:'#93a1a1',inbg:'#fffbf0',hover:'#f0e9d2',acc:'#268bd2'},
 snow:    {bg:'#ffffff',panel:'#f5f7fa',line:'#c5cdd8',fg:'#0b1320',mut:'#4a5563',inbg:'#ffffff',hover:'#eef2f7',acc:'#1d4ed8'},
 mint:    {bg:'#eef6f1',panel:'#ffffff',line:'#cfe3d6',fg:'#14342a',mut:'#5d7d6f',inbg:'#ffffff',hover:'#e3f0e8',acc:'#0d9488'}};
function isLightBg(hex){const h=(hex||'#000').replace('#','');
 if(h.length<6)return false;
 const r=parseInt(h.substr(0,2),16),g=parseInt(h.substr(2,2),16),b=parseInt(h.substr(4,2),16);
 return (0.299*r+0.587*g+0.114*b)>140;}
function applyVars(t){const r=document.documentElement.style;
 ['bg','panel','line','fg','mut','inbg','hover','acc'].forEach(k=>{if(t[k])r.setProperty('--'+k,t[k])});
 const light=isLightBg(t.bg);
 r.setProperty('--scheme',light?'light':'dark');
 r.setProperty('--cal',light?'invert(0)':'invert(1)');
 r.setProperty('color-scheme',light?'light':'dark');}
function saveTheme(t){try{localStorage.setItem('omnilog_theme',JSON.stringify(t))}catch(e){}}
function markTheme(name){const bs=document.querySelectorAll('#settings .theme-btn');
 for(let i=0;i<bs.length;i++)bs[i].classList.toggle('sel',bs[i].dataset.theme===name);}
function setTheme(name){const t=THEMES[name]||THEMES.dark;applyVars(t);saveTheme(t);
 try{localStorage.setItem('omnilog_theme_name',name)}catch(e){}
 markTheme(name);
 const bc=$('bg-color');if(bc)bc.value=t.bg;}
function setBg(c){const r=document.documentElement.style;r.setProperty('--bg',c);
 const light=isLightBg(c);
 r.setProperty('--scheme',light?'light':'dark');
 r.setProperty('--cal',light?'invert(0)':'invert(1)');
 r.setProperty('color-scheme',light?'light':'dark');
 let cur=THEMES.dark;try{cur=JSON.parse(localStorage.getItem('omnilog_theme'))||THEMES.dark}catch(e){}
 cur=Object.assign({},cur,{bg:c});saveTheme(cur);
 try{localStorage.setItem('omnilog_theme_name','custom')}catch(e){}
 markTheme('custom');}
function updateLimits(c){
 if(!c)return;
 const u=$('lim-used'); if(u&&c.workers_used!=null)u.textContent='in use '+c.workers_used+'/'+c.worker_budget+(c.workers_waiting?' · '+c.workers_waiting+' queued':'');
 const b=$('lim-budget'); if(b&&c.worker_budget!=null&&document.activeElement!==b&&!b.value)b.value=c.worker_budget;
 const f=$('lim-fetch'); if(f&&c.fetch_per_host!=null&&document.activeElement!==f&&!f.value)f.value=c.fetch_per_host;}
async function loadLimits(){try{const c=await api('/api/cpu');
 const b=$('lim-budget'); if(b&&document.activeElement!==b)b.value=c.worker_budget;
 const f=$('lim-fetch'); if(f&&document.activeElement!==f)f.value=c.fetch_per_host;
 updateLimits(c);}catch(e){}}
async function saveLimits(btn){
 const wb=parseInt(($('lim-budget')||{}).value||'0',10),fp=parseInt(($('lim-fetch')||{}).value||'0',10);
 if(!wb||!fp){if($('lim-stat'))$('lim-stat').textContent='enter both values';return;}
 try{const r=await post('/api/set-limits',{worker_budget:wb,fetch_per_host:fp});
  if($('lim-stat'))$('lim-stat').textContent='saved · budget '+r.worker_budget+', scp/host '+r.fetch_per_host;
  loadLimits();
 }catch(e){if($('lim-stat'))$('lim-stat').textContent='error: '+(e.message||e);}}
function renderSubApps(){const box=$('ss-apps');if(!box||!ST)return;
 box.innerHTML=(ST.categories||[]).map(c=>
  `<span class="chip ${ssCats.has(c)?'on':''}" onclick="tg(ssCats,'${c}',renderSubApps)">${ssCats.has(c)?'<b class="ck">✓</b> ':''}${esc(c)}</span>`).join('')
  ||'<span class="mut">no apps in inventory — set up hosts first (Servers &amp; Apps)</span>';
 ssSrvChips();defWindow('ss-from','ss-to');renderAnaApps();}
/* Same check-chip instance picker as Analytics: All (default) or a subset. */
let ssSrv={};
function ssSrvChips(){const box=$('ss-servers');if(!box||!ST)return;
 Object.keys(ssSrv).forEach(function(c){if(!ssCats.has(c))delete ssSrv[c];});
 const blocks=[...ssCats].map(function(c){
  const servers=_anaSrvList(c);
  if(servers.length<=1){delete ssSrv[c];return '';}
  const sel=ssSrv[c]||(ssSrv[c]=new Set());            // empty = All (default)
  [...sel].forEach(function(s){if(servers.indexOf(s)<0)sel.delete(s);});
  const allOn=(sel.size===0);
  return '<div class="row"><span class="lbl" style="font-weight:700">'+esc(c)+' instances</span>'+
   '<span class="chip '+(allOn?'on':'')+'" title="search every instance" onclick="ssSrvAll(\''+esc(c)+'\')">'+(allOn?'<b class="ck">✓</b> ':'')+'All</span>'+
   servers.map(s=>'<span class="chip '+(sel.has(s)?'on':'')+'" title="'+escA(srvTitle(c,s))+'" onclick="ssSrvTg(\''+esc(c)+'\',\''+esc(s)+'\')">'+(sel.has(s)?'<b class="ck">✓</b> ':'')+esc(srvName(c,s))+'</span>').join('')+
   '</div>';
 }).filter(Boolean);
 box.innerHTML=blocks.join('');}
function ssSrvAll(c){ssSrv[c]=new Set();ssSrvChips();}
function ssSrvTg(c,s){const sel=ssSrv[c]||(ssSrv[c]=new Set());
 sel.has(s)?sel.delete(s):sel.add(s);ssSrvChips();}
let _ssResults={};   // index -> {label,text}
let _ssFull='';
let _ssRids={};      // running search rid -> node index (for Stop)
let _ssRawBundle=''; // bundle folder holding this search's retrieved raw logs
/* ---- Raw supporting logs: list / download / delete ----------------------
   Retrieved bundles live server-side under <output>/rawlogs/<bundle>/, one
   .tar.gz per node. Downloads stream straight from disk (never through the
   DOM or a JSON blob), so a multi-hundred-MB bundle costs the page nothing. */
function rawSize(n){if(!n)return '0 B';
 const u=['B','KB','MB','GB'];let i=0,v=n;
 while(v>=1024&&i<u.length-1){v/=1024;i++;}
 return (i?v.toFixed(1):v)+' '+u[i];}
async function rawLoad(){
  const box=$('ss-rawlist');if(!box)return;
  let bundles=[];
  try{const j=await api('/api/rawlogs');bundles=j.bundles||[];}
  catch(e){box.innerHTML='<span class="mut">could not list raw logs: '+esc(e.message||String(e))+'</span>';return;}
  if(!bundles.length){box.innerHTML='<span class="mut">no raw logs retrieved yet &mdash; tick "retrieve raw logs" before a search</span>';return;}
  box.innerHTML='<table style="border-collapse:collapse;font-size:13px;width:100%">'+
   '<thead><tr>'+
   '<th style="text-align:left;padding:3px 12px 3px 0">Bundle</th>'+
   '<th style="text-align:left;padding:3px 12px 3px 0">Retrieved</th>'+
   '<th style="text-align:left;padding:3px 12px 3px 0">Size</th>'+
   '<th style="text-align:left;padding:3px 0">Files (one per node)</th>'+
   '<th></th></tr></thead><tbody>'+
   bundles.map(function(b){
     return '<tr style="border-top:1px solid var(--bd)">'+
      '<td style="padding:4px 12px 4px 0;white-space:nowrap">'+esc(b.name)+'</td>'+
      '<td style="padding:4px 12px 4px 0;white-space:nowrap" class="mut">'+esc(fmtT(b.mtime))+'</td>'+
      '<td style="padding:4px 12px 4px 0;white-space:nowrap">'+rawSize(b.size)+'</td>'+
      '<td style="padding:4px 0">'+b.files.map(function(f){
        return '<a href="/api/rawlogs/download?bundle='+encodeURIComponent(b.name)+
               '&file='+encodeURIComponent(f.name)+'" download '+
               'title="Download this node\'s window-sliced raw logs (.tar.gz)">'+
               esc(f.name)+'</a> <span class="mut">('+rawSize(f.size)+')</span>';
        }).join('<br>')+'</td>'+
      '<td style="padding:4px 0;text-align:right">'+
       '<button class="btn sec" onclick="rawDel(\''+esc(b.name).replace(/'/g,"\\'")+'\')">Delete</button></td>'+
      '</tr>';}).join('')+
   '</tbody></table>';
}
async function rawDel(name){
  if(!confirm('Delete this retrieved raw-log bundle?\n\n'+name+
              '\n\nThe logs stay on the NE; only this local copy is removed.'))return;
  try{await post('/api/rawlogs/delete',{name:name});}catch(e){alert('delete failed: '+(e.message||e));}
  rawLoad();
}
function ssStop(rid,i){
 post('/api/analytics/stop',{rid:rid}).catch(function(){});
 const cell=$('ssn-'+i);
 if(cell)cell.innerHTML='<span style="color:var(--err)">✗ stopping…</span>';
 return false;}
function ssStopAll(){
 Object.keys(_ssRids).forEach(function(r){ssStop(r,_ssRids[r]);});
 if($('ss-stat'))$('ss-stat').textContent='stopping…';}
// Strip the merged header + "===== NEx =====" spec line so each node's body
// can be re-presented under a friendly label (matches the Trace output blocks).
function ssBody(text){
  if(!text) return '';
  const parts=text.split(/^===== .* =====[ \t]*$/m);
  return (parts.length>1?parts.slice(1).join('\n'):text).replace(/^#[^\n]*\n/,'').trim();
}
function ssCount(txt){const n=txt?txt.split('\n').filter(function(l){return l.length&&l.charAt(0)!=='#'&&l.indexOf('=====')!==0;}).length:0;
  const e=$('ss-count');if(e)e.textContent=n+' line(s)';}
// Rendering the FULL text of a huge comprehensive-logs output straight into a
// <pre> can freeze the tab (Chrome's "Page Unresponsive" dialog) -- seen on a
// real 32k-line saved search. _ssFull always keeps the complete text (Download
// and the time filters below still operate on it); only the ON-SCREEN preview
// is capped, showing the first/last SS_PREVIEW_CAP lines with a clear notice.
const SS_PREVIEW_CAP=3000;
function renderSsOut(text,emptyMsg){
  const el=$('ss-out');if(!el)return;
  emptyMsg=emptyMsg||'(no matches)';
  if(!text||!text.trim()){el.textContent=emptyMsg;return;}
  const lines=text.split('\n');const total=lines.length;
  if(total<=SS_PREVIEW_CAP*2){el.textContent=text;return;}
  const head=lines.slice(0,SS_PREVIEW_CAP).join('\n');
  const tail=lines.slice(-SS_PREVIEW_CAP).join('\n');
  const omitted=total-SS_PREVIEW_CAP*2;
  el.textContent=head+
    '\n\n----- ['+omitted+' of '+total+' lines omitted from this preview] -----\n'+
    '----- Use "Show From/To" to narrow by time, or "Download" for the complete file. -----\n\n'+
    tail;
}
function ssToggleDiag(i){const d=$('ssd-'+i);if(d)d.style.display=(d.style.display==='none'?'':'none');return false;}
function renderSubOut(targets){
  // Comprehensive logs = REAL timelines only. Nodes with no match show a clean
  // one-liner here; their [diag]/[filter] search log lives under the node row
  // in the Search-status panel, never mixed into the output below.
  const out=[];
  targets.forEach((t,i)=>{const r=_ssResults[i];if(!r)return;
    out.push('===== '+r.label+' =====');
    out.push(r.hit?(r.body||'(no matches)'):'(no matches in this window)');
    out.push('');});
  _ssFull=out.join('\n');
  const o=$('ss-out');renderSsOut(_ssFull,'(no matches)');o.style.display='';
  ssCount(_ssFull);
  // NOTE: no automatic charts here -- analytics on this page renders ONLY
  // via the "with Analytics" checkbox (full-window node analytics).
}
// Client-side time filter over the comprehensive logs (mirrors the Trace page).
function ssAllTime(){$('ss-tlfrom').value='';$('ss-tlto').value='';
  renderSsOut(_ssFull,'(no matches)');ssCount(_ssFull);$('ss-out').scrollTop=0;}
function ssApplyTime(){
  if(!_ssFull)return;
  const norm=v=>v?v.replace('T',' '):'';
  const fs=norm($('ss-tlfrom').value), ts=norm($('ss-tlto').value);
  if(!fs&&!ts){ssAllTime();return;}
  let keep=false;const out=[];
  _ssFull.split('\n').forEach(function(ln){
    if(ln.charAt(0)==='#'||ln.indexOf('=====')===0){out.push(ln);return;} // headers always shown
    const lt=lineTime(ln);
    if(lt!==null){keep=(!fs||lt.slice(0,fs.length)>=fs)&&(!ts||lt.slice(0,ts.length)<=ts);}
    if(keep)out.push(ln);
  });
  const res=out.join('\n');renderSsOut(res,'(no lines in this time range)');
  ssCount(res);$('ss-out').scrollTop=0;}
function clearSubSearch(){_ssResults={};_ssFull='';_ssRids={};
  if($('ss-stopall'))$('ss-stopall').style.display='none';
  if($('ss-out')){$('ss-out').textContent='';$('ss-out').style.display='none';}
  if($('ss-analytics')){$('ss-analytics').style.display='none';$('ss-analytics').innerHTML='';}
  if($('ss-nodes'))$('ss-nodes').innerHTML='';
  if($('ss-nodes-lbl'))$('ss-nodes-lbl').style.display='none';
  if($('ss-tlpath'))$('ss-tlpath').textContent='';
  if($('ss-count'))$('ss-count').textContent='';
  if($('ss-dl'))$('ss-dl').disabled=true;
  if($('ss-stat'))$('ss-stat').textContent='';}
function ssFileName(){
  const op=opName().replace(/[^0-9A-Za-z_.-]+/g,'_');
  const ap=[...ssCats].join('-').replace(/[^0-9A-Za-z_.-]+/g,'_');
  const p=($('ss-pat').value||'subscriber').replace(/[^0-9A-Za-z_.-]+/g,'_');
  return 'SUBSEARCH_'+(op?op+'_':'')+(ap?ap+'_':'')+p+'.txt';
}
function downloadSubSearch(){
  // Always download from _ssFull (the complete text), never from the DOM --
  // the on-screen preview may be capped (see renderSsOut) for large outputs.
  const txt=_ssFull;
  if(!txt||!txt.trim()){alert('nothing to download yet');return;}
  const b=new Blob([txt],{type:'text/plain'});const a=document.createElement('a');
  a.href=URL.createObjectURL(b);a.download=ssFileName();
  document.body.appendChild(a);a.click();
  setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},200);
}
async function doSubSearch(){
  const pat=$('ss-pat').value.trim();
  const match=(($('ss-match')||{}).value||'').trim();
  const filefilter=(($('ss-file')||{}).value||'').trim();
  const apps=[...ssCats];
  if((!pat&&!match)||!apps.length){$('ss-stat').textContent='enter a Key OR a Match pattern, and select at least one app';return;}
  const servers={};
  for(const c of apps){const sel=ssSrv[c];
   if(sel&&sel.size)servers[c]=[...sel];}   // picks -> subset; empty = All
  const from=$('ss-from').value.replace('T',' '), to=$('ss-to').value.replace('T',' ');
  const btn=$('ss-run');if(btn){btn.disabled=true;btn.textContent='Searching…';}
  ($('ss-dl')||{}).disabled=true;
  $('ss-out').style.display='none';
  if($('ss-tlfrom'))$('ss-tlfrom').value='';if($('ss-tlto'))$('ss-tlto').value='';
  if($('ss-tlpath'))$('ss-tlpath').textContent='';if($('ss-count'))$('ss-count').textContent='';
  _ssResults={};_ssFull='';$('ss-stat').textContent='resolving nodes…';
  let targets;
  try{const tr=await post('/api/subsearch/targets',{apps:apps,servers:servers});targets=tr.targets||[];}
  catch(e){$('ss-stat').textContent='error: '+(e.message||e);if(btn){btn.disabled=false;btn.textContent='Search';}return;}
  if(!targets.length){$('ss-stat').textContent='no nodes for the selected app(s) — set up hosts first';
    $('ss-nodes').innerHTML='';if(btn){btn.disabled=false;btn.textContent='Search';}return;}
  $('ss-nodes').innerHTML='<table style="border-collapse:collapse;font-size:13px;margin-top:2px">'+
    '<tbody>'+targets.map(function(t,i){return '<tr>'+
      '<td style="padding:2px 14px 2px 0;white-space:nowrap">'+esc(t.label)+
      '<span class="mut"> · '+esc(t.host||'local')+'</span></td>'+
      '<td style="padding:2px 0" id="ssn-'+i+'"><span class="mut">queued</span></td></tr>';}).join('')+
    '</tbody></table>';
  if($('ss-nodes-lbl'))$('ss-nodes-lbl').style.display='';
  if($('ss-tlpath'))$('ss-tlpath').textContent='Subscriber '+pat+'  ·  '+(from||'-')+' .. '+(to||'-')+'  ·  '+targets.length+' node(s)';
  _ssRids={};
  if($('ss-stopall'))$('ss-stopall').style.display='';
  const t0=Date.now();let done=0;
  // ONE bundle id for the whole search: the GUI posts one request per node, so
  // without this each node would create its own raw folder.
  const wantRaw=!!(($('ss-withraw')||{}).checked);
  const rawid=wantRaw?('RAW_'+(opName().replace(/[^0-9A-Za-z_.-]+/g,'_')||'anon')+'_'+
    (($('ss-pat').value||match||'search').replace(/[^0-9A-Za-z_.-]+/g,'_').slice(0,24))+'_'+
    new Date().toISOString().replace(/[-:T]/g,'').slice(0,15)):'';
  _ssRawBundle=rawid;
  const runOne=async function(t,i){
    const cell=$('ssn-'+i);const s0=Date.now();
    const rid='s'+t0+'_'+i+'_'+Date.now();
    // live NE resource readout while the search runs (same as Analytics)
    let statTxt='',statBusy=false;
    const pollStat=async function(){
     if(statBusy)return;statBusy=true;
     try{const s=await post('/api/analytics/stat',{rid:rid});
      if(s&&s.running){const b2=[];
       if(s.cpu!=null)b2.push('NE CPU '+s.cpu+'%');
       if(s.agent_cpu!=null)b2.push('engine CPU '+s.agent_cpu+'% · mem '+
        (s.agent_mem_mb!=null?s.agent_mem_mb:0)+' MB');
       else b2.push('engine: preparing (locating files)');
       statTxt=b2.join(' · ');}
     }catch(e){}
     statBusy=false;};
    _ssRids[rid]=i;
    const badge=function(){return (statTxt?('<span class="mut">'+esc(statTxt)+'</span> · '):'')+
     '<span style="color:var(--warn)">◐ running… '+
      Math.round((Date.now()-s0)/1000)+'s</span> <a href="#" onclick="return ssStop(\''+rid+'\','+i+')" '+
     'style="color:var(--err);text-decoration:underline">stop</a>';};
    const tk=setInterval(function(){if(cell)cell.innerHTML=badge();},1000);
    const stk=setInterval(pollStat,3000);
    setTimeout(pollStat,600);
    if(cell)cell.innerHTML=badge();
    try{
      const r=await post('/api/subsearch',{pattern:pat,from:from,to:to,
        apps:[t.category],servers:(t.server?(function(){const o={};o[t.category]=t.server;return o;})():{}),
        host:t.host,match:match,filefilter:filefilter,rid:rid,
        raw:wantRaw,rawid:rawid,operator:opName()});
      if(r&&r.raw&&r.raw.bundle)_ssRawBundle=r.raw.bundle;
      clearInterval(tk);clearInterval(stk);delete _ssRids[rid];
      const txt=r.text||'';
      const full=ssBody(txt);                          // strips header + ===== line
      // Split the timeline (comprehensive output) from the search log, which the
      // engine now always returns after a __SEARCHLOG__ marker -- so EVERY node,
      // found or not, gets a 'search log' toggle, while the output stays clean.
      const si=full.indexOf('__SEARCHLOG__');
      const body=(si>=0?full.slice(0,si):full).trim();
      const slog=(si>=0?full.slice(si).replace('__SEARCHLOG__','').trim():'');
      const hit=body.length>0 && !/^\(no matches\)/.test(body);
      _ssResults[i]={label:t.label,body:body,hit:hit};
      const nl=hit?body.split('\n').filter(function(l){return l.length&&l.charAt(0)!=='#';}).length:0;
      const logtoggle=slog
        ?' <a href="#" onclick="return ssToggleDiag('+i+')" style="color:var(--mut);text-decoration:underline">search log</a>'+
         '<div id="ssd-'+i+'" class="mut" style="display:none;white-space:pre-wrap;font-size:11px;margin-top:3px;max-width:680px;overflow:auto">'+esc(slog)+'</div>'
        :'';
      if(cell)cell.innerHTML=(hit
        ?'<span style="color:var(--ok)">✓ done · '+nl+' line(s)</span>'
        :'<span class="mut">✓ no matches</span>')+logtoggle;
    }catch(e){clearInterval(tk);clearInterval(stk);delete _ssRids[rid];
      _ssResults[i]={label:t.label,body:'',hit:false};
      if(cell)cell.innerHTML='<span style="color:var(--err)">✗ '+esc(e.message||'failed')+'</span>';}
    done++;renderSubOut(targets);
    $('ss-stat').textContent=done<targets.length?('running… '+done+'/'+targets.length+' nodes done')
                                                :('done in '+Math.round((Date.now()-t0)/1000)+'s · '+targets.length+' node(s)');
  };
  await Promise.all(targets.map(runOne));
  if(btn){btn.disabled=false;btn.textContent='Search';}
  if($('ss-stopall'))$('ss-stopall').style.display='none';
  ($('ss-dl')||{}).disabled=!(_ssFull&&_ssFull.trim());
  // Retrieved raw logs (if any) are ready now -- refresh the bundle list so
  // the engineer can download them straight away.
  if(wantRaw)rawLoad();
  // Auto-save the comprehensive logs so they can be re-opened later, stamped
  // with the operator + the hosts/Session-Ids where the subscriber was found
  // (feeds the Overview results table).
  let _svName='';
  if(_ssFull&&_ssFull.trim()){
    const hosts=[], sess=new Set();
    // Resolve the subscriber MSISDN from the matched records (works even when
    // the search key was a Session-Id / user id); fall back to the key if it
    // already looks like a number.
    let msisdn=/^\d{6,15}$/.test(pat)?pat:'';
    targets.forEach(function(t,i){const r=_ssResults[i];if(r&&r.hit){
      hosts.push(t.server||t.host||t.label);
      (r.body.match(/[A-Za-z0-9._-]+;[0-9]+;[0-9]+/g)||[]).forEach(s=>sess.add(s));
      if(!msisdn){const m=r.body.match(/Subscription-Id-Data\s*=\s*"?(\d{9,15})"?/);if(m)msisdn=m[1];}
    }});
    try{const _sv=await post('/api/subsearch/save',{operator:opName(),
      pattern:pat||match,from:from,to:to,text:_ssFull,meta:{hosts:hosts,sessions:[...sess],msisdn:msisdn,apps:apps}});
      _svName=(_sv&&_sv.name)||'';
      refreshPastSubSearch();if(typeof renderSavedSearches==='function')renderSavedSearches();}
    catch(e){/* non-fatal: Download still works */}
  }
  // "with Analytics" checked: full-window node analytics for the same
  // window/instances (replaces the subscriber-only sample charts); saved
  // LINKED to the saved search, so deleting the search removes it too.
  if(($('ss-withana')||{}).checked)ssRunWindowAnalytics(targets,from,to,_svName);
}
async function refreshPastSubSearch(){
  const sel=$('ss-past');if(!sel)return;
  try{const j=await api('/api/subsearch/list');
    const fmt=fmtT;
    sel.innerHTML='<option value="">(select a saved search to re-open)</option>'+
      (j.searches||[]).map(s=>`<option value="${esc(s.name)}">${esc(s.name)} &middot; ${fmt(s.mtime)} &middot; ${(s.size/1024).toFixed(1)} KB</option>`).join('');
  }catch(e){/* leave as-is */}
}
async function loadPastSubSearch(){
  const name=$('ss-past').value;if(!name)return;
  try{const j=await api('/api/subsearch/get?name='+encodeURIComponent(name));
    _ssFull=j.text||'';
    if($('ss-tlfrom'))$('ss-tlfrom').value='';if($('ss-tlto'))$('ss-tlto').value='';
    if($('ss-tlpath'))$('ss-tlpath').textContent=name;
    renderSsOut(_ssFull,'(empty)');$('ss-out').style.display='';
    ssCount(_ssFull);$('ss-out').scrollTop=0;
    if($('ss-analytics')){$('ss-analytics').style.display='none';$('ss-analytics').innerHTML='';}
    ($('ss-dl')||{}).disabled=!(_ssFull&&_ssFull.trim());
  }catch(e){if($('ss-tlpath'))$('ss-tlpath').textContent='read error: '+(e.message||e);}
}
/* ---- Overview: saved-searches table ---- */
async function renderSavedSearches(){
  const box=$('dash-searches');if(!box)return;
  try{const j=await api('/api/subsearch/list');const rows=j.searches||[];
    if(!rows.length){box.innerHTML='<tr><td colspan="8" class="mut">No saved searches yet.</td></tr>';dashSelSync('ss');return;}
    const fmt=fmtT;
    box.innerHTML=rows.map(function(r){return '<tr style="cursor:pointer" title="Open this saved search" onclick="openSavedSearch(\''+esc(r.name)+'\')">'+
      '<td onclick="event.stopPropagation()"><input type="checkbox" class="dash-ss-ck" value="'+esc(r.name)+'" onclick="dashSelSync(\'ss\')"></td>'+
      '<td>'+esc(r.date||fmt(r.mtime))+'</td>'+
      '<td>'+esc(r.pattern||r.key||'')+'</td>'+
      '<td>'+esc(r.msisdn||'')+'</td>'+
      '<td>'+esc((r.sessions||[]).join(', '))+'</td>'+
      '<td>'+esc((r.hosts||[]).join(', '))+'</td>'+
      '<td>'+esc(r.operator||'')+'</td>'+
      '<td style="white-space:nowrap">'+
       '<a class="dl-link" title="Download this saved search (.txt)" onclick="event.stopPropagation();return dashDl(\'subsearch\',\''+esc(r.name)+'\')">download</a>'+
       ' &middot; '+
       '<a class="del-link" title="Delete this saved search" onclick="event.stopPropagation();delSavedSearch(\''+esc(r.name)+'\')">delete</a>'+
      '</td></tr>';}).join('');
    dashSelSync('ss');
  }catch(e){box.innerHTML='<tr><td colspan="8" class="mut">could not load saved searches</td></tr>';}
}
/* ---- dashboard multi-select + bulk delete/download (saved searches /
   analytics / system health) -- one lookup table keyed by group so adding a
   new saved-item kind means adding one entry here, not another set of
   ternaries. `kind` maps the group to the server-side saved_kinds() table. */
const DASH_GROUPS={
 ss:{del:'dash-ss-del',all:'dash-ss-all',label:'saved search(es)',
     ep:'/api/subsearch/delete',kind:'subsearch',dl:'dash-ss-dl',
     after:function(){renderSavedSearches();refreshPastSubSearch();},
     note:'\n(analytics linked to these searches are removed too)'},
 ana:{del:'dash-ana-del',all:'dash-ana-all',label:'saved analytics',
      ep:'/api/analytics/delete',kind:'analytics',dl:'dash-ana-dl',
      after:function(){renderSavedAnalytics();refreshAnaPast();}},
 sh:{del:'dash-sh-del',all:'dash-sh-all',label:'saved system health snapshot(s)',
     ep:'/api/syshealth/delete',kind:'syshealth',dl:'dash-sh-dl',
     after:function(){renderSavedSysHealth();}}};
/* One saved result -> a real file download, streamed by the server. Used by
   the per-row "download" links in all three dashboard tables. */
function dashDl(kind,name){
 window.location='/api/saved/download?kind='+encodeURIComponent(kind)+
   '&name='+encodeURIComponent(name);
 return false;}
/* The ticked rows -> ONE .tar.gz. Mirrors "Delete selected" so the same
   selection can be either removed or packaged up for a ticket/handover. */
function dashDlSel(g){
 const cfg=DASH_GROUPS[g];if(!cfg)return;
 const names=[...document.querySelectorAll('.dash-'+g+'-ck')]
  .filter(c=>c.checked).map(c=>c.value);
 if(!names.length)return;
 window.location='/api/saved/bundle?kind='+encodeURIComponent(cfg.kind)+
   '&names='+encodeURIComponent(names.join(','));}
function dashSelAll(g,on){
 document.querySelectorAll('.dash-'+g+'-ck').forEach(function(c){c.checked=on;});
 dashSelSync(g);}
function dashSelSync(g){
 const cfg=DASH_GROUPS[g]||{};
 const cks=[...document.querySelectorAll('.dash-'+g+'-ck')];
 const n=cks.filter(c=>c.checked).length;
 const btn=$(cfg.del);
 if(btn){btn.style.display=n?'':'none';btn.textContent='Delete selected ('+n+')';}
 const dl=$(cfg.dl);
 if(dl){dl.style.display=n?'':'none';dl.textContent='Download selected ('+n+')';}
 const all=$(cfg.all);
 if(all)all.checked=(n>0&&n===cks.length);}
async function dashDelSel(g){
 const cfg=DASH_GROUPS[g];if(!cfg)return;
 const names=[...document.querySelectorAll('.dash-'+g+'-ck')]
  .filter(c=>c.checked).map(c=>c.value);
 if(!names.length)return;
 if(!confirm('Delete '+names.length+' '+cfg.label+' permanently?'+(cfg.note||'')+
   '\n\n• '+names.slice(0,8).join('\n• ')+(names.length>8?'\n• …':'')))return;
 for(const nm of names){
  try{await post(cfg.ep,{name:nm});}catch(e){}}
 cfg.after();
}
function openSavedSearch(name){
  show('subsearch');
  api('/api/subsearch/get?name='+encodeURIComponent(name)).then(function(j){
    _ssFull=j.text||'';
    if($('ss-tlfrom'))$('ss-tlfrom').value='';if($('ss-tlto'))$('ss-tlto').value='';
    if($('ss-tlpath'))$('ss-tlpath').textContent=name;
    renderSsOut(_ssFull,'(empty)');$('ss-out').style.display='';
    ssCount(_ssFull);$('ss-out').scrollTop=0;
    if($('ss-analytics')){$('ss-analytics').style.display='none';$('ss-analytics').innerHTML='';}
    ($('ss-dl')||{}).disabled=!(_ssFull&&_ssFull.trim());
    const sel=$('ss-past');if(sel)sel.value=name;
  }).catch(function(){});
}
async function delSavedSearch(name){
  if(!confirm('Delete this saved search?\n\n'+name))return;
  try{await post('/api/subsearch/delete',{name:name});
    renderSavedSearches();
    if(typeof refreshPastSubSearch==='function')refreshPastSubSearch();
    const sel=$('ss-past');if(sel&&sel.value===name)sel.value='';
  }catch(e){alert('delete failed: '+(e.message||e));}
}
/* ---------- Analytics: parse [EXT STATS] and chart the metrics ---------- */
function parseExtStats(text){
  const pts=[]; const rows=(text||'').split('\n');
  const num=(ln,k)=>{const m=ln.match(new RegExp('\\b'+k+'=(\\d+)'));return m?+m[1]:null;};
  for(let i=0;i<rows.length;i++){const ln=rows[i];
    if(ln.indexOf('EXT STATS')<0 && ln.indexOf('TotalTime=')<0) continue;
    const rec={ET:num(ln,'ET'),IT:num(ln,'IT'),LT:num(ln,'LT'),
      TotalQTime:num(ln,'TotalQTime'),TotalTime:num(ln,'TotalTime'),ProcessTime:num(ln,'ProcessTime')};
    if(rec.TotalTime==null&&rec.ProcessTime==null&&rec.ET==null) continue;
    let t=null,m=ln.match(/(\d{2})\/(\d{2})\/(\d{2}),(\d{2}):(\d{2}):(\d{2})\.(\d+)/);
    if(m){t=Date.UTC(2000+ +m[3],+m[1]-1,+m[2],+m[4],+m[5],+m[6],Math.floor(+('0.'+m[7])*1000));}
    else{const s=lineTime(ln);if(s)t=Date.parse(s.replace(' ','T')+'Z');}
    rec.t=t;pts.push(rec);
  }
  pts.forEach((p,i)=>{if(p.t==null)p.t=i;});
  pts.sort((a,b)=>a.t-b.t);
  return pts;
}
/* Click-to-isolate state per chart + registered redraw callbacks. */
let _chartSel={},_chartRedraw={},_chartData={};
/* Hover readout: one floating tip shows time + every visible metric at the
   sample nearest to the cursor. */
function _chartTip(){
 let t=$('chart-tip');
 if(!t){t=document.createElement('div');t.id='chart-tip';
  t.style.cssText='display:none;position:fixed;z-index:98;pointer-events:none;'+
   'background:var(--panel);border:1px solid var(--line);border-radius:6px;'+
   'padding:7px 10px;font-size:12px;line-height:1.5;box-shadow:0 6px 18px rgba(0,0,0,.35)';
  document.body.appendChild(t);}
 return t;}
function chartLeave(){const t=$('chart-tip');if(t)t.style.display='none';}
/* Same floating-tip mechanism, adapted for the sar disk-%util chart: its
   points are indexed by sample position (not a shared epoch time), and
   each device can have a slightly different sample count, so the nearest
   point is found per-device from the hovered fractional x position. */
let _diskChartData={};
function diskChartHover(ev,key){
 const cd=_diskChartData[key];if(!cd)return;
 const svg=ev.currentTarget,r=svg.getBoundingClientRect();
 const x=(ev.clientX-r.left)*(cd.W/r.width),plotW=cd.W-cd.padL-cd.padR;
 if(x<cd.padL||x>cd.W-cd.padR){chartLeave();return;}
 const frac=Math.max(0,Math.min(1,(x-cd.padL)/plotW));
 const rows=[];let when=null;
 cd.devs.forEach(function(d,di){
  const pts=cd.series[d]||[];if(!pts.length)return;
  const idx=Math.round(frac*(pts.length-1)),p=pts[idx];if(!p)return;
  if(when==null)when=p[0];
  rows.push('<span style="color:'+cd.colors[di%cd.colors.length]+'">■</span> '+esc(d)+': <b>'+p[1]+'%</b>');
 });
 if(!rows.length){chartLeave();return;}
 const tip=_chartTip();
 tip.innerHTML='<div class="mut" style="font-size:11px">'+esc(when||'')+'</div>'+rows.join('<br>');
 tip.style.display='';
 const tw=tip.offsetWidth||160;
 tip.style.left=Math.min(ev.clientX+14,(window.innerWidth||1200)-tw-8)+'px';
 tip.style.top=(ev.clientY+14)+'px';
}
function chartHover(ev,key){
 const cd=_chartData[key];if(!cd||!cd.pts.length)return;
 const svg=ev.currentTarget,r=svg.getBoundingClientRect();
 const W=920,pL=70,pR=cd.pR;
 const x=(ev.clientX-r.left)*(W/r.width);
 if(x<pL||x>W-pR){chartLeave();return;}
 const t=cd.xmin+((cd.xmax>cd.xmin)?(x-pL)/(W-pL-pR)*(cd.xmax-cd.xmin):0);
 let best=null,bd=Infinity;
 for(let n=0;n<cd.pts.length;n++){const d=Math.abs(cd.pts[n].t-t);
  if(d<bd){bd=d;best=cd.pts[n];}}
 if(!best)return;
 const z=n=>String(n).padStart(2,'0');
 const when=cd.isTime?(function(){const dd=new Date(best.t);
  return z(dd.getUTCHours())+':'+z(dd.getUTCMinutes())+':'+z(dd.getUTCSeconds());})():('#'+Math.round(best.t));
 const fv=v=>(cd.fmt==='us')?fmtUs(v):(cd.fmt==='ms')?fmtMs(v):(cd.fmt==='tps')?fmtTps(v):String(Math.round(v));
 const rows=cd.series.filter(se=>(!cd.sel||se.k===cd.sel)&&best[se.k]!=null)
  .map(se=>'<span style="color:'+se.c+'">■</span> '+esc(se.lbl||se.k)+': <b>'+fv(best[se.k])+'</b>');
 if(!rows.length){chartLeave();return;}
 const tip=_chartTip();
 tip.innerHTML='<div class="mut" style="font-size:11px">'+when+'</div>'+rows.join('<br>');
 tip.style.display='';
 const tw=tip.offsetWidth||160;
 tip.style.left=Math.min(ev.clientX+14,(window.innerWidth||1200)-tw-8)+'px';
 tip.style.top=(ev.clientY+14)+'px';
}
function chartSel(key,k){_chartSel[key]=(_chartSel[key]===k?null:k);
 const f=_chartRedraw[key];if(f)f();return false;}
/* Human time units: 900 -> "900 µs", 42068 -> "42.1 ms", 2500000 -> "2.5 s". */
function fmtUs(v){
 if(v==null)return '';
 if(v<1000)return Math.round(v)+' µs';
 if(v<1000000)return (Math.round(v/100)/10)+' ms';
 return (Math.round(v/10000)/100)+' s';}
function fmtMs(v){return v==null?'':fmtUs(v*1000);}
function fmtTps(v){return v==null?'':String(Math.round(v*10)/10);}
/* RFC 6733 / RFC 4006 Diameter result codes (display names). */
const RC_NAMES={1001:'DIAMETER_MULTI_ROUND_AUTH',2001:'DIAMETER_SUCCESS',2002:'DIAMETER_LIMITED_SUCCESS',
 3001:'DIAMETER_COMMAND_UNSUPPORTED',3002:'DIAMETER_UNABLE_TO_DELIVER',3003:'DIAMETER_REALM_NOT_SERVED',
 3004:'DIAMETER_TOO_BUSY',3005:'DIAMETER_LOOP_DETECTED',3006:'DIAMETER_REDIRECT_INDICATION',
 3007:'DIAMETER_APPLICATION_UNSUPPORTED',3008:'DIAMETER_INVALID_HDR_BITS',3009:'DIAMETER_INVALID_AVP_BITS',
 3010:'DIAMETER_UNKNOWN_PEER',4001:'DIAMETER_AUTHENTICATION_REJECTED',4002:'DIAMETER_OUT_OF_SPACE',
 4003:'ELECTION_LOST',4010:'DIAMETER_END_USER_SERVICE_DENIED',4011:'DIAMETER_CREDIT_CONTROL_NOT_APPLICABLE',
 4012:'DIAMETER_CREDIT_LIMIT_REACHED',5001:'DIAMETER_AVP_UNSUPPORTED',5002:'DIAMETER_UNKNOWN_SESSION_ID',
 5003:'DIAMETER_AUTHORIZATION_REJECTED',5004:'DIAMETER_INVALID_AVP_VALUE',5005:'DIAMETER_MISSING_AVP',
 5006:'DIAMETER_RESOURCES_EXCEEDED',5007:'DIAMETER_CONTRADICTING_AVPS',5008:'DIAMETER_AVP_NOT_ALLOWED',
 5009:'DIAMETER_AVP_OCCURS_TOO_MANY_TIMES',5010:'DIAMETER_NO_COMMON_APPLICATION',5011:'DIAMETER_UNSUPPORTED_VERSION',
 5012:'DIAMETER_UNABLE_TO_COMPLY',5013:'DIAMETER_INVALID_BIT_IN_HEADER',5014:'DIAMETER_INVALID_AVP_LENGTH',
 5015:'DIAMETER_INVALID_MESSAGE_LENGTH',5016:'DIAMETER_INVALID_AVP_BIT_COMBO',5017:'DIAMETER_NO_COMMON_SECURITY',
 5030:'DIAMETER_USER_UNKNOWN',5031:'DIAMETER_RATING_FAILED'};
function rcName(c){if(RC_NAMES[c])return RC_NAMES[c];
 const cls={'1':'informational','2':'success','3':'protocol error','4':'transient failure','5':'permanent failure'}[String(c).charAt(0)];
 return cls?('('+cls+')'):'';}
function svgChart(pts,series,title,unit,yLabel,opt){
  opt=opt||{};
  const W=920,H=250,pL=70,pR=(opt.pR||130),pT=22,pB=34;
  const sel=opt.key?_chartSel[opt.key]:null;
  const xs=pts.map(p=>p.t);
  // A fixed frame (opt.xmin/xmax) is EXPANDED if samples fall outside it, so
  // stale window fields can never push lines off the canvas.
  const dmin=Math.min.apply(null,xs),dmax=Math.max.apply(null,xs);
  const xmin=(opt.xmin!=null)?Math.min(opt.xmin,dmin):dmin;
  const xmax=(opt.xmax!=null)?Math.max(opt.xmax,dmax):dmax;
  // Y scale: fixed via opt.ymax (so granularity switches never rescale), else
  // from the PLOTTED series.
  let ymax=opt.ymax;
  if(ymax==null){ymax=0;pts.forEach(p=>series.forEach(s=>{if(sel&&s.k!==sel)return;
    const v=p[s.k];if(v!=null&&v>ymax)ymax=v;}));}
  ymax=ymax||1;
  const X=t=>pL+(xmax>xmin?(t-xmin)/(xmax-xmin):0.5)*(W-pL-pR);
  const Y=v=>H-pB-(Math.min(v,ymax)/ymax)*(H-pT-pB);
  // X tick labels: pts.t are wall-clock times encoded as UTC ms -> HH:MM:SS.
  // (When there was no parseable time, pts.t is just a sample index -> plain n.)
  const isTime=xmax>1e10;
  const fx=t=>{if(!isTime)return String(Math.round(t));
    const d=new Date(t),z=n=>String(n).padStart(2,'0');
    return z(d.getUTCHours())+':'+z(d.getUTCMinutes())+':'+z(d.getUTCSeconds());};
  const fy=v=>(opt.fmt==='us')?fmtUs(v):(opt.fmt==='ms')?fmtMs(v):(opt.fmt==='tps')?fmtTps(v):String(Math.round(v));
  // hover readout: register this chart's data + attach the mouse handlers
  if(opt.key)_chartData[opt.key]={pts:pts,series:series,sel:sel,xmin:xmin,
    xmax:xmax,fmt:opt.fmt,pR:pR,isTime:isTime};
  let s='<svg viewBox="0 0 '+W+' '+H+'" style="width:100%;height:auto"'+
    (opt.key?(' onmousemove="chartHover(event,\''+opt.key+'\')" onmouseleave="chartLeave()"'):'')+'>';
  s+='<text x="'+pL+'" y="13" font-size="12" fill="var(--fg)">'+esc(title)+'</text>';
  for(let i=0;i<=4;i++){const v=ymax*i/4,y=Y(v);
    s+='<line x1="'+pL+'" y1="'+y+'" x2="'+(W-pR)+'" y2="'+y+'" stroke="var(--line)" opacity="0.3"/>';
    s+='<text x="'+(pL-6)+'" y="'+(y+3)+'" text-anchor="end" font-size="10" fill="var(--mut)">'+fy(v)+'</text>';}
  // X-axis scale: baseline + 5 time ticks across the frame
  s+='<line x1="'+pL+'" y1="'+(H-pB)+'" x2="'+(W-pR)+'" y2="'+(H-pB)+'" stroke="var(--mut)" opacity="0.6"/>';
  for(let i=0;i<=4;i++){const t=xmin+(xmax>xmin?(xmax-xmin)*i/4:0),x=X(t);
    s+='<line x1="'+x+'" y1="'+(H-pB)+'" x2="'+x+'" y2="'+(H-pB+4)+'" stroke="var(--mut)"/>';
    s+='<text x="'+x+'" y="'+(H-pB+15)+'" text-anchor="middle" font-size="10" fill="var(--mut)">'+fx(t)+'</text>';}
  series.forEach((se,si)=>{
    const on=!sel||se.k===sel;
    if(on){const d=pts.filter(p=>p[se.k]!=null).map(p=>X(p.t)+','+Y(p[se.k])).join(' ');
      if(d)s+='<polyline fill="none" stroke="'+se.c+'" stroke-width="1.4" points="'+d+'"/>';}
    const ly=pT+si*15;
    const open=opt.key
      ?'<g style="cursor:pointer" onclick="return chartSel(\''+opt.key+'\',\''+se.k+'\')" opacity="'+(on?'1':'0.35')+'"><title>click to show only '+se.k+'</title>'
      :'<g>';
    s+=open+'<rect x="'+(W-pR+8)+'" y="'+ly+'" width="10" height="10" fill="'+se.c+'"/>'+
      '<text x="'+(W-pR+22)+'" y="'+(ly+9)+'" font-size="11" fill="var(--fg)">'+esc(se.lbl||se.k)+(sel===se.k?' ✓':'')+'</text></g>';});
  if(yLabel)s+='<text transform="rotate(-90 11 '+Math.round((pT+H-pB)/2)+')" x="11" y="'+Math.round((pT+H-pB)/2)+'" text-anchor="middle" font-size="10" fill="var(--mut)">'+esc(yLabel)+'</text>';
  if(unit)s+='<text x="'+((pL+W-pR)/2)+'" y="'+(H-3)+'" text-anchor="middle" font-size="10" fill="var(--mut)">'+esc(unit)+'</text>';
  s+='</svg>';return s;
}
function statRows(pts,keys){
  return keys.map(function(k){
    const v=pts.map(p=>p[k]).filter(x=>x!=null).sort((a,b)=>a-b);
    if(!v.length)return null;const sum=v.reduce((a,b)=>a+b,0);
    return {k:k,n:v.length,min:v[0],avg:Math.round(sum/v.length),
      p95:v[Math.min(v.length-1,Math.floor(v.length*0.95))],max:v[v.length-1]};
  }).filter(Boolean);
}
let _tvText={};
function renderStatsInto(text,boxId,win){
  const box=$(boxId);if(!box)return;
  if(!ST||!ST.show_analytics){box.style.display='none';box.innerHTML='';return;}
  if(win===undefined)win=(_tvText[boxId]||{}).win;   // redraw keeps the window
  _tvText[boxId]={text:text,win:win};
  const pts=parseExtStats(text||'');
  if(pts.length<2){box.style.display='none';box.innerHTML='';return;}
  const kT='tv_'+boxId+'_t',kQ='tv_'+boxId+'_q';
  _chartRedraw[kT]=_chartRedraw[kQ]=function(){
   renderStatsInto((_tvText[boxId]||{}).text,boxId,(_tvText[boxId]||{}).win);};
  // X spans the WHOLE traced window (not just the samples' extent), so a
  // subscriber active for one minute of a 30-minute trace shows in context.
  const xr={};
  const wp=function(v){if(!v)return null;
   const t=Date.parse(String(v).replace(' ','T')+'Z');return isNaN(t)?null:t;};
  const wf=wp(win&&win.from),wt=wp(win&&win.to);
  if(wf!=null)xr.xmin=wf;
  if(wt!=null)xr.xmax=wt;
  const times=[{k:'TotalQTime',c:'#f39c12'},{k:'TotalTime',c:'#e74c3c'},{k:'ProcessTime',c:'#3498db'}];
  const queues=[{k:'ET',c:'#27ae60'},{k:'IT',c:'#8e44ad'},{k:'LT',c:'#16a085'}];
  const sum=statRows(pts,['TotalQTime','TotalTime','ProcessTime','ET','IT','LT']);
  let h='<div class="row"><h3 style="margin:0">Analytics <span class="mut">('+pts.length+' samples)</span></h3></div>';
  h+=svgChart(pts,times,'Times per transaction','time frame','time',Object.assign({key:kT,fmt:'us'},xr));
  h+='<div style="height:8px"></div>'+svgChart(pts,queues,'Queue times per transaction','time frame','queue time',Object.assign({key:kQ,fmt:'us'},xr));
  h+='<table class="stbl" style="margin-top:10px"><thead><tr><th>Metric</th><th>Samples</th><th>Min</th><th>Avg</th><th>p95</th><th>Max</th></tr></thead><tbody>'+
    sum.map(r=>'<tr><td>'+r.k+'</td><td>'+r.n+'</td><td>'+fmtUs(r.min)+'</td><td>'+fmtUs(r.avg)+'</td><td>'+fmtUs(r.p95)+'</td><td>'+fmtUs(r.max)+'</td></tr>').join('')+'</tbody></table>';
  box.innerHTML=h;box.style.display='';
}
/* ---------- Trace Remotely mode selector: Remote Log Trace | Analytics ---- */
function ssMode(m){
 const tv=$('ss-view-trace'),av=$('ss-view-ana');
 if(tv)tv.style.display=(m==='ana'?'none':'');
 if(av)av.style.display=(m==='ana'?'':'none');
 const bt=$('ssm-trace'),ba=$('ssm-ana');
 if(bt)bt.classList.toggle('act',m!=='ana');
 if(ba)ba.classList.toggle('act',m==='ana');
 if(m==='ana'){renderAnaApps();refreshAnaPast();}
}
/* ---------- saved Analytics (auto-saved after each run) ------------------- */
function anaShell(targets,base){
 base=base||0;
 return targets.map((t,i)=>
  '<div class="panel" id="ana-node-'+(base+i)+'"><div class="row"><h3 style="margin:0">'+esc(t.label)+'</h3>'+
  '<span class="lbl mut" style="margin-left:10px">'+esc(t.host||'local')+'</span>'+
  '<span class="lbl" id="ana-st-'+(base+i)+'" style="margin-left:auto"><span class="mut">queued</span></span></div>'+
  '<div id="ana-body-'+(base+i)+'"></div></div>').join('');
}
/* After a Remote Log Trace: run the REAL full-window Analytics for the same
   window + instances, so the charts describe the WHOLE node during the traced
   minute(s), not just the subscriber's own transactions. Card ids live in the
   1000+ range so they never collide with the Analytics view. */
async function ssRunWindowAnalytics(targets,from,to,linkName){
 if(!ST||!ST.show_analytics)return;
 const box=$('ss-analytics');if(!box)return;
 const fe=Date.parse(from.replace(' ','T')),te=Date.parse(to.replace(' ','T'));
 if(!(te>fe))return;
 box.style.display='';
 if(te-fe>30*60000+999){
  box.innerHTML='<div class="lbl mut">Window analytics skipped — the traced window is longer than the 30-minute Analytics cap.</div>';
  return;}
 box.innerHTML='<div class="row"><h3 style="margin:0" title="Full-node analytics for the traced window — everything on the node, not just this subscriber.">Window analytics <span class="mut">('+esc(from)+' to '+esc(to)+')</span></h3></div>'+
  anaShell(targets,1000);
 const wnodes=[];
 await Promise.all(targets.map(async function(t,i){
  const I=1000+i,st=$('ana-st-'+I),s0=Date.now();
  const rid='w'+s0+'_'+i;
  const tk=setInterval(function(){if(st)st.innerHTML='<span style="color:var(--warn)">◐ running… '+
   Math.round((Date.now()-s0)/1000)+'s</span>';},1000);
  if(st)st.innerHTML='<span style="color:var(--warn)">◐ running… 0s</span>';
  try{
   const sv={};if(t.server)sv[t.category]=t.server;
   const r=await post('/api/analytics',{apps:[t.category],servers:sv,host:t.host,from:from,to:to,rid:rid});
   clearInterval(tk);
   wnodes[i]=((r&&r.nodes)||[])[0]||null;
   renderAnaNode(I,t,wnodes[i]);
  }catch(e){clearInterval(tk);
   if(st)st.innerHTML='<span style="color:var(--err)">✗ '+esc(e.message||'failed')+'</span>';}
 }));
 // persist, LINKED to the saved search (cascade-deleted with it)
 if(linkName&&wnodes.some(Boolean)){
  try{await post('/api/analytics/save',{operator:opName(),from:from,to:to,
    apps:[...new Set(targets.map(t=>t.category))],
    targets:targets.map(t=>({label:t.label,host:t.host,category:t.category,server:t.server})),
    nodes:targets.map(function(t,i){return wnodes[i]||null;}),
    link:linkName});
   refreshAnaPast();if(typeof renderSavedAnalytics==='function')renderSavedAnalytics();
  }catch(e){}}
}
async function refreshAnaPast(){
 const sel=$('ana-past');if(!sel)return;
 try{const j=await api('/api/analytics/list');
  sel.innerHTML='<option value="">(select a saved analytics to re-open)</option>'+
   (j.analytics||[]).map(s=>`<option value="${esc(s.name)}">${esc(s.name)} &middot; ${fmtT(s.mtime)} &middot; ${(s.size/1024).toFixed(1)} KB</option>`).join('');
 }catch(e){/* leave as-is */}}
async function loadAnalyticsByName(name){
 const j=await api('/api/analytics/get?name='+encodeURIComponent(name));
 const p=j.analytics||{};
 _anaSeq++;_anaData={};anaSelReset();
 if(p.from&&$('ana-from'))$('ana-from').value=p.from.replace(' ','T');
 if(p.to&&$('ana-to'))$('ana-to').value=p.to.replace(' ','T');
 const tg=p.targets||[];
 $('ana-out').innerHTML=anaShell(tg);
 tg.forEach((t,i)=>renderAnaNode(i,t,(p.nodes||[])[i]));
 $('ana-stat').textContent='loaded saved analytics · '+(p.from||'?')+' to '+(p.to||'?')+
   (p.operator?(' · by '+p.operator):'');
 const sel=$('ana-past');if(sel)sel.value=name;
}
async function loadPastAnalytics(){
 const sel=$('ana-past');if(!sel||!sel.value)return;
 try{await loadAnalyticsByName(sel.value);}
 catch(e){$('ana-stat').textContent='load failed: '+(e.message||e);}}
function openSavedAnalytics(name){
 show('subsearch');ssMode('ana');
 loadAnalyticsByName(name).catch(function(){});
}
async function renderSavedAnalytics(){
 const box=$('dash-analytics');if(!box)return;
 if(!ST||!ST.show_analytics)return;   // panel hidden by the toggle
 try{const j=await api('/api/analytics/list');const rows=j.analytics||[];
  if(!rows.length){box.innerHTML='<tr><td colspan="7" class="mut">No saved analytics yet — run one in Trace &rsaquo; Trace Remotely &rsaquo; Analytics.</td></tr>';dashSelSync('ana');return;}
  box.innerHTML=rows.map(function(r){return '<tr style="cursor:pointer" title="Open this saved analytics" onclick="openSavedAnalytics(\''+esc(r.name)+'\')">'+
   '<td onclick="event.stopPropagation()"><input type="checkbox" class="dash-ana-ck" value="'+esc(r.name)+'" onclick="dashSelSync(\'ana\')"></td>'+
   '<td>'+esc(fmtT(r.mtime))+'</td>'+
   '<td>'+esc((r.from||'')+(r.to?(' to '+((String(r.to).slice(0,10)===String(r.from||'').slice(0,10))?String(r.to).slice(11):r.to)):''))+'</td>'+
   '<td>'+esc((r.apps||[]).join(', '))+'</td>'+
   '<td>'+((r.ok!=null&&r.nodes!=null)?(r.ok+'/'+r.nodes):'')+'</td>'+
   '<td>'+esc(r.operator||'')+'</td>'+
   '<td style="white-space:nowrap">'+
    '<a class="dl-link" title="Download this saved analytics (.json)" onclick="event.stopPropagation();return dashDl(\'analytics\',\''+esc(r.name)+'\')">download</a>'+
    ' &middot; '+
    '<a class="del-link" title="Delete this saved analytics" onclick="event.stopPropagation();delDashAnalytics(\''+esc(r.name)+'\')">delete</a>'+
   '</td></tr>';}).join('');
 dashSelSync('ana');
 }catch(e){box.innerHTML='<tr><td colspan="7" class="mut">could not load saved analytics</td></tr>';}
}
async function delDashAnalytics(name){
 if(!confirm('Delete this saved analytics?\n\n'+name))return;
 try{await post('/api/analytics/delete',{name:name});renderSavedAnalytics();refreshAnaPast();}
 catch(e){alert('delete failed: '+(e.message||e));}}
async function delPastAnalytics(){
 const sel=$('ana-past');if(!sel||!sel.value)return;
 if(!confirm('Delete this saved analytics?\n\n'+sel.value))return;
 try{await post('/api/analytics/delete',{name:sel.value});sel.value='';refreshAnaPast();}
 catch(e){alert('delete failed: '+(e.message||e));}}
/* ---------- Analytics (remote, per PCRF instance, window <=30 min) ------- */
let anaCats=new Set(),_anaSeq=0;
function renderAnaApps(){const box=$('ana-apps');if(!box||!ST)return;
 // No auto-selection: the user picks the app(s) explicitly.
 box.innerHTML=(ST.categories||[]).map(c=>
  `<span class="chip ${anaCats.has(c)?'on':''}" onclick="tg(anaCats,'${c}',renderAnaApps)">${anaCats.has(c)?'<b class="ck">✓</b> ':''}${esc(c)}</span>`).join('')
  ||'<span class="mut">no apps in inventory — set up hosts first (Servers &amp; Apps)</span>';
 // symptom quick-select (options refresh with state; selection preserved)
 const sy=$('ana-sym');
 if(sy){const cur=sy.value;
  sy.innerHTML='<option value="">(manual app selection)</option>'+
   ((ST.symptoms||[]).map(s=>`<option>${esc(s.label)}</option>`).join(''));
  if([...sy.options].some(o=>o.value===cur))sy.value=cur;}
 anaSrvChips();defWindow('ana-from','ana-to');}
/* ---------- symptom-driven Analytics + GUI symptom editor ---------------- */
function anaSymPick(){
 const v=(($('ana-sym')||{}).value)||'';const info=$('ana-sym-info');
 if(!v){if(info)info.textContent='';return;}
 const s=((ST&&ST.symptoms)||[]).find(x=>x.label===v);if(!s)return;
 const have=(s.apps||[]).filter(a=>(ST.categories||[]).includes(a));
 const miss=(s.apps||[]).filter(a=>!(ST.categories||[]).includes(a));
 anaCats=new Set(have);anaSrv={};renderAnaApps();
 if(info)info.textContent=(s.diagnostics?('hint: '+s.diagnostics):'')+
  (miss.length?((s.diagnostics?' · ':'')+'not in inventory: '+miss.join(', ')):'');
}
let symApps=new Set(),_symOld='';
function symEdit(){const m=$('sym-modal');if(!m)return;
 m.style.display='';symFormReset();symList();}
function symClose(){const m=$('sym-modal');if(m)m.style.display='none';}
function symList(){const tb=$('sym-list');if(!tb)return;
 const rows=(ST&&ST.symptoms)||[];
 tb.innerHTML=rows.map(s=>'<tr><td>'+esc(s.label)+'</td><td>'+esc((s.apps||[]).join(', '))+'</td>'+
  '<td><a class="hit-file" onclick="symLoad(\''+esc(s.label)+'\')">edit</a> · '+
  '<a class="del-link" onclick="symDel(\''+esc(s.label)+'\')">delete</a></td></tr>').join('')
  ||'<tr><td colspan="3" class="mut">no symptoms defined yet — add one below</td></tr>';}
function symChips(){const box=$('sym-apps');if(!box||!ST)return;
 box.innerHTML=(ST.categories||[]).map(c=>
  '<span class="chip '+(symApps.has(c)?'on':'')+'" onclick="tg(symApps,\''+esc(c)+'\',symChips)">'+
  (symApps.has(c)?'<b class="ck">✓</b> ':'')+esc(c)+'</span>').join('')
  ||'<span class="mut">no apps in inventory yet</span>';}
function symFormReset(){_symOld='';symApps=new Set();
 if($('sym-label'))$('sym-label').value='';
 if($('sym-diag'))$('sym-diag').value='';
 if($('sym-formtitle'))$('sym-formtitle').textContent='Add a symptom';
 if($('sym-stat'))$('sym-stat').textContent='';
 symChips();}
function symLoad(label){const s=((ST&&ST.symptoms)||[]).find(x=>x.label===label);if(!s)return;
 _symOld=label;
 symApps=new Set((s.apps||[]).filter(a=>(ST.categories||[]).includes(a)));
 $('sym-label').value=s.label;
 $('sym-diag').value=s.diagnostics||'';
 $('sym-formtitle').textContent='Edit: '+label;
 if($('sym-stat'))$('sym-stat').textContent='';
 symChips();}
async function symSave(){
 const label=($('sym-label').value||'').trim();
 if(!label){$('sym-stat').textContent='enter a name';return;}
 if(!symApps.size){$('sym-stat').textContent='pick at least one application';return;}
 try{await post('/api/symptoms/save',{label:label,apps:[...symApps],
   diagnostics:($('sym-diag').value||'').trim(),old_label:_symOld});
  $('sym-stat').textContent='saved ✓';
  await refresh();symList();symFormReset();
 }catch(e){$('sym-stat').textContent='save failed: '+(e.message||e);}}
async function symDel(label){
 if(!confirm('Delete symptom "'+label+'"?'))return;
 try{await post('/api/symptoms/delete',{label:label});
  await refresh();symList();symFormReset();}
 catch(e){alert('delete failed: '+(e.message||e));}}
/* Instance selection = CHECK CHIPS per instance (PCRF1, PCRF3, ...) with an
   "All" chip; when an app is first selected every instance is checked. */
let anaSrv={};
function _anaSrvList(c){return [...new Set((ST.inventory||[]).filter(r=>r.category===c).map(r=>r.server))]
 .sort((a,b)=>String(a).localeCompare(String(b),undefined,{numeric:true,sensitivity:'base'}));}
/* An instance is shown by the NAME OF THE BOX IT RUNS ON, so the picker reads
   "PCRF instances: alepopcrf1 alepopcrf2" rather than "PCRF1 PCRF2" -- with
   several instances of one app, an invented number tells you nothing about
   which machine you are about to search. The stored label stays the selection
   key everywhere (saved searches, collected run dirs); only the text changes.
   Falls back to the IP, then to the stored label, so a host whose hostname
   never resolved still shows something you can act on. */
function _srvRow(cat,srv){return (ST.inventory||[]).filter(
  r=>r.category===cat&&r.server===srv)[0]||null;}
function srvName(cat,srv){const r=_srvRow(cat,srv);if(!r)return srv;
 return ((r.hostname||'').split('.')[0])||r.host||srv;}
function srvTitle(cat,srv){const r=_srvRow(cat,srv);if(!r)return srv;
 const bits=[];
 if(r.hostname)bits.push(r.hostname);
 if(r.host)bits.push(r.host);
 if(srv&&srv!==srvName(cat,srv))bits.push('inventory label: '+srv);
 if(r.path)bits.push(r.path);
 return bits.join(' \u00b7 ');}
/* "All" is a MODE chip: empty selection = All (default). Picking an instance
   unticks All and selects just the picks; clicking All clears the picks. */
function anaSrvChips(){const box=$('ana-servers');if(!box||!ST)return;
 Object.keys(anaSrv).forEach(function(c){if(!anaCats.has(c))delete anaSrv[c];});
 const blocks=[...anaCats].map(function(c){
  const servers=_anaSrvList(c);
  if(servers.length<=1){delete anaSrv[c];return '';}
  const sel=anaSrv[c]||(anaSrv[c]=new Set());          // empty = All (default)
  [...sel].forEach(function(s){if(servers.indexOf(s)<0)sel.delete(s);});
  const allOn=(sel.size===0);
  return '<div class="row"><span class="lbl" style="font-weight:700">'+esc(c)+' instances</span>'+
   '<span class="chip '+(allOn?'on':'')+'" title="analyse every instance" onclick="anaSrvAll(\''+esc(c)+'\')">'+(allOn?'<b class="ck">✓</b> ':'')+'All</span>'+
   servers.map(s=>'<span class="chip '+(sel.has(s)?'on':'')+'" title="'+escA(srvTitle(c,s))+'" onclick="anaSrvTg(\''+esc(c)+'\',\''+esc(s)+'\')">'+(sel.has(s)?'<b class="ck">✓</b> ':'')+esc(srvName(c,s))+'</span>').join('')+
   '</div>';
 }).filter(Boolean);
 box.innerHTML=blocks.join('');}
function anaSrvAll(c){anaSrv[c]=new Set();anaSrvChips();}
function anaSrvTg(c,s){const sel=anaSrv[c]||(anaSrv[c]=new Set());
 sel.has(s)?sel.delete(s):sel.add(s);anaSrvChips();}
function anaQuick(min){
 // Quick ranges are computed from the SERVER clock (= the NE/customer tz).
 const now=(ST&&ST.server_now)?ST.server_now:null;let d;
 if(now){const p=now.split(/[-T:]/);d=new Date(+p[0],+p[1]-1,+p[2],+p[3],+p[4],+(p[5]||0));}
 else d=new Date();
 const f=new Date(d.getTime()-min*60000);
 const z=n=>String(n).padStart(2,'0');
 const fmt=x=>x.getFullYear()+'-'+z(x.getMonth()+1)+'-'+z(x.getDate())+'T'+z(x.getHours())+':'+z(x.getMinutes())+':'+z(x.getSeconds());
 if($('ana-from'))$('ana-from').value=fmt(f);
 if($('ana-to'))$('ana-to').value=fmt(d);}
let _anaRids={};
function anaStop(rid,i){
 post('/api/analytics/stop',{rid:rid}).catch(function(){});
 const st=$('ana-st-'+i);
 if(st)st.innerHTML='<span style="color:var(--err)">✗ stopping…</span>';
 return false;}
function anaStopAll(){
 Object.keys(_anaRids).forEach(function(rid){anaStop(rid,_anaRids[rid]);});
 if($('ana-stat'))$('ana-stat').textContent='stopping…';}
function clearAnalytics(){_anaSeq++;_anaData={};_anaRids={};anaSelReset();
 if($('ana-out'))$('ana-out').innerHTML='';
 if($('ana-stop'))$('ana-stop').style.display='none';
 if($('ana-stat'))$('ana-stat').textContent='';}
function anaSelReset(){Object.keys(_chartSel).forEach(function(k){
 if(k.indexOf('ana_')===0)delete _chartSel[k];});}
async function doAnalytics(){
 const apps=[...anaCats];
 if(!apps.length){$('ana-stat').textContent='select at least one application';return;}
 const from=(($('ana-from')||{}).value||'').replace('T',' '),to=(($('ana-to')||{}).value||'').replace('T',' ');
 if(!from||!to){$('ana-stat').textContent='set From and To (max 30 minutes)';return;}
 const fe=Date.parse(from.replace(' ','T')),te=Date.parse(to.replace(' ','T'));
 if(!(te>fe)){$('ana-stat').textContent='To must be after From';return;}
 if(te-fe>30*60000+999){$('ana-stat').textContent='window is '+Math.round((te-fe)/60000)+
   ' min — Analytics is capped at 30 minutes to keep the load on the production nodes low';return;}
 const servers={};
 for(const c of apps){const sel=anaSrv[c];
  if(sel&&sel.size)servers[c]=[...sel];}   // picks -> subset; empty = All
 const btn=$('ana-run');if(btn){btn.disabled=true;btn.textContent='Running…';}
 $('ana-out').innerHTML='';$('ana-stat').textContent='resolving nodes…';
 _anaData={};
 const seq=++_anaSeq;
 let targets;
 try{const tr=await post('/api/subsearch/targets',{apps:apps,servers:servers});targets=tr.targets||[];}
 catch(e){$('ana-stat').textContent='error: '+(e.message||e);if(btn){btn.disabled=false;btn.textContent='Run analytics';}return;}
 if(!targets.length){$('ana-stat').textContent='no nodes for the selected app(s) — set up hosts first';
  if(btn){btn.disabled=false;btn.textContent='Run analytics';}return;}
 _anaData={};anaSelReset();
 $('ana-out').innerHTML=anaShell(targets);
 $('ana-stat').textContent='running on '+targets.length+' node(s) · window '+from+' to '+to;
 const t0=Date.now();let done=0;
 if($('ana-stop'))$('ana-stop').style.display='';
 _anaRids={};
 const runOne=async function(t,i){
  const st=$('ana-st-'+i);const s0=Date.now();
  const rid='r'+seq+'_'+i+'_'+Date.now();
  _anaRids[rid]=i;
  // live NE resource readout while the scan runs (overall CPU + the agent
  // process's CPU/memory), refreshed every 3 s over a quick ssh sample
  let statTxt='',statBusy=false;
  const pollStat=async function(){
   if(statBusy)return;statBusy=true;
   try{const s=await post('/api/analytics/stat',{rid:rid});
    if(s&&s.running){const b2=[];
     if(s.cpu!=null)b2.push('NE CPU '+s.cpu+'%');
     if(s.agent_cpu!=null)b2.push('agent CPU '+s.agent_cpu+'% · agent mem '+
      (s.agent_mem_mb!=null?s.agent_mem_mb:0)+' MB');
     else b2.push('agent: preparing (listing/copying files)');
     statTxt=b2.join(' · ');}
   }catch(e){}
   statBusy=false;};
  const badge=function(){return (statTxt?('<span class="mut">'+esc(statTxt)+'</span> · '):'')+
   '<span style="color:var(--warn)">◐ running… '+
   Math.round((Date.now()-s0)/1000)+'s</span> <a href="#" onclick="return anaStop(\''+rid+'\','+i+')" '+
   'style="color:var(--err);text-decoration:underline">stop</a>';};
  const tk=setInterval(function(){if(st)st.innerHTML=badge();},1000);
  const stk=setInterval(pollStat,3000);
  setTimeout(pollStat,600);
  if(st)st.innerHTML=badge();
  try{
   const sv={};if(t.server)sv[t.category]=t.server;
   const r=await post('/api/analytics',{apps:[t.category],servers:sv,host:t.host,from:from,to:to,rid:rid});
   clearInterval(tk);clearInterval(stk);delete _anaRids[rid];if(seq!==_anaSeq)return;
   renderAnaNode(i,t,((r&&r.nodes)||[])[0]);
  }catch(e){clearInterval(tk);clearInterval(stk);delete _anaRids[rid];if(seq!==_anaSeq)return;
   if(st)st.innerHTML='<span style="color:var(--err)">✗ '+esc(e.message||'failed')+'</span>';}
  done++;
  $('ana-stat').textContent=done<targets.length?('running… '+done+'/'+targets.length+' node(s) done')
    :('done in '+Math.round((Date.now()-t0)/1000)+'s · '+targets.length+' node(s)');
 };
 await Promise.all(targets.map(runOne));
 if(btn){btn.disabled=false;btn.textContent='Run analytics';}
 if($('ana-stop'))$('ana-stop').style.display='none';
 // Auto-save the run (window + per-node results) so it can be re-opened from
 // "Past analytics" -- same convention as saved Subscriber Searches.
 if(seq===_anaSeq&&Object.keys(_anaData).length){
  const op=opName();
  try{
   await post('/api/analytics/save',{operator:op,from:from,to:to,apps:apps,
    targets:targets.map(t=>({label:t.label,host:t.host,category:t.category,server:t.server})),
    nodes:targets.map((t,i)=>((_anaData[i]||{}).n)||null)});
   refreshAnaPast();
  }catch(e){/* non-fatal: results stay on screen */}
 }
}
const ANA_KEYS=['TotalQTime','TotalTime','ProcessTime','ET','IT','LT'];
function anaTgl(i){const e=$('ana-det-'+i);if(e)e.style.display=(e.style.display==='none'?'':'none');return false;}
/* Peer -> group: dpi01.protei.com -> DPI, kinugw3.huawei.com -> UGW; anything
   else falls back to its alphabetic hostname prefix (uppercased). */
function anaPeerGroup(p){
 const s=String(p).toLowerCase();
 if(s.indexOf('dpi')>=0)return 'DPI';
 if(s.indexOf('ugw')>=0)return 'UGW';
 const m=s.match(/^([a-z]+)/);return m?m[1].toUpperCase():'OTHER';
}
/* One-line expert conclusion per node, so an L1 reads the verdict before the
   charts: peak TotalTime + when, error count + worst minute, non-2001 codes. */
function anaInsight(d,off,cat){
 cat=cat||'';
 const stats=d.stats||[];
 let n=0,s=0,peak=null;                        // peak=[sec,avg,maxInThatSec]
 stats.forEach(function(e){const v=e[1].TotalTime;if(!v)return;
  const a=v[1]/v[0];n+=v[0];s+=v[1];
  if(!peak||a>peak[1])peak=[e[0],a,v[3]];});
 const fmt=function(sec){const dd=new Date(sec*1000+off),z=x=>String(x).padStart(2,'0');
  return z(dd.getUTCHours())+':'+z(dd.getUTCMinutes())+':'+z(dd.getUTCSeconds());};
 const rc=d.result_codes||{};
 const bad=Object.keys(rc).filter(c=>c!=='2001');
 const badN=bad.reduce((a,c)=>a+rc[c],0);
 const errs=d.errors_total||0;
 // per-operation issues (FACADE APIs / EMS commands): slowest + lowest success
 const oparts=[];let opIssue=false;
 const opsIns=function(ops,label,isOK){
  const keys=Object.keys(ops||{});if(!keys.length)return;
  let slow=null,worst=null;
  keys.forEach(function(k){const e=ops[k];const avg=e[1]/e[0];
   if(e[0]>=5&&(!slow||avg>slow.a))slow={k:k,a:avg};
   const codes=e[4]||{};let ok=0;
   Object.keys(codes).forEach(function(c){if(isOK(c))ok+=codes[c];});
   const p=e[0]?ok/e[0]:1;
   if(e[0]>=5&&p<1&&(!worst||p<worst.p))worst={k:k,p:p,n:e[0]};});
  if(worst){opIssue=true;
   oparts.push(label+' lowest success: '+worst.k+' ('+(Math.round(worst.p*1000)/10)+'% of '+worst.n+')');}
  if(slow)oparts.push(label+' slowest: '+slow.k+' (avg '+fmtMs(Math.round(slow.a))+')');
 };
 opsIns(d.api_ops,(cat?cat+' ':'')+'API',function(c){return String(c).charAt(0)==='2';});
 opsIns(d.ems_ops,(cat||'EMS')+' command',function(c){return c==='0';});
 // slow EMS API calls (>1 s) -- the "recharge took seconds" case
 let _se=null,_sn=0;
 Object.keys(d.ems_ops||{}).forEach(function(k){
  // new agents emit DelegateHandler-only plain keys; old saves carry suffixes
  if(k.indexOf('[')>=0&&k.indexOf('[DelegateHandler]')<0)return;
  const e=d.ems_ops[k];
  if(e[3]>=1000){_sn+=1;if(!_se||e[3]>_se.mx)_se={k:k.replace('  [DelegateHandler]',''),mx:e[3]};}});
 if(_se){opIssue=true;
  oparts.push(_sn+' '+(cat||'EMS')+' API(s) exceeded 1 s (worst: '+_se.k+' max '+fmtMs(_se.mx)+')');}
 // slow FACADE APIs (>1 s) -- e.g. the recharge offer POST taking seconds
 let _sf=null,_fn=0;
 Object.keys(d.api_ops||{}).forEach(function(k){const e=d.api_ops[k];
  if(e[3]>=1000){_fn+=1;if(!_sf||e[3]>_sf.mx)_sf={k:k,mx:e[3]};}});
 if(_sf){opIssue=true;
  oparts.push(_fn+' '+(cat||'HTTP')+' API(s) exceeded 1 s (worst: '+_sf.k+' max '+fmtMs(_sf.mx)+')');}
 const nOps=Object.keys(d.api_ops||{}).length+Object.keys(d.ems_ops||{}).length;
 if(!n&&!errs&&!badN&&!nOps)return{cls:'mut',txt:'No diameter traffic and no errors in this window.'};
 if(!errs&&!badN&&!opIssue&&!d.cov_short)return{cls:'ok',txt:'✓ Healthy: '+
  (n?(n+' transaction(s), avg TotalTime '+fmtUs(Math.round(s/n))+
   (peak?(', peak '+fmtUs(peak[2])+' at '+fmt(peak[0])):'')+'; '):'')+
  (nOps?(nOps+' operation type(s), all successful; '):'')+
  (n?'all Result-Codes success (2001); ':'')+'no errors.'};
 const parts=[];
 if(d.cov_short)parts.push('DATA COVERAGE ENDS '+d.cov_short.end+' — the last '+
  Math.round(d.cov_short.gap_s/60)+' min of the window is MISSING on the NE side (details lists per-file coverage)');
 if(peak)parts.push('TotalTime peak '+fmtUs(peak[2])+' at '+fmt(peak[0]));
 if(errs){const eps=d.errors_per_sec||{};const epm={};
  Object.keys(eps).forEach(function(k){const m=k.slice(11,16);epm[m]=(epm[m]||0)+eps[k];});
  let bm=null;Object.keys(epm).forEach(function(m){if(bm===null||epm[m]>epm[bm])bm=m;});
  const kk=d.errors_by_kind||[];
  parts.push(errs+' error/exception line(s)'+(bm?(' — worst minute '+bm+' with '+epm[bm]):'')+
   (kk.length?(' — top: '+String(kk[0][0]).slice(0,50)+' ('+kk[0][1]+')'):''));}
 if(badN){
  // name the worst offending peer, if the agent reported per-peer codes
  let wp=null,wn=0;const rp=d.rc_peers||{};
  Object.keys(rp).forEach(function(p){let x=0;
   Object.keys(rp[p]).forEach(function(c){if(c!=='2001')x+=rp[p][c];});
   if(x>wn){wn=x;wp=p;}});
  parts.push(badN+' non-success Result-Code(s): '+
   bad.sort((a,b)=>rc[b]-rc[a]).map(c=>c+' '+(RC_NAMES[c]||'')+': '+rc[c]).join(', ')+
   (wp?(' — mostly toward '+wp):''));
 }
 return{cls:'warn',txt:'⚠ '+parts.concat(oparts).join(' · ')};
}
function anaSummary(stats){
 // stats: [[sec,{k:[n,sum,min,max]}],...] -> exact min/avg/max per metric;
 // p95 is over the per-second averages (marked * in the table).
 const out=[];
 ANA_KEYS.forEach(function(k){
  let n=0,s=0,mn=null,mx=null;const avgs=[];
  stats.forEach(function(e){const v=e[1][k];if(!v)return;
   n+=v[0];s+=v[1];
   if(mn==null||v[2]<mn)mn=v[2];if(mx==null||v[3]>mx)mx=v[3];
   avgs.push(v[1]/v[0]);});
  if(!n)return;
  avgs.sort((a,b)=>a-b);
  out.push({k:k,n:n,min:mn,avg:Math.round(s/n),
   p95:Math.round(avgs[Math.min(avgs.length-1,Math.floor(avgs.length*0.95))]),max:mx});});
 return out;}
// Node results are kept per second exactly as the agent returns them; the
// 1 s / 1 min toggle only RE-BUCKETS in the browser (no re-scan on the NE).
let _anaData={};
function anaMerge(stats,step,keys){
 keys=keys||ANA_KEYS;
 if(step<=1)return stats;
 const out={};
 stats.forEach(function(e){const b=Math.floor(e[0]/step)*step;
  const m=out[b]||(out[b]={});
  keys.forEach(function(k){const v=e[1][k];if(!v)return;
   const t=m[k];
   if(!t)m[k]=[v[0],v[1],v[2],v[3]];
   else{t[0]+=v[0];t[1]+=v[1];if(v[2]<t[2])t[2]=v[2];if(v[3]>t[3])t[3]=v[3];}});});
 return Object.keys(out).map(Number).sort((a,b)=>a-b).map(b=>[b,out[b]]);
}
function anaGran(i,g){if(_anaData[i]){_anaData[i].gran=g;anaDraw(i);}}
/* One line per API/command with click-to-isolate; buckets are the agent's
   per-second [n,sum,min,max], re-bucketed by the granularity toggle. */
function anaSeriesChart(i,suffix,est,step,off,xr,span,glbl,title,yLabel,mode){
 if(!est||est.length<2)return '';
 const rate=(mode==='rate');   // 'rate' = calls/second (TPS); default = PEAK ms
 const tot={};est.forEach(function(e){Object.keys(e[1]).forEach(function(k){tot[k]=(tot[k]||0)+e[1][k][0];});});
 const cmds=Object.keys(tot).sort((a,b)=>tot[b]-tot[a]);
 // 10 visually DISTINCT hues (tab10): no two greens side by side
 const PAL=['#d62728','#1f77b4','#2ca02c','#ff7f0e','#9467bd','#8c564b','#e377c2','#bcbd22','#17becf','#7f7f7f'];
 const use=cmds.slice(0,10);
 const short=function(k){if(k.length<=34)return k;
  const p=k.split('/');return p[0].split(' ')[0]+' …/'+p.slice(-3).join('/');};
 const series=use.map(function(k,x){return {k:k,c:PAL[x%PAL.length],lbl:short(k)};});
 const key='ana_'+i+'_'+suffix;
 _chartRedraw[key]=function(){anaDraw(i);};
 const sel=_chartSel[key];
 const m=anaMerge(est,step,use);
 // Values are NOT averaged away: value charts plot each bucket's MAX, so a
 // 66 ms spike stays visible (and hover-correct) in the 1-min view too.
 const epts=m.map(function(e){const o={t:e[0]*1000+off};
  use.forEach(function(k){const v=e[1][k];if(v)o[k]=rate
   ?Math.round(v[0]/step*10)/10
   :v[3];});return o;});
 let ym=0;est.forEach(function(e){(sel?[sel]:use).forEach(function(k){
  const v=e[1][k];if(v){const a=rate?v[0]:v[3];if(a>ym)ym=a;}});});
 let out='<div style="height:8px"></div>'+svgChart(epts,series,
  title+' — '+glbl+(rate?' rate':' peak'),span,yLabel,
  Object.assign({key:key,fmt:(rate?'tps':'ms'),ymax:ym,pR:230},xr));
 if(cmds.length>use.length)out+='<div class="lbl mut">charting the top '+use.length+' of '+cmds.length+' APIs by call count — the full list is in the table below</div>';
 return out;
}
/* ---- error-record filtering (per node card) ------------------------------ */
function _anaErrSig(line){
 let m=(line||'').match(/\b([A-Za-z_$][A-Za-z0-9_$.]*(?:Exception|Error))\b/);
 if(m)return m[1].split('.').pop();
 m=(line||'').match(/\b(FATAL|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b[\s:-]*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)/);
 if(m){const t=m[2].split('.');return m[1]+' '+t.slice(-2).join('.');}
 let s=(line||'').replace(/\[[^\]]*\]/g,' ')
  .replace(/\d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2}[.,]?\d*/g,'')
  .replace(/\d{2}[:\/]\d{2}[:\/]\d{2,4}[ ,]?\d{2}:\d{2}:\d{2}[.,]?\d*/g,'')
  .replace(/\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}[.,]?\d*/g,'')
  .replace(/\d+/g,'#').replace(/[#'"()=\s:,.\-]+/g,' ').trim();
 if(s.length>80)s=s.slice(0,80).split(' ').slice(0,-1).join(' ');
 return s||'(unclassified)';}
function anaErrSel(i,q,fromInput){const en=_anaData[i];if(!en)return false;
 en.errq=(q==null?'':String(q));
 if(!fromInput){const inp=$('ana-errq-'+i);if(inp)inp.value=en.errq;}
 anaErrRows(i);return false;}
function anaErrRows(i){const en=_anaData[i];if(!en)return;
 const d=(en.n&&en.n.data)||{};const errs=d.errors||[];
 const tb=$('ana-errb-'+i);if(!tb)return;
 const q=(en.errq||'').trim(),ql=q.toLowerCase();
 if(!en._sigs)en._sigs=errs.map(e=>_anaErrSig(e.line));
 const rows=[];
 for(let x=0;x<errs.length;x++){const e=errs[x];
  if(q){
   const okT=(e.t||'').indexOf(q)===0||(e.t||'').slice(11,16)===q;   // minute / prefix
   const okL=(e.line||'').toLowerCase().indexOf(ql)>=0;              // free text
   const okS=en._sigs[x]===q;                                        // distinct name
   if(!(okT||okL||okS))continue;}
  rows.push('<tr><td style="white-space:nowrap">'+esc(e.t||'')+'</td><td style="white-space:nowrap">'+esc(e.f||'')+
   '</td><td style="word-break:break-all">'+esc(e.line||'')+'</td></tr>');}
 tb.innerHTML=rows.join('')||('<tr><td colspan="3" class="mut">no listed records match'+
  (d.errors_truncated?(' — note: only the first '+errs.length+' of '+d.errors_total+' records were retrieved'):'')+'</td></tr>');
 const cn=$('ana-errn-'+i);
 if(cn)cn.textContent='showing '+rows.length+' of '+errs.length+
  (d.errors_truncated?(' listed ('+d.errors_total+' total in window)'):'');
}
function anaErrTrace(i){const en=_anaData[i];if(!en)return;
 const d=(en.n&&en.n.data)||{};const q=(en.errq||'').trim();
 // Pre-fill Remote Log Trace so the FULL surrounding logs can be pulled from
 // the NE: window = the picked minute (or the whole analytics window),
 // Match = the text filter (or error|exception).
 let f=(d.from||''),t=(d.to||'');
 const m=q.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2})$/);
 if(m){f=m[1]+':00';
  const dt=new Date(Date.parse(m[1].replace(' ','T')+':00Z')+60000);
  const z=n=>String(n).padStart(2,'0');
  t=dt.getUTCFullYear()+'-'+z(dt.getUTCMonth()+1)+'-'+z(dt.getUTCDate())+' '+
    z(dt.getUTCHours())+':'+z(dt.getUTCMinutes())+':00';}
 if($('ss-from')&&f)$('ss-from').value=f.replace(' ','T');
 if($('ss-to')&&t)$('ss-to').value=t.replace(' ','T');
 // Build a Match REGEX that actually hits the raw lines: distinct-error
 // names are derived signatures ("INFO RestUtil.getDataPassDetails"), while
 // the real line carries the full package path between the level and the
 // class -- so LEVEL name.sig becomes  LEVEL.*Class\.method
 const reEsc=function(x){return String(x).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');};
 let pat;
 if(m||!q)pat='error|exception';
 else{
  const jm=q.match(/^(FATAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE)\s+(\S+)$/);
  pat=jm?(jm[1]+'.*'+reEsc(jm[2])):reEsc(q);
 }
 if($('ss-match'))$('ss-match').value=pat;
 if($('ss-pat'))$('ss-pat').value='';
 ssMode('trace');
 if($('ss-stat'))$('ss-stat').textContent='pre-filled from Analytics — pick the application/instance and press Search';
}
function renderAnaNode(i,t,n){_anaData[i]={t:t,n:n,gran:'sec'};anaDraw(i);}
function anaDraw(i){
 const en=_anaData[i];if(!en)return;
 const t=en.t,n=en.n;
 const st=$('ana-st-'+i),body=$('ana-body-'+i);if(!body)return;
 if(!n||(!n.ok&&!n.data)){
  if(st)st.innerHTML='<span style="color:var(--err)">✗ '+esc((n&&n.error)||'no data')+'</span>';
  if(n&&n.diag&&n.diag.length)body.innerHTML=
   '<div class="mut" style="font-size:11px;white-space:pre-wrap">'+esc(n.diag.join('\n'))+'</div>';
  return;}
 const d=n.data||{};
 const step=en.gran==='min'?60:1;
 const glbl=en.gran==='min'?'per-minute':'per-second';
 const stats=anaMerge(d.stats||[],step);
 // Re-base NE epochs to "server wall-clock encoded as UTC ms" so the X-axis
 // tick labels show the SERVER time whatever the browser's timezone is.
 const baseUtc=Date.parse(((d.from||'').replace(' ','T'))+'Z');
 const off=(d.from_epoch!=null&&baseUtc)?(baseUtc-d.from_epoch*1000)
   :((stats.length&&baseUtc)?(baseUtc-stats[0][0]*1000):0);
 const pts=stats.map(function(e){const o={t:e[0]*1000+off};
  ANA_KEYS.forEach(function(k){const v=e[1][k];if(v)o[k]=v[3];});return o;});   // bucket MAX, never averaged away
 if(st)st.innerHTML='<span style="color:var(--ok)">✓ done · '+(d.samples||0)+' sample(s) · '+
   (d.errors_total||0)+' error line(s)</span>';
 let h='';
 // Expert conclusion first -- an L1 reads the verdict before the charts.
 const ins=anaInsight(d,off,((en.t||{}).category)||'');
 h+='<div class="lbl" style="margin:2px 0 8px;padding:7px 10px;border-left:3px solid var(--'+ins.cls+
   ');background:rgba(128,128,128,.07);border-radius:4px">'+esc(ins.txt)+'</div>';
 // ---- diameter [EXT STATS] charts + summary --------------------------------
 h+='<div class="row modesel" style="margin:0 0 4px;gap:6px">'+
  '<span class="lbl" title="Data is captured per second on the NE; 1 min re-buckets it in your browser — no re-scan.">Granularity</span>'+
  '<button class="btn sec'+(step===1?' act':'')+'" onclick="anaGran('+i+',\'sec\')">1 s</button>'+
  '<button class="btn sec'+(step===60?' act':'')+'" onclick="anaGran('+i+',\'min\')">1 min</button></div>';
 // Shared by ALL charts on this card (diameter, EMS, FACADE) -- MUST be
 // declared before the diameter block: an EMS-only node has no [EXT STATS]
 // samples, and the per-API charts still need the window frame + caption.
 const xr={};
 if(d.from_epoch!=null)xr.xmin=d.from_epoch*1000+off;
 if(d.to_epoch!=null)xr.xmax=d.to_epoch*1000+off;
 const span='time frame · '+esc((d.from||'').slice(11))+' → '+esc((d.to||'').slice(11));
 if(pts.length>=2){
  const times=[{k:'TotalQTime',c:'#f39c12'},{k:'TotalTime',c:'#e74c3c'},{k:'ProcessTime',c:'#3498db'}];
  const queues=[{k:'ET',c:'#27ae60'},{k:'IT',c:'#8e44ad'},{k:'LT',c:'#16a085'}];
  const kT='ana_'+i+'_t',kQ='ana_'+i+'_q';
  _chartRedraw[kT]=_chartRedraw[kQ]=function(){anaDraw(i);};
  // CONSISTENT axes: Y is computed from the per-SECOND data (so switching
  // 1 s <-> 1 min never rescales), X spans the requested window itself.
  const ymaxFor=function(keys){let m=0;(d.stats||[]).forEach(function(e){
   keys.forEach(function(k){const v=e[1][k];if(v&&v[3]>m)m=v[3];});});return m;};
  const selT=_chartSel[kT],selQ=_chartSel[kQ];
  h+=svgChart(pts,times,'TotalTime / ProcessTime / TotalQTime — '+glbl+' peak',span,'time',
   Object.assign({key:kT,fmt:'us',ymax:ymaxFor(selT?[selT]:times.map(s=>s.k))},xr));
  h+='<div style="height:8px"></div>'+svgChart(pts,queues,'ET / IT / LT — '+glbl+' peak',span,'queue time',
   Object.assign({key:kQ,fmt:'us',ymax:ymaxFor(selQ?[selQ]:queues.map(s=>s.k))},xr));
  const sum=anaSummary(d.stats||[]);
  h+='<table class="stbl" style="margin-top:10px"><thead><tr><th>Metric</th><th>Samples</th><th>Min</th><th>Avg</th><th>p95*</th><th>Max</th></tr></thead><tbody>'+
   sum.map(r=>'<tr><td>'+r.k+'</td><td>'+r.n+'</td><td>'+fmtUs(r.min)+'</td><td>'+fmtUs(r.avg)+'</td><td>'+fmtUs(r.p95)+'</td><td>'+fmtUs(r.max)+'</td></tr>').join('')+
   '</tbody></table><div class="lbl mut">*p95 of the per-second averages</div>';
  // diameter TPS: the per-second [EXT STATS] sample count IS the CCR rate
  const dTps=(d.stats||[]).filter(function(e){return e[1].TotalTime;})
   .map(function(e){const n0=e[1].TotalTime[0];return [e[0],{'CCR transactions':[n0,n0,n0,n0]}];});
  h+=anaSeriesChart(i,'dt',dTps,step,off,xr,span,glbl,
   'Diameter TPS (CCR transactions)','TPS','rate');
 }else if((d.samples||0)>0)h+='<div class="mut">not enough diameter [EXT STATS] samples to chart</div>';
 // (EMS/FACADE-only nodes: no diameter placeholder noise)
 // ---- per-application performance charts: one line per API, legend click
 // isolates a single API (or shows all). EMS uses Class=DelegateHandler (the
 // FINAL timing of each call); FACADE uses [ Response ] Time : N (ms). --------
 const _cat=((en.t||{}).category)||'';
 const _cmdL=_cat||'EMS', _apiL=_cat||'HTTP';
 h+=anaSeriesChart(i,'e',d.ems_stats||[],step,off,xr,span,glbl,
  _cmdL+' API processing time (per API)','processing time');
 h+=anaSeriesChart(i,'et',d.ems_stats||[],step,off,xr,span,glbl,
  _cmdL+' API TPS (per API)','TPS','rate');
 h+=anaSeriesChart(i,'f',d.api_stats||[],step,off,xr,span,glbl,
  _apiL+' HTTP API response time (per API)','response time');
 h+=anaSeriesChart(i,'ft',d.api_stats||[],step,off,xr,span,glbl,
  _apiL+' HTTP API TPS (per API)','TPS','rate');
 // ---- Result-Code distribution (only when diameter answers exist -- an
 // EMS/FACADE-only node has no Result-Codes and gets no empty placeholder) ---
 const rc=Object.entries(d.result_codes||{}).sort((a,b)=>b[1]-a[1]);
 const rtot=rc.reduce((a,e)=>a+e[1],0);
 if(rc.length||d.rc_unparsed){
 h+='<div class="lbl" style="margin-top:12px"><b>Result-Code distribution</b> <span class="mut">('+rtot+' answer(s) in the window)</span></div>';
 h+=rc.length?('<table class="stbl"><thead><tr><th>Result-Code</th><th>Meaning (RFC 6733 / 4006)</th><th>Count</th><th>%</th></tr></thead><tbody>'+
   rc.map(e=>'<tr><td>'+esc(e[0])+'</td><td>'+esc(rcName(e[0]))+'</td><td>'+e[1]+'</td><td>'+
    (rtot?(Math.round(e[1]*1000/rtot)/10):0)+'%</td></tr>').join('')+'</tbody></table>')
  :'<div class="mut">no Result-Code found in this window'+
    (d.rc_unparsed?(' — '+d.rc_unparsed+' line(s) mention it in an unrecognised format (see details below)'):'')+'</div>';
 }
 // ---- Result-Code by peer group (DPI / UGW / ...) and per peer -------------
 const rp=d.rc_peers||{};
 const peers=Object.keys(rp);
 if(peers.length){
  const gsum={};
  peers.forEach(function(p){const g=anaPeerGroup(p);const t=gsum[g]||(gsum[g]={});
   Object.keys(rp[p]).forEach(function(c){t[c]=(t[c]||0)+rp[p][c];});});
  const row=function(name,codes){
   const tot=Object.keys(codes).reduce((a,c)=>a+codes[c],0);
   const okp=tot?Math.round((codes['2001']||0)*1000/tot)/10:0;
   // readable: "2001 DIAMETER_SUCCESS: 15504" one per line (no multiply sign)
   const lst=Object.keys(codes).sort((a,b)=>codes[b]-codes[a])
    .map(c=>esc(c)+' '+esc(rcName(c))+': <b>'+codes[c]+'</b>').join('<br>');
   return {name:name,tot:tot,okp:okp,lst:lst};};
  const mk=function(title,col,items){
   items.sort((a,b)=>b.tot-a.tot);
   return '<div class="lbl" style="margin-top:10px"><b>'+title+'</b></div>'+
    '<table class="stbl"><thead><tr><th>'+col+'</th><th>Answers</th><th>Result-Codes</th><th>Success %</th></tr></thead><tbody>'+
    items.map(r=>'<tr><td style="white-space:nowrap">'+esc(r.name)+'</td><td>'+r.tot+'</td><td>'+r.lst+
     '</td><td'+(r.okp<100?' style="color:var(--warn)"':'')+'>'+r.okp+'%</td></tr>').join('')+
    '</tbody></table>';};
  h+=mk('Result-Code by peer group','Group',Object.keys(gsum).map(g=>row(g,gsum[g])));
  h+=mk('Result-Code by peer','Peer',peers.map(p=>row(p,rp[p])));
 }
 // ---- per-operation performance: FACADE APIs / EMS commands ----------------
 const opsTable=function(title,ops,names,isOK){
  const keys=Object.keys(ops||{});if(!keys.length)return '';
  const rows=keys.map(function(k){const e=ops[k];
   const codes=e[4]||{};
   const okn=Object.keys(codes).reduce(function(a,c){return a+(isOK(c)?codes[c]:0);},0);
   const cl=Object.keys(codes).sort((a,b)=>codes[b]-codes[a])
    .map(c=>(names&&names[c]?(esc(names[c])+' ('+esc(c)+')'):esc(c))+': <b>'+codes[c]+'</b>').join('<br>');
   return {k:k,n:e[0],avg:e[1]/e[0],mn:e[2],mx:e[3],cl:cl,
    okp:e[0]?Math.round(okn*1000/e[0])/10:0};});
  rows.sort((a,b)=>b.n-a.n);
  return '<div class="lbl" style="margin-top:12px"><b>'+title+'</b> <span class="mut">('+rows.length+' distinct)</span></div>'+
   '<div style="max-height:340px;overflow:auto;border:1px solid var(--line);border-radius:6px">'+
   '<table class="stbl" style="margin:0"><thead><tr><th>Operation</th><th>Calls</th><th>Min</th><th>Avg</th><th>Max</th><th>Codes</th><th>Success %</th></tr></thead><tbody>'+
   rows.map(r=>'<tr><td>'+esc(r.k)+'</td><td>'+r.n+'</td><td>'+fmtMs(r.mn)+'</td><td>'+fmtMs(Math.round(r.avg*10)/10)+'</td><td>'+fmtMs(r.mx)+'</td><td>'+r.cl+
    '</td><td'+(r.okp<100?' style="color:var(--warn)"':'')+'>'+r.okp+'%</td></tr>').join('')+
   '</tbody></table></div>';};
 h+=opsTable(_apiL+' HTTP API performance (per API, ids collapsed to #)',d.api_ops,null,
  function(c){return String(c).charAt(0)==='2';});
 h+=opsTable(_cmdL+' command performance (final DelegateHandler records)',d.ems_ops,d.op_code_names||{},
  function(c){return c==='0';});
 // ---- errors / exceptions from the server logs ------------------------------
 const errs=d.errors||[];
 h+='<div class="lbl" style="margin-top:12px" title="error / exception matched case-insensitively in every scanned file, diameter.log included; zero-counter lines like \'errors: 0\' are ignored"><b>Errors / exceptions</b> <span class="mut">('+
   (d.errors_total||0)+' in this window'+(d.errors_truncated?(' — listing the first '+errs.length):'')+')</span></div>';
 // Distinct error names (exact counts from the agent; fallback: derive from
 // the listed entries when talking to an older agent).
 let kinds=d.errors_by_kind||null;
 if((!kinds||!kinds.length)&&errs.length){const kt={};errs.forEach(function(er){
  const ks=_anaErrSig(er.line);
  if(ks)kt[ks]=(kt[ks]||0)+1;});
  kinds=Object.keys(kt).map(k=>[k,kt[k]]).sort((a,b)=>b[1]-a[1]).slice(0,30);}
 if(kinds&&kinds.length){
  h+='<div class="lbl mut" style="margin:4px 0 2px" title="Grouped by exception class or normalised message. Click one to show only those records below.">Distinct errors <span class="mut">(click to filter)</span>:</div>'+
   '<div style="max-height:200px;overflow:auto;display:inline-block;min-width:460px;border:1px solid var(--line);border-radius:6px">'+
   '<table class="stbl" style="margin:0"><thead><tr><th>Error</th><th>Count</th></tr></thead><tbody>'+
   kinds.map(e=>'<tr style="cursor:pointer" title="show only these records below" data-q="'+esc(e[0])+'" onclick="return anaErrSel('+i+',this.getAttribute(\'data-q\'))"><td>'+esc(e[0])+'</td><td>'+e[1]+'</td></tr>').join('')+'</tbody></table></div>';
 }
 // Per-minute occurrence counts: exact (from the agent's never-truncated
 // per-second counters), with a fallback derived from the listed entries
 // when talking to an older agent.
 const eps=d.errors_per_sec||null;
 const epm={};
 if(eps)Object.keys(eps).forEach(function(k){const m=k.slice(0,16);epm[m]=(epm[m]||0)+eps[k];});
 else errs.forEach(function(er){const m=(er.t||'').slice(0,16);if(m)epm[m]=(epm[m]||0)+1;});
 const mins=Object.keys(epm).sort();
 if(mins.length){
  const pk=mins.reduce((a,m)=>Math.max(a,epm[m]),0);
  h+='<div class="lbl mut" style="margin:4px 0 2px" title="Count of error/exception log lines per minute. Click a minute to show only its records below.">Per minute <span class="mut">(click to filter)</span>'+
    ((!eps&&d.errors_truncated)?' (from the listed entries only — redeploy analytics_agent.py for exact counts)':'')+':</div>'+
   '<div style="max-height:180px;overflow:auto;display:inline-block;min-width:340px;border:1px solid var(--line);border-radius:6px">'+
   '<table class="stbl" style="margin:0"><thead><tr><th>Minute</th><th>Errors</th><th></th></tr></thead><tbody>'+
   mins.map(function(m){const c=epm[m];
    return '<tr style="cursor:pointer" title="show only this minute&#39;s records below" onclick="return anaErrSel('+i+',\''+m+'\')"><td style="white-space:nowrap">'+esc(m)+'</td><td>'+c+'</td>'+
     '<td style="min-width:120px"><div style="background:var(--err);height:9px;border-radius:2px;width:'+
     Math.max(2,Math.round(c*120/(pk||1)))+'px"></div></td></tr>';}).join('')+
   '</tbody></table></div>';
 }
 if(errs.length){
  h+='<div class="row" style="margin:8px 0 4px;gap:6px">'+
   '<span class="lbl">Filter records</span>'+
   '<input id="ana-errq-'+i+'" placeholder="text · minute (14:22) · distinct error" style="min-width:240px" oninput="anaErrSel('+i+',this.value,true)">'+
   '<button class="btn sec" onclick="return anaErrSel('+i+',\'\')">Clear</button>'+
   '<button class="btn sec" title="Open Remote Log Trace pre-filled with this window (or the picked minute) and the filter as Match — pulls the FULL log context from the NE, not just the extracted error lines." onclick="anaErrTrace('+i+')">Trace in logs…</button>'+
   '<span class="lbl mut" id="ana-errn-'+i+'"></span></div>'+
   '<div style="max-height:300px;overflow:auto;border:1px solid var(--line);border-radius:6px">'+
   '<table class="stbl" style="margin:0"><thead><tr><th>Time</th><th>File</th><th>Line</th></tr></thead><tbody id="ana-errb-'+i+'"></tbody></table></div>';
 }else h+='<div class="lbl" style="color:var(--ok)">✓ no error / exception lines in this window</div>';
 // Diagnostics live behind ONE small "details" link -- clean card by default.
 const det=[];
 const fls=d.files||[];
 det.push('agent version: '+(d.agent_ver||'(pre-2.6.9 — REDEPLOY analytics_agent.py to the collector)'));
 if(fls.length)det.push(fls.length+' file(s) scanned: '+fls.map(function(f){
  return f.name+(f.cov?(' ['+f.cov+']'):'')+(f.note?(' ['+f.note+']'):((f.sec!=null&&f.sec>=1)?(' ('+f.sec+'s)'):''));}).join(', '));
 if((d.rotation_extra||[]).length)det.push('rotated DURING the run and picked up automatically: '+d.rotation_extra.join(', '));
 if((d.rescan||[]).length)det.push('coverage fell short of the window end — second-chance rescan of: '+d.rescan.join(', '));
 if(d.rc_unparsed)det.push(d.rc_unparsed+' line(s) mention Result-Code in an unrecognised format; sample:\n  '+
   ((d.rc_samples||[]).join('\n  ')||'(none)'));
 if(n.diag&&n.diag.length)det.push(n.diag.join('\n'));
 if(det.length)h+='<div style="margin-top:8px"><a href="#" onclick="return anaTgl('+i+')" class="lbl" style="color:var(--mut);text-decoration:underline">details</a>'+
  '<div id="ana-det-'+i+'" class="mut" style="display:none;font-size:11px;white-space:pre-wrap;margin-top:4px">'+
  esc(det.join('\n\n'))+'</div></div>';
 body.innerHTML=h;
 // fill the (filterable) error-record list and restore the active filter
 const q0=$('ana-errq-'+i);if(q0)q0.value=en.errq||'';
 anaErrRows(i);
}
/* ---------- auto-shutdown countdown + "extend session?" popup ------------- */
let _dlAt=0,_dlEnabled=false,_dlDismissLevel=0;   // 0=none 1=dismissed@10min 2=dismissed@2min
async function pollDeadline(){try{const j=await api('/api/deadline');
 _dlEnabled=!!j.enabled;
 if(!_dlEnabled){dlHide();return;}
 _dlAt=Date.now()+(j.seconds_left*1000);dlMaybeShow();}catch(e){}}
function dlLeftS(){return Math.max(0,Math.round((_dlAt-Date.now())/1000));}
function dlMaybeShow(){if(!_dlEnabled)return;const s=dlLeftS();
 if(s<=0){dlHide();return;}
 if(s>600){_dlDismissLevel=0;dlHide();return;}
 // warn 10 min out; a dismissed popup re-appears once at the 2-min mark
 if(_dlDismissLevel===0||(s<=120&&_dlDismissLevel<2)){const m=$('dl-modal');if(m)m.style.display='';}
 const el=$('dl-left');if(el)el.textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0');}
function dlHide(){const m=$('dl-modal');if(m)m.style.display='none';}
function dlDismiss(){_dlDismissLevel=(dlLeftS()<=120?2:1);dlHide();}
async function dlExtend(min){
 try{const j=await post('/api/extend',{minutes:min});
  if(j&&j.ok){_dlAt=Date.now()+j.seconds_left*1000;_dlDismissLevel=0;
   if($('dl-note'))$('dl-note').textContent='';dlHide();}
 }catch(e){if($('dl-note'))$('dl-note').textContent='extend failed: '+(e.message||e);}}
setInterval(pollDeadline,20000);setInterval(dlMaybeShow,1000);pollDeadline();
/* ---------- server-wide Trace-page visibility toggles ---------------------- */
async function setTabVis(){
 try{await post('/api/set-tabs',{collect:$('set-tab-collect').checked,
   localtrace:$('set-tab-filter').checked,
   analytics:($('set-tab-analytics')||{}).checked});await refresh();}
 catch(e){alert('saving tab visibility failed: '+(e.message||e));}}
/* ---------- System health tab: per-host snapshot with pies + flags -------- */
function svgPie(title,parts){
 const R=40,C=2*Math.PI*R,cx=62,cy=62;let acc=0;
 const tot=parts.reduce((a,p)=>a+Math.max(0,p.v||0),0)||1;
 let s='<svg viewBox="0 0 285 124" style="width:285px;height:124px;flex:none">';
 parts.forEach(function(p){const f=Math.max(0,p.v||0)/tot,len=f*C;
  s+='<circle r="'+R+'" cx="'+cx+'" cy="'+cy+'" fill="none" stroke="'+p.c+'" stroke-width="17" '+
   'stroke-dasharray="'+len.toFixed(2)+' '+(C-len).toFixed(2)+'" stroke-dashoffset="'+(-acc*C).toFixed(2)+'" '+
   'transform="rotate(-90 '+cx+' '+cy+')"/>';
  acc+=f;});
 s+='<text x="'+cx+'" y="'+(cy+4)+'" text-anchor="middle" font-size="12" font-weight="700" fill="var(--fg)">'+esc(title)+'</text>';
 let ly=20;parts.forEach(function(p){
  s+='<rect x="132" y="'+ly+'" width="10" height="10" fill="'+p.c+'"/>'+
   '<text x="148" y="'+(ly+9)+'" font-size="11" fill="var(--fg)">'+esc(p.k)+' '+(Math.round((p.v||0)*10)/10)+(p.u||'')+'</text>';
  ly+=16;});
 return s+'</svg>';}
function syTgl(id){const e=$(id);if(e)e.style.display=(e.style.display==='none'?'':'none');return false;}
function sysToggleOther(i){
 const d=$('sys-oth-'+i);
 if(d)d.style.display=(d.style.display==='none'?'':'none');
 return false;}
/* What the tool worked out for itself: applications it identified from the
   running processes, independent of what this install has configured. Newly
   learned ones are written into the catalog and flagged here. */
function sysDiscovered(d,i){
 const disc=d.discovered||[], learned=d.apps_learned||[];
 if(!disc.length&&!(d.apps_other||[]).length)return '';
 const unknown=disc.filter(function(x){return !x.known;});
 let head='';
 if(learned.length)
  head='<div class="lbl" style="margin-top:6px;color:var(--ok)">'+
   '&#10003; learned '+learned.length+' new app(s) and added to the catalog: <b>'+
   learned.map(esc).join(', ')+'</b> '+
   '<span class="mut">&mdash; review under Settings &rsaquo; Configs &rsaquo; App Templates</span></div>';
 else if(unknown.length)
  head='<div class="lbl mut" style="margin-top:6px">'+unknown.length+
   ' unrecognised application(s) seen</div>';
 return head+
  '<div class="lbl mut" style="margin-top:4px;cursor:pointer" onclick="sysToggleOther('+i+')">'+
  '&#9656; what this scan detected by itself ('+disc.length+' app process(es))</div>'+
  '<div id="sys-oth-'+i+'" style="display:none;margin-top:4px">'+
  (disc.length
   ?('<table class="stbl" style="margin:0;width:100%;font-size:11px"><thead><tr>'+
     '<th>Detected app</th><th>Install path</th><th style="width:46px">PID</th>'+
     '<th style="width:56px">Up</th><th style="width:46px">Conf.</th></tr></thead><tbody>'+
     disc.map(function(x){
      return '<tr title="'+esc(x.cmd||'')+'">'+
       '<td>'+esc(x.app)+(x.known?'':' <span style="color:var(--warn)">new</span>')+
        (x.workers?(' <span class="mut">+'+x.workers+'</span>'):'')+'</td>'+
       '<td style="overflow:hidden;text-overflow:ellipsis">'+esc(x.path)+'</td>'+
       '<td>'+esc(x.pid)+'</td>'+
       '<td style="white-space:nowrap">'+esc(x.uptime||'')+'</td>'+
       '<td>'+(x.confidence||0)+'%</td></tr>';}).join('')+
     '</tbody></table>')
   :'')+
  ((d.apps_other||[]).length
   ?('<div class="lbl mut" style="margin:6px 0 3px">Largest processes matching no known app:</div>'+
     '<pre class="out" style="max-height:130px;font-size:11px">'+
     esc(d.apps_other.slice(0,8).map(function(p){
       return p[0]+'  mem '+p[5]+'%  '+(p[6]||'');}).join('\n'))+'</pre>')
   :'')+
  '</div>';
}
function sysFold(folded){
 const b=$('sys-body'),btn=$('sys-fold-btn');if(!b||!btn)return;
 if(folded===undefined)folded=(b.style.display!=='none');
 b.style.display=folded?'none':'';
 btn.innerHTML=folded?'&#9660; Expand':'&#9650; Collapse';
 try{localStorage.setItem('omnilog_sysfold',folded?'1':'0');}catch(e){}}
let _sysHosts=[],_sysData={};
function sysSkeleton(){
 $('sys-out').innerHTML=
  '<div class="lbl" id="sys-sum" style="margin:6px 0 2px"></div>'+
  '<div id="sys-pies" style="display:flex;flex-wrap:wrap;gap:10px;align-items:stretch;margin-top:6px"></div>'+
  '<h3 style="margin:16px 0 4px">Application processes</h3><div id="sys-apps"></div>'+
  '<h3 style="margin:16px 0 4px">Top consumers</h3><div id="sys-top"></div>'+
  '<h3 style="margin:16px 0 4px">Filesystems</h3><div id="sys-fs"></div>'+
  '<h3 style="margin:16px 0 4px;display:flex;align-items:center;gap:8px;flex-wrap:wrap">'+
  '<span>Performance history (sar)</span>'+
  '<span class="lbl" style="font-size:12px;font-weight:400" '+
  'title="Pick any date -- only its DAY OF THE MONTH is actually used. '+
  'sysstat names its rotated files sa01..sa31 with no month/year in the '+
  'name, so e.g. the 15th of any month all point at the same file; this '+
  'only reaches however far back the host\'s own retention window -- '+
  'usually 7-28 days -- still has that file on disk. Blank = the host\'s '+
  'today.">day <input id="sar-day-inp" type="date" style="width:150px"></span>'+
  '<button class="btn sec" style="padding:2px 10px;font-size:12px" '+
  'onclick="sysSarCheck()">Check</button>'+
  '<span class="lbl mut" id="sar-day-stat" style="font-size:12px"></span>'+
  '</h3><div id="sys-sar"></div>'+
  '<h3 style="margin:16px 0 4px">System errors</h3><div id="sys-err"></div>';
 // cap the picker so it can't be pushed into the future (a soft UI limit --
 // the server still clamps/validates the day independently)
 const di=$('sar-day-inp');
 if(di){const d=new Date();
  di.max=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');}
}
function sysViewingClear(){
 const v=$('sys-viewing');if(v){v.style.display='none';v.innerHTML='';}}
async function sysScan(){
 if(!ST||!(ST.inventory||[]).length){$('sys-stat').textContent='inventory is empty — set up hosts first';return;}
 sysViewingClear();
 const hosts={};
 (ST.inventory||[]).forEach(function(r){if(!r.host)return;
  const e=hosts[r.host]||(hosts[r.host]={cats:new Set(),hn:''});
  e.cats.add(r.category);
  if(!e.hn&&r.hostname)e.hn=r.hostname;});
 _sysHosts=Object.keys(hosts).sort().map(function(h){return{ip:h,hn:hosts[h].hn,cats:[...hosts[h].cats]};});
 _sysData={};
 sysSkeleton();
 $('sys-stat').textContent='scanning '+_sysHosts.length+' host(s)…';
 renderSysAll();
 const t0=Date.now();let done=0;
 await Promise.all(_sysHosts.map(async function(t,i){
  try{_sysData[i]={d:await post('/api/syshealth',{host:t.ip})};}
  catch(e){_sysData[i]={err:(e.message||'failed')};}
  done++;renderSysAll();
  $('sys-stat').textContent=done<_sysHosts.length
   ?('scanning… '+done+'/'+_sysHosts.length)
   :('done in '+Math.round((Date.now()-t0)/1000)+'s · '+_sysHosts.length+' host(s)');}));
}
/* re-check the sar (performance history) panel for a different day WITHOUT
   re-running the whole scan -- only the .sar field is replaced per host,
   everything else (processes, disks, dmesg, ...) stays from the original
   scan/snapshot so it isn't misleadingly overwritten from a different
   point in time. */
async function sysSarCheck(){
 if(!_sysHosts.length){alert('Run a scan first (or open a saved snapshot).');return;}
 // the picker is a full calendar date (nicer to use) but the backend/
 // sysstat file naming only understands day-of-month -- pull just the DD
 // out of the YYYY-MM-DD value before sending.
 const raw=($('sar-day-inp')||{}).value||'';
 const dm=raw.match(/-(\d{2})$/);
 const day=dm?String(parseInt(dm[1],10)):'';
 const st=$('sar-day-stat');if(st)st.textContent='checking…';
 await Promise.all(_sysHosts.map(async function(t,i){
  try{const r=await post('/api/syshealth',{host:t.ip,sar_day:day});
   if(!_sysData[i])_sysData[i]={};
   if(!_sysData[i].d)_sysData[i].d=r; else _sysData[i].d.sar=r.sar;
  }catch(e){}}));
 renderSysAll();
 if(st)st.textContent='updated '+_sysHosts.length+' host(s) · day '+(day||'today');
}
/* ---- save / reopen / export a System Health snapshot (same pattern as
   Saved searches & Saved analytics) ---- */
function sysIssueCount(){
 let n=0;_sysHosts.forEach(function(t,i){const e=_sysData[i];
  if(e&&e.d)n+=sysFlags(e.d).length;});
 return n;}
async function saveSysHealth(){
 if(!_sysHosts.length||!Object.keys(_sysData).length){alert('Run a scan first.');return;}
 try{
  const r=await post('/api/syshealth/save',{operator:opName(),
   hosts:_sysHosts,data:_sysData,issues:sysIssueCount()});
  renderSavedSysHealth();
  $('sys-stat').textContent='saved as '+r.name;
 }catch(e){alert('save failed: '+(e.message||e));}
}
async function renderSavedSysHealth(){
 const box=$('dash-syshealth');if(!box)return;
 try{const j=await api('/api/syshealth/list');const rows=j.syshealth||[];
  if(!rows.length){box.innerHTML='<tr><td colspan="6" class="mut">No saved system health snapshots yet.</td></tr>';dashSelSync('sh');return;}
  box.innerHTML=rows.map(function(r){return '<tr style="cursor:pointer" title="View this saved snapshot" onclick="openSavedSysHealth(\''+esc(r.name)+'\')">'+
   '<td onclick="event.stopPropagation()"><input type="checkbox" class="dash-sh-ck" value="'+esc(r.name)+'" onclick="dashSelSync(\'sh\')"></td>'+
   '<td>'+esc(fmtT(r.mtime))+'</td>'+
   '<td>'+(r.hosts!=null?r.hosts:'')+'</td>'+
   '<td'+(r.issues?' style="color:var(--warn)"':' style="color:var(--ok)"')+'>'+(r.issues||0)+'</td>'+
   '<td>'+esc(r.operator||'')+'</td>'+
   '<td style="white-space:nowrap">'+
    '<a class="dl-link" title="Download this saved snapshot (.json)" onclick="event.stopPropagation();return dashDl(\'syshealth\',\''+esc(r.name)+'\')">download</a>'+
    ' &middot; '+
    '<a class="del-link" title="Delete this saved snapshot" onclick="event.stopPropagation();delDashSysHealth(\''+esc(r.name)+'\')">delete</a>'+
   '</td></tr>';}).join('');
  dashSelSync('sh');
 }catch(e){box.innerHTML='<tr><td colspan="6" class="mut">could not load saved system health</td></tr>';}
}
async function openSavedSysHealth(name){
 try{const j=await api('/api/syshealth/get?name='+encodeURIComponent(name));
  const p=j.syshealth||{};
  _sysHosts=p.hosts||[];_sysData=p.data||{};
  sysSkeleton();renderSysAll();
  const v=$('sys-viewing');
  if(v){v.style.display='';
   v.innerHTML='&#128196; Viewing a <b>saved</b> snapshot ('+esc(name)+
    (p.operator?(' &middot; saved by '+esc(p.operator)):'')+
    ') &mdash; not live. <a href="#" onclick="sysViewingClear();return false" style="text-decoration:underline">Dismiss</a> &middot; '+
    '<a href="#" onclick="sysScan();return false" style="text-decoration:underline">Scan live now</a>';}
  const b=$('sys-body');if(b&&b.style.display==='none')sysFold(false);
  $('sys-stat').textContent='viewing saved snapshot '+name;
 }catch(e){alert('could not load saved snapshot: '+(e.message||e));}
}
async function delDashSysHealth(name){
 if(!confirm('Delete this saved system health snapshot?\n\n'+name))return;
 try{await post('/api/syshealth/delete',{name:name});renderSavedSysHealth();}
 catch(e){alert('delete failed: '+(e.message||e));}
}
function printSysHealth(){
 if(!_sysHosts.length){alert('Run a scan (or open a saved snapshot) first.');return;}
 const b=$('sys-body');if(b&&b.style.display==='none')sysFold(false);
 document.title='OmniLog System Health — '+(new Date()).toLocaleString();
 setTimeout(function(){window.print();},60);
}
/* real hostname (prefer what the server itself reported, then inventory)
   PLUS its IP alongside it, e.g. "pcrf4 (10.0.0.14)" -- shown everywhere
   this is used (Application processes, Top consumers, Filesystems, sar,
   System errors) since they all share this one function. Falls back to
   just the IP if no hostname was ever resolved (nothing to pair it with). */
function sysName(i){const t=_sysHosts[i]||{},e=_sysData[i];
 const hn=(e&&e.d&&(e.d.id||{}).hostname)||t.hn||'';
 const ip=t.ip||'';
 const nm=hn||ip;
 return esc(ip&&nm!==ip?(nm+' ('+ip+')'):nm);}
function sysFlags(d){
 const cpu=d.cpu||{},mem=d.mem||{},pr=d.procs||{},flags=[];
 const busy=(cpu.idle!=null)?Math.round((100-cpu.idle)*10)/10:null;
 const ld=parseFloat((cpu.load||[])[0]||'0');
 if(busy!=null&&busy>80)flags.push('CPU high: '+busy+'%');
 if(cpu.ncpu&&ld>cpu.ncpu)flags.push('load '+ld+' exceeds '+cpu.ncpu+' cores');
 if(mem.total){const up=Math.round(mem.used*100/mem.total);
  if(up>90)flags.push('memory '+up+'% used');}
 if(mem.swap_t>0&&mem.swap_u*100/mem.swap_t>25)flags.push('swap '+Math.round(mem.swap_u*100/mem.swap_t)+'% used');
 if(mem.swap_t===0)flags.push('no swap configured');
 (d.disks||[]).forEach(function(x){if(x[0]>=85&&!/^\/boot(\/|$)/.test(x[2]))flags.push('disk '+x[2]+' at '+x[0]+'%');});
 if(pr.zombie>0)flags.push(pr.zombie+' zombie process(es)');
 const tc=(d.topc||[])[0];
 if(tc&&parseFloat(tc[0])>50)flags.push('process '+(tc[4]||'')+' (pid '+tc[3]+') eating '+tc[0]+'% CPU');
 const tm=(d.topm||[])[0];
 if(tm&&parseFloat(tm[0])>30)flags.push('process '+(tm[4]||'')+' (pid '+tm[3]+') holding '+tm[0]+'% memory');
 if(!(d.apps_ps!=null&&d.apps_ps<3&&!(d.apps||[]).some(function(a){return (a.procs||[]).length;})))
  (d.apps||[]).forEach(function(a){
   if(!(a.procs||[]).length)flags.push('no '+a.app+' process found');
   else if(a.procs.some(function(p){return (p[1]||'')[0]==='Z';}))flags.push(a.app+' has a zombie process');});
 (d.net||[]).forEach(function(x){if(/TIME.WAIT/i.test(x[1])&&x[0]>5000)flags.push(x[0]+' TIME_WAIT connections');});
 const dN=(d.dmesg||[]).length,mN=(d.messages||[]).length;
 if(dN)flags.push(dN+' dmesg error line(s)');
 if(mN)flags.push(mN+' /var/log/messages error line(s)');
 return flags;}
const fmtMB=mb=>fmtB((mb||0)*1048576);
// Reserved strictly for non-health chart series (pie-slice breakdowns, the
// multi-disk line chart legend) -- red/amber/green are NEVER used here so
// they stay unambiguous everywhere they DO appear (fsBar, sar row warn/ok
// text, the verdict banner), where they mean an actual threshold breach.
const NEUTRAL_COLORS=['#4C9AFF','#9B59B6','#00BCD4','#8D6E63','#5C6BC0','#607D8B','#3F51B5','#B0BEC5'];
function renderSysAll(){
 const pies=$('sys-pies');if(!pies)return;
 let okN=0,warnN=0,failN=0,pend=0;
 /* ---- 1. pies for all hosts ---- */
 pies.innerHTML=_sysHosts.map(function(t,i){
  const e=_sysData[i];let inner;
  if(!e){pend++;inner='<div class="lbl" style="color:var(--warn)">◐ scanning…</div>';}
  else if(e.err||!e.d||!e.d.cpu){failN++;
   inner='<div class="lbl" style="color:var(--err)">✗ '+esc(e.err||(e.d&&e.d.error)||'no data')+'</div>';}
  else{const d=e.d,cpu=d.cpu||{},mem=d.mem||{},pr=d.procs||{},id=d.id||{};
   const flags=sysFlags(d);if(flags.length)warnN++;else okN++;
   const busy=(cpu.idle!=null)?Math.round((100-cpu.idle)*10)/10:null;
   const gb=mem.total>=4096,mv=v=>gb?Math.round((v||0)/102.4)/10:(v||0),mu=gb?' GB':' MB';
   inner=
    '<div class="lbl" style="margin:2px 0 6px;padding:5px 8px;border-left:3px solid var(--'+(flags.length?'warn':'ok')+');background:rgba(128,128,128,.07);border-radius:4px">'+
    (flags.length?('⚠ '+flags.map(esc).join(' · ')):'✓ healthy — no spikes, no zombies, disks OK')+'</div>'+
    '<div style="display:flex;flex-wrap:wrap;gap:2px">'+
    (cpu.idle!=null?svgPie('CPU '+(busy!=null?busy+'%':''),[
      {k:'user',v:cpu.user,c:NEUTRAL_COLORS[0],u:'%'},{k:'system',v:cpu.sys,c:NEUTRAL_COLORS[4],u:'%'},
      {k:'I/O wait',v:cpu.wait,c:NEUTRAL_COLORS[2],u:'%'},{k:'idle',v:cpu.idle,c:NEUTRAL_COLORS[5],u:'%'}])
     :(cpu.ncpu?'<span class="lbl mut" style="align-self:center">CPU breakdown unavailable this scan</span>':''))+
    (mem.total?svgPie('MEM '+Math.round(mem.used*100/mem.total)+'%',[
      {k:'used',v:mv(mem.used),c:NEUTRAL_COLORS[0],u:mu},{k:'cache',v:mv(mem.cache),c:NEUTRAL_COLORS[1],u:mu},
      {k:'free',v:mv(mem.free),c:NEUTRAL_COLORS[5],u:mu}]):'')+'</div>'+
    '<div class="lbl mut" style="line-height:1.9">'+
     esc(id.os||'')+(id.uptime?(' · up '+esc((id.uptime||'').replace(/^.*up */,'').split(',').slice(0,2).join(','))):'')+'<br>'+
     (cpu.model?('CPU <b>'+(cpu.vendor?esc(cpu.vendor)+' ':'')+esc(cpu.model)+'</b>'+
      (cpu.mhz?(' <span class="mut">(current ~'+(Math.round(cpu.mhz/100)/10)+' GHz)</span>'):'')+'<br>'):'')+
     'Cores <b>'+(cpu.ncpu||'?')+'</b> · Load <b>'+esc((cpu.load||[]).join(' / '))+'</b> · Proc <b>'+(pr.total||'?')+'</b> ('+(pr.running||0)+'R/'+(pr.zombie||0)+'Z)'+
     (mem.total?(' · Mem <b>'+fmtMB(mem.used)+'</b> / '+fmtMB(mem.total)):'')+
     (mem.swap_t!=null?(' · Swap '+(mem.swap_t>0
       ?('<b>'+fmtMB(mem.swap_u)+'</b> / '+fmtMB(mem.swap_t))
       :'<b>none</b>')):'')+'<br>'+
     'TCP: '+((d.net||[]).map(x=>esc(x[1])+' <b>'+x[0]+'</b>').join(' · ')||'-')+'</div>';}
  return '<div class="panel" style="margin:0;flex:1 1 330px;min-width:330px">'+
   '<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b>'+
   '<span class="lbl mut" style="margin-left:8px">'+esc(t.ip)+'</span></div>'+inner+'</div>';
 }).join('');
 const sum=$('sys-sum');
 if(sum)sum.innerHTML=(okN+warnN+failN)
  ?('<b style="color:var(--ok)">'+okN+'</b> healthy · <b style="color:var(--warn)">'+warnN+'</b> with findings'+
    (failN?(' · <b style="color:var(--err)">'+failN+'</b> unreachable'):'')+(pend?(' · '+pend+' pending'):''))
  :'';
 /* ---- 1b. application processes: PID per app, per host ---- */
 // (sysToggleOther is defined at top level below, next to sysFold)
 const apCells=_sysHosts.map(function(t,i){const e=_sysData[i];
  if(!e||!e.d||!(e.d.apps||[]).length)return '';
  const anyProc=e.d.apps.some(function(a){return (a.procs||[]).length;});
  // ps produced (almost) nothing on the host: say so instead of
  // claiming every application is down
  if((e.d.apps_ps!=null&&e.d.apps_ps<3)&&!anyProc)
   return '<div class="panel" style="margin:0;flex:1 1 430px;min-width:430px">'+
    '<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b></div>'+
    '<div class="lbl" style="color:var(--warn)">process listing unavailable on this host (ps returned '+e.d.apps_ps+' line(s))</div></div>';
  // ps DID return real lines, but not one app's pattern matched anything --
  // show a raw sample instead of just "not found" x N, so the actual process
  // naming on this host (e.g. a shared JVM container) is visible without a
  // manual SSH.
  if(!anyProc&&(e.d.apps_sample||[]).length)
   return '<div class="panel" style="margin:0;flex:1 1 430px;min-width:430px">'+
    '<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b></div>'+
    '<div class="lbl" style="color:var(--warn)">ps returned '+(e.d.apps_ps||'?')+' line(s) but none matched a known app pattern -- raw sample:</div>'+
    '<pre class="out" style="max-height:140px;font-size:11px">'+esc(e.d.apps_sample.join('\n'))+'</pre></div>';
  // One compact table per host (App/PID/Up/CPU/MEM, no raw Command),
  // same card sizing as Top consumers so 3 fit per row.
  const nc=(e.d.cpu&&e.d.cpu.ncpu)||1;
  return '<div class="panel" style="margin:0;flex:1 1 430px;min-width:430px">'+
   '<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b></div>'+
   '<table class="stbl" style="margin:0;width:100%;table-layout:fixed"><thead><tr>'+
   '<th>App</th><th style="width:52px">PID</th>'+
   '<th style="width:80px">Up</th><th style="width:44px">CPU%</th><th style="width:44px">MEM%</th>'+
   '</tr></thead><tbody>'+
   e.d.apps.map(function(a){
    const nm='<td style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+esc(a.app)+
     (a.helper_only?' <span class="mut" title="Only wrapper/script processes matched this app -- no daemon of its own was found. These may not be the real application.">(wrapper)</span>':'')+'</td>';
    if(!(a.procs||[]).length)
     return '<tr>'+nm+'<td colspan="4" style="color:var(--err)">'+
      (a.same_path_as
        ?('same install path as '+esc(a.same_path_as)+' &mdash; counted there')
        :'no matching process found')+'</td></tr>';
    return a.procs.map(function(p){
     // p = [pid, ppid, stat, etime, pcpu, pmem, cmd, workers?]
     // ps %CPU is per-core (a 2-core-busy process reads ~200) -- normalize
     // to a share of this host's total capacity so it never exceeds 100%.
     const raw=parseFloat(p[4])||0,norm=Math.round((raw/nc)*10)/10;
     const w=p[7]||0;
     return '<tr title="'+esc(p[6]||'')+'">'+nm+'<td>'+esc(p[0])+
      (w?(' <span class="mut" title="master process; '+w+' worker/child process(es) not listed separately">+'+w+'</span>'):'')+'</td>'+
      '<td style="white-space:nowrap">'+esc(p[3])+'</td>'+
      '<td title="'+raw+'% of 1 core, host has '+nc+' core(s)">'+norm+'</td><td>'+esc(p[5])+'</td></tr>';
    }).join('');
   }).join('')+
   '</tbody></table>'+
   // When an app was NOT found, show the biggest processes that matched no
   // pattern at all. Without this, "no matching process found" is a dead end
   // that needs a manual SSH; with it, the operator can see the real process
   // and add a pattern in Settings > App Templates -- no code change, which
   // is the whole point of the app-template model.
   sysDiscovered(e.d,i)+
   '</div>';
 }).join('');
 const ap=$('sys-apps');
 if(ap)ap.innerHTML=apCells
  ?('<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start">'+apCells+'</div>')
  :'<span class="lbl mut">waiting for results…</span>';
 /* ---- 2. top consumers: one cell per host, hosts side by side ---- */
 // ps %CPU is per-core (e.g. 150/136 on a busy multi-core host is real ps
 // output, not a bug) -- normalize by core count so it reads as a share of
 // total system capacity, with the raw per-core figure kept in a tooltip.
 const topT=function(title,rows,swap,nc){
  if(!rows||!rows.length)return '';
  return '<div style="margin:4px 0 8px"><div class="lbl"><b>'+title+'</b></div>'+
   '<table class="stbl" style="margin:0;width:auto"><thead><tr><th>PID</th><th>CPU%</th><th>MEM%</th><th>RSS</th><th>Process</th></tr></thead><tbody>'+
   rows.map(function(r){const a=swap?r[1]:r[0],b=swap?r[0]:r[1];
    const raw=parseFloat(a)||0,norm=Math.round((raw/(nc||1))*10)/10;
    return '<tr><td>'+esc(r[3]||'')+'</td>'+
     '<td title="'+raw+'% of 1 core, host has '+(nc||1)+' core(s)">'+norm+'</td>'+
     '<td>'+esc(b)+'</td><td style="white-space:nowrap">'+fmtB((parseInt(r[2],10)||0)*1024)+'</td><td>'+esc(r[4]||'')+'</td></tr>';}).join('')+
   '</tbody></table></div>';};
 const topCells=_sysHosts.map(function(t,i){const e=_sysData[i];
  if(!e||!e.d||(!(e.d.topc||[]).length&&!(e.d.topm||[]).length))return '';
  const nc=(e.d.cpu&&e.d.cpu.ncpu)||1;
  return '<div class="panel" style="margin:0;flex:1 1 430px;min-width:430px">'+
   '<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b></div>'+
   topT('Top CPU',e.d.topc,false,nc)+topT('Top memory',e.d.topm,true,nc)+'</div>';
 }).join('');
 const top=$('sys-top');
 if(top)top.innerHTML=topCells
  ?('<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start">'+topCells+'</div>')
  :'<span class="lbl mut">waiting for results…</span>';
 /* ---- 3. filesystems: one cell per host, tracked usage bars, human free ---- */
 const fsBar=function(p){const c=p>=85?'var(--err)':(p>=70?'var(--warn)':'var(--ok)');
  return '<div style="display:inline-block;vertical-align:middle;width:110px;height:10px;'+
   'background:rgba(128,128,128,.22);border-radius:3px;overflow:hidden">'+
   '<div style="width:'+Math.min(100,Math.max(1,p))+'%;height:100%;background:'+c+'"></div></div> '+
   '<b'+(p>=85?' style="color:var(--err)"':'')+'>'+p+'%</b>';};
 const fsCells=_sysHosts.map(function(t,i){const e=_sysData[i];
  const dk=(e&&e.d&&e.d.disks||[]).filter(function(x){return !/^\/boot(\/|$)/.test(x[2]);});
  if(!dk.length)return '';
  return '<div class="panel" style="margin:0;flex:1 1 330px;min-width:330px">'+
   '<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b></div>'+
   '<table class="stbl" style="margin:0;width:auto"><thead><tr><th>Mount</th><th>Used</th><th>Free</th></tr></thead><tbody>'+
   dk.map(function(x){return '<tr><td style="white-space:nowrap">'+esc(x[2])+'</td>'+
    '<td style="white-space:nowrap">'+fsBar(x[0])+'</td>'+
    '<td style="white-space:nowrap">'+fmtB((parseInt(x[1],10)||0)*1024)+'</td></tr>';}).join('')+
   '</tbody></table></div>';
 }).join('');
 const fs=$('sys-fs');
 if(fs)fs.innerHTML=fsCells
  ?('<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start">'+fsCells+'</div>')
  :'<span class="lbl mut">waiting for results…</span>';
 /* ---- 3b. sar performance history (today), peak/worst value per metric ---- */
 const sarRow=function(lbl,val,warn){
  return '<tr><td>'+lbl+'</td><td'+(warn?' style="color:var(--warn)"':' style="color:var(--ok)"')+'>'+val+'</td></tr>';};
 const pct1=function(v){return v!=null?(Math.round(v*10)/10)+'%':'-';};
 // "saturated in 0/102 samples" reads as a confusing claim -- phrase the
 // zero-occurrence case as its own sentence instead of the same X/Y
 // fraction used when the threshold really was crossed.
 const overPhrase=function(over,n,thresh){
  if(!n)return '';
  return over>0?('above '+thresh+'% in '+over+' of '+n+' samples')
   :('stayed at or below '+thresh+'% throughout ('+n+' samples)');
 };
 /* Hand-rolled SVG line chart -- no chart library (Chart.js etc need a CDN,
    and this GUI has to keep working fully offline on an air-gapped node).
    x-position is by SAMPLE INDEX, not real elapsed time -- sar samples are
    roughly evenly spaced, so this is a fair "shape of the day" view without
    needing to parse every timestamp into an epoch offset. */
 // Shared with the CPU/MEM pies above -- red/amber/green are reserved for
 // actual health status (fsBar, warn/ok row text, verdict banner) and never
 // used as a plain per-device/per-slice series color.
 const DISK_COLORS=NEUTRAL_COLORS;
 // The original hover attempt relied on tiny (r=5, viewBox units) invisible
 // <circle><title> hit targets -- in practice these are too small to land
 // on once the SVG is scaled down to card width, and native SVG tooltips
 // are unreliable across browsers anyway. Reuse the same mousemove-driven
 // floating tooltip (_chartTip/chartLeave) the other charts already use.
 const sarDiskChart=function(series,key){
  const devs=Object.keys(series||{}).filter(d=>(series[d]||[]).length>1);
  if(!devs.length)return '<span class="lbl mut">not enough disk samples to chart</span>';
  const W=420,H=180,padL=32,padR=8,padT=8,padB=20;
  const plotW=W-padL-padR,plotH=H-padT-padB;
  const xAt=n=>i=>padL+(n<=1?0:i/(n-1)*plotW);
  const yAt=v=>padT+plotH-(Math.max(0,Math.min(100,v))/100*plotH);
  if(key)_diskChartData[key]={devs:devs,series:series,W:W,padL:padL,padR:padR,colors:DISK_COLORS};
  let svg='<svg viewBox="0 0 '+W+' '+H+'" style="width:100%;max-width:440px;height:auto"'+
   (key?(' onmousemove="diskChartHover(event,\''+key+'\')" onmouseleave="chartLeave()"'):'')+'>';
  [0,25,50,75,100].forEach(function(v){const y=yAt(v);
   svg+='<line x1="'+padL+'" y1="'+y.toFixed(1)+'" x2="'+(W-padR)+'" y2="'+y.toFixed(1)+'" stroke="var(--line)" stroke-width="1"/>'+
    '<text x="'+(padL-5)+'" y="'+(y+3).toFixed(1)+'" font-size="9" text-anchor="end" fill="var(--mut)">'+v+'</text>';});
  devs.forEach(function(d,di){
   const pts=series[d]||[],x=xAt(pts.length),col=DISK_COLORS[di%DISK_COLORS.length];
   const path=pts.map((p,i)=>x(i).toFixed(1)+','+yAt(p[1]).toFixed(1)).join(' ');
   svg+='<polyline points="'+path+'" fill="none" stroke="'+col+'" stroke-width="1.6"/>';
  });
  const firstPts=series[devs[0]]||[],lastPt=firstPts[firstPts.length-1];
  if(firstPts[0])svg+='<text x="'+padL+'" y="'+(H-5)+'" font-size="9" fill="var(--mut)">'+esc(firstPts[0][0])+'</text>';
  if(lastPt)svg+='<text x="'+(W-padR)+'" y="'+(H-5)+'" font-size="9" text-anchor="end" fill="var(--mut)">'+esc(lastPt[0])+'</text>';
  svg+='</svg>';
  const legend=devs.map((d,di)=>'<span style="display:inline-flex;align-items:center;gap:4px;margin-right:10px;font-size:11px">'+
   '<span style="width:10px;height:10px;background:'+DISK_COLORS[di%DISK_COLORS.length]+';border-radius:2px;display:inline-block"></span>'+esc(d)+'</span>').join('');
  return svg+'<div style="margin-top:2px">'+legend+'</div><div class="lbl mut" style="font-size:10px">hover the chart to read exact values</div>';
 };
 const sarCells=_sysHosts.map(function(t,i){const e=_sysData[i];
  const s=e&&e.d&&e.d.sar;
  if(!s)return '';
  const head='<div class="row" style="margin-bottom:2px"><b>'+sysName(i)+'</b> '+
   '<span class="lbl mut" style="font-size:11px">(sysstat '+esc(s.ver||'?')+
   ', day '+esc(s.day||'today')+
   (s.window?(', '+esc(s.window.from)+'–'+esc(s.window.to)):'')+')</span></div>';
  if(s.unavailable)
   return '<div class="panel" style="margin:0;flex:1 1 360px;min-width:360px">'+head+
    '<div class="lbl mut">'+esc(s.unavailable)+'</div></div>';
  const rows=[];
  if(s.cpu){
   rows.push(sarRow('CPU I/O Wait',pct1(s.cpu.iowait)+' peak (avg '+pct1(s.cpu.iowait_avg)+
    ') @ '+(s.cpu.iowait_t||'-')+' — '+overPhrase(s.cpu.iowait_over,s.cpu.n,20),s.cpu.warn));
   rows.push(sarRow('CPU Idle (lowest)',pct1(s.cpu.idle_min)+' @ '+(s.cpu.idle_t||'-'),s.cpu.warn));
  }
  if(s.mem)rows.push(sarRow('Memory Used',pct1(s.mem.memused)+' peak (avg '+pct1(s.mem.memused_avg)+
   ') @ '+(s.mem.memused_t||'-'),s.mem.warn));
  if(s.swap)rows.push(sarRow('Swap Used (peak)',pct1(s.swap.swpused)+' @ '+(s.swap.swpused_t||'-'),s.swap.warn));
  if(s.load)rows.push(sarRow('Load Average (5 min)',(s.load.ldavg5!=null?s.load.ldavg5:'-')+' peak (avg '+
   (s.load.ldavg5_avg!=null?(Math.round(s.load.ldavg5_avg*100)/100):'-')+
   ') vs '+(s.load.ncpu||'?')+' cores @ '+(s.load.ldavg5_t||'-'),s.load.warn));
  if(s.disk)rows.push(sarRow('Disk Utilization',esc(s.disk.dev||'?')+' '+pct1(s.disk.util)+
   ' peak (avg '+pct1(s.disk.util_avg)+') — '+overPhrase(s.disk.util_over,s.disk.n,80)+
   ', avg response time '+(s.disk.await!=null?(Math.round(s.disk.await*100)/100)+'ms':'-')+
   ' @ '+(s.disk.util_t||'-'),s.disk.warn));
  if(s.net)rows.push(sarRow('Network Errors/Collisions',s.net.errsum+'/s total',s.net.warn));
  if(!rows.length)
   return '<div class="panel" style="margin:0;flex:1 1 360px;min-width:360px">'+head+
    '<div class="lbl mut">no sar data parsed</div></div>';
  const verdict=(s.verdict||['nominal']);
  const vHtml=verdict[0]==='nominal'
   ?'<div class="lbl" style="color:var(--ok);margin:2px 0 6px">✓ nominal</div>'
   :'<div class="lbl" style="color:var(--warn);margin:2px 0 6px">⚠ '+
    verdict.map(esc).join('<br>⚠ ')+'</div>';
  const corr=s.correlation?('<div class="lbl mut" style="margin:2px 0 6px;font-style:italic">'+esc(s.correlation)+'</div>'):'';
  const chartId='sar-chart-'+i;
  const chartToggle=(s.disk_series&&Object.keys(s.disk_series).length)
   ?('<div style="margin-top:6px"><a href="#" style="text-decoration:underline" '+
     'onclick="return syTgl(\''+chartId+'\')">disk utilization over time (all disks)</a>'+
     '<div id="'+chartId+'" style="display:none;margin-top:6px">'+sarDiskChart(s.disk_series,chartId)+'</div></div>')
   :'';
  return '<div class="panel" style="margin:0;flex:1 1 360px;min-width:360px">'+head+vHtml+corr+
   '<table class="stbl" style="margin:0;width:100%"><tbody>'+rows.join('')+'</tbody></table>'+chartToggle+'</div>';
 }).join('');
 const sarEl=$('sys-sar');
 if(sarEl)sarEl.innerHTML=sarCells
  ?('<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start">'+sarCells+'</div>')
  :'<span class="lbl mut">waiting for results…</span>';
 /* ---- 4. system errors for all hosts ---- */
 const errB=function(lbl,lines,suf,noread){
  if(noread)return '<span class="mut">'+lbl+': not readable with the current permissions</span>';
  const n=(lines||[]).length;
  if(!n)return '<span style="color:var(--ok)">'+lbl+': none ✓</span>';
  return lbl+': <b style="color:var(--warn)">'+n+' line(s)</b> '+
   '<a href="#" style="text-decoration:underline" onclick="return syTgl(\'sys-e-'+suf+'\')">show</a>'+
   '<pre class="out" id="sys-e-'+suf+'" style="display:none;max-height:220px;font-size:11px">'+esc((lines||[]).join('\n'))+'</pre>';};
 const er=$('sys-err');
 if(er)er.innerHTML=_sysHosts.map(function(t,i){const e=_sysData[i];if(!e||!e.d)return '';
  const d=e.d,parts=[errB('dmesg (last 7 days)',d.dmesg,i+'d',false)];
  if(!d.messages_noread)parts.push(errB('/var/log/messages',d.messages,i+'m',false));
  return '<div class="lbl" style="margin-top:6px"><b>'+sysName(i)+'</b><br>'+parts.join('<br>')+'</div>';
 }).join('')||'<span class="lbl mut">waiting for results…</span>';
}
function toggleSettings(){const s=$('settings');if(s){s.style.display=(s.style.display==='none'?'':'none');if(s.style.display!=='none')loadLimits();}}
/* Global pressed-feedback: flash any clicked button/chip briefly so every
   control on every page visibly registers the press, even on a quick tap.
   Capture phase so an inner handler's stopPropagation can't suppress it. */
document.addEventListener('mousedown',function(e){
 var b=e.target&&e.target.closest&&e.target.closest('button,.chip');
 if(!b)return;b.classList.add('pressed');
 setTimeout(function(){b.classList.remove('pressed')},160);},true);
document.addEventListener('click',e=>{const s=$('settings');
 if(s&&s.style.display!=='none'&&!s.contains(e.target)&&e.target.id!=='settings-btn'
    &&!(e.target.closest&&e.target.closest('#settings-btn')))s.style.display='none';});
function loadTheme(){try{const t=JSON.parse(localStorage.getItem('omnilog_theme'));
 if(t&&t.bg){applyVars(Object.assign({},THEMES.dark,t));
  const bc=$('bg-color');if(bc)bc.value=t.bg;}}catch(e){}
 try{markTheme(localStorage.getItem('omnilog_theme_name')||'dark')}catch(e){}}
let runsPage=0;
function runsPageGo(d){runsPage+=d;renderDash();}
function prettyRun(n){n=(n||'').replace(/^(RUN_|DIAG_|MANUAL_)/,'');   // drop the technical prefix
 const m=n.match(/^(.*)_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})$/);
 if(m)return m[1]+' — '+m[2]+'-'+m[3]+'-'+m[4]+' '+m[5]+':'+m[6]+':'+m[7]+' to '+m[8]+':'+m[9]+':'+m[10];
 return n;}
function renderDash(){
 // Log collection hidden (Settings -> Trace pages)? Then its dashboard
 // footprint (Collections card, Collected Logs panel, collect.sh warning)
 // disappears too -- the Overview only shows what the user can reach.
 const showCollect=(ST.show_collect_tab===true);
 const c=[['Customer',ST.customer],['Hosts',new Set(ST.inventory.map(r=>r.host)).size],
  ['Apps',ST.categories.length],['System health','Scan & view &rarr;']];
 if(showCollect)c.push(['Collections',ST.runs.length]);
 $('dash-cards').innerHTML=c.map(([k,v])=>
  k==='System health'
  ?`<div class="card" style="cursor:pointer" title="Open System health" onclick="show('syshealth')"><div class="k">${k}</div><div class="v">${v}</div></div>`
  :`<div class="card"><div class="k">${k}</div><div class="v">${esc(String(v))}</div></div>`).join('');
 const _cp=$('dash-collected');if(_cp)_cp.style.display=showCollect?'':'none';
 const RUNS_PP=10, total=ST.runs.length, pages=Math.max(1,Math.ceil(total/RUNS_PP));
 if(runsPage>pages-1)runsPage=pages-1; if(runsPage<0)runsPage=0;
 const start=runsPage*RUNS_PP, pageRuns=ST.runs.slice(start,start+RUNS_PP);
 $('dash-runs').innerHTML=pageRuns.map(r=>
  `<tr><td title="${esc(r.name)}">${esc(prettyRun(r.name))}</td><td data-sort="${r.files}">${r.files}</td><td data-sort="${r.size}">${fmtB(r.size)}</td>
   <td class="mut" data-sort="${r.mtime}">${fmtT(r.mtime)}</td>
   <td><a class="hit-file" onclick="openRun('${esc(r.name)}')">open</a> &middot; <a class="del-link" onclick="delRun('${esc(r.name)}')">delete</a></td></tr>`).join('')
  ||'<tr><td colspan="5" class="mut">no runs yet — use Log collection</td></tr>';
 const pg=$('dash-pager');
 if(pg)pg.innerHTML = total<=RUNS_PP ? '' :
   '<button class="btn sec" '+(runsPage===0?'disabled':'')+' onclick="runsPageGo(-1)">&larr; Prev</button>'
   +'<span class="lbl">Page '+(runsPage+1)+' of '+pages+' &middot; '+total+' runs</span>'
   +'<button class="btn sec" '+(runsPage>=pages-1?'disabled':'')+' onclick="runsPageGo(1)">Next &rarr;</button>';
 $('ret-days').value=ST.retention_days||'';
 const w=[];if(showCollect&&!ST.collect_sh)w.push('collect.sh not found next to the GUI!');
 if(!ST.ssh_key)w.push('SSH key .ssh/id_logcollect missing — run ./collect.sh ssh-config first.');
 if(!ST.inventory.length)w.push('inventory.txt is empty — import JSON in the Inventory tab.');
 $('dash-warn').innerHTML=w.map(x=>'<div class="warn">⚠ '+esc(x)+'</div>').join('')}
function openRun(name){show('browse');$('b-run').value=name;loadTree()}
async function delFile(relEnc){const run=$('b-run').value,rel=decodeURIComponent(relEnc);
 if(!run||!rel)return;
 if(!confirm('Delete this file permanently?\n\n'+rel+'\n\n(run: '+run+')'))return;
 try{const r=await post('/api/delete',{run:run,rel:rel});
  if(r&&r.ok){if(typeof curView!=='undefined'&&curView&&curView.rel===rel){
    curView=null;$('b-view').textContent='(file deleted)';$('b-vtitle').textContent='';}
   loadTree();refresh();}
  else alert('Delete failed: '+((r&&r.error)||'unknown'));
 }catch(e){alert('Delete failed: '+e.message)}}
async function delRun(name){if(!name)return;
 const r=(ST.runs||[]).find(x=>x.name===name);
 const info=r?(' — '+r.files+' files, '+fmtB(r.size)):'';
 if(!confirm('Delete the ENTIRE run permanently?\n\n'+name+info+
   '\n\nThis removes all collected logs, slices and traces inside it.'))return;
 try{const x=await post('/api/delete',{run:name});
  if(x&&x.ok)refresh(); else alert('Delete failed: '+((x&&x.error)||'unknown'));
 }catch(e){alert('Delete failed: '+e.message)}}

/* ---------- collect ---------- */
function defWindow(fromEl,toEl){
 // Defaults come from the SERVER (monitoring node) clock, which is the
 // customer/app-server timezone the window is interpreted in -- NOT the
 // browser's local time. Falls back to browser time only if state is missing.
 let from=ST&&ST.win_from, to=ST&&ST.win_to;
 if(!from||!to){const now=new Date(),ago=new Date(now-600000);
  const p=n=>String(n).padStart(2,'0');
  const f=d=>d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+'T'
   +p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
  from=f(ago);to=f(now)}
 if(!$(fromEl).value)$(fromEl).value=from;if(!$(toEl).value)$(toEl).value=to;
 // show the timezone these times are in, next to the inputs
 const tzId=fromEl==='c-from'?'c-tz':'s-tz', tzEl=$(tzId);
 if(tzEl)tzEl.textContent='';}
function renderCollect(){
 // Symptom-driven mode is hidden when disabled in config (SHOW_SYMPTOM_MODE=0);
 // fall back to Manual so the form stays usable.
 const sm=$('c-symmode');
 if(sm){if(!ST.show_symptom){sm.style.display='none';
   const r=document.querySelector('input[name=cmode][value=manual]');
   if(r&&!r.checked){r.checked=true;modeSwap();}}
  else sm.style.display='';}
 $('c-cats').innerHTML=ST.categories.map(c=>
  `<span class="chip ${selCats.has(c)?'on':''}" onclick="tg(selCats,'${c}',renderCollect)">${selCats.has(c)?'<b class="ck">✓</b> ':''}${esc(c)}</span>`).join('')
  ||'<span class="mut">inventory empty</span>';
 renderServers();
 $('c-symsel').innerHTML=ST.symptoms.map(s=>`<option>${esc(s.label)}</option>`).join('');
 symInfo();defWindow('c-from','c-to');defWindow('s-from','s-to');
 // Subscriber Trace From/To stay BLANK by default (blank = whole run). A
 // time window is applied only if the user types one -- otherwise it would
 // needlessly narrow the trace and conflict with FACADE-window correlation.
 $('s-run').innerHTML=ST.runs.map(r=>`<option value="${esc(r.name)}">${esc(prettyRun(r.name))}</option>`).join('');
 $('f-run').innerHTML=ST.runs.map(r=>`<option value="${esc(r.name)}">${esc(prettyRun(r.name))}</option>`).join('');
 $('f-app').innerHTML='<option value="">All apps</option>'+
  ST.categories.map(c=>`<option>${esc(c)}</option>`).join('');
 $('f-app').onchange=fillScope;
 fillScope();
 $('f-run').onchange=()=>{refreshPastFilters();refreshSlices()};
 refreshPastFilters();refreshSlices()}
async function refreshSlices(){
 const run=$('f-run').value,sel=$('f-slice');if(!run||!sel)return;
 try{const j=await api('/api/slices?run='+encodeURIComponent(run));
  sel.innerHTML='<option value="">whole run</option>'+
   (j.slices||[]).map(s=>`<option value="${esc(s.name)}">${esc(s.name)} (${s.files} files)</option>`).join('');
 }catch(e){/* leave as-is */}}
function fillScope(){
 const app=$('f-app').value;
 const rows=app?ST.inventory.filter(r=>r.category===app):ST.inventory;
 // The instance LABEL stays the value -- it is what the collected run's
 // per-instance dir is named after (<label>_<host>), so scoping breaks if we
 // send anything else. What is DISPLAYED is the box's hostname, so the list
 // names machines instead of invented numbers.
 const seen={},opts=[];
 rows.forEach(function(r){if(seen[r.server])return;seen[r.server]=1;
  opts.push({v:r.server,t:srvName(r.category,r.server)});});
 opts.sort((a,b)=>String(a.t).localeCompare(String(b.t),undefined,{numeric:true}));
 const lbl=app?('All '+app):'All instances';
 $('f-scope').innerHTML=`<option value="">${esc(lbl)}</option>`+
  opts.map(o=>`<option value="${esc(o.v)}">${esc(o.t)}</option>`).join('')}
function tg(set,v,cb){set.has(v)?set.delete(v):set.add(v);cb()}
function renderServers(){
 const box=$('c-servers');if(!box||!ST)return;
 // Same All-mode check chips as Trace/Analytics: empty selection = All.
 Object.keys(cSrv).forEach(function(c){if(!selCats.has(c))delete cSrv[c];});
 const blocks=[...selCats].map(function(c){
  const servers=_anaSrvList(c);
  if(servers.length<=1){delete cSrv[c];return '';}
  const sel=cSrv[c]||(cSrv[c]=new Set());
  [...sel].forEach(function(s){if(servers.indexOf(s)<0)sel.delete(s);});
  const allOn=(sel.size===0);
  return '<div class="row"><span class="lbl" style="font-weight:700">'+esc(c)+' instances</span>'+
   '<span class="chip '+(allOn?'on':'')+'" title="collect from every instance" onclick="cSrvAll(\''+esc(c)+'\')">'+(allOn?'<b class="ck">✓</b> ':'')+'All</span>'+
   servers.map(s=>'<span class="chip '+(sel.has(s)?'on':'')+'" title="'+escA(srvTitle(c,s))+'" onclick="cSrvTg(\''+esc(c)+'\',\''+esc(s)+'\')">'+(sel.has(s)?'<b class="ck">✓</b> ':'')+esc(srvName(c,s))+'</span>').join('')+
   '</div>';
 }).filter(Boolean);
 box.innerHTML=blocks.join('');}
let cSrv={};
function cSrvAll(c){cSrv[c]=new Set();renderServers();}
function cSrvTg(c,s){const sel=cSrv[c]||(cSrv[c]=new Set());
 sel.has(s)?sel.delete(s):sel.add(s);renderServers();}
function modeSwap(){const m=document.querySelector('input[name=cmode]:checked').value;
 $('c-manual').style.display=m==='manual'?'':'none';
 $('c-symptom').style.display=m==='symptom'?'':'none'}
function symInfo(){const s=ST.symptoms.find(x=>x.label===$('c-symsel').value);
 if(!s){$('c-syminfo').textContent='';return}
 const have=s.apps.filter(a=>ST.categories.includes(a));
 const miss=s.apps.filter(a=>!ST.categories.includes(a));
 $('c-syminfo').innerHTML='<b>Apps:</b> '+have.join(', ')
  +(miss.length?' <span class="warn">(not in inventory: '+miss.join(', ')+')</span>':'')
  +'<br><b>Diagnostics:</b> '+esc(s.diagnostics||'-')}
const tsOf=v=>{v=(v||'').replace('T',' ');return v.length===16?v+':00':v};
async function startCollect(){
 const m=document.querySelector('input[name=cmode]:checked').value;
 const op=opName();
 const body={mode:m,start:tsOf($('c-from').value),end:tsOf($('c-to').value),
  pad_before:parseInt($('c-padb').value,10)||0,
  pad_after:parseInt($('c-pada').value,10)||0,
  jobs:(_jobs||1),operator:op};
 if(m==='manual'){body.categories=[...selCats];
  const servers={};[...selCats].forEach(c=>{const sel=cSrv[c];
   if(sel&&sel.size)servers[c]=[...sel]});body.servers=servers;}
 else body.symptom=$('c-symsel').value;
 try{setStatus('c-status','run','starting...');
  const r=await post('/api/collect',body);
  followJob(r.job,'c-out',refresh,'c-status','c-stop')}
 catch(e){setStatus('c-status','fail',e.message);alert(e.message)}}
async function startSlice(){
 const run=$('s-run').value;
 if(!run){alert('No run selected. Collect logs first, or pick an existing run from the dropdown.');return}
 const f=tsOf($('s-from').value),t=tsOf($('s-to').value);
 if(!f||!t){alert('Set both From and To times.');return}
 try{setStatus('s-status','run','slicing...');
  const r=await post('/api/slice',{run:run,from:f,to:t,jobs:(_jobs||1)});
  followJob(r.job,'s-out',refresh,'s-status')}
 catch(e){setStatus('s-status','fail',e.message);alert(e.message)}}

/* ---------- filter ---------- */
let _tlRun=null,_tlRel=null;
function spaceWarnings(){
 // The trace matches values LITERALLY (substring/grep), so a stray space
 // inside an MSISDN / Session-Id / Thread means it can never match. Trim the
 // ends silently; warn on any space left INSIDE a value.
 const w=[];
 // Session-Id & Thread are comma-separated; a space inside one id breaks it.
 [['Session-Id','f-session'],['Thread','f-thread']].forEach(([lbl,id])=>{
  $(id).value=$(id).value.trim();
  $(id).value.split(',').forEach(s=>{const t=s.trim();
   if(t && /\s/.test(t)) w.push(lbl+' "'+t+'" contains a space');});
 });
 // MSISDN is space/comma separated (multiple allowed); flag if a space is
 // present so the user knows it is being split into several numbers.
 $('f-msisdn').value=$('f-msisdn').value.trim();
 const ms=$('f-msisdn').value;
 if(/\s/.test(ms)) w.push('MSISDN contains a space — treated as multiple numbers: '+
   ms.split(/[,\s]+/).filter(Boolean).join(', '));
 return w;}
async function startFilter(){
 try{
  const w=spaceWarnings();
  if(w.length && !confirm('Heads up — the trace matches text exactly, so spaces stop it matching:\n\n• '+
     w.join('\n• ')+'\n\nProceed anyway?')) return;
  $('f-tl').style.display='none';$('f-tlpath').textContent='running...';
  ($('f-dl')||{}).disabled=true;_tlRel=null;
  // If a SLICE_ subset is chosen, trace just that (run/SLICE_xxx) -- much
  // faster than scanning the whole run.
  const effRun=$('f-slice').value?($('f-run').value+'/'+$('f-slice').value):$('f-run').value;
  const body={run:effRun,
   msisdn:$('f-msisdn').value,session:$('f-session').value,
   thread:$('f-thread').value,match:$('f-match').value,
   // Correlation + FACADE-window (exact bracket) are applied automatically --
   // they're the right thing for a subscriber trace and a no-op when the run
   // has no FACADE, so the user never has to tick them.
   correlate:true,
   scope:$('f-scope').value,app:$('f-app').value,
   jobs:(_jobs||1),tcorr:0};
  if($('f-from').value)body.from=$('f-from').value.replace('T',' ');
  if($('f-to').value)body.to=$('f-to').value.replace('T',' ');
  const r=await post('/api/filter',body);
  followJob(r.job,'f-out',()=>loadTimeline(effRun),'f-status','f-stop');
 }catch(e){alert(e.message);$('f-tlpath').textContent=''}}
async function loadTimeline(run){
 const out=$('f-out').textContent;
 const m=out.match(/(FILTER_[^\s\/]+\/FILTER_TIMELINE\.txt)/);
 if(!m){$('f-tlpath').textContent='no timeline (no matches for these criteria)';return}
 _tlRun=run;_tlRel=m[1];($('f-dl')||{}).disabled=false;
 try{const j=await api('/api/file?run='+encodeURIComponent(run)+
   '&rel='+encodeURIComponent(m[1])+'&offset=0');
  $('f-tlpath').textContent=m[1];
  $('f-tl').style.display='block';
  _tlFull=j.text||'';$('f-tlfrom').value='';$('f-tlto').value='';
  $('f-tl').textContent=_tlFull||'(empty)';tlCount(_tlFull);renderStatsInto(_tlFull,'f-analytics',{from:(($('f-from')||{}).value||''),to:(($('f-to')||{}).value||'')});
  $('f-tl').scrollTop=0;
  refreshPastFilters();
 }catch(e){$('f-tlpath').textContent='timeline read error: '+e.message}}
function tlFileName(){
 // realistic name from the FILTER_<stamp>_<MSISDN/SID..> dir, e.g.
 // FILTER_20260616_140000_MSISDN_2439....txt
 let n=(_tlRel||'timeline').split('/')[0];
 return (n||'FILTER_TIMELINE')+'.txt';}
function downloadTimeline(){
 const txt=$('f-tl').textContent;
 if(!txt||!txt.trim()){alert('no timeline loaded to download');return}
 const b=new Blob([txt],{type:'text/plain'});const a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download=tlFileName();
 document.body.appendChild(a);a.click();
 setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},200);}
function clearTrace(){clearOut('f-out');clearOut('f-tl');
 if($('f-tlpath'))$('f-tlpath').textContent='';
 if($('f-analytics')){$('f-analytics').style.display='none';$('f-analytics').innerHTML='';}
 ($('f-dl')||{}).disabled=true;_tlRel=null;}
async function refreshPastFilters(){
 const run=$('f-run').value;const sel=$('f-past');if(!run||!sel)return;
 try{const j=await api('/api/filters?run='+encodeURIComponent(run));
  const fmt=fmtT;
  sel.innerHTML='<option value="">(select a previous trace to re-open)</option>'+
   (j.filters||[]).map(f=>`<option value="${esc(f.rel)}">${esc(f.name)} &middot; ${fmt(f.mtime)} &middot; ${(f.size/1024).toFixed(1)} KB</option>`).join('');
 }catch(e){/* leave list as-is */}}
async function loadPastFilter(){
 const run=$('f-run').value,rel=$('f-past').value;if(!run||!rel)return;
 try{const j=await api('/api/file?run='+encodeURIComponent(run)+
   '&rel='+encodeURIComponent(rel)+'&offset=0');
  _tlRun=run;_tlRel=rel;($('f-dl')||{}).disabled=false;
  $('f-tlpath').textContent=rel;
  $('f-tl').style.display='block';
  _tlFull=j.text||'';$('f-tlfrom').value='';$('f-tlto').value='';
  $('f-tl').textContent=_tlFull||'(empty)';tlCount(_tlFull);renderStatsInto(_tlFull,'f-analytics',{from:(($('f-from')||{}).value||''),to:(($('f-to')||{}).value||'')});
  $('f-tl').scrollTop=0;
 }catch(e){$('f-tlpath').textContent='read error: '+e.message}}
/* ---------- merged-timeline client-side time filter ---------- */
let _tlFull='';
function tlCount(txt){const n=txt?txt.split('\n').filter(function(l){return l.length}).length:0;
 const e=$('f-tlcount');if(e)e.textContent=n+' line(s)';}
function tlAllTime(){$('f-tlfrom').value='';$('f-tlto').value='';
 $('f-tl').textContent=_tlFull||'(empty)';tlCount(_tlFull);}
const _MON={Jan:'01',Feb:'02',Mar:'03',Apr:'04',May:'05',Jun:'06',Jul:'07',Aug:'08',Sep:'09',Oct:'10',Nov:'11',Dec:'12'};
function lineTime(ln){
 // Parse a record's NATIVE leading timestamp into a sortable
 // "YYYY-MM-DD HH:MM:SS" (the timeline no longer prints a normalized prefix).
 let m=ln.match(/^(\d{2}):(\d{2}):(\d{4}) (\d{2}:\d{2}:\d{2})/);      // FACADE/PPC/RM DD:MM:YYYY
 if(m)return m[3]+'-'+m[2]+'-'+m[1]+' '+m[4];
 m=ln.match(/^(\d{2}) ([A-Za-z]{3}) (\d{4}) (\d{2}:\d{2}:\d{2})/);    // EMS DD Mon YYYY
 if(m&&_MON[m[2]])return m[3]+'-'+_MON[m[2]]+'-'+m[1]+' '+m[4];
 m=ln.match(/^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})/);            // ISO (PCRF/diameter/etc)
 if(m)return m[1].replace('T',' ');
 return null;}
function tlApplyTime(){
 if(!_tlFull){return}
 const norm=v=>v?v.replace('T',' '):'';
 const fs=norm($('f-tlfrom').value), ts=norm($('f-tlto').value);
 if(!fs&&!ts){tlAllTime();return}
 // timeline lines start with "YYYY-MM-DD HH:MM:SS.ffffff"; ISO sorts
 // lexically, so compare equal-length prefixes. Bare continuation lines
 // (no leading timestamp) inherit the previous line's keep decision.
 const tsRe=/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/;
 let keep=false; const out=[];
 _tlFull.split('\n').forEach(function(ln){
  if(ln.charAt(0)==='#'){out.push(ln);return;}  // app-block headers always shown
  const lt=lineTime(ln);
  if(lt!==null){
   keep=(!fs||lt.slice(0,fs.length)>=fs)&&(!ts||lt.slice(0,ts.length)<=ts);}
  if(keep)out.push(ln);
 });
 const res=out.join('\n');
 $('f-tl').textContent=res||'(no lines in this time range)';
 tlCount(res);$('f-tl').scrollTop=0;}

/* ---------- job following (inline panes + jobs tab) ---------- */
function setStatus(id,kind,msg){const e=id&&$(id);if(!e)return;
 const c={run:'var(--warn)',done:'var(--ok)',fail:'var(--err)'}[kind]||'var(--mut)';
 const dot=kind==='run'?'◐':(kind==='done'?'✓':(kind==='fail'?'✗':'•'));
 e.style.color=c;e.textContent=dot+' '+msg;}
async function stopJob(id){try{await post('/api/job/'+id+'/stop',{})}catch(e){}}
function showStop(stopId,id){const b=stopId&&$(stopId);if(!b)return;
 b.style.display='';b.disabled=false;b.textContent='Stop';
 b.onclick=async()=>{b.disabled=true;b.textContent='Stopping...';await stopJob(id)};}
function hideStop(stopId){const b=stopId&&$(stopId);if(b)b.style.display='none';}
function followJob(id,preId,onDone,statusId,stopId){const pre=$(preId);pre.style.display='block';
 pre.textContent='';let seen=0;const t0=Date.now();
 setStatus(statusId,'run','running...');
 showStop(stopId,id);
 const t=setInterval(async()=>{try{
   const j=await api('/api/job/'+id+'?since='+seen);
   if(j.lines.length){pre.textContent+=j.lines.join('\n')+'\n';
    seen=j.total;pre.scrollTop=pre.scrollHeight}
   const secs=Math.round((Date.now()-t0)/1000);
   if(j.status==='running')setStatus(statusId,'run','running... '+secs+'s · '+j.total+' lines');
   if(j.status!=='running'){clearInterval(t);hideStop(stopId);
    pre.textContent+='\n[ '+j.status.toUpperCase()+' ]';
    setStatus(statusId,j.status==='done'?'done':(j.status==='stopped'?'fail':'fail'),
      j.status.toUpperCase()+' in '+secs+'s · '+j.total+' lines');
    if(onDone)onDone()}
  }catch(e){clearInterval(t);hideStop(stopId);setStatus(statusId,'fail','connection lost')}},900)}
async function startPreflight(){const r=await post('/api/preflight',{});
 show('jobs');openJob(r.job)}
async function startResolveHostnames(){const r=await post('/api/resolve-hostnames',{});
 show('jobs');openJob(r.job)}
async function prune(dry){if(!dry&&!confirm('Delete runs older than retention?'))return;
 const r=await post('/api/prune',{dry});show('jobs');openJob(r.job)}
async function saveRetention(){await post('/api/retention',
 {days:parseInt($('ret-days').value||'0')});refresh()}
function renderStorage(){const ri=$('st-root');
 if(ri&&document.activeElement!==ri)ri.value=ST.output_root||'';
 const sel=$('st-mounts');if(sel)sel.innerHTML='<option value="">(pick a partition)</option>'+
  (ST.mounts||[]).map(m=>`<option value="${esc(m.mount)}">${esc(m.mount)} — ${fmtB(m.free)} free / ${fmtB(m.size)}</option>`).join('');}
async function saveStorage(){const root=($('st-root').value||'').trim();
 if(!root){alert('Enter a storage path, e.g. /data/omnilogs');return}
 try{const r=await post('/api/set-storage',{root:root});
  if(r&&r.ok){alert('Storage location set to:\n'+r.root+'\n\nNew collections will be stored here; existing runs stay where they were.');refresh();}
  else alert('Could not set storage: '+((r&&r.error)||'unknown'));
 }catch(e){alert('Could not set storage: '+e.message)}}
async function setAutoDiscover(on){
 try{await post('/api/set-autodiscover',{on:on});await refresh();}
 catch(e){alert('could not save: '+(e.message||e));}}
async function setSymptom(show){try{await post('/api/set-symptom',{show:show});await refresh();}
 catch(e){alert('Could not save: '+e.message)}}

async function refreshJobs(){const j=await api('/api/jobs');
 $('j-rows').innerHTML=j.jobs.map(x=>{
  const b=x.status==='running'?'b-run':(x.status==='done'?'b-done':'b-fail');
  return `<tr onclick="openJob(${x.id})" style="cursor:pointer"><td>${x.id}</td>
   <td>${esc(x.title)}</td><td><span class="badge ${b}">${x.status}</span></td></tr>`}).join('')
  ||'<tr><td colspan="3" class="mut">no jobs yet</td></tr>'}
function openJob(id){curJob=id;jobSeen=0;$('j-out').textContent='';
 if(jobTimer)clearInterval(jobTimer);
 jobTimer=setInterval(pollJob,900);pollJob()}
async function pollJob(){if(curJob==null)return;
 try{const j=await api('/api/job/'+curJob+'?since='+jobSeen);
  $('j-title').textContent='#'+j.id+' '+j.title+' — '+j.status;
  $('j-stop').style.display=j.status==='running'?'':'none';
  if(j.lines.length){$('j-out').textContent+=j.lines.join('\n')+'\n';jobSeen=j.total;
   $('j-out').scrollTop=$('j-out').scrollHeight}
  if(j.status!=='running'){clearInterval(jobTimer);jobTimer=null;refreshJobs()}
 }catch(e){clearInterval(jobTimer);jobTimer=null}}
async function jobStop(){if(curJob!=null)await post('/api/job/'+curJob+'/stop',{})}

/* ---------- browse & search ---------- */
function renderRuns(){const sel=$('b-run');const old=sel.value;
 sel.innerHTML=ST.runs.map(r=>`<option value="${esc(r.name)}">${esc(prettyRun(r.name))}</option>`).join('');
 if(old)sel.value=old;if(sel.value&&!$('b-tree').children.length)loadTree();
 $('b-apps').innerHTML=ST.categories.map(c=>
  `<span class="chip ${selApps.has(c)?'on':''}" onclick="tg(selApps,'${c}',renderRuns)">${selApps.has(c)?'<b class="ck">✓</b> ':''}${esc(c)}</span>`).join('')}
async function loadTree(){const run=$('b-run').value;if(!run)return;
 $('b-tree').innerHTML='<div class="mut">loading…</div>';
 try{const t=await api('/api/tree?run='+encodeURIComponent(run));
  $('b-tree').innerHTML=t.files.map(f=>
   `<div title="${esc(f.rel)}" onclick="viewFile('${encodeURIComponent(f.rel)}',this)">
    <span class="del" title="Delete this file permanently" onclick="event.stopPropagation();delFile('${encodeURIComponent(f.rel)}')">&#128465;</span>${esc(f.rel)} <span class="mut">(${fmtB(f.size)})</span></div>`).join('')
   ||'<div class="mut">empty run dir</div>';
  if(t.truncated)$('b-tree').innerHTML+='<div class="mut">…truncated at 5000 files</div>'}
 catch(e){$('b-tree').innerHTML='<div class="err">'+esc(e.message)+'</div>'}}
async function viewFile(relEnc,el){curView={run:$('b-run').value,rel:decodeURIComponent(relEnc)};
 document.querySelectorAll('.tree div.sel').forEach(d=>d.classList.remove('sel'));
 if(el)el.classList.add('sel');await viewChunk(-1)}
async function viewChunk(off){if(!curView)return;
 $('b-vtitle').textContent=curView.rel;$('b-vbar').style.display='flex';
 $('b-dl').href='/api/download?run='+encodeURIComponent(curView.run)
  +'&rel='+encodeURIComponent(curView.rel);
 try{const v=await api('/api/file?run='+encodeURIComponent(curView.run)
  +'&rel='+encodeURIComponent(curView.rel)+'&offset='+off);
  if(v.error){$('b-view').textContent=v.error;return}
  $('b-vinfo').textContent=fmtB(v.total)+' total — showing '
   +fmtB(v.text.length)+' @ offset '+fmtB(v.offset)+(v.eof?' (end)':'');
  $('b-view').textContent=v.text||'(empty)';
  $('b-view').scrollTop=off===-1?$('b-view').scrollHeight:0}
 catch(e){$('b-view').textContent=e.message}}
async function doSearch(){const run=$('b-run').value,q=$('b-q').value;
 if(!run||!q)return;$('b-stat').textContent='searching…';
 try{const r=await post('/api/search',{run,q,regex:$('b-regex').checked,
  icase:!$('b-case').checked,apps:[...selApps],host:$('b-host').value,
  glob:$('b-glob').value,slices_only:$('b-slices').checked,
  max:parseInt($('b-max').value||'300'),jobs:(_jobs||1)});
  $('b-stat').textContent=r.hits.length+' hits · '+r.files_scanned
   +' files scanned · '+r.elapsed+'s'+(r.truncated?' · TRUNCATED (narrow your filters)':'');
  const rx=new RegExp(($('b-regex').checked?q:q.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')),
   $('b-case').checked?'g':'gi');
  $('b-view').innerHTML=r.hits.map(h=>
   `<span class="hit-file" onclick="viewFile('${encodeURIComponent(h.file)}',null)">${esc(h.file)}</span>:<span class="mut">${h.line}</span>  ${esc(h.text).replace(rx,m=>'<mark>'+m+'</mark>')}`).join('\n')
   ||'(no matches)';
  $('b-vtitle').textContent='Search results';$('b-vbar').style.display='none'}
 catch(e){$('b-stat').textContent='error: '+e.message}}
$('b-q').addEventListener('keydown',e=>{if(e.key==='Enter')doSearch()});

/* ---------- live tail ---------- */
let tailSelFiles=new Set();
let tailByFile={},tailFileOrder=[],tailCurFile='',_tailRAF=false;
function tailBucket(name){if(!(name in tailByFile)){tailByFile[name]=[];tailFileOrder.push(name);}return tailByFile[name];}
function tailTotalLines(){let n=0;for(const k in tailByFile)n+=tailByFile[k].length;return n;}
function tailHostsList(){const seen=new Set(),out=[];
 (ST.inventory||[]).forEach(r=>{if(!seen.has(r.host)){seen.add(r.host);out.push({host:r.host,label:(r.hostname||r.host)});}});
 out.sort((a,b)=>a.label.localeCompare(b.label,undefined,{numeric:true,sensitivity:'base'}));   // natural order: pcrf1,2,3,4
 return out;}
function renderTailSel(){const sel=$('t-host');if(!sel)return;const old=sel.value;
 sel.innerHTML=tailHostsList().map(h=>`<option value="${esc(h.host)}">${esc(h.label)}</option>`).join('');
 if(old&&[...sel.options].some(o=>o.value===old))sel.value=old;
 if(!sel.dataset.init){sel.dataset.init='1';tailHostChange();}}
function tailHostChange(){const host=$('t-host').value,app=$('t-app');
 const apps=[...new Set((ST.inventory||[]).filter(r=>r.host===host).map(r=>r.category))];
 const old=app.value;
 app.innerHTML=apps.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join('');
 app.disabled=!apps.length;
 if(old&&apps.includes(old))app.value=old;
 tailAppChange();}
function tailAppChange(){const host=$('t-host').value,app=$('t-app').value;
 const row=(ST.inventory||[]).find(r=>r.host===host&&r.category===app);
 const pats=row?row.pattern.split(',').map(s=>s.trim()).filter(Boolean):[];
 tailSelFiles=new Set(pats);
 const box=$('t-files');if(!box)return;
 box.innerHTML=pats.length?pats.map(p=>
   `<span class="chip on" data-pat="${esc(p)}" onclick="tailToggleFile(this)"><b class="ck">✓</b> ${esc(p)}</span>`).join('')
   :'<span class="mut">no log patterns defined for this app (set them in Servers &amp; Apps)</span>';}
function tailToggleFile(el){const p=el.getAttribute('data-pat');
 if(tailSelFiles.has(p)){tailSelFiles.delete(p);el.classList.remove('on');el.innerHTML=esc(p);}
 else{tailSelFiles.add(p);el.classList.add('on');el.innerHTML='<b class="ck">✓</b> '+esc(p);}}
function tailToggle(){tailOn?tailStop():tailStart()}
function tailStart(){const host=$('t-host').value,app=$('t-app').value;
 if(!host||!app){alert('Select a host and an application.');return}
 const row=(ST.inventory||[]).findIndex(r=>r.host===host&&r.category===app);
 if(row<0){alert('No inventory entry for that host / application.');return}
 const files=[...tailSelFiles];
 if(!files.length){alert('Tick at least one log file to tail.');return}
 const n=Math.max(1,Math.min(parseInt($('t-lines').value,10)||100,1000));
 $('t-lines').value=n;
 tailByFile={};tailFileOrder=[];tailCurFile=(files.length===1?files[0]:'');tailFileSeen=false;
 if(files.length===1)tailBucket(files[0]);
 $('t-panes').innerHTML='';tailOn=true;$('t-go').textContent='Stop tail';
 $('t-count').textContent='connecting...';
 clearTimeout(tailWatch);
 tailWatch=setTimeout(()=>{if(tailOn&&tailTotalLines()===0){
   tailStatus='no output';
   $('t-panes').innerHTML='<pre class="out">(no output after 8s. Likely causes:\n'
    +'  • the log path/pattern for this app is wrong (check Servers & Apps),\n'
    +'  • the SSH key is not on this host (try Log collection → Maintenance → Run health check),\n'
    +'  • or the selected file(s) are idle/empty right now.)</pre>';}},8000);
 tailES=new EventSource('/api/tail/stream?row='+row+'&lines='+n+'&files='+encodeURIComponent(files.join(',')));
 tailES.onmessage=e=>{const d=e.data;
  if(d.startsWith('__INFO__')){tailStatus='● live '+d.slice(8).trim();tailRender();return}
  if(d.startsWith('__FILE__')){tailFileSeen=true;clearTimeout(tailWatch);tailStatus='● live: '+d.slice(8).trim();tailRender();return}
  if(d.startsWith('__ERR__')){clearTimeout(tailWatch);tailStatus='error: '+d.slice(7).trim();tailRender();tailStop(true);return}
  if(d.startsWith('__END__')){clearTimeout(tailWatch);tailStatus='[ended]';tailRender();tailStop(true);return}
  clearTimeout(tailWatch);
  if(!tailFileSeen)return;     // drop any login/PTY banner printed before the tail starts
  // `tail -F` prints a "==> <file> <==" header when following several files;
  // route the lines that follow into that file's own window.
  const mh=d.match(/^==>\s*(.+?)\s*<==$/);
  if(mh){tailCurFile=mh[1];tailBucket(tailCurFile);tailRender();return;}
  const b=tailBucket(tailCurFile||'output');
  b.push(d); if(b.length>5000)b.splice(0,b.length-5000);
  tailRender()};
 tailES.onerror=()=>{clearTimeout(tailWatch);tailStop(true)}}
function tailStop(keep){if(tailES){tailES.close();tailES=null}
 tailOn=false;$('t-go').textContent='Start tail';
 if(!keep){tailStatus='[stopped]';tailRender();}}
function tailRender(){if(_tailRAF)return;_tailRAF=true;
 (window.requestAnimationFrame||(cb=>setTimeout(cb,16)))(()=>{_tailRAF=false;tailRenderNow();});}
function tailRenderNow(){const cont=$('t-panes');if(!cont)return;
 const f=$('t-filter').value;let re=null;
 if(f){try{re=new RegExp(f,'i')}catch(e){re=null}}
 const keep=l=>!f?true:(re?re.test(l):l.toLowerCase().includes(f.toLowerCase()));
 const multi=tailFileOrder.length>1;let total=0,shownN=0,html=[];
 tailFileOrder.forEach(name=>{const lines=tailByFile[name]||[];
  const shown=f?lines.filter(keep):lines;total+=lines.length;shownN+=shown.length;
  html.push('<div class="tailwin">'+(multi?'<div class="tailwin-h">'+esc(name)+' <span class="mut">('+shown.length+(f?'/'+lines.length:'')+')</span></div>':'')
   +'<pre class="out tailwin-b" style="max-height:'+(multi?'240px':'560px')+'">'+esc(shown.join('\n'))+'</pre></div>');});
 cont.innerHTML=html.join('');
 if($('t-count'))$('t-count').textContent=(tailStatus?tailStatus+' · ':'')+(f?shownN+'/'+total:total)+' lines'+(multi?' · '+tailFileOrder.length+' files':'');
 if($('t-scroll')&&$('t-scroll').checked)cont.querySelectorAll('.tailwin-b').forEach(b=>{b.scrollTop=b.scrollHeight});}
$('t-filter').addEventListener('input',()=>tailRender(false));

/* ---------- inventory ---------- */
let invRows=[];
function renderInv(){invRows=ST.inventory.map(r=>({...r}));invDraw();
 if(!$('d-hosts').value&&ST.inventory.length)
  $('d-hosts').value=[...new Set(ST.inventory.map(r=>r.host))].join(', ')}
function invDraw(){$('i-rows').innerHTML=invRows.map((r,i)=>`<tr>
 <td><input style="width:80px" value="${esc(r.category)}" onchange="invRows[${i}].category=this.value"></td>
 <td><input style="width:90px" value="${esc(r.server)}" onchange="invRows[${i}].server=this.value"></td>
 <td class="mut" style="white-space:nowrap">${esc((r.hostname||'').split('.')[0]||'—')}</td>
 <td><input style="width:130px" value="${esc(r.host)}" onchange="invRows[${i}].host=this.value"></td>
 <td><input style="width:70px" value="${esc(r.user)}" onchange="invRows[${i}].user=this.value"></td>
 <td><input style="width:55px" value="${esc(r.port)}" onchange="invRows[${i}].port=this.value"></td>
 <td><input style="width:100%" value="${esc(r.path)}" onchange="invRows[${i}].path=this.value"></td>
 <td><input style="width:120px" value="${esc(r.pattern)}" onchange="invRows[${i}].pattern=this.value"></td>
 <td><a class="hit-file" onclick="invRows.splice(${i},1);invDraw()">✕</a></td></tr>`).join('')
 ||'<tr><td colspan="9" class="mut">empty — add rows or import JSON below</td></tr>'}
function invAdd(){invRows.push({category:'',server:'',host:'',user:'alepo',
 port:'22',path:'',pattern:'*.log',password:''});invDraw()}
async function invSave(){try{await post('/api/inventory',{rows:invRows});
 alert('Saved (backup written).');refresh()}catch(e){alert(e.message)}}
async function setupHosts(){
 const hosts=$('su-hosts').value.split(/[, \n]+/).map(s=>s.trim()).filter(Boolean);
 if(!hosts.length){alert('enter at least one host IP');return}
 const pw=$('su-pass').value;$('su-pass').value='';
 try{setStatus('su-status','run','setting up...');
  const r=await post('/api/setup-hosts',
   {hosts,user:$('su-user').value,port:$('su-port').value,password:pw,
    customer:$('su-customer').value});
  followJob(r.job,'su-out',refresh,'su-status')}
 catch(e){setStatus('su-status','fail',e.message);alert(e.message)}}
async function discover(){const hosts=$('d-hosts').value.split(',').map(s=>s.trim()).filter(Boolean);
 if(!hosts.length){alert('enter at least one host IP');return}
 try{const r=await post('/api/discover',{hosts,user:$('d-user').value,port:$('d-port').value});
  followJob(r.job,'d-out')}catch(e){alert(e.message)}}
async function discoverApply(){try{const r=await post('/api/discover/apply',{});
 alert('Merged '+r.added+' new row(s) of '+r.total+' discovered (duplicates skipped).');refresh()}
 catch(e){alert(e.message)}}
async function setupJson(){try{const r=await post('/api/setup-json',
 {text:$('i-json').value});followJob(r.job,'i-out',refresh)}catch(e){alert(e.message)}}
function loadInvFile(ev){const f=ev.target.files[0];if(!f)return;
 const r=new FileReader();r.onload=()=>{$('i-json').value=r.result};r.readAsText(f)}
function loadInvSample(){$('i-json').value=JSON.stringify({
  site:"site-prod", env:"prod", retention_days:7,
  ssh:{user:"alepo",port:22},
  hosts:[
    {host:"10.0.0.1"},
    {host:"10.0.0.2", apps:["PCRF","AAA"]},
    {host:"10.0.0.3", user:"root", apps:[
      {app:"CUSTOMAPP", path:"/var/log/customapp", patterns:["app.log*"]}]}
  ]
}, null, 2)}
async function sshConfig(){try{const pw=$('x-pass').value;$('x-pass').value='';
 const r=await post('/api/ssh-config',{password:pw,host:$('x-host').value.trim()});
 followJob(r.job,'x-out',refresh)}catch(e){alert(e.message)}}
async function verifyPaths(){try{const r=await post('/api/preflight',{host:$('x-host').value.trim()});
 followJob(r.job,'x-out')}catch(e){alert(e.message)}}

/* ---------- configs ---------- */
async function cfgLoad(){const n=$('g-name').value;
 const r=await api('/api/config?name='+encodeURIComponent(n));$('g-text').value=r.text}
async function cfgSave(){await post('/api/config',
 {name:$('g-name').value,text:$('g-text').value});alert('Saved (backup written).')}

/* ---------- app templates: card editor over catalog.conf ---------- */
let _tplNewN=0;
const TPL_FIELDS=[
 ['log_dir','Log directory',''],
 ['patterns','File patterns (comma list)',''],
 ['owner','Owner user','alepo'],
 ['aliases','Aliases (comma list)',''],
 ['process_pattern','Process pattern (System Health)','']];
function tplCard(a,isNew){
 const app=esc(a.app||'');
 const idAttr=isNew?('tpl-new-'+_tplNewN):('tpl-'+app);
 const appField=isNew
  ?'<input data-f="app" placeholder="APP_ID" style="font-weight:600;font-size:15px;width:60%">'
  :'<b style="font-size:15px">'+app+'</b>';
 const rows=TPL_FIELDS.map(function(f){
   const val=esc(a[f[0]]||f[2]||'');
   const tip=f[0]==='process_pattern'
    ?' title="grep -iE pattern System Health uses to recognize this app\'s running process. Blank = falls back to a plain word-boundary match on the app id."'
    :'';
   return '<label class="lbl" style="display:block;margin-top:6px"'+tip+'>'+esc(f[1])+
    '<input data-f="'+f[0]+'" value="'+val+'" style="width:100%;box-sizing:border-box;margin-top:2px"></label>';
 }).join('');
 const sudoVal=(a.sudo||'no').toLowerCase()==='yes'?'yes':'no';
 return '<div class="panel tpl-card" style="margin:0;flex:1 1 340px;min-width:320px;max-width:420px" data-app="'+app+'" id="'+idAttr+'">'+
  '<div class="row" style="margin-bottom:2px">'+appField+
  '<button class="btn sec" style="margin-left:auto;padding:2px 8px;font-size:11px" onclick="'+
   (isNew?'tplDiscardNew(\''+idAttr+'\')':'tplDelete(\''+app+'\')')+'">'+(isNew?'Discard':'Delete')+'</button></div>'+
  rows+
  '<label class="lbl" style="display:block;margin-top:6px">Sudo required'+
  '<select data-f="sudo" style="width:100%;margin-top:2px"><option value="no"'+
   (sudoVal==='no'?' selected':'')+'>no</option><option value="yes"'+
   (sudoVal==='yes'?' selected':'')+'>yes</option></select></label>'+
  '<label class="lbl" style="display:block;margin-top:6px">Notes'+
  '<textarea data-f="notes" rows="2" style="width:100%;box-sizing:border-box;margin-top:2px">'+esc(a.notes||'')+'</textarea></label>'+
  '<button class="btn" style="margin-top:8px;width:100%" onclick="'+
   (isNew?'tplSaveNew(\''+idAttr+'\')':'tplSave(\''+app+'\')')+'">Save</button>'+
  '<span class="lbl mut" id="'+idAttr+'-stat" style="display:block;margin-top:4px"></span></div>';
}
function tplFieldsFromCard(id){
 const c=$(id);if(!c)return{};
 const out={};
 c.querySelectorAll('[data-f]').forEach(function(e){out[e.getAttribute('data-f')]=e.value;});
 return out;
}
async function tplLoad(){
 try{const r=await api('/api/templates');
  const cards=$('tpl-cards');if(!cards)return;
  cards.innerHTML=(r.apps||[]).map(function(a){return tplCard(a,false);}).join('')
   ||'<span class="lbl mut">no apps in catalog.conf yet</span>';
 }catch(e){}
}
async function tplSave(app){
 const st=$('tpl-'+app+'-stat');if(st)st.textContent='saving…';
 try{const f=tplFieldsFromCard('tpl-'+app);f.app=app;
  await post('/api/templates/save',f);
  if(st){st.textContent='saved ✓';st.style.color='var(--ok)';}
 }catch(e){if(st){st.textContent='failed: '+(e.message||e);st.style.color='var(--err)';}}
}
async function tplDelete(app){
 if(!confirm('Remove the "'+app+'" template from catalog.conf?\n\nThis only affects FUTURE onboarding defaults -- existing hosts already configured for '+app+' are unaffected.'))return;
 try{await post('/api/templates/delete',{app:app});tplLoad();}catch(e){alert('delete failed: '+(e.message||e));}
}
function tplAddNew(){
 _tplNewN++;
 const cards=$('tpl-cards');if(!cards)return;
 const div=document.createElement('div');
 div.innerHTML=tplCard({},true);
 cards.insertBefore(div.firstChild,cards.firstChild);
}
function tplDiscardNew(id){const e=$(id);if(e)e.remove();}
async function tplSaveNew(id){
 const st=$(id+'-stat');
 const f=tplFieldsFromCard(id);
 const app=(f.app||'').trim();
 if(!app){if(st){st.textContent='enter an APP_ID first';st.style.color='var(--err)';}return;}
 if(st)st.textContent='saving…';
 try{await post('/api/templates/save',f);tplLoad();}
 catch(e){if(st){st.textContent='failed: '+(e.message||e);st.style.color='var(--err)';}}
}

/* ---------- boot ---------- */
loadTheme();nav();show('dash');refresh();tickCpu();syncJobsHints();refreshCopyButtons();
try{sysFold(localStorage.getItem('omnilog_sysfold')==='1');}catch(e){}
// "with Analytics" is OFF by default on every page load -- browsers restore
// checkbox state across reloads, which made it look permanently enabled.
if($('ss-withana'))$('ss-withana').checked=false;
async function updateRunChip(){const el=$('hd-run');if(!el)return;
 try{const j=await api('/api/jobs');const r=(j.jobs||[]).filter(x=>x.status==='running');
  if(!r.length){el.style.display='none';el.textContent='';return}
  el.style.display='';el.style.color='var(--accent,#2f81f7)';
  el.textContent='▶ '+r.length+' running';
  el.title='Running now: '+r.map(x=>x.title).join('  |  ')+'  —  click to watch (these keep running on every tab)';
 }catch(e){}}
setInterval(updateRunChip,3000);updateRunChip();
try{const _op=localStorage.getItem('omnilog_op');if(_op&&$('hd-operator'))$('hd-operator').value=_op}catch(e){}
setInterval(tickClock,1000);setInterval(tickCpu,2500);setInterval(refreshCopyButtons,1000);
setInterval(()=>{if($('tab-dash').classList.contains('act'))refresh()},30000);
</script></body></html>"""


# =====================================================================
#  TUI mode  (--tui)  -  interactive menus inside the SSH terminal.
#  Same backend functions as the web GUI; no browser involved.
# =====================================================================
IS_TTY = sys.stdout.isatty()
CB = "\033[1m" if IS_TTY else ""
CG = "\033[32m" if IS_TTY else ""
CY = "\033[33m" if IS_TTY else ""
CR = "\033[31m" if IS_TTY else ""
CC = "\033[36m" if IS_TTY else ""
CM = "\033[90m" if IS_TTY else ""
C0 = "\033[0m" if IS_TTY else ""


def t_hr():
    print(CC + "-" * 70 + C0)


def ask(prompt, default=""):
    sfx = " [%s]" % default if default != "" else ""
    try:
        v = input_func("%s%s: " % (prompt, sfx)).strip()
    except EOFError:
        # stdin closed (piped input exhausted / Ctrl-D): leave the TUI
        # instead of spinning back to the menu forever.
        print("")
        raise
    return v if v else default


def yes_no(prompt, default="y"):
    v = ask("%s (y/n)" % prompt, default).lower()
    return v.startswith("y")


def pick(title, items, allow_blank=False):
    """Numbered menu; returns index or None."""
    print(CB + title + C0)
    for i, it in enumerate(items, 1):
        print("  %2d) %s" % (i, it))
    while True:
        v = ask("Select 1-%d%s" % (len(items), " (Enter=cancel)" if allow_blank else ""),
                "" if allow_blank else "1")
        if v == "" and allow_blank:
            return None
        if v.isdigit() and 1 <= int(v) <= len(items):
            return int(v) - 1
        print(CY + "  pick a number between 1 and %d" % len(items) + C0)


def t_window():
    """Prompt a time window; returns (start_ts, end_ts) as 'YYYY-MM-DD HH:MM'."""
    now = datetime.now()
    ago = now - timedelta(hours=1)
    while True:
        sd = ask("Start date (YYYY-MM-DD)", ago.strftime("%Y-%m-%d"))
        st = ask("Start time (HH:MM)", ago.strftime("%H:%M"))
        ed = ask("End date   (YYYY-MM-DD)", sd)
        et = ask("End time   (HH:MM)", now.strftime("%H:%M"))
        s, e = "%s %s" % (sd, st), "%s %s" % (ed, et)
        ok = True
        for ts in (s, e):
            try:
                datetime.strptime(ts, "%Y-%m-%d %H:%M")
            except ValueError:
                print(CR + "  bad timestamp: %s" % ts + C0)
                ok = False
        if ok:
            return s, e


def stream_job(job):
    """Print a background job's output live; Ctrl-C stops the job."""
    seen = 0
    try:
        while True:
            with job.lock:
                new = job.lines[seen:]
                seen = len(job.lines)
            for ln in new:
                uprint(ln)
            if job.status != "running" and seen >= len(job.lines):
                break
            time.sleep(0.3)
    except KeyboardInterrupt:
        print(CY + "\n[stopping job...]" + C0)
        job.stop()
        while job.status == "running":
            time.sleep(0.3)
    mark = CG + "[ OK ]" if job.status == "done" else CR + "[" + job.status.upper() + "]"
    print("%s%s job finished (rc=%s)" % (mark, C0, job.rc))


def pager(path):
    """View a file with less (zless/gunzip for .gz). Fallback: print tail."""
    if IS_TTY:
        if path.endswith(".gz"):
            if which("zless"):
                subprocess.call(["zless", "-R", path])
                return
            if which("less"):
                p1 = subprocess.Popen(["gunzip", "-c", path],
                                      stdout=subprocess.PIPE)
                subprocess.call(["less", "-R"], stdin=p1.stdout)
                p1.wait()
                return
        elif which("less"):
            subprocess.call(["less", "-R", "-N", path])
            return
    # non-tty / no pager fallback
    try:
        fh = open_text(path)
        if fh is None:
            print(CY + "(.gz too large to view inline)" + C0)
            return
        lines = fh.readlines()
        fh.close()
        for ln in lines[-200:]:
            uprint(ln.rstrip("\n"))
        if len(lines) > 200:
            print(CM + "(... showed last 200 of %d lines)" % len(lines) + C0)
    except OSError as e:
        print(CR + "cannot read: %s" % e + C0)


def pick_run():
    runs = list_runs()
    if not runs:
        print(CY + "No collection runs yet -- collect first." + C0)
        return None
    items = ["%-44s %6d files  %8s  %s" %
             (r["name"], r["files"], fmt_bytes(r["size"]),
              datetime.fromtimestamp(r["mtime"]).strftime("%Y-%m-%d %H:%M"))
             for r in runs]
    i = pick("Pick a run:", items, allow_blank=True)
    return runs[i]["name"] if i is not None else None


def fmt_bytes(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return "%.1f%s" % (n, u) if u != "B" else "%d%s" % (n, u)
        n /= 1024.0


def t_collect():
    inv = parse_inventory()
    if not inv:
        print(CR + "inventory.txt is empty -- use option 7 to import." + C0)
        return
    cats_all = sorted(set(r["category"] for r in inv))
    m = pick("Collection mode:", ["Select applications manually",
                                  "Select by current symptom (guided)"])
    mode, cats, symptom, diags = "manual", [], "", ""
    if m == 0:
        print(CB + "Applications:" + C0)
        for i, c in enumerate(cats_all, 1):
            print("  %2d) %s" % (i, c))
        raw = ask("Pick (comma list e.g. '1,3' or 'all')", "all")
        if raw.lower() == "all":
            cats = cats_all
        else:
            try:
                cats = [cats_all[int(x) - 1] for x in raw.split(",") if x.strip()]
            except (ValueError, IndexError):
                print(CR + "bad selection" + C0)
                return
    else:
        mode = "symptom"
        syms = parse_symptoms()
        if not syms:
            print(CR + "symptoms.conf has no entries" + C0)
            return
        i = pick("What issue is currently being faced?",
                 [s["label"] for s in syms], allow_blank=True)
        if i is None:
            return
        symptom, diags = syms[i]["label"], syms[i]["diagnostics"]
        cats = [a for a in syms[i]["apps"] if a in cats_all]
        missing = [a for a in syms[i]["apps"] if a not in cats_all]
        print("  apps in inventory : %s" % (", ".join(cats) or "-"))
        if missing:
            print(CY + "  not in inventory  : %s" % ", ".join(missing) + C0)
        if not cats:
            print(CR + "none of this symptom's apps are in inventory" + C0)
            return
    start_ts, end_ts = t_window()
    tbc = yes_no("Include actively-growing logs (-T)?", "y")
    t_hr()
    print("  Window : %s -> %s" % (start_ts, end_ts))
    print("  Apps   : %s" % ", ".join(cats))
    t_hr()
    if not yes_no("Proceed with collection?", "y"):
        return
    job = spawn("collect", "tui collect", job_collect, mode, cats,
                symptom, diags, start_ts, end_ts, tbc)
    stream_job(job)


def t_slice():
    run = pick_run()
    if not run:
        return
    print("Slice window (interpreted in the log lines' own timezone):")
    s, e = t_window()
    job = spawn("slice", "tui slice", job_slice, run, s + ":00", e + ":00")
    stream_job(job)


def t_browse():
    run = pick_run()
    if not run:
        return
    tree = file_tree(run)
    files = tree["files"]
    if not files:
        print(CY + "run dir is empty" + C0)
        return
    page = 0
    psize = 25
    while True:
        chunk = files[page * psize:(page + 1) * psize]
        print(CB + "%s  (%d files%s)" % (run, len(files),
              ", truncated list" if tree["truncated"] else "") + C0)
        for i, f in enumerate(chunk, 1):
            print("  %2d) %-58s %8s" % (i, f["rel"], fmt_bytes(f["size"])))
        nav = "n=next page, p=prev, " if len(files) > psize else ""
        v = ask("View file # (%sEnter=back)" % nav, "")
        if v == "":
            return
        if v == "n":
            if (page + 1) * psize < len(files):
                page += 1
            continue
        if v == "p":
            page = max(0, page - 1)
            continue
        if v.isdigit() and 1 <= int(v) <= len(chunk):
            pager(safe_run_path(run, chunk[int(v) - 1]["rel"]))


def t_search():
    run = pick_run()
    if not run:
        return
    q = ask("Search text (or regex)")
    if not q:
        return
    use_regex = yes_no("Treat as regex?", "n")
    icase = not yes_no("Match case?", "n")
    cats = sorted(set(r["category"] for r in parse_inventory()))
    apps_raw = ask("App filter (comma list of %s; Enter=all)" % ",".join(cats), "")
    apps = [a.strip().upper() for a in apps_raw.split(",") if a.strip()]
    host = ask("Host/path contains (Enter=any)", "")
    glob_p = ask("Filename glob (Enter=any)", "")
    slices = yes_no("Search slices only?", "n")
    mx = ask("Max hits", "300")
    print(CM + "searching (local only)..." + C0)
    r = do_search(run, q, use_regex, icase, apps, host, glob_p, slices,
                  min(int(mx or 300), MAX_SEARCH_HITS))
    t_hr()
    for h in r["hits"]:
        uprint("%s%s%s:%s%d%s  %s" % (CC, h["file"], C0, CM, h["line"], C0,
                                      h["text"]))
    t_hr()
    print("%d hits / %d files scanned / %.2fs%s"
          % (len(r["hits"]), r["files_scanned"], r["elapsed"],
             CY + "  TRUNCATED (narrow filters)" + C0 if r["truncated"] else ""))
    if r["hits"] and yes_no("Open one of the matched files?", "n"):
        uniq = sorted(set(h["file"] for h in r["hits"]))
        i = pick("Matched files:", uniq, allow_blank=True)
        if i is not None:
            pager(safe_run_path(run, uniq[i]))


def t_tail():
    rows = parse_inventory()
    if not rows:
        print(CR + "inventory.txt is empty" + C0)
        return
    items = ["%-8s %-10s %-16s %s (%s)" %
             (r["category"], r["server"], r["host"], r["path"], r["pattern"])
             for r in rows]
    i = pick("Tail which host/app?", items, allow_blank=True)
    if i is None:
        return
    n = ask("Start with last N lines", "100")
    filt = ask("Live filter, show only lines containing (Enter=all)", "")
    print(CM + "Remote runs only `tail -F` (near-zero CPU). Ctrl-C to stop." + C0)
    t_hr()
    cmd = build_tail_cmd(rows[i], min(int(n or 100), 1000))
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                stdin=DEVNULL_R, **POPEN_TEXT)
    except OSError as e:
        print(CR + "cannot start ssh: %s" % e + C0)
        return
    try:
        for line in iter(proc.stdout.readline, ""):
            line = to_text(line).rstrip("\n")
            if not filt or filt.lower() in line.lower():
                uprint(line)
    except KeyboardInterrupt:
        print(CY + "\n[tail stopped]" + C0)
    finally:
        kill_proc(proc)


def t_inventory():
    rows = parse_inventory()
    print(CB + "%-8s %-10s %-16s %-8s %-5s %-30s %s"
          % ("APP", "SERVER", "HOST", "USER", "PORT", "PATH", "PATTERN") + C0)
    for r in rows:
        print("%-8s %-10s %-16s %-8s %-5s %-30s %s"
              % (r["category"], r["server"], r["host"], r["user"],
                 r["port"], r["path"], r["pattern"]))
    if not rows:
        print(CM + "(empty)" + C0)
    t_hr()
    a = pick("Inventory actions:",
             ["Discover apps & log paths from servers (env-based, read-only)",
              "Import inventory JSON (runs collect.sh setup)",
              "Edit inventory.txt in $EDITOR (backup written first)",
              "Back"], allow_blank=True)
    if a == 0:
        t_discover()
        return
    a = (a - 1) if a is not None else None
    if a == 0:
        p = ask("Path to inventory JSON file")
        if not p or not os.path.isfile(p):
            print(CR + "file not found" + C0)
            return
        with topen(p) as f:
            text = f.read()
        try:
            json.loads(text)
        except ValueError as e:
            print(CR + "not valid JSON: %s" % e + C0)
            return
        job = spawn("setup", "tui setup", job_setup_json, text)
        stream_job(job)
    elif a == 1:
        t_edit_file("inventory.txt")


def t_discover():
    inv_hosts = sorted(set(r["host"] for r in parse_inventory()))
    hosts_s = ask("Hosts (comma-separated IPs)", ", ".join(inv_hosts))
    hosts = [h.strip() for h in hosts_s.split(",") if h.strip()]
    if not hosts:
        return
    user = ask("SSH user", "alepo")
    port = ask("SSH port", "22")
    stream_job(spawn("discover", "tui discover", job_discover,
                     hosts, user, int(port or 22)))
    try:
        if yes_no("Merge discovered rows into inventory.txt?", "y"):
            added, updated, total = apply_discovered()
            print(CG + "merged %d new, refreshed %d existing row(s) of %d."
                  % (added, updated, total) + C0)
    except ValueError as e:
        print(CR + str(e) + C0)


def t_edit_file(name):
    p = os.path.join(CONFIG_DIR, name)
    if os.path.isfile(p):
        bak = p + ".bak." + datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(p, bak)
        print(CM + "backup: %s" % os.path.basename(bak) + C0)
    editor = os.environ.get("EDITOR") or \
        ("vi" if which("vi") else None)
    if editor and IS_TTY:
        subprocess.call([editor, p])
    else:
        print(CY + "no $EDITOR/vi available -- edit %s manually" % p + C0)


def t_configs():
    i = pick("Config files:", EDITABLE_CONFIGS + ["Back"], allow_blank=True)
    if i is None or i >= len(EDITABLE_CONFIGS):
        return
    name = EDITABLE_CONFIGS[i]
    a = pick(name + ":", ["View", "Edit (backup written first)", "Back"],
             allow_blank=True)
    if a == 0:
        p = os.path.join(CONFIG_DIR, name)
        if os.path.isfile(p):
            pager(p)
        else:
            print(CY + "%s does not exist yet" % name + C0)
    elif a == 1:
        t_edit_file(name)


def t_housekeeping():
    env = parse_local_env()
    print("Retention: LOG_RETENTION_DAYS=%s" % (env["LOG_RETENTION_DAYS"] or "(off)"))
    a = pick("Housekeeping:",
             ["Pre-flight check (ssh-probe hosts + verify log dirs)",
              "Set retention days",
              "Prune dry-run (show what would be deleted)",
              "Prune now",
              "Back"], allow_blank=True)
    if a == 0:
        stream_job(spawn("preflight", "tui preflight", job_preflight))
    elif a == 1:
        d = ask("Retention days (0=off)", env["LOG_RETENTION_DAYS"] or "7")
        if d.isdigit():
            set_retention(int(d))
            print(CG + "saved." + C0)
    elif a == 2:
        stream_job(spawn("prune", "tui prune dry", job_prune, True))
    elif a == 3:
        if yes_no("Really delete runs older than retention?", "n"):
            stream_job(spawn("prune", "tui prune", job_prune, False))


def tui_main():
    env = parse_local_env()
    while True:
        try:
            disk = ""
            try:
                t_, u_, f_ = disk_usage_tuf(
                    output_root() if os.path.isdir(output_root()) else SCRIPT_DIR)
                disk = "disk free %s" % fmt_bytes(f_)
            except OSError:
                pass
            print()
            t_hr()
            print(CB + "  %s - terminal console   customer: %s   %s"
                  % (APP_NAME, env["CUSTOMER_NAME"] or "?", disk) + C0)
            t_hr()
            print("""  1) Collect logs            (manual or symptom-driven)
  2) Re-slice an existing run  (local, no re-fetch)
  3) Browse & view a run
  4) Search inside a run       (text/regex + filters)
  5) Live tail a remote log    (remote `tail -F` only)
  6) Configs                   (view / edit, with backups)
  7) Inventory                 (view / import JSON)
  8) Housekeeping              (pre-flight, retention, prune)
  q) Quit""")
            c = ask("Choice", "q").lower()
            if c == "1":
                t_collect()
            elif c == "2":
                t_slice()
            elif c == "3":
                t_browse()
            elif c == "4":
                t_search()
            elif c == "5":
                t_tail()
            elif c == "6":
                t_configs()
            elif c == "7":
                t_inventory()
            elif c == "8":
                t_housekeeping()
            elif c in ("q", "quit", "exit", "0"):
                print("bye.")
                return
        except KeyboardInterrupt:
            print(CY + "\n(interrupted - back to menu; q to quit)" + C0)


# ---------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------
def find_collector_dir(arg_dir):
    cand = []
    if arg_dir:
        cand.append(arg_dir)
    here = os.path.dirname(os.path.abspath(__file__))
    cand += [here, os.getcwd()]
    for c in cand:
        if os.path.isfile(os.path.join(c, "collect.sh")):
            return os.path.abspath(c)
    return os.path.abspath(cand[0])


USAGE = """\
Usage: python omnilog_gui.py [options]

  (no option)        start the WEB GUI (open http://<server-ip>:PORT
                     from your desktop browser)
  --tui              interactive TERMINAL mode (no browser, no web server)
  --discover         one-shot discovery: find apps + log paths on hosts,
                     print proposed inventory rows, then exit
      --hosts A,B    hosts for --discover (default: hosts in inventory.txt)
      --ssh-user U   SSH user for --discover (default alepo)
      --ssh-port N   SSH port for --discover (default 22)
      --apply        with --discover: merge rows into inventory.txt
  --dir DIR          collector directory (where collect.sh lives)
  --port N           web port (default 8088)
  --bind ADDR        bind address (default 0.0.0.0)
  --token T          fixed access token (default: random per start)
  --no-auth          disable token auth
  --run-as USER      when the GUI runs as root (the bind service), run all
                     spawned scripts (filter/collect/discover/slice) AS USER
                     (e.g. alepo) so their output stays owned by that account
  --shutdown-after S auto-shutdown S seconds after start (0 = never). Security
                     control so the key-bearing GUI is not left running/exposed.
                     Exits cleanly (code 0) so Restart=on-failure does NOT bring
                     it back; a real crash within the window still restarts.
  --cert PEM         serve HTTPS with this certificate (PEM; may contain the
                     key too). install-service.sh generates a self-signed pair
                     into config/.ssl/ automatically.
  --key PEM          private key for --cert (omit if the cert PEM bundles it)
  -h, --help         this help
"""


def parse_cli(argv):
    o = {"dir": None, "port": 8088, "bind": "0.0.0.0", "token": None,
         "no_auth": False, "tui": False, "discover": False, "hosts": None,
         "ssh_user": "alepo", "ssh_port": "22", "apply": False, "run_as": None,
         "shutdown_after": 0, "cert": None, "key": None}
    need_val = {"--dir": "dir", "--port": "port", "--bind": "bind",
                "--token": "token", "--hosts": "hosts",
                "--ssh-user": "ssh_user", "--ssh-port": "ssh_port",
                "--run-as": "run_as", "--shutdown-after": "shutdown_after",
                "--cert": "cert", "--key": "key"}
    flags = {"--no-auth": "no_auth", "--tui": "tui",
             "--discover": "discover", "--apply": "apply"}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            print(USAGE)
            sys.exit(0)
        elif a in need_val:
            if i + 1 >= len(argv):
                print("[ERR ] %s needs a value" % a, file=sys.stderr)
                sys.exit(2)
            o[need_val[a]] = argv[i + 1]
            i += 2
        elif a in flags:
            o[flags[a]] = True
            i += 1
        else:
            print("[ERR ] unknown option: %s" % a, file=sys.stderr)
            print(USAGE)
            sys.exit(2)
    try:
        o["port"] = int(o["port"])
    except (TypeError, ValueError):
        print("[ERR ] --port must be a number", file=sys.stderr)
        sys.exit(2)
    try:
        o["shutdown_after"] = max(0, int(o["shutdown_after"]))
    except (TypeError, ValueError):
        o["shutdown_after"] = 0
    return o


def main():
    global SCRIPT_DIR, CONFIG_DIR, TOKEN, AUTH_ENABLED, WORKER_USER, TLS_ENABLED
    args = parse_cli(sys.argv[1:])
    WORKER_USER = args["run_as"]

    SCRIPT_DIR = find_collector_dir(args["dir"])
    CONFIG_DIR = os.path.join(SCRIPT_DIR, "config")
    BUDGET.set_total(worker_budget_cfg())   # CONFIG_DIR is known now -> load the real budget
    # Service runs as root but works as $WORKER_USER -- re-assert that user's
    # ownership of the whole tree at startup so EVERY file (logs, configs,
    # inventory, filter output, keys, backups) stays owned by it, never root.
    if WORKER_USER and _is_root():
        try:
            subprocess.call(["chown", "-R", WORKER_USER, SCRIPT_DIR])
        except OSError:
            pass
    AUTH_ENABLED = not args["no_auth"]
    TOKEN = args["token"] or rand_token(12)
    # py2.6 strptime is not thread-safe on first use -- warm it up here.
    datetime.strptime("2000-01-01", "%Y-%m-%d")

    if args["discover"]:
        if args["hosts"]:
            hosts = [h.strip() for h in args["hosts"].split(",") if h.strip()]
        else:
            hosts = sorted(set(r["host"] for r in parse_inventory()))
        if not hosts:
            print("[ERR ] no hosts: pass --hosts IP1,IP2 or fill "
                  "inventory.txt first", file=sys.stderr)
            sys.exit(2)
        job = spawn("discover", "cli discover", job_discover,
                    hosts, args["ssh_user"], int(args["ssh_port"]))
        seen = 0
        while True:
            with job.lock:
                for ln in job.lines[seen:]:
                    uprint(ln)
                seen = len(job.lines)
            if job.status != "running" and seen >= len(job.lines):
                break
            time.sleep(0.3)
        if args["apply"] and job.status == "done":
            try:
                added, updated, total = apply_discovered()
                print("[ OK ]  merged %d new, refreshed %d existing row(s) "
                      "of %d into inventory.txt" % (added, updated, total))
            except ValueError as e:
                print("[ERR ]  %s" % e, file=sys.stderr)
                sys.exit(2)
        elif job.status == "done":
            print("[NEXT]  re-run with --apply to merge into inventory.txt")
        sys.exit(0 if job.status == "done" else 1)

    if args["tui"]:
        try:
            tui_main()
        except (KeyboardInterrupt, EOFError):
            print("\nbye.")
        return

    if not os.path.isfile(os.path.join(SCRIPT_DIR, "collect.sh")):
        print("[WARN] collect.sh not found in %s -- collection features "
              "will be disabled until the GUI sits next to the collector "
              "(or pass --dir)." % SCRIPT_DIR, file=sys.stderr)

    srv = ThreadingHTTPServer((args["bind"], args["port"]), Handler)
    srv.daemon_threads = True

    # ---- HTTPS: wrap the listening socket when --cert is given -----------
    # SSLContext where available (py2.7.9+/py3; PROTOCOL_TLS_SERVER on py3.6+),
    # legacy ssl.wrap_socket on ancient pythons (removed in py3.12, hence the
    # context-first order).
    if args.get("cert"):
        import ssl
        if not os.path.isfile(args["cert"]):
            print("[ERR ] --cert file not found: %s" % args["cert"], file=sys.stderr)
            sys.exit(2)
        if args.get("key") and not os.path.isfile(args["key"]):
            print("[ERR ] --key file not found: %s" % args["key"], file=sys.stderr)
            sys.exit(2)
        try:
            try:
                _proto = ssl.PROTOCOL_TLS_SERVER          # novermin
            except AttributeError:
                _proto = ssl.PROTOCOL_SSLv23
            try:
                _ctx = ssl.SSLContext(_proto)             # novermin
                _ctx.load_cert_chain(args["cert"], args.get("key") or None)

                def _tls_wrap(_s):
                    return _ctx.wrap_socket(_s, server_side=True)
            except AttributeError:                        # no SSLContext (<=2.7.8)
                def _tls_wrap(_s):
                    return ssl.wrap_socket(               # noqa: SSLWRAP
                        _s, certfile=args["cert"],
                        keyfile=args.get("key") or None, server_side=True)
        except Exception as e:
            print("[ERR ] could not enable TLS: %s" % e, file=sys.stderr)
            sys.exit(2)

        # Per-CONNECTION TLS with a plain-HTTP courtesy redirect: browsers
        # default "host:8088" to http://, which against a TLS-only listener
        # shows ERR_EMPTY_RESPONSE. Peek the first byte -- 0x16 = TLS
        # ClientHello -> handshake as normal; anything else is plain HTTP ->
        # answer "301 -> https://..." and close, so the typed URL just works.
        #
        # PERFORMANCE: all of this (peek + handshake + redirect) runs in the
        # per-connection WORKER thread (finish_request), never in the accept
        # loop -- otherwise every handshake serializes ALL clients, and a
        # silent connection (browser speculative preconnect, port scan, TCP
        # health check) would stall the whole GUI for its timeout.
        _orig_finish = srv.finish_request

        def _finish_request(_rq, _addr):
            try:
                _rq.settimeout(8)
                _first = _rq.recv(1, socket.MSG_PEEK)
            except Exception:
                _first = b""
            if not _first:                       # silent client / dead socket
                try:
                    _rq.close()
                except Exception:
                    pass
                return
            if _first[:1] != b"\x16":
                try:
                    _data = _rq.recv(4096)
                    _mh = re.search(br"^Host:[ \t]*([^\r\n]+)", _data,
                                    re.M | re.I)
                    _mp = re.search(br"^[A-Z]+[ \t]+(\S+)", _data)
                    if _mh:
                        _host = _mh.group(1).strip().decode("ascii", "replace")
                    else:
                        _sn = _rq.getsockname()
                        _host = "%s:%s" % (_sn[0], _sn[1])
                    _path = (_mp.group(1).decode("ascii", "replace")
                             if _mp else "/")
                    _rq.sendall(("HTTP/1.1 301 Moved Permanently\r\n"
                                 "Location: https://%s%s\r\n"
                                 "Content-Length: 0\r\n"
                                 "Connection: close\r\n\r\n"
                                 % (_host, _path)).encode("ascii", "replace"))
                except Exception:
                    pass
                try:
                    _rq.close()
                except Exception:
                    pass
                return
            try:
                _w = _tls_wrap(_rq)       # handshake, bounded by the 8s timeout
                _w.settimeout(None)
            except Exception:             # bad cipher / client gave up
                try:
                    _rq.close()
                except Exception:
                    pass
                return
            try:
                _orig_finish(_w, _addr)
            finally:
                # py3 wrap detaches the original fd into _w, so the server's
                # shutdown_request(_rq) no-ops -- close the TLS socket here.
                try:
                    _w.close()
                except Exception:
                    pass
        srv.finish_request = _finish_request
        TLS_ENABLED = True

    host_hint = args["bind"] if args["bind"] != "0.0.0.0" else "<this-server-ip>"
    print("=" * 68)
    print("  %s - web GUI v%s  (python %s)"
          % (APP_NAME, VERSION, ".".join(str(x) for x in sys.version_info[:3])))
    print("  Collector dir : %s" % SCRIPT_DIR)
    print("  Listening on  : %s://%s:%d/"
          % ("https" if TLS_ENABLED else "http", host_hint, args["port"]))
    if TLS_ENABLED:
        print("  TLS           : ENABLED (cert: %s)" % args["cert"])
    else:
        print("  TLS           : off -- pass --cert/--key (install-service.sh "
              "sets this up for you)")
    if AUTH_ENABLED:
        print("  ACCESS TOKEN  : %s" % TOKEN)
        print("  (enter this token on the login page)")
    else:
        print("  AUTH DISABLED (--no-auth)")
    print("  Remote impact : read-only (find/grep/cp/scp/tail + a temp-dir")
    print("                  engine), nice+ionice. Nothing is left behind.")
    print("  Stop with Ctrl-C.")
    print("=" * 68)

    def shutdown(_sig, _frm):
        print("\n[INFO] shutting down...")
        with TAILS_LOCK:
            for p in TAILS.values():
                try:
                    p.terminate()
                except OSError:
                    pass
        os._exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    # Auto-shutdown (security): don't leave the key-bearing GUI running forever.
    # A daemon timer stops the server cleanly (exit 0) after the configured
    # seconds; with Restart=on-failure the service manager does NOT bring it back
    # after this planned stop (a real crash within the window still restarts).
    if args.get("shutdown_after", 0) > 0:
        _sd = args["shutdown_after"]
        with DEADLINE_LOCK:
            DEADLINE["at"] = time.time() + _sd
            DEADLINE["enabled"] = True
        print("  Auto-shutdown : in %d min (%ds) -- extendable from the GUI popup."
              % ((_sd + 59) // 60, _sd))
        print("=" * 68)

        def _auto_off():
            # Deadline-based (not a fixed sleep) so /api/extend can push it
            # out while the service is running.
            while True:
                with DEADLINE_LOCK:
                    _left = DEADLINE["at"] - time.time()
                if _left <= 0:
                    break
                time.sleep(min(_left, 5))
            sys.stdout.write("\n[INFO] auto-shutdown: max runtime reached; stopping.\n")
            sys.stdout.flush()
            shutdown(None, None)
        _th = threading.Thread(target=_auto_off)
        _th.daemon = True
        _th.start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
