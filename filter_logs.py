#!/usr/bin/env python
# =====================================================================
#  filter_logs.py  -  field / correlation filter for collected logs
# =====================================================================
#  Walks a downloaded run dir and extracts the records (lines or
#  multi-line blocks) that belong to a Session-Id, MSISDN, or thread.
#  With --correlate it expands an MSISDN/thread match out to every record
#  that shares the same Session-Id (the deterministic backbone).
#
#  Record grouping and field extraction are driven by config/filters.conf
#  so per-app formats can be tuned without code changes. See docs/FILTER_DESIGN.md.
#
#  Pure stdlib, py2.6+ (no argparse, no f-strings). .gz handled transparently.
# =====================================================================
import sys, os, re, gzip, fnmatch, time
import multiprocessing
from datetime import datetime, timedelta

# FACADE (gateway) response lines carry the transaction duration, e.g.
# "... ResponseStatusCode : 500, Time : 23 (ms)". The request happened
# 23 ms before the response, and every downstream app's work for that
# transaction occurred between the two -- so [resp_time - Nms, resp_time]
# is the exact correlation window.
FACADE_DUR_RE = re.compile(r"Time\s*:\s*([0-9]+)\s*\(ms\)")

IS_PY3 = sys.version_info[0] >= 3

# Resource throttle: when >0, sleep this many seconds every _THROTTLE_EVERY
# lines so we don't peg the CPU on a 1-core production/monitoring node. Set
# from --throttle (ms). The default (0) relies on idle nice/ionice priority.
_THROTTLE_S = 0.0
_THROTTLE_EVERY = 20000
_LINES = 0


# ---------------------------------------------------------------------
# POSIX char-class -> Python re translation (filters.conf uses [[:space:]] etc)
# ---------------------------------------------------------------------
def posixify(rx):
    rx = rx.replace("[[:space:]]", r"\s").replace("[:space:]", r"\s")
    rx = rx.replace("[[:digit:]]", r"\d").replace("[:digit:]", r"\d")
    rx = rx.replace("[[:alpha:]]", "A-Za-z").replace("[:alpha:]", "A-Za-z")
    rx = rx.replace("[[:alnum:]]", "A-Za-z0-9").replace("[:alnum:]", "A-Za-z0-9")
    rx = rx.replace("[[:upper:]]", "A-Z").replace("[:upper:]", "A-Z")
    rx = rx.replace("[[:lower:]]", "a-z").replace("[:lower:]", "a-z")
    rx = rx.replace("[[:xdigit:]]", "0-9A-Fa-f").replace("[:xdigit:]", "0-9A-Fa-f")
    return rx


def rcompile(rx):
    return re.compile(posixify(rx))


# ---------------------------------------------------------------------
# filters.conf parser
# ---------------------------------------------------------------------
def parse_filters_conf(path):
    families = []
    cur = None
    fh = open(path)
    try:
        for raw in fh:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r'^\[family\s+(.+?)\]$', s)
            if m:
                cur = {"name": m.group(1).strip(), "files": [], "block": "perline",
                       "header": None, "group": None, "record_start": None,
                       "txn_start": None, "txn_end": None,
                       "time": [], "time_fmt": [],
                       "session": [], "msisdn": [],
                       "thread": [], "msisdn_hex": False, "attach_back": None,
                       "scrub_other_msisdn": False}
                families.append(cur)
                continue
            if cur is None or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip(); v = v.strip()
            if k == "files":
                cur["files"] = [g.strip() for g in v.split(",") if g.strip()]
            elif k in ("block", "header", "group", "record_start", "txn_start",
                       "txn_end", "attach_back"):
                cur[k] = v
            # time/time_fmt are REPEATABLE (like session/msisdn/thread) so
            # one family can serve several apps whose logs share everything
            # (grouping, correlation keys) but stamp time differently -- e.g.
            # PCRF_EMS/ASE("CRM") use "DD Mon YYYY HH:MM:SS,mmm" while
            # AAA_EMS uses an ISO stamp. Each time= is paired with the
            # time_fmt= that follows it, in order (see time_variants below).
            elif k in ("session", "msisdn", "thread", "time", "time_fmt"):
                cur[k].append(v)
            elif k == "msisdn_hex":
                cur["msisdn_hex"] = v.lower() in ("1", "true", "yes")
            elif k == "scrub_other_msisdn":
                cur["scrub_other_msisdn"] = v.lower() in ("1", "true", "yes")
    finally:
        fh.close()
    for fam in families:
        fam["header_re"] = rcompile(fam["header"]) if fam["header"] else None
        fam["group_re"] = rcompile(fam["group"]) if fam["group"] else None
        fam["rstart_re"] = rcompile(fam["record_start"]) if fam["record_start"] else None
        fam["aback_re"] = rcompile(fam["attach_back"]) if fam["attach_back"] else None
        fam["txn_start_re"] = rcompile(fam["txn_start"]) if fam["txn_start"] else None
        fam["txn_end_re"] = rcompile(fam["txn_end"]) if fam["txn_end"] else None
        # Pair each time= with the time_fmt= that follows it (by position);
        # record_time() tries each variant in order and uses the first that
        # both matches AND parses -- lets one family cover apps that stamp
        # time differently without duplicating the whole family block.
        fam["time_variants"] = [(rcompile(_t), _f) for _t, _f in
                                 zip(fam["time"], fam["time_fmt"])]
        fam["session_re"] = [rcompile(x) for x in fam["session"]]
        fam["msisdn_re"] = [rcompile(x) for x in fam["msisdn"]]
        fam["thread_re"] = [rcompile(x) for x in fam["thread"]]
    if not families:
        raise ValueError("no [family ...] sections in %s" % path)
    return families


def family_for(basename, families):
    name = basename[:-3] if basename.endswith(".gz") else basename
    for fam in families:
        for g in fam["files"]:
            if fnmatch.fnmatch(name, g):
                return fam
    return families[-1]


# ---------------------------------------------------------------------
# line iterator (gz aware), always yields text
# ---------------------------------------------------------------------
def iter_lines(path):
    # Guard the open itself: a file can vanish between the directory walk and
    # here (log rotation, an editor swap file, a half-finished download), and
    # we must never crash the whole run over one unreadable file.
    try:
        if path.endswith(".gz"):
            fh = gzip.open(path, "rb")
        else:
            fh = open(path, "rb")
    except (IOError, OSError):
        sys.stderr.write("[WARN] %s: cannot open (vanished/permission), skipping\n"
                         % os.path.basename(path))
        return
    try:
        # Tolerate a truncated / still-downloading / rotated file: read what
        # we can, then stop. A partial gzip raises EOFError; a partial read
        # raises IOError/OSError. We process every line up to the break.
        it = iter(fh)
        while True:
            try:
                b = next(it)
            except StopIteration:
                break
            except (EOFError, IOError, OSError):
                sys.stderr.write("[WARN] %s: truncated/unreadable, processed up to the break\n"
                                 % os.path.basename(path))
                break
            if not isinstance(b, str):
                b = b.decode("utf-8", "replace")
            yield b.rstrip("\r\n")
            # Cooperative CPU throttle (only if --throttle was given).
            global _LINES
            _LINES += 1
            if _THROTTLE_S and (_LINES % _THROTTLE_EVERY) == 0:
                time.sleep(_THROTTLE_S)
    finally:
        try:
            fh.close()
        except Exception:
            pass


def iter_lines_group(paths):
    """Yield lines from one OR MORE rotated segments of the same log stream, in
    order, as one continuous stream. This is what lets a transaction split by a
    mid-stream log rotation be regrouped whole (see group_streams)."""
    if isinstance(paths, str):
        paths = [paths]
    for p in paths:
        for line in iter_lines(p):
            yield line


# ---------------------------------------------------------------------
# record splitter: yields lists of physical lines (one record each).
# `paths` is one stream = one or more rotated segments processed in order.
# ---------------------------------------------------------------------
def iter_records(paths, fam):
    block = fam["block"]
    if block == "transaction":
        # Multi-threaded interleaved log. Reconstruct each thread's
        # transaction: lines from one txn_start to that thread's next
        # txn_start (the reply prints before the next request, so it is
        # included). Continuation (bare) lines attach to the most recent
        # header's thread.
        #
        # CRITICAL: a line on a thread that has NOT (yet) seen a txn_start is
        # NOT dropped -- it is header-grouped into a per-thread "loose" record
        # and still yielded. Many subscriber-identifying lines sit OUTSIDE a
        # Diameter transaction (e.g. a PCRF DB query "... Where MSISDN='<n>'",
        # or a stand-alone Session-Id print); the old code silently discarded
        # them whenever the file had a txn_start on some OTHER thread, which
        # lost real matches. Treating non-txn lines as loose records also makes
        # the old "no txn_start anywhere in the file" special case unnecessary:
        # such a file is simply all-loose (= plain header grouping).
        hdr = fam["header_re"]
        thr_re = fam["thread_re"][0] if fam["thread_re"] else None
        start_re = fam["txn_start_re"]
        end_re = fam["txn_end_re"]   # END-delimited transactions (e.g. PCRF_*.log)
        open_txn = {}          # thread -> lines of an OPEN transaction
        loose = {}             # thread -> header-grouped lines NOT in a txn
        cur_thread = None
        NO_THR = "\x00nothr"   # bucket for lines with no extractable thread
        for line in iter_lines_group(paths):
            if hdr.search(line):
                thr = None
                if thr_re:
                    tm = thr_re.search(line)
                    if tm:
                        thr = tm.group(1)
                cur_thread = thr
                lkey = thr if thr is not None else NO_THR
                if start_re is not None and start_re.search(line) and thr is not None:
                    # New transaction on this thread: flush its loose lines and
                    # any prior open txn for it, then start fresh.
                    if loose.get(lkey):
                        yield loose.pop(lkey)
                    if open_txn.get(thr):
                        yield open_txn[thr]
                    open_txn[thr] = [line]
                elif thr is not None and thr in open_txn:
                    open_txn[thr].append(line)
                elif end_re is not None:
                    # END-delimited format: no per-transaction START marker, but
                    # each request ENDS with a marker (e.g. PCRF_*.log "Request
                    # execution completed"). ACCUMULATE this thread's lines into
                    # one record so the WHOLE transaction -- including policy /
                    # processing lines that carry no msisdn/session (PolicyList
                    # Details, SesssionType, quota, ...) -- is kept together,
                    # flushed below when the end marker hits.
                    loose.setdefault(lkey, []).append(line)
                else:
                    # Header line NOT inside an open transaction -> start a new
                    # header-grouped loose record for this thread (flush prior).
                    if loose.get(lkey):
                        yield loose[lkey]
                    loose[lkey] = [line]
                # End-of-transaction marker. Flush ONLY end-delimited (loose /
                # no-txn_start) records here. A thread that HAS an open txn_start
                # transaction must NOT be cut at "Request execution completed":
                # the Diameter REPLY block ("Printing Diameter Reply List AVPs"
                # + its reply AVPs) prints AFTER that line and belongs to the
                # SAME transaction. The orphaned reply carries no msisdn/session,
                # so cutting here silently dropped it. Letting the txn run to the
                # thread's next txn_start (or EOF) keeps request + processing +
                # completion + reply together. Loose records still flush here, so
                # END-only logs (no txn_start) are unchanged.
                if end_re is not None and end_re.search(line):
                    if thr is not None and thr in open_txn:
                        pass
                    elif loose.get(lkey):
                        yield loose.pop(lkey)
            else:
                # Continuation line: attach to the current thread's context --
                # its open transaction if any, otherwise its loose record.
                if cur_thread is not None and cur_thread in open_txn:
                    open_txn[cur_thread].append(line)
                else:
                    lkey = cur_thread if cur_thread is not None else NO_THR
                    loose.setdefault(lkey, []).append(line)
        for thr in open_txn:
            if open_txn[thr]:
                yield open_txn[thr]
        for k in loose:
            if loose[k]:
                yield loose[k]
        return
    if block == "header":
        hdr = fam["header_re"]
        rec = []
        for line in iter_lines_group(paths):
            if hdr.search(line):
                if rec:
                    yield rec
                rec = [line]
            else:
                if rec:
                    rec.append(line)
                else:
                    rec = [line]   # leading stray lines
        if rec:
            yield rec
    else:  # perline
        grp = fam["group_re"]
        rstart = fam["rstart_re"]
        aback = fam["aback_re"]
        # True per-line: with neither a group key nor a record_start marker,
        # each line is its own record (the natural meaning of "perline").
        # Without this, a family that sets only block=perline would collapse
        # the whole file into a single record.
        if grp is None and rstart is None:
            if aback is None:
                for line in iter_lines_group(paths):
                    yield [line]
                return
            # attach_back: a line matching `aback` carries no identifier of its
            # own (e.g. FACADE "- error:" failure lines: "HTTP PUT Failed",
            # "Error statusCode=500 ... errorMessage=...") and belongs to the
            # record it IMMEDIATELY precedes (its [ Response ], which DOES carry
            # the MSISDN). Hold such lines and prepend them to the next line's
            # record. Bounded by design -- the held lines ride only with the
            # very next line, never jumping to another subscriber -- so a failed
            # transaction shows status + reason without interleave bleed.
            pending = []
            for line in iter_lines_group(paths):
                if aback.search(line):
                    pending.append(line)
                elif pending:
                    yield pending + [line]; pending = []
                else:
                    yield [line]
            if pending:
                yield pending
            return
        rec = []
        cur_key = None
        for line in iter_lines_group(paths):
            key = None
            if grp is not None:
                m = grp.search(line)
                if m:
                    key = m.group(1)
            # New record if an explicit record_start marker hits, or (absent
            # such a marker) the grouping context changes.
            start = False
            if rstart is not None and rstart.search(line):
                start = True
            elif key is not None and key != cur_key:
                start = True
            if not rec:
                rec = [line]; cur_key = key
            elif start:
                yield rec
                rec = [line]; cur_key = key
            else:
                rec.append(line)   # same message / continuation line
        if rec:
            yield rec


# ---------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------
def hexify(digits):
    # ASCII-in-hex, space separated, as diameter.log writes Subscription-Id-Data
    return " ".join("%02X" % ord(c) for c in digits)


def extract_sessions(text, fam):
    out = set()
    for rx in fam["session_re"]:
        for m in rx.finditer(text):
            if m.groups():
                out.add(m.group(1))
    return out


def extract_threads(text, fam):
    out = set()
    for rx in fam["thread_re"]:
        for m in rx.finditer(text):
            if m.groups():
                out.add(m.group(1))
    return out


def scrub_foreign_msisdn(text, fam, wanted):
    """For families with scrub_other_msisdn=true (FACADE), drop any line that
    carries a msisdn DIFFERENT from the one(s) being traced. Lines with the
    wanted msisdn, and lines with NO msisdn (generic flow/error lines), are
    kept. Lets us group the WHOLE transaction (request/flow/error/response)
    without pulling another concurrent subscriber's request/response into it."""
    if not wanted:
        return text
    kept = []
    for line in text.split("\n"):
        foreign = ours = False
        for rx in fam["msisdn_re"]:
            for m in rx.finditer(line):
                v = m.group(1) if m.groups() else None
                if v is None:
                    continue
                if v in wanted:
                    ours = True
                else:
                    foreign = True
        if foreign and not ours:
            continue            # line carries ONLY a foreign msisdn -> drop it
        kept.append(line)
    return "\n".join(kept)


def record_time(text, fam):
    # First parseable timestamp in the record, as a datetime (for sorting).
    # Tries each (regex, strftime) variant in order -- see time_variants in
    # parse_filters_conf() -- so a family covering several apps with
    # different timestamp conventions (e.g. the "ems" family: PCRF_EMS/ASE
    # vs. AAA_EMS) still gets a real time for whichever one produced this line.
    for tre, fmt in fam.get("time_variants") or ():
        m = tre.search(text)
        if not m:
            continue
        try:
            return datetime.strptime(m.group(1), fmt)
        except Exception:
            continue
    return None


def _progress(stage, i, n, path):
    # One line per file to stderr so a long run shows it is alive.
    sys.stderr.write("[filter] %-10s %d/%d  %s\n" % (stage, i, n, os.path.basename(path)))
    sys.stderr.flush()


def record_is_seed(text, fam, terms, icase):
    hay = text.lower() if icase else text
    # sessions / threads / generic: plain values + msisdn (plain and/or hex)
    for v in terms["plain"]:
        if (v.lower() if icase else v) in hay:
            return True
    if fam["msisdn_hex"]:
        for v in terms["msisdn_hex"]:
            if (v.lower() if icase else v) in hay:
                return True
    for rx in terms["regex"]:
        if rx.search(text):
            return True
    return False


# ---------------------------------------------------------------------
# main
# ---------------------------------------------------------------------
def parse_argv(argv):
    o = {"run_dir": None, "config": None, "out": None, "correlate": False,
         "match_lines": False,
         "icase": False, "session": [], "msisdn": [], "thread": [], "match": [],
         "nice": True, "throttle": 0, "scope": None, "jobs": 1,
         "from": None, "to": None, "app": None, "time_correlate": None,
         "seeds_out": None, "seed_windows_in": []}
    need = {"--run-dir": "run_dir", "--config": "config", "--out": "out",
            "--scope": "scope", "--host": "scope", "--server": "scope",
            "--from": "from", "--to": "to", "--app": "app",
            "--seeds-out": "seeds_out"}
    multi = {"--session": "session", "--msisdn": "msisdn",
             "--thread": "thread", "--match": "match"}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            print(USAGE); sys.exit(0)
        elif a == "--correlate":
            o["correlate"] = True; i += 1
        elif a == "--match-lines":
            # raw-grep mode: emit ONLY the matching LINES, not the whole
            # transaction record they belong to (Remote Log Trace's Match).
            o["match_lines"] = True; i += 1
        elif a == "--time-correlate":
            o["time_correlate"] = int(argv[i + 1]); i += 2
        elif a == "--seed-window":
            o["seed_windows_in"].append(argv[i + 1]); i += 2
        elif a == "--no-nice":
            o["nice"] = False; i += 1
        elif a == "--throttle":
            o["throttle"] = int(argv[i + 1]); i += 2
        elif a in ("-j", "--jobs"):
            o["jobs"] = max(1, int(argv[i + 1])); i += 2
        elif a in ("-i", "--ignore-case"):
            o["icase"] = True; i += 1
        elif a in need:
            o[need[a]] = argv[i + 1]; i += 2
        elif a in multi:
            o[multi[a]].append(argv[i + 1]); i += 2
        elif o["run_dir"] is None and not a.startswith("-"):
            o["run_dir"] = a; i += 1
        else:
            sys.stderr.write("[ERR ] unknown option: %s\n" % a)
            print(USAGE); sys.exit(2)
    # Injected FACADE anchor windows (--seed-window, from other NEs) need
    # time-correlation ON to take effect.
    if o["seed_windows_in"] and o["time_correlate"] is None:
        o["time_correlate"] = 0
    return o


USAGE = """\
Usage: filter_logs.py <run-dir> [--session V] [--msisdn V] [--thread V]
                       [--match REGEX] [--correlate] [--ignore-case]
                       [--config filters.conf] [--out DIR]

  --session V     Diameter Session-Id (repeatable)
  --msisdn  V     subscriber MSISDN; in diameter.log matched in hex form too
  --thread  V     thread id/name (Dispatch#N, 0x...) (repeatable)
  --match   REGEX free-form regex on the record text (repeatable)
  --correlate     expand matches to every record sharing a matched Session-Id
  -i              case-insensitive value matching
  --throttle MS   sleep MS ms every 20k lines to cap CPU (0=off, default)
  --no-nice       do NOT drop to idle CPU priority (default: nice 19)

Writes <file>.filter companions under <out> (default <run-dir>/FILTER_<stamp>/)
plus FILTER_SUMMARY.txt. Exit 0=hits, 3=no matches, 2=error.
"""


def parse_dt(s):
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(s.strip(), fmt)
        except Exception:
            pass
    return None


def discover_files(run_dir, scope=None, app=None):
    # scope: keep only files whose path under the run dir contains this token
    # (case-insensitive), e.g. a PCRF instance "PCRF1" or a host "10.201.1.60".
    # app: keep only files whose top-level category dir matches (e.g. "PCRF").
    scope_l = scope.lower() if scope else None
    app_l = app.lower() if app else None
    out = []
    for dp, dns, fns in os.walk(run_dir):
        # don't descend into prior filter/slice output
        dns[:] = [d for d in dns if not (d.startswith("FILTER_") or d.startswith("SLICE_"))]
        for fn in fns:
            # Skip hidden files and editor/temp junk (e.g. vim's
            # .PCRF_....log.gz.swp), our own output, and slice output.
            if fn.startswith("."):
                continue
            if fn == "FILTER_SUMMARY.txt" or fn.endswith(".filter"):
                continue
            if fn.endswith((".swp", ".swo", ".swx", ".tmp", ".part", "~")):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, run_dir)
            if scope_l and scope_l not in rel.lower():
                continue
            if app_l:
                top = rel.replace("\\", "/").split("/")[0].lower()
                if top != app_l and app_l not in top:
                    continue
            out.append(full)
    return sorted(out)


def group_streams(files, families):
    """Group rotated segments of the SAME log stream so a transaction split by a
    mid-stream rotation is processed whole (matches by its Session-Id with its
    full tail, instead of leaving an orphan tail in the next segment).

    Only TRANSACTION-mode families are merged (PCRF, EMS): there a record spans
    many lines and can lose its identifier-bearing line at a rotation boundary.
    perline / header logs (diameter, EDR, FACADE, ...) are left as ONE work unit
    per file, so the heavy scan stays fully parallel -- merging a multi-GB
    diameter log into a single worker would serialize it and waste cores (it has
    no multi-line record that a rotation can orphan, so it gains nothing).

    Merge key (per app/instance) = (directory, basename with digit runs
    collapsed): PCRF3_20260618_150708_01736.log + PCRF3_20260618_151214_01737.log
    -> ('.../PCRF3_10.201.1.90', 'PCRF#_#_#_#.log') so they group; a different
    instance dir never mixes in. Segments ordered oldest->newest. Returns a list
    of segment-lists (each list = one stream / work unit)."""
    groups = {}
    order = []
    singles = []
    for f in files:
        fam = family_for(os.path.basename(f), families)
        if fam.get("block") != "transaction":
            singles.append([f])           # one work unit per file -> stays parallel
            continue
        d = os.path.dirname(f)
        b = os.path.basename(f)
        if b.endswith(".gz"):
            b = b[:-3]
        key = (d, re.sub(r"[0-9]+", "#", b))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    out = [sorted(groups[k]) for k in order] + singles
    out.sort(key=lambda g: g[0])
    return out


# ---------------------------------------------------------------------
#  Parallel workers. The heavy per-file part (iter_records = gunzip + regex
#  grouping) runs in a process pool; the cheap correlation/merge/sort stays in
#  the parent. Workers read shared read-only context from the module global
#  _FG, which the parent fills BEFORE creating the pool so forked workers
#  inherit it (no pickling of compiled regexes / families). Pool.map keeps
#  results in file order, so output is identical to the sequential path.
# ---------------------------------------------------------------------
_FG = {}


def _run_pool(fn, items, jobs, label=None):
    """Yield fn(item) for each item, in order, using up to `jobs` worker
    processes (sequential for jobs<=1 or a single item). Emits a throttled
    "label i/N file(s)" heartbeat to stderr as files complete, so a long pass
    streams progress instead of going silent between its header and the final
    summary. pool.imap (not pool.map) is what makes results arrive one at a
    time; yielding lets the caller process each as it lands. The GUI reads these
    newline-terminated lines live, and they confirm every file is being read."""
    total = len(items)
    n = min(jobs, total) if items else 1
    step = max(1, total // 20)   # ~20 updates max; every file when there are few

    def _beat(i):
        if label and (i == total or i % step == 0):
            sys.stderr.write("[filter] %s %d/%d file(s)\n" % (label, i, total))
            sys.stderr.flush()

    if n > 1:
        pool = multiprocessing.Pool(processes=n)
        try:
            i = 0
            for res in pool.imap(fn, items):
                i += 1
                _beat(i)
                yield res
        finally:
            pool.close()
            pool.join()
    else:
        i = 0
        for x in items:
            i += 1
            res = fn(x)
            _beat(i)
            yield res


def _seed_worker(group):
    """Pass 1 over ONE stream (`group` = its rotated segments, oldest->newest):
    return (seed_families, seed_sessions, seed_windows). Correlation is by
    Session-Id (globally unique, correlates across apps) and/or FACADE time
    window. Processing the rotated segments together means a transaction split by
    a mid-stream rotation is one whole record, so its Session-Id is seen here."""
    fam = family_for(os.path.basename(group[0]), _FG["families"])
    terms = _FG["terms"]; icase = _FG["icase"]
    correlate = _FG["correlate"]; tc_on = _FG["tc_on"]; pad = _FG["pad"]
    fams = set(); sessions = set(); windows = []
    for rec in iter_records(group, fam):
        text = "\n".join(rec)
        if record_is_seed(text, fam, terms, icase):
            fams.add(fam["name"])
            if correlate:
                sessions |= extract_sessions(text, fam)
            if tc_on:
                rt = record_time(text, fam)
                if rt is not None:
                    m = FACADE_DUR_RE.search(text)
                    back = timedelta(milliseconds=int(m.group(1))) if m else timedelta(0)
                    windows.append((rt - back - pad, rt + pad))
    return fams, sessions, windows


def _match_worker(group):
    """Pass 2 over ONE stream (`group` = its rotated segments, oldest->newest):
    return (rel, famname, [matched text...], [(time,text)...]). Because the
    segments are scanned together, a transaction that rotated mid-stream is one
    record carrying its Session-Id, so its full tail matches normally -- no
    thread-based guessing (which would over-pull a reused thread's other
    requests)."""
    import bisect
    fam = family_for(os.path.basename(group[0]), _FG["families"])
    terms = _FG["terms"]; icase = _FG["icase"]; correlate = _FG["correlate"]
    tc_on = _FG["tc_on"]; merged = _FG["merged"]; win_starts = _FG["win_starts"]
    seed_families = _FG["seed_families"]; seed_sessions = _FG["seed_sessions"]
    tfrom = _FG["tfrom"]; tto = _FG["tto"]; run_dir = _FG["run_dir"]
    wanted_msisdn = _FG.get("wanted_msisdn") or set()

    def _time_correlated(rt):
        if not (tc_on and merged and rt is not None):
            return False
        j = bisect.bisect_right(win_starts, rt) - 1
        return j >= 0 and merged[j][0] <= rt <= merged[j][1]

    # Output is attributed to the newest segment of the stream.
    rel = os.path.relpath(group[-1], run_dir)
    matched = []
    tl = []
    for rec in iter_records(group, fam):
        text = "\n".join(rec)
        hit = record_is_seed(text, fam, terms, icase)
        if not hit and tc_on and merged and fam["name"] not in seed_families:
            if _time_correlated(record_time(text, fam)):
                hit = True
        if not hit and correlate and seed_sessions:
            hay = text.lower() if icase else text
            for s in seed_sessions:
                if (s.lower() if icase else s) in hay:
                    hit = True
                    break
        if hit and (tfrom or tto):
            rt = record_time(text, fam)
            if rt is not None and ((tfrom and rt < tfrom) or (tto and rt > tto)):
                hit = False
        if hit:
            # line-grep: keep ONLY the lines the regex hits, not the whole
            # transaction record around them.
            if _FG.get("line_grep"):
                text = "\n".join(l for l in rec
                                 if any(rx.search(l)
                                        for rx in terms["regex"]))
                if not text:
                    continue
            if fam["scrub_other_msisdn"] and wanted_msisdn:
                text = scrub_foreign_msisdn(text, fam, wanted_msisdn)
            matched.append(text)
            tl.append((record_time(text, fam), text))
    return rel, fam["name"], matched, tl


def main():
    global _THROTTLE_S
    o = parse_argv(sys.argv[1:])
    # Be a good citizen on shared / single-core nodes: drop to idle CPU
    # priority (best-effort) and, if asked, actively throttle.
    if o["nice"]:
        try:
            os.nice(19)
        except Exception:
            pass
    if o["throttle"] > 0:
        _THROTTLE_S = o["throttle"] / 1000.0
    if not o["run_dir"] or not os.path.isdir(o["run_dir"]):
        sys.stderr.write("[ERR ] run-dir not found: %s\n" % o["run_dir"]); sys.exit(2)
    if not (o["session"] or o["msisdn"] or o["thread"] or o["match"]):
        sys.stderr.write("[ERR ] give at least one of --session/--msisdn/--thread/--match\n")
        sys.exit(2)

    script_dir = os.path.dirname(os.path.abspath(__file__))
    cfg = o["config"] or os.path.join(script_dir, "config", "filters.conf")
    if not os.path.isfile(cfg):
        sys.stderr.write("[ERR ] filters.conf not found: %s\n" % cfg); sys.exit(2)
    families = parse_filters_conf(cfg)

    stamp = time.strftime("%Y%m%d_%H%M%S")
    # Name the output dir after WHAT we searched for, so multiple traces in
    # one run stay distinguishable (e.g. FILTER_20260616_140000_MSISDN_2439...).
    def _slug(s):
        return re.sub(r"[^0-9A-Za-z]+", "", s or "")[:24]
    tag = ""
    if o["msisdn"]:
        tag = "MSISDN_" + _slug(o["msisdn"][0])
    elif o["session"]:
        tag = "SID_" + _slug(o["session"][0])
    elif o["thread"]:
        tag = "THR_" + _slug(o["thread"][0])
    elif o["match"]:
        tag = "MATCH_" + _slug(o["match"][0])
    out_dir = o["out"] or os.path.join(
        o["run_dir"], "FILTER_" + stamp + (("_" + tag) if tag else ""))

    # search terms: plain (session, thread, msisdn-plain, match-literal) and
    # msisdn-hex (added per diameter family at match time).
    plain = list(o["session"]) + list(o["thread"]) + list(o["msisdn"])
    msisdn_hex = [hexify(v) for v in o["msisdn"]]
    regex = [re.compile(x) for x in o["match"]]
    terms = {"plain": plain, "msisdn_hex": msisdn_hex, "regex": regex}

    tfrom = parse_dt(o["from"])
    tto = parse_dt(o["to"])
    files = discover_files(o["run_dir"], o["scope"], o["app"])
    if not files:
        if o["scope"]:
            sys.stderr.write("[ERR ] no files under %s match scope '%s'\n"
                             % (o["run_dir"], o["scope"])); sys.exit(2)
        sys.stderr.write("[ERR ] no files under %s\n" % o["run_dir"]); sys.exit(2)

    # Group rotated segments of transaction-mode logs so a transaction split by
    # a mid-stream rotation is scanned whole; other logs stay one-file-per-worker
    # (kept parallel).
    groups = group_streams(files, families)

    icase = o["icase"]

    # ---- Pass 1: collect seed Session-Ids (--correlate) and/or seed
    # timestamps (--time-correlate). Time-correlation is for recharge-type
    # flows where downstream apps (PPC/RM/RPM) carry NO MSISDN/Session-Id:
    # we note WHEN the subscriber's identifiable activity happened (in
    # FACADE/PCRF_EMS) and then also pull any record from any app within
    # +/- N seconds of those moments. ----
    import bisect
    seed_sessions = set()
    seed_windows = []          # (start_dt, end_dt) transaction windows
    seed_families = set()      # families that carry the search key directly
    nf = len(groups)           # work unit = one stream (its rotated segments)
    tc_on = o["time_correlate"] is not None
    pad = timedelta(seconds=(o["time_correlate"] or 0))
    do_pass1 = o["correlate"] or tc_on
    if do_pass1:
        # FACADE request->response bracket: a seed line carrying a "Time : N
        # (ms)" duration (a gateway response) means the txn ran rt-Nms .. rt,
        # with every downstream app's work inside it (see _seed_worker). The
        # heavy per-file scan is parallelized; the parent just unions results.
        _FG["families"] = families
        _FG["terms"] = terms
        _FG["icase"] = icase
        _FG["correlate"] = o["correlate"]
        _FG["tc_on"] = tc_on
        _FG["pad"] = pad
        sys.stderr.write("[filter] pass 1/2: scanning %d file(s) in %d stream(s) for seeds (%d worker(s))...\n"
                         % (len(files), nf, min(o["jobs"], nf) if nf else 1))
        for fams, sessions, windows in _run_pool(_seed_worker, groups, o["jobs"],
                                                 label="pass 1/2: scanned"):
            seed_families |= fams
            seed_sessions |= sessions
            seed_windows.extend(windows)
        sys.stderr.write("[filter] pass 1/2 done: %d Session-Id(s), %d transaction window(s)\n"
                         % (len(seed_sessions), len(seed_windows)))
    # Inject externally-supplied FACADE anchor windows (--seed-window, from
    # OTHER NEs in a distributed search) so id-less apps (RM/PPC/RPM) get
    # time-correlated against activity that happened on a different node.
    from datetime import datetime as _dtp
    for _sw in o.get("seed_windows_in", []):
        try:
            _a, _b = _sw.split("|", 1)
            seed_windows.append((_dtp.strptime(_a.strip(), "%Y-%m-%d %H:%M:%S"),
                                 _dtp.strptime(_b.strip(), "%Y-%m-%d %H:%M:%S")))
        except (ValueError, IndexError):
            pass
    # Merge overlapping windows; keep starts sorted for fast lookup.
    seed_windows.sort()
    merged = []
    for s, e in seed_windows:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    win_starts = [w[0] for w in merged]

    # --seeds-out: write the discovered cross-NE seeds (Session-Ids + FACADE
    # anchor windows) so a DISTRIBUTED search can union them across NEs and pull
    # the correlated lines that live on OTHER nodes (Phase 1 of subscriber-search).
    if o.get("seeds_out"):
        try:
            _sf = open(o["seeds_out"], "w")
            for _s in sorted(seed_sessions):
                _sf.write("SESSION\t%s\n" % _s)
            for _ws, _we in merged:
                _sf.write("WINDOW\t%s\t%s\n"
                          % (_ws.strftime("%Y-%m-%d %H:%M:%S"),
                             _we.strftime("%Y-%m-%d %H:%M:%S")))
            _sf.close()
            sys.stderr.write("[filter] seeds: %d session(s), %d window(s) -> %s\n"
                             % (len(seed_sessions), len(merged), o["seeds_out"]))
        except (OSError, IOError) as _e:
            sys.stderr.write("[filter] could not write seeds: %s\n" % _e)

    def _time_correlated(rt):
        """True if rt falls inside any FACADE transaction window."""
        if not (tc_on and merged and rt is not None):
            return False
        j = bisect.bisect_right(win_starts, rt) - 1
        return j >= 0 and merged[j][0] <= rt <= merged[j][1]

    # ---- Pass 2: emit seed records (+ correlated session records) ----
    total_hits = 0
    per_file = []
    written = []
    timeline = []
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir)

    # Pass 2 hit-decision (seed match / FACADE-window time-correlation /
    # session-substring correlation / time-window filter) runs per file in the
    # worker; the parent writes each file's .filter and builds the timeline.
    fams_present = set()
    _FG["families"] = families
    _FG["terms"] = terms
    _FG["icase"] = icase
    _FG["correlate"] = o["correlate"]
    _FG["line_grep"] = bool(o["match_lines"] and o["match"])
    _FG["tc_on"] = tc_on
    _FG["merged"] = merged
    _FG["win_starts"] = win_starts
    _FG["seed_families"] = seed_families
    _FG["seed_sessions"] = seed_sessions
    _FG["tfrom"] = tfrom
    _FG["tto"] = tto
    _FG["run_dir"] = o["run_dir"]
    _FG["wanted_msisdn"] = set(o["msisdn"])   # for scrub_other_msisdn (FACADE)
    sys.stderr.write("[filter] pass 2/2: matching %d stream(s) with %d worker(s)...\n"
                     % (nf, min(o["jobs"], nf) if nf else 1))
    for rel, famname, matched, tl in _run_pool(_match_worker, groups, o["jobs"],
                                               label="pass 2/2: matched"):
        fams_present.add(famname)
        if not matched:
            continue
        base = os.path.basename(rel)
        if base.endswith(".gz"):
            base = base[:-3]
        out_path = os.path.join(out_dir, os.path.dirname(rel), base + ".filter")
        d = os.path.dirname(out_path)
        if d and not os.path.isdir(d):
            os.makedirs(d)
        wf = open(out_path, "w")
        try:
            wf.write("\n\n".join(matched))
            wf.write("\n")
        finally:
            wf.close()
        total_hits += len(matched)
        per_file.append((rel, len(matched), famname))
        written.append(out_path)
        for t, text in tl:
            timeline.append((t, rel, text, famname))

    # ---- summary ----
    sumf = open(os.path.join(out_dir, "FILTER_SUMMARY.txt"), "w")
    try:
        sumf.write("OmniLog filter summary\n")
        sumf.write("Generated : %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
        sumf.write("Run dir   : %s\n" % os.path.abspath(o["run_dir"]))
        sumf.write("Criteria  : session=%s msisdn=%s thread=%s match=%s correlate=%s icase=%s\n"
                   % (o["session"], o["msisdn"], o["thread"], o["match"], o["correlate"], o["icase"]))
        if o["correlate"]:
            sumf.write("Correlated Session-Ids (%d):\n" % len(seed_sessions))
            for s in sorted(seed_sessions):
                sumf.write("    %s\n" % s)
        sumf.write("\nMatched records per file (total=%d):\n" % total_hits)
        for rel, n, famname in per_file:
            sumf.write("  %5d  [%s]  %s.filter\n" % (n, famname, rel))
        if not per_file:
            sumf.write("  (none)\n")
    finally:
        sumf.close()

    # ---- output ----
    # PCRF apps are shown as per-Session-Id TRANSACTIONS in the order an
    # engineer reads them: the diameter.log Request (CC-Request), then the
    # complete PCRF_*.log policy/server log, then the diameter.log Answer
    # (CC-Answer). Grouping by Session-Id keeps each answer block whole and
    # un-interleaved (a plain time-sort mixes several CCRs together, which is
    # what made the response AVPs look scattered/incomplete). Every OTHER app
    # stays grouped by application, time-sorted within its block.
    tl_path = None
    if timeline:
        def _key(item):
            t = item[0]
            return (0, t) if t is not None else (1, datetime.min)
        FAM_LABEL = {"diameter": "diameter.log", "pcrf": "PCRF_*.log (policy)",
                     "edr": "EDR (accounting)", "facade": "facade.log",
                     "ems": "ase/notification.log", "ppc": "ppc.log",
                     "rm": "rm.log", "rpm": "rpm.log"}
        FOLDER_PREF = ["FACADE", "PCRF_EMS", "AAA_EMS", "PCRF", "PPC", "PC",
                       "RM", "RPM", "AAG", "AAA", "ACTIVEMQ"]
        FAM_PREF = ["facade", "diameter", "pcrf", "edr", "ems", "ppc", "rm", "rpm"]
        # Session token shared by diameter.log and PCRF_*.log: host;num;num.
        # Rotation suffixes ("...-256Mbps-0-...") are deliberately NOT captured
        # so every line of one CCR maps to the same base Session-Id.
        _SESS_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*;[0-9]+;[0-9]+)")
        def _sess_of(text):
            m = _SESS_RE.search(text)
            return m.group(1) if m else ""
        # Answer side = the SND/CC-Answer dump plus the answer-side dispatch
        # ([EXT STATS], "CC-Answer sent"). Everything else diameter (RCV,
        # "Iterating on rules", "CC-Request received") is request side.
        def _diam_is_answer(text):
            return ("SND to " in text) or ("CC-Answer" in text) or ("[EXT STATS]" in text)

        fams_per_folder = {}
        for t, rel, text, fam in timeline:
            folder = rel.replace("\\", "/").split("/")[0]
            fams_per_folder.setdefault(folder, set()).add(fam)

        def _is_pcrf_folder(folder):
            fs = fams_per_folder.get(folder, set())
            return ("diameter" in fs) or ("pcrf" in fs)

        pcrf_recs = {}   # folder -> [(t, text, fam), ...]
        groups = {}      # label  -> [folder, fam, [(t,text)...]]  (all other apps)
        for t, rel, text, fam in timeline:
            folder = rel.replace("\\", "/").split("/")[0]
            if _is_pcrf_folder(folder):
                pcrf_recs.setdefault(folder, []).append((t, text, fam))
            elif len(fams_per_folder.get(folder, ())) > 1:
                label = "%s / %s" % (folder, FAM_LABEL.get(fam, fam))
                groups.setdefault(label, [folder, fam, []])[2].append((t, text))
            else:
                groups.setdefault(folder, [folder, fam, []])[2].append((t, text))

        def _gorder(label):
            folder, fam = groups[label][0], groups[label][1]
            fo = FOLDER_PREF.index(folder) if folder in FOLDER_PREF else len(FOLDER_PREF)
            ff = FAM_PREF.index(fam) if fam in FAM_PREF else len(FAM_PREF)
            return (fo, ff, label)

        def _folder_order(f):
            return FOLDER_PREF.index(f) if f in FOLDER_PREF else len(FOLDER_PREF)

        tl_path = os.path.join(out_dir, "FILTER_TIMELINE.txt")
        tf = open(tl_path, "w")
        try:
            tf.write("# OmniLog filter -- PCRF shown as Request -> server log -> Answer per "
                     "transaction; other apps grouped by application\n")
            tf.write("# criteria: session=%s msisdn=%s thread=%s match=%s correlate=%s\n"
                     % (o["session"], o["msisdn"], o["thread"], o["match"], o["correlate"]))
            # 1) PCRF folders: one block per Session-Id (the transaction).
            for folder in sorted(pcrf_recs, key=_folder_order):
                bysess = {}
                for t, text, fam in pcrf_recs[folder]:
                    bysess.setdefault(_sess_of(text), []).append((t, text, fam))

                def _setime(s):
                    ts = [t for (t, _x, _f) in bysess[s] if t is not None]
                    return min(ts) if ts else datetime.min

                for s in sorted(bysess, key=_setime):
                    grp = bysess[s]
                    req = sorted([(t, x) for (t, x, f) in grp
                                  if f == "diameter" and not _diam_is_answer(x)], key=_key)
                    pol = sorted([(t, x) for (t, x, f) in grp if f == "pcrf"], key=_key)
                    ans = sorted([(t, x) for (t, x, f) in grp
                                  if f == "diameter" and _diam_is_answer(x)], key=_key)
                    edr = sorted([(t, x) for (t, x, f) in grp if f == "edr"], key=_key)
                    rest = sorted([(t, x) for (t, x, f) in grp
                                   if f not in ("diameter", "pcrf", "edr")], key=_key)
                    tf.write("\n########## %s  --  transaction %s ##########\n"
                             % (folder, s or "(no Session-Id)"))
                    for sub, items in (
                            ("diameter.log  >>  Request (CC-Request)", req),
                            ("PCRF_*.log     >>  policy / server log", pol),
                            ("diameter.log  >>  Answer (CC-Answer)", ans),
                            ("EDR (accounting)", edr),
                            ("other", rest)):
                        if not items:
                            continue
                        tf.write("\n----- %s  (%d record(s)) -----\n\n" % (sub, len(items)))
                        for t, text in items:
                            tf.write(text + "\n\n")
            # 2) Every other application, grouped by app, time-sorted.
            for label in sorted(groups, key=_gorder):
                recs = groups[label][2]
                recs.sort(key=_key)
                tf.write("\n########## %s  (%d record(s)) ##########\n\n" % (label, len(recs)))
                for t, text in recs:
                    tf.write(text + "\n\n")
        finally:
            tf.close()
        written.insert(0, tl_path)

    sys.stdout.write("[ OK ] %d record(s) across %d file(s) -> %s\n"
                     % (total_hits, len(per_file), out_dir))
    if tl_path:
        sys.stdout.write("       MERGED TIMELINE (time-sorted, all logs): %s\n" % tl_path)
    if o["correlate"]:
        sys.stdout.write("       correlated %d Session-Id(s)\n" % len(seed_sessions))
    if written:
        sys.stdout.write("       output file(s) -- open these:\n")
        for w in written:
            sys.stdout.write("         %s\n" % w)
    else:
        sys.stdout.write("       no matches; nothing written (see %s/FILTER_SUMMARY.txt)\n" % out_dir)
    # Coverage hint: if some log family in the run produced hits but another
    # did not, the subscriber is likely outside that log's captured time
    # window (PCRF and diameter rotate at very different speeds). Call it out.
    if total_hits > 0:
        fams_hit = set(f[2] for f in per_file)
        missing = [f for f in ("pcrf", "diameter") if f in fams_present and f not in fams_hit]
        if missing:
            sys.stdout.write("[NOTE] no matches in: %s (these log(s) are present in the run).\n"
                             % ", ".join(missing))
            sys.stdout.write("       The subscriber/session is likely OUTSIDE that log's captured\n")
            sys.stdout.write("       time window -- PCRF and diameter rotate at different speeds.\n")
            sys.stdout.write("       Collect a window covering the matched event time to get it.\n")
    sys.exit(0 if total_hits > 0 else 3)


if __name__ == "__main__":
    main()
