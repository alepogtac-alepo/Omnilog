#!/usr/bin/env python
# -*- coding: utf-8 -*-
# analytics_agent.py - OmniLog Analytics on-NE scanner (pure stdlib, py2.6+/py3).
#
# Runs ON the NE (scp'd there by subsearch.py --analytics, like filter_logs.py
# is for traces). Reads the window's log files (relative paths on stdin, cwd =
# the app's log dir), makes ONE pass over each, and prints a compact JSON
# aggregate to stdout -- so only kilobytes ever travel back to the collector,
# never the raw logs. The window is capped by the GUI at 30 minutes to keep
# the load on the production node low; this process is additionally run under
# nice/ionice by the caller.
#
# What it extracts:
#   diameter* files : [EXT STATS] metrics (ET IT LT TotalQTime TotalTime
#                     ProcessTime) aggregated per second as [n,sum,min,max],
#                     plus Result-Code value counts.
#   all other files : every line containing 'error' or 'exception' (case-
#                     insensitive) with its time of occurrence (capped at
#                     --max-err entries; the TOTAL count is always exact).
#
# Timestamp formats understood (same set the GUI's timeline parser uses):
#   MM/DD/YY,HH:MM:SS[.ffffff]   protei diameter/PCRF
#   YYYY-MM-DD[ T]HH:MM:SS       ISO (PCRF server / EMS style)
#   DD:MM:YYYY HH:MM:SS          FACADE/PPC/RM style
# Lines with no timestamp (stack traces, wrapped AVPs) inherit the last seen
# one, so a mid-exception line is still counted at the right second.
import sys
import os
import re
import gzip
import time
import json

AGENT_VER = "2.7.42"  # echoed in the JSON so the GUI can PROVE which agent ran
PY3 = sys.version_info[0] >= 3

_TS_PROTEI = re.compile(r'(\d{2})/(\d{2})/(\d{2}),(\d{2}):(\d{2}):(\d{2})')
_TS_ISO = re.compile(r'(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})')
_TS_DMY = re.compile(r'(\d{2}):(\d{2}):(\d{4})\s+(\d{2}):(\d{2}):(\d{2})')

_KEYS = ("ET", "IT", "LT", "TotalQTime", "TotalTime", "ProcessTime")
_KRE = [(k, re.compile(r'\b' + k + r'=(\d+)')) for k in _KEYS]
# Result-Code in every shape seen in the field, case-insensitive, matched in
# EVERY file (the reply AVPs are often in the PCRF server log, not diameter.log):
#   Result-Code = 2001 / result code: 5012          plain AVP
#   Result-Code(268) l=12 f=-M val=2001             AVP dump (268 never taken)
#   Result-Code: DIAMETER_SUCCESS (2001)            symbolic name + number
#   resultCode="2001"                               quoted / XML-ish
#   AVP: 'Result-Code'(268) l=12 f=-M val='DIAMETER_SUCCESS' (2001 (0x7d1))
#                                                   protei AVP dump (REAL field
#                                                   format, confirmed 2026-07-03)
# An explicit '=' or ':' must precede the value (directly, or via an optionally
# quoted symbolic name + parenthesis) so the AVP id 268 is never mistaken for
# the result.
_RC_RE = re.compile(r'Result[-_ ]?Code[^\n]{0,120}?[=:]\s*["\']?'
                    r'(?:[A-Za-z][A-Za-z0-9_ ]{0,60}?["\']?\s*\(\s*)?(\d{3,5})\b',
                    re.IGNORECASE)
# Peer the answer went to / came from: "[OUT/kinugw3.huawei.com]" -> peer name.
_PEER_RE = re.compile(r'\[(?:IN|OUT)/([^\]\s]+)\]')
# RFC 6733 / RFC 4006 result codes, so a line carrying ONLY the symbolic name
# (no number) still parses; the GUI uses the same names for display.
_RC_BY_NAME = {
    "MULTI_ROUND_AUTH": "1001", "SUCCESS": "2001", "LIMITED_SUCCESS": "2002",
    "COMMAND_UNSUPPORTED": "3001", "UNABLE_TO_DELIVER": "3002",
    "REALM_NOT_SERVED": "3003", "TOO_BUSY": "3004", "LOOP_DETECTED": "3005",
    "REDIRECT_INDICATION": "3006", "APPLICATION_UNSUPPORTED": "3007",
    "INVALID_HDR_BITS": "3008", "INVALID_AVP_BITS": "3009",
    "UNKNOWN_PEER": "3010",
    "AUTHENTICATION_REJECTED": "4001", "OUT_OF_SPACE": "4002",
    "ELECTION_LOST": "4003", "END_USER_SERVICE_DENIED": "4010",
    "CREDIT_CONTROL_NOT_APPLICABLE": "4011", "CREDIT_LIMIT_REACHED": "4012",
    "AVP_UNSUPPORTED": "5001", "UNKNOWN_SESSION_ID": "5002",
    "AUTHORIZATION_REJECTED": "5003", "INVALID_AVP_VALUE": "5004",
    "MISSING_AVP": "5005", "RESOURCES_EXCEEDED": "5006",
    "CONTRADICTING_AVPS": "5007", "AVP_NOT_ALLOWED": "5008",
    "AVP_OCCURS_TOO_MANY_TIMES": "5009", "NO_COMMON_APPLICATION": "5010",
    "UNSUPPORTED_VERSION": "5011", "UNABLE_TO_COMPLY": "5012",
    "INVALID_BIT_IN_HEADER": "5013", "INVALID_AVP_LENGTH": "5014",
    "INVALID_MESSAGE_LENGTH": "5015", "INVALID_AVP_BIT_COMBO": "5016",
    "NO_COMMON_SECURITY": "5017", "USER_UNKNOWN": "5030",
    "RATING_FAILED": "5031",
}
_RC_NAME_RE = re.compile(r'\bDIAMETER_([A-Z][A-Z_]{2,40})\b')
# Distinct-error grouping: prefer the exception/error CLASS name; otherwise
# normalise the message (drop timestamp/brackets, collapse numbers).
_ERR_CLASS_RE = re.compile(r'\b([A-Za-z_$][A-Za-z0-9_$.]*(?:Exception|Error))\b')
# java-style logger line: "ERROR com.alepo...OperationsEventLocalServiceImpl.getX():45 - msg"
_JLOG_RE = re.compile(r'\b(FATAL|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b[\s:-]*'
                      r'([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)')
_NUM_RUN_RE = re.compile(r'\d+')
_BRACKET_RE = re.compile(r'\[[^\]]*\]')


def _err_sig(ln):
    """A CLEAN distinct-error name: exception class if present, else
    'LEVEL Class.method' from a java logger line, else the normalised
    message (timestamps/ids stripped, cut on a word boundary)."""
    m = _ERR_CLASS_RE.search(ln)
    if m:
        return m.group(1).split(".")[-1]
    m = _JLOG_RE.search(ln)
    if m:
        tail = m.group(2).split(".")
        return m.group(1) + " " + ".".join(tail[-2:])
    s = _BRACKET_RE.sub(" ", ln)
    for rx in (_TS_PROTEI, _TS_ISO, _TS_DMY, _TS_MON):
        s = rx.sub("", s)
    s = _NUM_RUN_RE.sub("#", s)
    s = re.sub(r"[#'\"()=\s:,.\-]+", " ", s).strip()   # quotes/parens too
    if len(s) > 80:
        s = s[:80].rsplit(" ", 1)[0]
    return s or "(unclassified)"


# ---- per-operation performance: EMS commands + FACADE HTTP APIs -----------
# EMS timestamp: "03 Jul 2026 14:46:52,024"
_MON = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
_TS_MON = re.compile(r'(\d{2}) ([A-Z][a-z]{2}) (\d{4}) (\d{2}):(\d{2}):(\d{2})')
# EMS performance line:
#   [Class=DelegateHandler, CommandName=getDataPassDetails, ReturnCode=-103,
#    ReturnMessage=subscriberNotFound] -  Total Processing Time:7 ms.
# The bracket may carry EXTRA fields in between (e.g. manageDataPass adds
# UserIndex=...), so the content is parsed as key=value fields rather than a
# fixed field order -- otherwise those commands vanish from the stats.
_EMS_RE = re.compile(r'\[(Class=[^\]]*)\][^\n]*?'
                     r'Total Processing Time\s*:\s*(\d+)\s*ms')
_EMS_MSG_RE = re.compile(r'ReturnMessage=([^\]]*)$')
# FACADE API response line:
#   [ Response ] Method : POST, IP : 10.95.72.178, Resource : /api/v1.0/...,
#   ResponseStatusCode : 200, Time : 144 (ms)
_FAPI_RE = re.compile(r'\[\s*Response\s*\][^\n]*?Method\s*:\s*([A-Za-z]+)'
                      r'[^\n]*?Resource\s*:\s*([^\s,]+)'
                      r'[^\n]*?ResponseStatusCode\s*:\s*(\d{3})'
                      r'[^\n]*?Time\s*:\s*(\d+)', re.IGNORECASE)
_DIGSEG = re.compile(r'^\d+$')   # ANY all-digit segment is an id (97 == 1780)


def _norm_api(p):
    """Group APIs by shape: numeric path segments (MSISDNs, offer ids) become
    '#', query values are dropped: /api/v1.0/recharge/offer/2439../1008 ->
    /api/v1.0/recharge/offer/#/#"""
    p = p.split("?", 1)[0]
    return "/".join("#" if _DIGSEG.match(x) else x for x in p.split("/"))


def _op_add(ops, key, ms, code):
    e = ops.get(key)
    if e is None:
        e = [0, 0, None, None, {}]        # [n, sum_ms, min, max, {code: n}]
        ops[key] = e
    e[0] += 1
    e[1] += ms
    if e[2] is None or ms < e[2]:
        e[2] = ms
    if e[3] is None or ms > e[3]:
        e[3] = ms
    e[4][code] = e[4].get(code, 0) + 1
_RC_HINT = re.compile(r'Result[-_ ]?Code', re.IGNORECASE)
# "Success noise" must not count as an error: lines that merely report a ZERO
# error counter (ErrorCount=0, errors: 0, "no errors", "zero errors").
_ERR_SKIP = re.compile(r'\b(?:no|zero)\s+errors?\b'
                       r'|\berrors?\s*[:=]\s*(?:0|none)\b'
                       r'|\berror\s*count\s*[:=]?\s*0\b', re.IGNORECASE)
# Diameter AVP dumps ("NOTI AVP: 'Error-Message'(281) l=.. val=..") are
# protocol payload inside normal answers, NOT log errors -- the failed
# transactions they belong to are already counted by the Result-Code stats.
_AVP_LINE_RE = re.compile(r"\bAVP:?\s*'", re.IGNORECASE)
_ERR_RE = re.compile(r'error|exception', re.IGNORECASE)

_SEC_CACHE = {}


def _epoch(y, mo, d, h, mi, s):
    key = (y, mo, d, h, mi, s)
    if key in _SEC_CACHE:
        return _SEC_CACHE[key]
    try:
        v = time.mktime((y, mo, d, h, mi, s, 0, 0, -1))
    except (ValueError, OverflowError):
        v = None
    _SEC_CACHE[key] = v
    return v


def line_epoch(ln):
    m = _TS_PROTEI.search(ln)
    if m:
        return _epoch(2000 + int(m.group(3)), int(m.group(1)), int(m.group(2)),
                      int(m.group(4)), int(m.group(5)), int(m.group(6)))
    m = _TS_ISO.search(ln)
    if m:
        return _epoch(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                      int(m.group(4)), int(m.group(5)), int(m.group(6)))
    m = _TS_DMY.search(ln)
    if m:
        return _epoch(int(m.group(3)), int(m.group(2)), int(m.group(1)),
                      int(m.group(4)), int(m.group(5)), int(m.group(6)))
    m = _TS_MON.search(ln)
    if m and m.group(2) in _MON:
        return _epoch(int(m.group(3)), _MON[m.group(2)], int(m.group(1)),
                      int(m.group(4)), int(m.group(5)), int(m.group(6)))
    return None


def _open(path):
    if path.lower().endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def _parse_win(s):
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return time.mktime(time.strptime(s.strip(), f))
        except ValueError:
            pass
    return None


def _first_ep(f, tries=80):
    """Epoch of the first time-bearing line from the CURRENT position."""
    for _ in range(tries):
        ln = f.readline()
        if not ln:
            return None
        ep = line_epoch(ln.decode("utf-8", "replace")
                        if isinstance(ln, bytes) else ln)
        if ep is not None:
            return ep
    return None


def _probe_skip(path, f_ep, t_ep):
    """Cheap head/tail probe for PLAIN files: True when the file's content
    lies entirely before or after the window. This is what keeps huge
    undated daily logs (EMS server.log.YYYY-MM-DD, catalina.out) from being
    scanned end-to-end for a 5-minute window."""
    if path.lower().endswith(".gz"):
        return False
    try:
        f = open(path, "rb")
    except (IOError, OSError):
        return False
    try:
        first = _first_ep(f)
        if first is not None and first > t_ep:
            return True                       # starts after the window
        try:
            f.seek(-65536, 2)
        except (IOError, OSError, ValueError):
            f.seek(0)
        last = None
        for ln in reversed(f.read(65536).decode("utf-8", "replace")
                           .split("\n")):
            ep = line_epoch(ln)
            if ep is not None:
                last = ep
                break
        if last is not None and last < f_ep:
            return True                       # ends before the window
    finally:
        f.close()
    return False


def _seek_start(f, size, f_ep):
    """Binary-search a byte offset close to (just before) the window start in
    a chronologically-written PLAIN file, so a day-long log is entered near
    16:03 instead of being read from 00:00."""
    lo, hi = 0, size
    for _ in range(30):
        if hi - lo < 131072:
            break
        mid = (lo + hi) // 2
        f.seek(mid)
        f.readline()                          # align to the next full line
        ep = _first_ep(f, 200)
        if ep is None or ep >= f_ep:
            hi = mid
        else:
            lo = mid
    return max(0, lo - 65536)                 # back-pad one chunk for safety


def scan(relpaths, f_ep, t_ep, max_err):
    _gcov = [0]         # newest counted timestamp across ALL files
    stats = {}          # sec(int) -> {metric: [n, sum, min, max]}
    rcodes = {}         # "2001" -> count
    errors = []         # [{"t","f","line"}] capped at max_err
    err_total = 0
    err_by_file = {}
    err_per_sec = {}    # "YYYY-MM-DD HH:MM:SS" -> count (exact, NEVER capped;
                        # string keys are tz-safe -- the GUI re-buckets these
                        # per minute without touching epoch/timezone math)
    rc_unparsed = 0     # lines that mention Result-Code but did not parse --
    rc_samples = []     # up to 3 samples, so the GUI can show WHY a window
                        # reports no result codes (self-diagnosing format gaps)
    rc_peers = {}       # peer -> {code: n} (peer from [IN|OUT/<peer>]), so the
                        # GUI can show collective / per-group / per-peer stats
    err_kinds = {}      # distinct error signature -> count
    ems_ops = {}        # EMS "Command  [Class]" -> [n, sum_ms, min, max, {rc: n}]
    ems_stats = {}      # sec -> {command: [n, sum_ms, min, max]} -- series for
                        # the per-API chart, from Class=DelegateHandler ONLY
                        # (the final, authoritative timing of each API call)
    api_ops = {}        # FACADE "METHOD /api/#"  -> [n, sum_ms, min, max, {http: n}]
    api_stats = {}      # sec -> {"METHOD /api/#": [n, sum_ms, min, max]} --
                        # series for the per-API response-time chart
    op_code_names = {}  # EMS ReturnCode -> ReturnMessage (for display)
    files_meta = []
    samples = 0
    for rel in relpaths:
        base = os.path.basename(rel)
        is_diam = "diameter" in base.lower()
        kind = "diameter" if is_diam else "server"
        nline = 0
        last_ep = None
        over = 0
        fnote = None
        cov_lo = cov_hi = None
        t_file = time.time()
        # LIVE file (no date in the name, written recently)? Never probe-skip
        # it -- rotation races make head/tail probes unreliable there.
        _is_live = False
        try:
            _is_live = (not re.search(r'20\d{6}', base)
                        and time.time() - os.path.getmtime(rel) < 900)
        except OSError:
            pass
        # Closed/rotated file whose LAST WRITE predates the window? mtime is
        # the NE's own clock (the agent runs there), so this is exact -- and
        # it skips old .gz rotations that cannot be probed or seeked.
        try:
            if (not _is_live) and os.path.getmtime(rel) < f_ep - 300:
                files_meta.append({"name": base, "kind": kind, "lines": 0,
                                   "note": "skipped (last write before window)"})
                continue
        except OSError:
            pass
        # Entirely outside the window? (head/tail probe -- huge undated
        # daily logs would otherwise be scanned end-to-end for nothing.)
        try:
            if (not _is_live) and _probe_skip(rel, f_ep, t_ep):
                files_meta.append({"name": base, "kind": kind, "lines": 0,
                                   "note": "skipped (content outside window)"})
                continue
        except Exception:
            pass
        # .gz cannot be seeked -- but its first line tells us when it STARTS;
        # a rotation that begins after the window ends can be skipped whole.
        if rel.lower().endswith(".gz"):
            try:
                gf = gzip.open(rel, "rb")
                try:
                    _fe0 = _first_ep(gf)
                finally:
                    gf.close()
                if _fe0 is not None and _fe0 > t_ep:
                    files_meta.append({"name": base, "kind": kind, "lines": 0,
                                       "note": "skipped (starts after window)"})
                    continue
            except Exception:
                pass
        try:
            f = _open(rel)
        except (IOError, OSError):
            files_meta.append({"name": base, "kind": kind, "lines": 0,
                               "note": "unreadable"})
            continue
        # Big plain file overlapping the window: seek near the window start
        # instead of reading everything before it.
        if not rel.lower().endswith(".gz"):
            try:
                _sz = os.path.getsize(rel)
                if _sz > 8 * 1024 * 1024:
                    _st = _seek_start(f, _sz, f_ep)
                    if _st > 0:
                        f.seek(_st)
                        f.readline()          # drop the partial line
                    else:
                        f.seek(0)
            except Exception:
                try:
                    f.seek(0)
                except Exception:
                    pass
        try:
            for raw in f:
                # ALWAYS decode (py2 included): real logs carry stray high
                # bytes, and py2 json.dumps on raw byte strings would die
                # with a codec error when a sample line lands in the output.
                if isinstance(raw, bytes):
                    ln = raw.decode("utf-8", "replace")
                else:
                    ln = raw
                nline += 1
                ep = line_epoch(ln)
                if ep is None and last_ep is None:
                    # timestamp-less file (catalina.out style): nothing here
                    # can ever be attributed to the window -- stop wasting IO.
                    if nline >= 5000:
                        fnote = "skipped after 5000 lines without timestamps"
                        break
                    continue
                if ep is not None:
                    last_ep = ep
                    # logs are (near-)chronological: once we are well past the
                    # window, stop reading this file. The 2000-line grace
                    # absorbs interleaved slow transactions.
                    if ep > t_ep:
                        over += 1
                        if over > 2000:
                            break
                    else:
                        over = 0
                cur = ep if ep is not None else last_ep
                if cur is None or cur < f_ep or cur > t_ep:
                    continue
                # per-file window coverage (shown in details -- makes any
                # rotation gap visible at a glance)
                if cov_lo is None or cur < cov_lo:
                    cov_lo = cur
                if cov_hi is None or cur > cov_hi:
                    cov_hi = cur
                if cur > _gcov[0]:
                    _gcov[0] = cur
                if is_diam and ("TotalTime=" in ln or "EXT STATS" in ln):
                    sec = int(cur)
                    b = stats.get(sec)
                    if b is None:
                        b = {}
                        stats[sec] = b
                    got = False
                    for k, rx in _KRE:
                        m = rx.search(ln)
                        if not m:
                            continue
                        v = int(m.group(1))
                        e = b.get(k)
                        if e is None:
                            b[k] = [1, v, v, v]
                        else:
                            e[0] += 1
                            e[1] += v
                            if v < e[2]:
                                e[2] = v
                            if v > e[3]:
                                e[3] = v
                        got = True
                    if got:
                        samples += 1
                # Result-Code: ANY file (diameter AVP dump OR the PCRF server
                # log carrying the reply AVPs). Cheap substring gate first so
                # the case-insensitive regex only runs on candidate lines.
                if ("esult" in ln) or ("ESULT" in ln):
                    m = _RC_RE.search(ln)
                    c = m.group(1) if m else None
                    if c is None:
                        # symbolic-name-only lines (RFC 6733/4006 names)
                        m2 = _RC_NAME_RE.search(ln)
                        if m2:
                            c = _RC_BY_NAME.get(m2.group(1))
                    if c:
                        rcodes[c] = rcodes.get(c, 0) + 1
                        pm = _PEER_RE.search(ln)
                        peer = pm.group(1) if pm else "(unknown)"
                        pd = rc_peers.get(peer)
                        if pd is None:
                            pd = {}
                            rc_peers[peer] = pd
                        pd[c] = pd.get(c, 0) + 1
                    elif _RC_HINT.search(ln):
                        rc_unparsed += 1
                        if len(rc_samples) < 3:
                            rc_samples.append(ln.strip()[:200])
                # error/exception: ANY file, diameter.log included; skip
                # zero-counter noise ("errors: 0", "ErrorCount=0", ...) and
                # diameter AVP payload dumps that merely NAME an Error AVP.
                if (_ERR_RE.search(ln) and not _ERR_SKIP.search(ln)
                        and not _AVP_LINE_RE.search(ln)):
                    err_total += 1
                    err_by_file[base] = err_by_file.get(base, 0) + 1
                    sig = _err_sig(ln)
                    err_kinds[sig] = err_kinds.get(sig, 0) + 1
                    ts = time.strftime("%Y-%m-%d %H:%M:%S",
                                       time.localtime(cur))
                    err_per_sec[ts] = err_per_sec.get(ts, 0) + 1
                    if len(errors) < max_err:
                        errors.append({"t": ts, "f": base,
                                       "line": ln.strip()[:400]})
                # EMS command performance (PCRF_EMS server.log style)
                if "Total Processing Time" in ln:
                    m = _EMS_RE.search(ln)
                    if m:
                        _inner = m.group(1)
                        _flds = {}
                        for _kv in _inner.split(","):
                            _eq = _kv.find("=")
                            if _eq > 0:
                                _flds[_kv[:_eq].strip()] = _kv[_eq + 1:].strip()
                        cls_name = _flds.get("Class", "?")
                        cmd = _flds.get("CommandName", "?")
                        ms_v = int(m.group(2))
                        code = _flds.get("ReturnCode", "-")
                        # ONLY Class=DelegateHandler counts: it is the final,
                        # authoritative record of one request -- inner
                        # processors would inflate/duplicate the stats.
                        if cls_name == "DelegateHandler":
                            _op_add(ems_ops, cmd, ms_v, code)
                            _mm = _EMS_MSG_RE.search(_inner)
                            if _mm and _mm.group(1).strip():
                                op_code_names[code] = _mm.group(1).strip()[:60]
                            sec = int(cur)
                            eb = ems_stats.get(sec)
                            if eb is None:
                                eb = {}
                                ems_stats[sec] = eb
                            e2 = eb.get(cmd)
                            if e2 is None:
                                eb[cmd] = [1, ms_v, ms_v, ms_v]
                            else:
                                e2[0] += 1
                                e2[1] += ms_v
                                if ms_v < e2[2]:
                                    e2[2] = ms_v
                                if ms_v > e2[3]:
                                    e2[3] = ms_v
                # FACADE HTTP API performance ([ Response ] ... Time : N (ms))
                if "ResponseStatusCode" in ln:
                    m = _FAPI_RE.search(ln)
                    if m:
                        key = m.group(1).upper() + " " + _norm_api(m.group(2))
                        ms_v = int(m.group(4))
                        _op_add(api_ops, key, ms_v, m.group(3))
                        sec = int(cur)
                        ab = api_stats.get(sec)
                        if ab is None:
                            ab = {}
                            api_stats[sec] = ab
                        e2 = ab.get(key)
                        if e2 is None:
                            ab[key] = [1, ms_v, ms_v, ms_v]
                        else:
                            e2[0] += 1
                            e2[1] += ms_v
                            if ms_v < e2[2]:
                                e2[2] = ms_v
                            if ms_v > e2[3]:
                                e2[3] = ms_v
        finally:
            f.close()
        _fm = {"name": base, "kind": kind, "lines": nline,
               "sec": round(time.time() - t_file, 1)}
        if cov_lo is not None:
            _fm["cov"] = "%s-%s" % (
                time.strftime("%H:%M:%S", time.localtime(cov_lo)),
                time.strftime("%H:%M:%S", time.localtime(cov_hi)))
        if fnote:
            _fm["note"] = fnote
        files_meta.append(_fm)
    errors.sort(key=lambda e: e["t"])
    return {"stats": [[sec, stats[sec]] for sec in sorted(stats.keys())],
            "samples": samples,
            "result_codes": rcodes,
            "errors": errors,
            "errors_total": err_total,
            "errors_truncated": err_total > len(errors),
            "errors_by_file": err_by_file,
            "errors_per_sec": err_per_sec,
            "rc_unparsed": rc_unparsed,
            "rc_samples": rc_samples,
            "rc_peers": rc_peers,
            "errors_by_kind": sorted(err_kinds.items(),
                                     key=lambda kv: -kv[1])[:30],
            "cov_hi": int(_gcov[0]),
            "ems_ops": ems_ops,
            "ems_stats": [[sec, ems_stats[sec]]
                          for sec in sorted(ems_stats.keys())],
            "api_ops": api_ops,
            "api_stats": [[sec, api_stats[sec]]
                          for sec in sorted(api_stats.keys())],
            "op_code_names": op_code_names,
            "files": files_meta}


def _merge_bucket_lists(a, b):
    """Merge two [[sec, {k:[n,sum,mn,mx]}], ...] lists."""
    m = dict(a)
    for sec, kv in b:
        t = m.get(sec)
        if t is None:
            m[sec] = kv
            continue
        for k, v in kv.items():
            e = t.get(k)
            if e is None:
                t[k] = v
            else:
                e[0] += v[0]
                e[1] += v[1]
                if v[2] < e[2]:
                    e[2] = v[2]
                if v[3] > e[3]:
                    e[3] = v[3]
    return [[s, m[s]] for s in sorted(m.keys())]


def _merge_out(a, b, max_err):
    """Fold a second-chance scan (b) into the first result (a)."""
    a["stats"] = _merge_bucket_lists(a["stats"], b["stats"])
    a["ems_stats"] = _merge_bucket_lists(a["ems_stats"], b["ems_stats"])
    a["api_stats"] = _merge_bucket_lists(a["api_stats"], b["api_stats"])
    a["samples"] += b["samples"]
    for c, n in b["result_codes"].items():
        a["result_codes"][c] = a["result_codes"].get(c, 0) + n
    for p, kv in b["rc_peers"].items():
        pd = a["rc_peers"].setdefault(p, {})
        for c, n in kv.items():
            pd[c] = pd.get(c, 0) + n
    a["rc_unparsed"] += b["rc_unparsed"]
    a["rc_samples"] = (a["rc_samples"] + b["rc_samples"])[:3]
    for ops_k in ("ems_ops", "api_ops"):
        for k, v in b[ops_k].items():
            e = a[ops_k].get(k)
            if e is None:
                a[ops_k][k] = v
            else:
                e[0] += v[0]
                e[1] += v[1]
                if v[2] is not None and (e[2] is None or v[2] < e[2]):
                    e[2] = v[2]
                if v[3] is not None and (e[3] is None or v[3] > e[3]):
                    e[3] = v[3]
                for c, n in v[4].items():
                    e[4][c] = e[4].get(c, 0) + n
    a["op_code_names"].update(b["op_code_names"])
    a["errors_total"] += b["errors_total"]
    a["errors"] = (a["errors"] + b["errors"])[:max_err]
    a["errors"].sort(key=lambda e: e["t"])
    a["errors_truncated"] = a["errors_total"] > len(a["errors"])
    for k, n in b["errors_by_file"].items():
        a["errors_by_file"][k] = a["errors_by_file"].get(k, 0) + n
    for k, n in b["errors_per_sec"].items():
        a["errors_per_sec"][k] = a["errors_per_sec"].get(k, 0) + n
    _ek = dict(a["errors_by_kind"])
    for k, n in b["errors_by_kind"]:
        _ek[k] = _ek.get(k, 0) + n
    a["errors_by_kind"] = sorted(_ek.items(), key=lambda kv: -kv[1])[:30]
    for fm in b["files"]:
        fm["note"] = ((fm.get("note") + " · ") if fm.get("note") else "") + "rescan"
        a["files"].append(fm)
    if b["cov_hi"] > a["cov_hi"]:
        a["cov_hi"] = b["cov_hi"]
    return a


def main():
    argv = sys.argv[1:]
    o = {"from": None, "to": None, "max_err": 5000}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--from":
            o["from"] = argv[i + 1]; i += 2
        elif a == "--to":
            o["to"] = argv[i + 1]; i += 2
        elif a == "--max-err":
            o["max_err"] = int(argv[i + 1]); i += 2
        else:
            sys.stderr.write("unknown arg: %s\n" % a)
            sys.exit(2)
    f_ep = _parse_win(o["from"] or "")
    t_ep = _parse_win(o["to"] or "")
    if f_ep is None or t_ep is None or t_ep <= f_ep:
        sys.stderr.write("need --from/--to as 'YYYY-MM-DD HH:MM[:SS]' with To > From\n")
        sys.exit(2)
    rels = [ln.strip() for ln in sys.stdin.read().split("\n") if ln.strip()]
    # ROTATION RACE GUARD: the file list was built on the collector BEFORE the
    # agent started. If a live log (no date in its name) rotated in between,
    # the freshest window data now sits in a NEW dated sibling that is not in
    # the list -- pick up any sibling of a live file whose mtime is recent.
    _dated = re.compile(r'20\d{6}')
    seen = set(rels)
    extra = []
    for rel in list(rels):
        base = os.path.basename(rel)
        if _dated.search(base):
            continue                      # already a rotated segment
        d0 = os.path.dirname(rel) or "."
        try:
            names = os.listdir(d0)
        except OSError:
            continue
        for fn in names:
            if not fn.startswith(base) or fn == base:
                continue
            rp = os.path.join(d0, fn) if d0 != "." else fn
            if rp in seen:
                continue
            try:
                if os.path.getmtime(rp) >= f_ep - 300:
                    seen.add(rp)
                    extra.append(rp)
            except OSError:
                pass
    out = scan(rels + extra, f_ep, t_ep, max(1, o["max_err"]))
    if extra:
        out["rotation_extra"] = [os.path.basename(x) for x in extra]
    # SECOND-CHANCE PASS: verify coverage against the window end. If the
    # newest counted second falls short (rotation/copytruncate races leave
    # the freshest data in a file state we missed), re-open the LIVE names
    # as they exist NOW plus any newly-dated siblings, and count ONLY lines
    # newer than what we already have -- no double counting.
    _t_eff = min(t_ep, time.time() - 2)
    if out["cov_hi"] and out["cov_hi"] < _t_eff - 30:
        retry = []
        rseen = set()
        for rel in rels:
            base = os.path.basename(rel)
            if _dated.search(base):
                continue
            if rel not in rseen:
                rseen.add(rel)
                retry.append(rel)                 # the live name, fresh inode
            d0 = os.path.dirname(rel) or "."
            try:
                names = os.listdir(d0)
            except OSError:
                continue
            for fn in names:
                if not fn.startswith(base) or fn == base:
                    continue
                rp = os.path.join(d0, fn) if d0 != "." else fn
                if rp in rseen:
                    continue
                try:
                    if os.path.getmtime(rp) >= out["cov_hi"] - 60:
                        rseen.add(rp)
                        retry.append(rp)
                except OSError:
                    pass
        if retry:
            out2 = scan(retry, out["cov_hi"] + 1, t_ep, max(1, o["max_err"]))
            out = _merge_out(out, out2, max(1, o["max_err"]))
            out["rescan"] = [os.path.basename(x) for x in retry]
    # STILL short after the rescan? Say so explicitly -- the GUI surfaces
    # this in the verdict so a short chart is never silently accepted.
    if out["cov_hi"] and out["cov_hi"] < _t_eff - 30:
        out["cov_short"] = {
            "end": time.strftime("%H:%M:%S", time.localtime(out["cov_hi"])),
            "want": time.strftime("%H:%M:%S", time.localtime(_t_eff)),
            "gap_s": int(_t_eff - out["cov_hi"])}
    out["from"] = o["from"]
    out["to"] = o["to"]
    # NE epoch of the window start: lets the GUI map the per-second epochs
    # back to SERVER wall-clock labels regardless of the browser's timezone.
    out["from_epoch"] = int(f_ep)
    out["to_epoch"] = int(t_ep)
    out["agent_ver"] = AGENT_VER
    sys.stdout.write(json.dumps(out))


if __name__ == "__main__":
    main()
