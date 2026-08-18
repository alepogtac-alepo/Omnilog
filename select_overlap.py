#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
select_overlap.py  --  content-timestamp file selector for the collector.

WHY THIS EXISTS
---------------
The fetch step must decide WHICH log segments to copy for a [start,end]
window.  The old logic selected by file *mtime*.  That is wrong for rotated
logs, because:

  * a rotated segment's mtime is its CLOSE time, not its data range, and
  * logrotate often (re)compresses an OLD segment long after the fact, so a
    .gz holding days-old data can carry a brand-new mtime.

Real example that motivated this file:
    rm.log.gz   mtime = today 12:48   but content = Jun 16 .. Jun 19
The mtime picker grabbed that stale .gz and skipped the live rm.log that
actually held the window.

So selection must look at the REAL first timestamp inside each file.  The
remote side stays minimal -- it only lists candidate files and reads the
first time-bearing line of each (find + one grep line per file, gz or not).
ALL parsing / decision logic runs here, locally, where slicer.conf lives.

HOW IT DECIDES
--------------
Within one rotating series the segments are time-ordered and contiguous, so
segment i effectively covers [first_ts(i), first_ts(i+1)); the newest/live
segment covers [first_ts(last), +inf).  A segment is kept when that coverage
interval overlaps the requested window.  This needs only the FIRST timestamp
of each file (cheap to read, even from a .gz), never a full decompress.

FAIL-SAFE
---------
If a file's first line can't be matched to a known format, its timestamp is
treated as UNKNOWN and the file is KEPT.  Combined with the remote
"mtime >= start-buffer" prefilter (which can never drop a file that contains
window data), the worst case is over-fetching a few extra segments -- which
the local slicer trims afterwards.  We never silently drop in-window data.

INPUT  (stdin):  one record per candidate, "<relpath>\\t<first timestamp line>"
OUTPUT (stdout): the relpaths to copy, one per line (input order preserved)
"""
import sys, os, re, fnmatch
from datetime import datetime

POS_INF = float("inf")


def load_rules(conf_path):
    """Parse slicer.conf into (specific_rules, detect_rules).

    Each rule = (globs:list[str], compiled_regex, strptime_fmt).
    'specific' rules are keyed by filename globs; '__detect__' rules are the
    ordered fallback battery tried when no glob matches.
    """
    specific, detect = [], []
    try:
        fh = open(conf_path, "r")
    except (IOError, OSError):
        return specific, detect
    with fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # format:  globs | regex | strptime_fmt
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 3:
                continue
            globs_field, regex_str, fmt = parts[0], parts[1], parts[2]
            try:
                rx = re.compile(regex_str)
            except re.error:
                continue
            if globs_field == "__detect__":
                detect.append((None, rx, fmt))
            else:
                globs = [g.strip() for g in globs_field.split(",") if g.strip()]
                specific.append((globs, rx, fmt))
    return specific, detect


def basename_for_match(relpath):
    """Filename used for glob lookup: basename with a single trailing
    compression suffix removed (.gz/.bz2/.xz/.zip), so 'facade.log.gz'
    matches the 'facade.log*' family rules."""
    b = os.path.basename(relpath)
    for ext in (".gz", ".bz2", ".xz", ".zip"):
        if b.endswith(ext):
            b = b[: -len(ext)]
            break
    return b


def series_key(relpath):
    """Collapse rotation indices / embedded date digits so every segment of
    one log family shares ONE key -- crucially the live file and its rotated
    siblings must match:

        diameter.log, diameter.log.1, diameter.log.20260619.gz  ->  'diameter.log'
        rm.log, rm.log.gz                                        ->  'rm.log'
        gc.log, gc.log.25094.gz                                  ->  'gc.log'

    (1) strip the compression suffix [basename_for_match],
    (2) peel any trailing rotation tokens '.N' / '-N' / '_N',
    (3) collapse any digits left in the stem.
    Directory is kept so identical names under different hosts stay separate."""
    b = basename_for_match(relpath)
    prev = None
    while prev != b:                      # peel trailing rotation indices
        prev = b
        b = re.sub(r"[._-][0-9]+$", "", b)
    b = re.sub(r"[0-9]+", "#", b)         # collapse any embedded digits left
    d = os.path.dirname(relpath)
    return d + "/" + b


def parse_ts(line, specific, detect, fmt_cache, base):
    """Return epoch-ish ordinal (float, from datetime.timestamp-free compare)
    for the first timestamp on `line`, or None if unparseable.

    We compare datetimes directly (all naive, one clock domain) so we just
    return a datetime; callers compare datetimes.  None == unknown.
    """
    if not line:
        return None
    # Resolve which rules apply to this basename (cache per basename).
    rules = fmt_cache.get(base)
    if rules is None:
        rules = [r for r in specific if any(fnmatch.fnmatch(base, g) for g in r[0])]
        rules = rules + detect            # specific first, then detect battery
        fmt_cache[base] = rules
    for _globs, rx, fmt in rules:
        m = rx.search(line)
        if not m:
            continue
        groups = m.groups()
        ts_str = " ".join(g for g in groups if g) if groups else m.group(0)
        try:
            return datetime.strptime(ts_str.strip(), fmt)
        except ValueError:
            continue
    return None


def main():
    # Manual arg parse -- NO argparse, so this runs identically on Python
    # 2.6 / 2.7 / 3.x (telecom NEs often ship only old Python 2, where the
    # argparse module may be missing). Flags: --conf --start --end [--debug].
    conf = start = end = None
    debug = False
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--conf" and i + 1 < len(argv):
            conf = argv[i + 1]; i += 2
        elif a == "--start" and i + 1 < len(argv):
            start = argv[i + 1]; i += 2
        elif a == "--end" and i + 1 < len(argv):
            end = argv[i + 1]; i += 2
        elif a == "--debug":
            debug = True; i += 1
        else:
            i += 1
    if not (conf and start and end):
        sys.stderr.write("usage: select_overlap.py --conf FILE "
                         "--start 'YYYY-MM-DD HH:MM:SS' --end '...' [--debug]\n")
        sys.exit(2)

    def _pwin(s):
        for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return datetime.strptime(s.strip(), f)
            except ValueError:
                pass
        raise SystemExit("select_overlap: bad window timestamp: %r" % s)

    win_start = _pwin(start)
    win_end = _pwin(end)

    specific, detect = load_rules(conf)
    fmt_cache = {}

    # Read records, preserving input order for stable output.
    records = []        # (relpath, first_ts_or_None)
    order = {}          # relpath -> input index
    for idx, raw in enumerate(sys.stdin):
        raw = raw.rstrip("\n")
        if not raw:
            continue
        if "\t" in raw:
            rel, line = raw.split("\t", 1)
        else:
            rel, line = raw, ""
        rel = rel.strip()
        if not rel:
            continue
        base = basename_for_match(rel)
        ts = parse_ts(line, specific, detect, fmt_cache, base)
        records.append((rel, ts))
        order.setdefault(rel, idx)

    # Group by series for the contiguous-coverage test.
    series = {}
    for rel, ts in records:
        series.setdefault(series_key(rel), []).append((rel, ts))

    keep = set()
    for _k, items in series.items():
        # Unknown-ts files are always kept (fail-safe) and excluded from the
        # ordered coverage computation.
        known = [(rel, ts) for (rel, ts) in items if ts is not None]
        unknown = [rel for (rel, ts) in items if ts is None]
        for rel in unknown:
            keep.add(rel)
        if not known:
            continue
        known.sort(key=lambda it: it[1])
        n = len(known)
        for i, (rel, ts) in enumerate(known):
            nxt = known[i + 1][1] if i + 1 < n else None
            seg_end = nxt if nxt is not None else POS_INF
            # coverage [ts, seg_end) overlaps [win_start, win_end] ?
            starts_by_end = ts <= win_end
            ends_after_start = (seg_end == POS_INF) or (seg_end > win_start)
            if starts_by_end and ends_after_start:
                keep.add(rel)
            if debug:
                sys.stderr.write(
                    "[sel] %-50s first=%s cover_end=%s -> %s\n"
                    % (rel, ts, ("inf" if seg_end is POS_INF else seg_end),
                       "KEEP" if rel in keep else "drop"))

    # Emit kept relpaths in original input order.
    for rel in sorted(keep, key=lambda r: order.get(r, 1 << 30)):
        sys.stdout.write(rel + "\n")


if __name__ == "__main__":
    main()
