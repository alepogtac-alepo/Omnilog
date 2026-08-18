#!/usr/bin/env python
# =====================================================================
#  raw_slice.py  -  Window-slice RAW log files for offline analysis
#                   (OmniLog Analyzer)
# =====================================================================
#  Runs ON THE NE, inside the same temp dir subsearch.py already ships
#  filter_logs.py + filters.conf into. Takes the raw source files the
#  trace already copied (only those matching the subscriber/pattern),
#  keeps ONLY the lines whose timestamp falls inside the requested
#  window, and writes gzipped copies for retrieval to the collector.
#
#  Why this exists
#  ---------------
#  A remote trace returns the CORRELATED timeline (FILTER_TIMELINE.txt)
#  and then deletes its temp dir -- so the raw evidence never reaches
#  the engineer. This produces a raw, unfiltered-by-content companion:
#  every original line in the window, exactly as the NE wrote it, for
#  offline analysis in the engineer's own tools.
#
#  Design notes
#  ------------
#    * Reuses filter_logs.py (already present next to this file on the
#      NE) for filters.conf parsing, family matching, gz-aware line
#      iteration and the per-family timestamp variants. No duplicated
#      timestamp knowledge, no second config to keep in sync.
#    * State machine: a line with no parseable timestamp INHERITS the
#      previous line's keep/drop decision, so stack traces and
#      continuation lines stay attached to their triggering line.
#    * A file whose lines never parse (unknown format, binary-ish) is
#      kept WHOLE rather than silently emptied -- losing evidence is
#      worse than shipping a few extra KB.
#    * Output is gzipped per file to keep the transfer off the NE link
#      as small as possible.
#    * Python 2.6 compatible (RHEL 6 NEs): no set literals, no dict/set
#      comprehensions, no str.format auto-numbering, no argparse.
#    * Never raises on a single bad file: logs a WARN and moves on.
# =====================================================================

import gzip
import os
import sys
from datetime import datetime

try:
    import filter_logs
except ImportError:
    sys.stderr.write("[ERR ] raw_slice: filter_logs.py must sit next to this file\n")
    sys.exit(2)


USAGE = """usage: raw_slice.py --src DIR --out DIR --config filters.conf
                    [--from 'YYYY-MM-DD HH:MM:SS'] [--to 'YYYY-MM-DD HH:MM:SS']

Writes <out>/<same relative path>.gz holding only the in-window lines of
each raw file under <src>. Prints one summary line per file to stdout:

    <relpath>\\t<lines_in>\\t<lines_kept>\\t<bytes_out>
"""


def _parse_dt(s):
    """Accept 'YYYY-MM-DD HH:MM:SS' or 'YYYY-MM-DDTHH:MM:SS' (or date only)."""
    if not s:
        return None
    s = s.strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def line_time(line, fam):
    """First parseable timestamp on ONE physical line, or None.

    Mirrors filter_logs.record_time() but per-line: the slicer decides
    keep/drop line by line, not record by record."""
    for tre, fmt in (fam.get("time_variants") or ()):
        m = tre.search(line)
        if not m:
            continue
        try:
            return datetime.strptime(m.group(1), fmt)
        except Exception:
            continue
    return None


def slice_one(src, rel, out_root, fam, tfrom, tto):
    """Slice ONE file. Returns (lines_in, lines_kept, bytes_out)."""
    dst = os.path.join(out_root, rel) + ".gz"
    d = os.path.dirname(dst)
    if d and not os.path.isdir(d):
        try:
            os.makedirs(d)
        except OSError:
            pass

    kept = []
    n_in = 0
    n_parsed = 0
    keep = True          # lines before the first timestamp are kept
    for line in filter_logs.iter_lines(src):
        n_in += 1
        lt = line_time(line, fam)
        if lt is not None:
            n_parsed += 1
            keep = True
            if tfrom and lt < tfrom:
                keep = False
            if tto and lt > tto:
                keep = False
        # else: no timestamp on this line -> inherit the previous decision
        if keep:
            kept.append(line)

    # Nothing ever parsed => unknown format for this family. Keep the file
    # whole rather than hand back an empty slice and lose the evidence.
    if n_parsed == 0:
        note = "no-parseable-timestamps: kept whole"
    else:
        note = ""

    try:
        gf = gzip.open(dst, "wb")
        try:
            body = "\n".join(kept)
            if body:
                body += "\n"
            if not isinstance(body, bytes):
                body = body.encode("utf-8", "replace")
            gf.write(body)
        finally:
            gf.close()
    except (IOError, OSError):
        e = sys.exc_info()[1]
        sys.stderr.write("[WARN] %s: cannot write slice (%s)\n" % (rel, e))
        return n_in, 0, 0

    try:
        nb = os.path.getsize(dst)
    except OSError:
        nb = 0
    if note:
        sys.stderr.write("[INFO] %s: %s\n" % (rel, note))
    return n_in, len(kept), nb


def main(argv):
    o = {"src": None, "out": None, "config": None, "from": None, "to": None}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            sys.stdout.write(USAGE)
            return 0
        elif a in ("--src", "--out", "--config", "--from", "--to"):
            if i + 1 >= len(argv):
                sys.stderr.write("[ERR ] %s needs a value\n" % a)
                return 2
            o[a[2:]] = argv[i + 1]
            i += 2
        else:
            sys.stderr.write("[ERR ] unknown arg: %s\n" % a)
            return 2

    if not (o["src"] and o["out"] and o["config"]):
        sys.stderr.write(USAGE)
        return 2
    if not os.path.isdir(o["src"]):
        sys.stderr.write("[ERR ] no such src dir: %s\n" % o["src"])
        return 2

    tfrom = _parse_dt(o["from"])
    tto = _parse_dt(o["to"])

    try:
        families = filter_logs.parse_filters_conf(o["config"])
    except Exception:
        e = sys.exc_info()[1]
        sys.stderr.write("[ERR ] cannot read %s (%s)\n" % (o["config"], e))
        return 2

    if not os.path.isdir(o["out"]):
        try:
            os.makedirs(o["out"])
        except OSError:
            pass

    tot_in = 0
    tot_kept = 0
    tot_bytes = 0
    nfiles = 0
    for dirpath, _dirnames, filenames in os.walk(o["src"]):
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            if not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, o["src"])
            fam = filter_logs.family_for(os.path.basename(fn), families)
            try:
                n_in, n_kept, nb = slice_one(full, rel, o["out"], fam, tfrom, tto)
            except Exception:
                e = sys.exc_info()[1]
                sys.stderr.write("[WARN] %s: slice failed (%s), skipping\n" % (rel, e))
                continue
            nfiles += 1
            tot_in += n_in
            tot_kept += n_kept
            tot_bytes += nb
            sys.stdout.write("%s\t%d\t%d\t%d\n" % (rel, n_in, n_kept, nb))

    sys.stderr.write("[INFO] raw_slice: %d file(s), %d line(s) in, %d kept, %d byte(s) gz\n"
                     % (nfiles, tot_in, tot_kept, tot_bytes))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
