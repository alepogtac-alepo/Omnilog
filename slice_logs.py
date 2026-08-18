#!/usr/bin/env python3
# =====================================================================
#  slice_logs.py  -  Post-fetch log slicer for OmniLog Analyzer
#                    (Unified Log Collection for Faster Troubleshooting)
# =====================================================================
#  Invoked by `./collect.sh slice`. Walks a run dir, applies per-file
#  timestamp rules from config/slicer.conf, writes `<file>.slice`
#  companions containing only the lines whose embedded timestamp falls
#  in the requested window.
#
#  Design notes:
#    * The PARENT process (bash) has already validated the run dir and
#      timestamp window. This script trusts its args.
#    * No external dependencies. stdlib only (Python 3.6+).
#    * State machine: lines that don't match the per-file regex inherit
#      the previous matched line's window decision. Stack traces stay
#      with their triggering line.
#    * Transparent .gz handling via the gzip stdlib module.
#    * Multi-capture regex support: regex may have N capture groups;
#      the slicer joins them with a single space before strptime.
#    * On any per-file error (missing rule, regex fails everywhere,
#      decode error) the slicer logs a WARN and moves on. Never crashes
#      the run.
# =====================================================================

import argparse
import datetime as dt
import fnmatch
import gzip
import multiprocessing
import os
import re
import sys


# ---------------------------------------------------------------------
#  slicer.conf parser
# ---------------------------------------------------------------------

class Rule:
    __slots__ = ("globs", "regex_src", "regex", "strptime_fmt", "app")

    def __init__(self, globs, regex_src, strptime_fmt, app="*"):
        self.globs = globs
        self.regex_src = regex_src
        self.regex = re.compile(regex_src)
        self.strptime_fmt = strptime_fmt
        self.app = app          # category/app scope ("*" = any), from [app NAME]

    def parse_ts(self, line):
        """Match this rule's regex against a line. Return a datetime if
        the match parses cleanly, else None.

        Year-less formats (traditional syslog: 'May 26 15:39:00') have
        no %Y / %y in the strptime format string; strptime defaults
        their year to 1900. The slicer substitutes the current year so
        the timestamp compares meaningfully against the engineer's
        window. Trade-off: log lines from across a New Year boundary
        may be misattributed by 12 months -- acceptable for the
        incident-analysis use case."""
        m = self.regex.match(line)
        if not m:
            return None
        joined = " ".join(m.groups()) if m.groups() else m.group(0)
        try:
            ts = dt.datetime.strptime(joined, self.strptime_fmt)
        except ValueError:
            return None
        if "%Y" not in self.strptime_fmt and "%y" not in self.strptime_fmt:
            ts = ts.replace(year=dt.datetime.now().year)
        return ts


def load_rules(path):
    """Read slicer.conf. Returns a list of Rule objects in file order
    (first-match-wins semantics)."""
    rules = []
    if not os.path.isfile(path):
        return rules
    cur_app = "*"   # rules apply to any app until an [app NAME] header
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.rstrip("\n")
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            # [app NAME] header scopes the following rules to that app (the
            # run's top-level category dir). "[app *]" resets to generic.
            m = re.match(r"\[app\s+(.+?)\]\s*$", stripped)
            if m:
                cur_app = m.group(1).strip()
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) != 3:
                sys.stderr.write(
                    f"[slicer.conf:{lineno}] WARN  expected 3 |-fields, got {len(parts)} -- skipped\n"
                )
                continue
            globs_csv, regex_src, fmt = parts
            globs = [g.strip() for g in globs_csv.split(",") if g.strip()]
            if not globs or not regex_src or not fmt:
                sys.stderr.write(
                    f"[slicer.conf:{lineno}] WARN  empty glob/regex/format -- skipped\n"
                )
                continue
            try:
                rules.append(Rule(globs, regex_src, fmt, cur_app))
            except re.error as e:
                sys.stderr.write(
                    f"[slicer.conf:{lineno}] WARN  bad regex: {e} -- skipped\n"
                )
    return rules


def rule_for_basename(rules, basename, app="*"):
    """Lookup a Rule by filename, preferring an APP-scoped rule (so e.g.
    AAA_EMS/ase.log uses its own format, not the generic ase.log rule).
    .gz suffix is stripped before matching so content type drives selection."""
    name = basename[:-3] if basename.endswith(".gz") else basename
    # Pass 1: app-specific rules; Pass 2: generic ("*").
    for want_specific in (True, False):
        for rule in rules:
            is_specific = (rule.app != "*")
            if want_specific and not (is_specific and fnmatch.fnmatch(app, rule.app)):
                continue
            if not want_specific and is_specific:
                continue
            if any(fnmatch.fnmatch(name, g) for g in rule.globs):
                return rule
    return None


def autodetect(rules, sample_lines, threshold=0.3):
    """Last resort when no rule matches by filename: try every rule's
    regex against the sample. Pick the one with the highest match rate
    above THRESHOLD (default 30% of sampled lines must parse cleanly).
    Returns None if no rule clears the bar."""
    if not sample_lines:
        return None
    best, best_rate = None, 0.0
    for rule in rules:
        hits = sum(1 for line in sample_lines if rule.parse_ts(line) is not None)
        rate = hits / len(sample_lines)
        if rate > best_rate:
            best, best_rate = rule, rate
    return best if best_rate >= threshold else None


# ---------------------------------------------------------------------
#  File walker + slicer state machine
# ---------------------------------------------------------------------

# Files we never try to slice (collector metadata + leftover .slice
# companions from an older same-folder layout).
SKIP_BASENAMES = {"SUGGESTED_DIAGNOSTICS.txt", "REPORT.txt"}
SKIP_SUFFIXES = (".slice",)
# Directories we never descend into. SLICE_* dirs are previous slice
# outputs; never re-slice a slice.
SKIP_DIR_PREFIXES = ("SLICE_",)


def iter_loggable_files(run_dir):
    """Yield (path, basename) for every regular file under run_dir
    that's worth attempting to slice. Skips slice output dirs so
    re-runs don't recursively process their own previous output."""
    for root, dirs, files in os.walk(run_dir):
        # Prune SLICE_* subdirs in-place so os.walk doesn't recurse
        dirs[:] = [d for d in dirs if not d.startswith(SKIP_DIR_PREFIXES)]
        for name in sorted(files):
            if name in SKIP_BASENAMES:
                continue
            if name.endswith(SKIP_SUFFIXES):
                continue
            yield os.path.join(root, name), name


def slice_subdir_name(window_start, window_end):
    """SLICE_<YYYYMMDD>_<HHMM>-<HHMM>/ for same-day; cross-day windows
    include both dates to keep the name unambiguous."""
    if window_start.date() == window_end.date():
        return f"SLICE_{window_start:%Y%m%d}_{window_start:%H%M}-{window_end:%H%M}"
    return (
        f"SLICE_{window_start:%Y%m%d}_{window_start:%H%M}-"
        f"{window_end:%Y%m%d}_{window_end:%H%M}"
    )


def open_for_read(path):
    """Open .gz transparently. Returns a text-mode file object."""
    if path.endswith(".gz"):
        return gzip.open(path, mode="rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def slice_path_for(src_path, run_dir, slice_root):
    """Where the sliced output goes:
       <run_dir>/<slice_subdir>/<same-relative-path-as-original>
    .gz inputs lose their .gz on the output side so the slice is
    plain text (originals stay untouched in their original location).
    Parent dirs are created on demand."""
    rel = os.path.relpath(src_path, run_dir)
    if rel.endswith(".gz"):
        rel = rel[:-3]
    out_path = os.path.join(slice_root, rel)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    return out_path


def slice_one(src_path, rule, window_start, window_end, run_dir, slice_root):
    """Walk a single file, emit lines whose timestamp is in window,
    inheriting non-timestamped continuation lines from the previous
    decision. Returns (lines_in, lines_out, lines_unmatched, saw_any_ts,
    out_path)."""
    out_path = slice_path_for(src_path, run_dir, slice_root)
    lines_in = lines_out = lines_unmatched = 0
    keep_current = False  # decision for the most recent timestamped line
    saw_any_ts = False
    with open_for_read(src_path) as fin, open(out_path, "w", encoding="utf-8") as fout:
        for line in fin:
            lines_in += 1
            ts = rule.parse_ts(line)
            if ts is not None:
                saw_any_ts = True
                keep_current = window_start <= ts <= window_end
            else:
                lines_unmatched += 1
            if keep_current:
                fout.write(line)
                lines_out += 1
    # Delete the slice if it would be empty -- either because the file
    # had no parseable timestamps OR because every parsed timestamp
    # fell outside the window. Empty slices are noise; the end-of-run
    # summary counts skipped files instead. Aligns with the gawk
    # backend, which lazily creates the slice on first keep and so
    # never produces empties.
    if lines_out == 0:
        try:
            # Empty slice -> drop the file. Empty PARENT dirs are pruned in a
            # single post-pass (prune_empty_dirs) so parallel (-j) workers
            # never race each other on rmdir.
            os.remove(out_path)
        except OSError:
            pass
    return lines_in, lines_out, lines_unmatched, saw_any_ts, out_path


def prune_empty_dirs(slice_root):
    """Remove directories left empty under slice_root after empty slices were
    dropped. Single-threaded bottom-up pass -- race-free under parallelism."""
    for root, dirs, files in os.walk(slice_root, topdown=False):
        if root == slice_root:
            continue
        try:
            if not os.listdir(root):
                os.rmdir(root)
        except OSError:
            pass


# ---------------------------------------------------------------------
#  Per-file worker (used by both the sequential and the parallel paths).
#  Heavy state (loaded rules + window) lives in a module global set by the
#  parent BEFORE the Pool is created, so forked workers inherit it for free
#  -- no pickling of compiled regexes, works on py2.6+ fork semantics.
# ---------------------------------------------------------------------

_CTX = {}


def _slice_worker(task):
    """task = (src_path, basename). Resolve the rule (with verify+autodetect),
    slice the file, and return a small picklable result dict + log messages."""
    src_path, basename = task
    rules = _CTX["rules"]
    ws = _CTX["ws"]
    we = _CTX["we"]
    run_dir = _CTX["run_dir"]
    slice_root = _CTX["slice_root"]
    no_autodetect = _CTX["no_autodetect"]
    rel = os.path.relpath(src_path, run_dir)
    app = rel.replace("\\", "/").split("/", 1)[0]   # top-level category dir
    msgs = []
    rule = rule_for_basename(rules, basename, app)
    # Verify the name/app-matched rule actually parses THIS file; if not,
    # discard and auto-detect from content.
    if rule is not None and not no_autodetect:
        try:
            with open_for_read(src_path) as fin:
                chk = [s for s in (next(fin, "") for _ in range(200)) if s]
            if chk and not any(rule.parse_ts(s) is not None for s in chk):
                msgs.append("[INFO] %s: configured rule didn't parse -- "
                            "auto-detecting format" % rel)
                rule = None
        except OSError:
            pass
    if rule is None and not no_autodetect:
        try:
            with open_for_read(src_path) as fin:
                sample = [next(fin, "") for _ in range(200)]
            sample = [s for s in sample if s]
            rule = autodetect(rules, sample)
            if rule is not None:
                msgs.append("[INFO] autodetected rule for %s -> /%s/"
                            % (rel, rule.regex_src))
        except OSError as e:
            msgs.append("[WARN] %s: read failed (%s)" % (rel, e))
            return {"rel": rel, "status": "no_rule", "msgs": msgs}
    if rule is None:
        return {"rel": rel, "status": "no_rule", "msgs": msgs}
    try:
        li, lo, lu, saw, _out = slice_one(
            src_path, rule, ws, we, run_dir, slice_root)
    except OSError as e:
        msgs.append("[WARN] %s: slice failed (%s)" % (rel, e))
        return {"rel": rel, "status": "no_rule", "msgs": msgs}
    msgs.append("  %s: in=%d out=%d unmatched=%d%s"
                % (rel, li, lo, lu, " (no ts found)" if not saw else ""))
    return {"rel": rel, "status": "ok", "li": li, "lo": lo, "lu": lu,
            "saw": saw, "msgs": msgs}


# ---------------------------------------------------------------------
#  Report
# ---------------------------------------------------------------------

class Report:
    def __init__(self):
        self.matched_files = 0
        self.skipped_no_rule = []
        self.skipped_empty = []
        self.total_in = 0
        self.total_out = 0
        self.total_unmatched = 0

    def add(self, rel_path, lines_in, lines_out, lines_unmatched, saw_any_ts):
        if not saw_any_ts:
            self.skipped_empty.append(rel_path)
            return
        self.matched_files += 1
        self.total_in += lines_in
        self.total_out += lines_out
        self.total_unmatched += lines_unmatched

    def write(self, fout, window_start, window_end, run_dir):
        fout.write("=" * 70 + "\n")
        fout.write(f"  Slice report\n")
        fout.write(f"  Run dir : {run_dir}\n")
        fout.write(f"  Window  : {window_start}  ->  {window_end}\n")
        fout.write(f"  Generated: {dt.datetime.now().isoformat(timespec='seconds')}\n")
        fout.write("=" * 70 + "\n\n")
        fout.write(f"Files sliced      : {self.matched_files}\n")
        fout.write(f"Total lines read  : {self.total_in}\n")
        fout.write(f"Total lines kept  : {self.total_out}\n")
        fout.write(f"Lines w/o timestamp (inherited from prior): {self.total_unmatched}\n")
        if self.skipped_no_rule:
            fout.write(f"\nNo slicer.conf rule matched (skipped, {len(self.skipped_no_rule)}):\n")
            for p in self.skipped_no_rule:
                fout.write(f"  - {p}\n")
        if self.skipped_empty:
            fout.write(f"\nNo timestamp produced by any rule (skipped, {len(self.skipped_empty)}):\n")
            for p in self.skipped_empty:
                fout.write(f"  - {p}\n")


# ---------------------------------------------------------------------
#  Main
# ---------------------------------------------------------------------

def parse_ts_arg(name, raw):
    # Accept "YYYY-MM-DD HH:MM:SS" (preferred) or "YYYY-MM-DD HH:MM"
    # (seconds default to :00). Lets `collect.sh start`'s auto-slice
    # reuse its own HH:MM prompts without restating them.
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return dt.datetime.strptime(raw, fmt)
        except ValueError:
            continue
    sys.stderr.write(
        f"[ERR ] --{name} must be 'YYYY-MM-DD HH:MM[:SS]' (got {raw!r})\n"
    )
    sys.exit(2)


def main(argv):
    ap = argparse.ArgumentParser(prog="slice_logs.py", add_help=True)
    ap.add_argument("--run-dir", required=True,
                    help="Run dir from a prior fetch (logs/<customer>/MANUAL_* or DIAG_*)")
    ap.add_argument("--from", dest="from_ts", required=True, metavar="'YYYY-MM-DD HH:MM:SS'",
                    help="Window start (inclusive)")
    ap.add_argument("--to", dest="to_ts", required=True, metavar="'YYYY-MM-DD HH:MM:SS'",
                    help="Window end (inclusive)")
    ap.add_argument("--config",
                    default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "config", "slicer.conf"),
                    help="Path to slicer.conf (default: config/slicer.conf next to this script)")
    ap.add_argument("--no-autodetect", action="store_true",
                    help="Skip files whose basename matches no rule (don't try other regexes)")
    ap.add_argument("-j", "--jobs", type=int, default=1,
                    help="Slice up to N files in parallel (default 1). The GUI "
                         "sets this from the CPU/parallelism control.")
    args = ap.parse_args(argv)

    window_start = parse_ts_arg("from", args.from_ts)
    window_end = parse_ts_arg("to", args.to_ts)
    if window_end < window_start:
        sys.stderr.write("[ERR ] --to must be >= --from\n")
        sys.exit(2)

    if not os.path.isdir(args.run_dir):
        sys.stderr.write(f"[ERR ] run-dir not found: {args.run_dir}\n")
        sys.exit(2)

    rules = load_rules(args.config)
    if not rules:
        sys.stderr.write(f"[ERR ] no rules loaded from {args.config}\n")
        sys.exit(2)

    # Slice output goes under <run_dir>/<SLICE_<window>>/...
    slice_subdir = slice_subdir_name(window_start, window_end)
    slice_root = os.path.join(args.run_dir, slice_subdir)
    os.makedirs(slice_root, exist_ok=True)

    # Heavy context for the per-file worker. Set BEFORE any Pool is created so
    # forked workers inherit the loaded rules (compiled regexes) for free,
    # rather than pickling them across the process boundary.
    _CTX["rules"] = rules
    _CTX["ws"] = window_start
    _CTX["we"] = window_end
    _CTX["run_dir"] = args.run_dir
    _CTX["slice_root"] = slice_root
    _CTX["no_autodetect"] = args.no_autodetect

    tasks = [(p, b) for p, b in iter_loggable_files(args.run_dir)]
    jobs = args.jobs if args.jobs and args.jobs > 1 else 1
    jobs = min(jobs, len(tasks)) if tasks else 1

    report = Report()

    def _consume(result):
        for m in result["msgs"]:
            sys.stderr.write(m + "\n")
        if result["status"] == "no_rule":
            report.skipped_no_rule.append(result["rel"])
        else:
            report.add(result["rel"], result["li"], result["lo"],
                       result["lu"], result["saw"])

    if jobs > 1 and tasks:
        sys.stderr.write("[INFO] slicing %d file(s) with %d parallel worker(s)\n"
                         % (len(tasks), jobs))
        pool = multiprocessing.Pool(processes=jobs)
        try:
            for result in pool.imap_unordered(_slice_worker, tasks):
                _consume(result)
        finally:
            pool.close()
            pool.join()
    else:
        for task in tasks:
            _consume(_slice_worker(task))

    # Single race-free pass to drop dirs left empty by dropped empty slices.
    prune_empty_dirs(slice_root)

    # Write a human-readable report artifact next to the slices so the
    # operator (and the GUI) has a tangible summary to open/download.
    try:
        with open(os.path.join(slice_root, "SLICE_REPORT.txt"),
                  "w", encoding="utf-8") as rf:
            report.write(rf, window_start, window_end, args.run_dir)
    except OSError as e:
        sys.stderr.write(f"[WARN] could not write SLICE_REPORT.txt ({e})\n")

    sys.stderr.write(
        f"\n[ OK ]  Slice done: {report.matched_files} files sliced, "
        f"{report.total_in} lines read, {report.total_out} kept.\n"
        f"        Slice dir: {slice_root}\n"
    )

    # If nothing was sliced, remove the now-empty SLICE dir so it doesn't
    # litter the run, and tell the operator WHY (almost always: the time
    # window doesn't overlap the captured logs -- check the dates/tz).
    if report.matched_files == 0:
        try:
            os.remove(os.path.join(slice_root, "SLICE_REPORT.txt"))
            os.rmdir(slice_root)
        except OSError:
            pass
        sys.stderr.write(
            "[INFO]  Nothing matched the window. Most common cause: the "
            "From/To window does not overlap the timestamps in the captured "
            "logs (check the dates and that times are in the app-server tz).\n"
        )
        sys.exit(3)


if __name__ == "__main__":
    main(sys.argv[1:])
