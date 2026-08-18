#!/usr/bin/env python
# =====================================================================
#  learn_patterns.py  -  learn per-application slicing + filtering rules
# =====================================================================
#  Each app logs differently, so the time-slice format (slicer.conf) and
#  the field extractors (filters.conf) must be per-app. This tool inspects
#  a collected run dir, groups files into "families" by basename, and for
#  each NEW family detects:
#     - the timestamp regex + strptime format   (-> slicer.conf + filters.conf time)
#     - Session-Id / MSISDN / thread markers     (-> filters.conf session/msisdn/thread)
#  It prints proposed config blocks, and with --apply appends the ones not
#  already present (backing up the configs first). Re-run it whenever a new
#  app/format shows up to keep the configs current.
#
#  Usage:
#    learn_patterns.py <run-dir> [--apply] [--config-dir DIR]
#
#  Pure stdlib, py2.6+. Conservative: only proposes a field rule when a known
#  marker is actually seen, so it won't invent wrong patterns.
# =====================================================================
import sys, os, re, gzip, time

IS_PY3 = sys.version_info[0] >= 3
SAMPLE_LINES = 400


# ---- candidate timestamp formats (regex with 1 capture, strptime fmt) ----
# Ordered most-specific first. POSIX classes are pre-translated to Python.
TIME_CANDS = [
    (r"^([0-9]{2}/[0-9]{2}/[0-9]{2},[0-9]{2}:[0-9]{2}:[0-9]{2})", "%m/%d/%y,%H:%M:%S"),
    (r"^\[([0-9]{4}-[A-Za-z]{3}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})", "%Y-%b-%d %H:%M:%S"),
    (r"^([0-9]{4}-[A-Za-z]{3}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})", "%Y-%b-%d %H:%M:%S"),
    (r"^\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})", "%Y-%m-%d %H:%M:%S"),
    (r"^([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2})", "%Y-%m-%d %H:%M:%S"),
    (r"^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})", "%Y/%m/%d %H:%M:%S"),
    (r"^([A-Za-z]{3} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2})", "%b %d %H:%M:%S"),
]

# ---- candidate field markers (label -> regex with 1 capture) ----
SESSION_CANDS = [
    r"'Session-Id'\([0-9]+\)[^\"]*\"([^\"]+)\"",          # diameter AVP
    r"Session-ID=([^ \t]+)",                              # diameter EXT STATS
    r"Session-Id[ \t]*=[ \t]*\"([^\"]+)\"",               # PCRF decode
    r"SessionId[ \t]*=[ \t]*'([^']+)'",                   # PCRF SQL
    r"szSessionId=\[([^\]]+)\]",                          # PCRF session op
]
MSISDN_CANDS = [
    r"Subscription-Id-Data[ \t]*=[ \t]*\"([0-9]+)\"",
    r"MSISDN[ \t]*=[ \t]*'([0-9]+)'",
]
THREAD_CANDS = [
    r"\[(Dispatch#[0-9]+)",
    r"^\[[^]]+\][ \t]+\[(0x[0-9a-fA-F]+)\]",
]
# diameter encodes MSISDN as ASCII-in-hex (val=<32 34 ...>)
HEX_MSISDN = re.compile(r"val=<3[0-9]( 3[0-9])+>")


def iter_lines(path, limit):
    try:
        fh = gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")
    except (IOError, OSError):
        return
    n = 0
    try:
        for b in fh:
            if not isinstance(b, str):
                b = b.decode("utf-8", "replace")
            yield b.rstrip("\r\n")
            n += 1
            if n >= limit:
                break
    except (EOFError, IOError, OSError):
        pass
    finally:
        try:
            fh.close()
        except Exception:
            pass


def family_glob(basename):
    """Derive a filename glob from a basename using the leading ALPHABETIC
    token (stop at the first non-letter), so 'PCRF1_...' -> PCRF*, 'PPC2_...'
    -> PPC*, 'EDR_PCRF1_...' -> EDR*, 'diameter.log.44' -> diameter*. Distinct
    apps therefore get distinct families (no 'P*' grabbing both PCRF and PPC)."""
    name = basename[:-3] if basename.endswith(".gz") else basename
    m = re.match(r"^([A-Za-z]+)", name)
    prefix = m.group(1) if m else name.split(".")[0]
    glob = prefix + ("*.log*" if ".log" in name else "*")
    return glob, prefix.lower()


def best_time(lines):
    comp = [(re.compile(rx), rx, fmt) for rx, fmt in TIME_CANDS]
    counts = [0] * len(comp)
    for ln in lines:
        for i, (cre, _, _) in enumerate(comp):
            if cre.search(ln):
                counts[i] += 1
                break
    best = max(range(len(comp)), key=lambda i: counts[i]) if comp else None
    if best is None or counts[best] == 0:
        return None
    return comp[best][1], comp[best][2], counts[best]


def found_any(lines, regexes):
    cres = [re.compile(r) for r in regexes]
    hits = []
    for r, cre in zip(regexes, cres):
        for ln in lines:
            if cre.search(ln):
                hits.append(r)
                break
    return hits


def learn_family(glob, fam_name, lines):
    block = ["[family %s]" % fam_name, "files       = %s" % glob]
    diameter_like = any(re.search(r"\bAVP:\b", ln) for ln in lines[:200]) \
        or any(HEX_MSISDN.search(ln) for ln in lines)
    pcrf_decode = any("Printing Diameter Request List AVPs" in ln for ln in lines)
    if pcrf_decode:
        block.append("block       = transaction")
        block.append("txn_start   = Printing Diameter Request List AVPs")
        block.append(r"header      = ^\[[0-9]{4}-[A-Za-z]{3}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}")
    else:
        block.append("block       = perline")
    tinfo = best_time(lines)
    sess = found_any(lines, SESSION_CANDS)
    msis = found_any(lines, MSISDN_CANDS)
    thr = found_any(lines, THREAD_CANDS)
    for r in sess:
        block.append("session     = %s" % r)
    for r in msis:
        block.append("msisdn      = %s" % r)
    if any(HEX_MSISDN.search(ln) for ln in lines):
        block.append("msisdn_hex  = true")
    for r in thr:
        block.append("thread      = %s" % r)
    if tinfo:
        block.append("time        = %s" % tinfo[0])
        block.append("time_fmt    = %s" % tinfo[1])
    slicer_row = None
    if tinfo:
        slicer_row = "%s | %s | %s" % (glob, tinfo[0], tinfo[1])
    return "\n".join(block), slicer_row, tinfo, (sess, msis, thr)


def discover_families(run_dir):
    fams = {}   # glob -> (fam_name, sample_path)
    for dp, dns, fns in os.walk(run_dir):
        dns[:] = [d for d in dns if not (d.startswith("FILTER_") or d.startswith("SLICE_"))]
        for fn in fns:
            if fn.startswith(".") or fn.endswith((".filter", ".slice")):
                continue
            if fn == "FILTER_SUMMARY.txt":
                continue
            glob, fam = family_glob(fn)
            if glob not in fams:
                fams[glob] = (fam, os.path.join(dp, fn))
    return fams


def existing_conf(filters_conf):
    """Return (family-names, file-globs) already in filters.conf."""
    names, globs = set(), set()
    if not os.path.isfile(filters_conf):
        return names, globs
    for ln in open(filters_conf):
        m = re.match(r"\s*\[family\s+(.+?)\]", ln)
        if m:
            names.add(m.group(1).strip().lower())
        m = re.match(r"\s*files\s*=\s*(.+)", ln)
        if m:
            for g in m.group(1).split(","):
                globs.add(g.strip())
    return names, globs


def main():
    argv = sys.argv[1:]
    apply_ = "--apply" in argv
    argv = [a for a in argv if a != "--apply"]
    cfg_dir = None
    if "--config-dir" in argv:
        i = argv.index("--config-dir")
        cfg_dir = argv[i + 1]
        del argv[i:i + 2]
    run_dir = argv[0] if argv else None
    if not run_dir or not os.path.isdir(run_dir):
        sys.stderr.write("usage: learn_patterns.py <run-dir> [--apply] [--config-dir DIR]\n")
        sys.exit(2)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    cfg_dir = cfg_dir or os.path.join(script_dir, "config")
    filters_conf = os.path.join(cfg_dir, "filters.conf")
    slicer_conf = os.path.join(cfg_dir, "slicer.conf")

    fams = discover_families(run_dir)
    have_names, have_globs = existing_conf(filters_conf)
    new_blocks, new_slicer = [], []
    sys.stdout.write("Scanning %d file-family(ies) in %s\n\n" % (len(fams), run_dir))
    for glob in sorted(fams):
        fam, path = fams[glob]
        lines = list(iter_lines(path, SAMPLE_LINES))
        block, slicer_row, tinfo, fields = learn_family(glob, fam, lines)
        known = glob in have_globs or fam in have_names
        status = "EXISTS (skip)" if known else "NEW"
        sys.stdout.write("=== %s  [%s]  sample=%s ===\n" % (glob, status, os.path.basename(path)))
        sys.stdout.write(block + "\n")
        if slicer_row:
            sys.stdout.write("# slicer.conf row:\n%s\n" % slicer_row)
        if not tinfo:
            sys.stdout.write("# (no timestamp recognised -- add a TIME_CANDS pattern)\n")
        sys.stdout.write("\n")
        if not known:
            new_blocks.append(block)
            if slicer_row:
                new_slicer.append(slicer_row)

    if not apply_:
        sys.stdout.write("Run again with --apply to append the %d NEW family(ies).\n"
                         % len(new_blocks))
        sys.exit(0)
    if not new_blocks:
        sys.stdout.write("Nothing new to apply.\n")
        sys.exit(0)
    ts = time.strftime("%Y%m%d_%H%M%S")
    if os.path.isfile(filters_conf):
        _backup(filters_conf, ts)
    fh = open(filters_conf, "a")
    try:
        fh.write("\n# --- learned %s ---\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
        for b in new_blocks:
            fh.write("\n" + b + "\n")
    finally:
        fh.close()
    if new_slicer and os.path.isfile(slicer_conf):
        _backup(slicer_conf, ts)
        sh = open(slicer_conf, "a")
        try:
            sh.write("\n# --- learned %s ---\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            for r in new_slicer:
                sh.write(r + "\n")
        finally:
            sh.close()
    sys.stdout.write("[ OK ] appended %d family(ies) to filters.conf and %d row(s) to slicer.conf\n"
                     % (len(new_blocks), len(new_slicer)))


def _backup(path, ts):
    try:
        import shutil
        shutil.copy(path, "%s.bak.%s" % (path, ts))
        sys.stdout.write("backup: %s.bak.%s\n" % (path, ts))
    except Exception:
        pass


if __name__ == "__main__":
    main()
