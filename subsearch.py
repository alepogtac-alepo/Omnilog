#!/usr/bin/env python
# -*- coding: utf-8 -*-
# subsearch.py - distributed subscriber search across NEs (backend engine).
# Phase 1 per-NE seed discovery -> union -> Phase 2 pull -> merge. Remote path
# copies the window's files to a temp SNAPSHOT on the NE (never greps the live
# log), runs the correlated engine on the copies, downloads only the sliced
# output. Pure stdlib, py2.6+.
#
# FILE SELECTION (why it is not mtime-based): a rotated segment's mtime is its
# CLOSE time, not its data range, and -newermt compares against the collector's
# window in the NE's local clock, so any tz skew silently drops the real segment
# while keeping the always-fresh active file. We therefore list candidates with
# their FIRST content timestamp and decide overlap locally with select_overlap.py
# (the same selector the fetch flow uses). The remote mtime floor is only a
# generous From-24h bound on the listing.
import os, sys, subprocess, re, shutil
import datetime as _dt


def log(m):
    sys.stderr.write("[subsearch] %s\n" % m); sys.stderr.flush()


def _run(cmd):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate()
    if not isinstance(out, str):
        out = out.decode("utf-8", "replace"); err = err.decode("utf-8", "replace")
    return p.returncode, out, err


def _run_in(cmd, data):
    """Like _run but feeds `data` to the process stdin (used to hand the NE the
    exact relpaths to copy, via ssh stdin forwarding)."""
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if not isinstance(data, bytes):
        try:
            data = data.encode("utf-8")
        except Exception:
            pass
    out, err = p.communicate(data)
    if not isinstance(out, str):
        out = out.decode("utf-8", "replace"); err = err.decode("utf-8", "replace")
    return p.returncode, out, err


def _mmin_floor(tfrom, buffer_min=720):
    """A tz-SAFE mtime floor for the remote candidate listing, expressed for GNU
    find as `-mmin -K`: keep files modified within K minutes of the NE's OWN
    clock. K = (collector-now - From) + buffer. Unlike `-newermt <abs-string>`
    (parsed in the NE's wall-clock, so any tz skew silently drops the real
    segment while keeping the always-fresh active file), this is a pure DURATION
    relative to each clock's 'now', so it only ever OVER-includes -- it can never
    wrongly drop the target. It exists purely to bound the listing: /Logs holds
    thousands of rotated .gz going back days, and reading the first line of every
    one is far too slow. Returns K (int minutes) or None (no window => no floor).
    The buffer absorbs clock skew / rotation lag / tz label differences."""
    if not tfrom:
        return None
    import datetime as _dt
    d = None
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            d = _dt.datetime.strptime(tfrom.strip(), f); break
        except ValueError:
            d = None
    if d is None:
        return None
    # NB: timedelta.total_seconds() is Python 2.7+; the NEs/collector run 2.6,
    # so compute from .days/.seconds by hand.
    delta = _dt.datetime.now() - d
    secs = delta.days * 86400 + delta.seconds
    mins = secs // 60 + buffer_min
    return mins if mins > buffer_min else buffer_min


_FN_TS = re.compile(r"(20\d{6})[_.\-]?([0-2]\d[0-5]\d[0-5]\d)")


def _parse_dt(s):
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return _dt.datetime.strptime(s.strip(), f)
        except ValueError:
            pass
    return None


def _fname_ts(base):
    """Timestamp embedded in a log filename (YYYYMMDD[_]HHMMSS), or None."""
    m = _FN_TS.search(base)
    if not m:
        return None
    try:
        return _dt.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
    except ValueError:
        return None


def _series_key_fn(rel):
    """One key per rotation family: drop a compression suffix, collapse all digit
    runs. diameter.log.20260702_1025.gz and diameter.log.20260702_1031.gz share a
    key; PCRF4_* files share another. Directory kept so same names under
    different dirs stay separate."""
    b = os.path.basename(rel)
    for ext in (".gz", ".bz2", ".xz", ".zip"):
        if b.endswith(ext):
            b = b[:-len(ext)]; break
    b = re.sub(r"[0-9]+", "#", b)
    return os.path.dirname(rel) + "/" + b


def _select_by_filename(cand, tfrom, tto):
    """Pick window-overlapping files by the timestamp embedded in the FILENAME
    -- NO content reads, so it is instant and never truncates (the 388-file
    first-line read is exactly what was getting cut off). Per rotation series it
    applies the contiguous-coverage test [ts_i, ts_{i+1}) vs the window, plus ONE
    neighbor of padding on each side to absorb start-vs-rotation-close naming
    differences. Files with no filename timestamp (the live/active logs) are
    always kept. grep-locate then confirms which of these few actually hold the
    subscriber, so any over-selection here is harmless."""
    if not (tfrom and tto):
        return cand
    ws = _parse_dt(tfrom); we = _parse_dt(tto)
    if ws is None or we is None:
        return cand
    series = {}
    keep = []
    for rel in cand:
        ts = _fname_ts(os.path.basename(rel))
        if ts is None:
            keep.append(rel)                      # live/unknown -> always keep
        else:
            series.setdefault(_series_key_fn(rel), []).append((rel, ts))
    for _k, items in series.items():
        items.sort(key=lambda it: it[1])
        n = len(items)
        picked = set()
        for i in range(n):
            ts = items[i][1]
            seg_end = items[i + 1][1] if i + 1 < n else None   # None => +inf
            if ts <= we and (seg_end is None or seg_end > ws):
                picked.add(i)
        for i in sorted(picked):                  # +/- 1 neighbor padding
            for j in (i - 1, i, i + 1):
                if 0 <= j < n:
                    keep.append(items[j][0])
    seen = set(); out = []
    for r in keep:
        if r not in seen:
            seen.add(r); out.append(r)
    return out


def _select_overlap(raw, cfg, tfrom, tto):
    """Keep only candidate files whose REAL content interval overlaps
    [tfrom,tto], using select_overlap.py + slicer.conf (run locally on the
    collector). `raw` = one '<relpath>\\t<first time-line>' record per line.
    Fail-safe: on any error, or with no window, keep every candidate (over-copy;
    filter_logs trims by line anyway)."""
    cand = [ln.split("\t", 1)[0].strip() for ln in raw.split("\n") if ln.strip()]
    if not (tfrom and tto):
        return cand
    here = os.path.dirname(os.path.abspath(__file__))
    sel = os.path.join(here, "select_overlap.py")
    slicer = os.path.join(os.path.dirname(os.path.abspath(cfg)), "slicer.conf")
    if not (os.path.isfile(sel) and os.path.isfile(slicer)):
        return cand
    try:
        rc, out, _err = _run_in([sys.executable, sel, "--conf", slicer,
                                 "--start", tfrom, "--end", tto], raw)
        if rc != 0:
            return cand
        return [x.strip() for x in out.split("\n") if x.strip()]
    except Exception:
        return cand


def read_seeds(path):
    sessions, windows = set(), []
    if not os.path.isfile(path):
        return sessions, windows
    f = open(path)
    try:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if p[0] == "SESSION" and len(p) >= 2:
                sessions.add(p[1])
            elif p[0] == "WINDOW" and len(p) >= 3:
                windows.append((p[1], p[2]))
    finally:
        f.close()
    return sessions, windows


def _engine_args(src, out, cfg, msisdn, sessions, windows, tfrom, tto, tcorr, seeds_out, match=None):
    if match:
        # Raw pattern grep: matching LINES only, time-sorted, NO correlation.
        a = [src, "--config", cfg, "--out", out, "--match", match,
             "--match-lines"]
        if tfrom:
            a += ["--from", tfrom]
        if tto:
            a += ["--to", tto]
        return a
    a = [src, "--config", cfg, "--out", out, "--correlate"]
    if msisdn:
        a += ["--msisdn", msisdn]
    for s in sorted(sessions or []):
        a += ["--session", s]
    for (ws, we) in (windows or []):
        a += ["--seed-window", "%s|%s" % (ws, we)]
    if tcorr is not None:
        a += ["--time-correlate", str(tcorr)]
    if tfrom:
        a += ["--from", tfrom]
    if tto:
        a += ["--to", tto]
    if seeds_out:
        a += ["--seeds-out", seeds_out]
    return a


def run_local(engine, src, out, cfg, msisdn, sessions, windows, tfrom, tto, tcorr, want_seeds, match=None, only_file=None, raw_out=None, raw_slicer=None):
    os.makedirs(out)
    seeds = os.path.join(out, "seeds.txt") if (want_seeds and not match) else None
    args = _engine_args(src, os.path.join(out, "flt"), cfg, msisdn, sessions,
                        windows, tfrom, tto, tcorr, seeds, match=match)
    dn = open(os.devnull, "w")
    try:
        subprocess.call([sys.executable, engine] + args, stdout=dn, stderr=dn)
    finally:
        dn.close()
    fltdir = os.path.join(out, "flt")
    tl = os.path.join(fltdir, "FILTER_TIMELINE.txt")
    # Same fallback as the SSH path: if the engine wrote no timeline but did
    # write per-file .filter companions (e.g. EDR-only matches), assemble one.
    if not (os.path.isfile(tl) and os.path.getsize(tl) > 0):
        parts = []
        for root, _d, files in os.walk(fltdir):
            for fn in sorted(files):
                if fn.endswith(".filter"):
                    try:
                        parts.append("########## %s ##########\n%s\n"
                                     % (fn, open(os.path.join(root, fn)).read()))
                    except (IOError, OSError):
                        pass
        if parts:
            try:
                f2 = open(tl, "w"); f2.write("\n".join(parts)); f2.close()
            except (IOError, OSError):
                pass
    # Optional raw retrieval for a LOCAL target: the source logs are already on
    # this box, so there is nothing to transfer -- just window-slice them into
    # the same raw_out folder the SSH path uses, so both look identical to the
    # GUI and to the engineer downloading them.
    if raw_out and raw_slicer:
        try:
            if not os.path.isdir(raw_out):
                os.makedirs(raw_out)
            _rawdir = os.path.join(out, "raw")
            _man = os.path.join(out, "raw_manifest.txt")
            _mf = open(_man, "w")
            _dn2 = open(os.devnull, "w")
            try:
                _a = [sys.executable, raw_slicer, "--src", src, "--out", _rawdir,
                      "--config", cfg]
                if tfrom:
                    _a += ["--from", tfrom]
                if tto:
                    _a += ["--to", tto]
                subprocess.call(_a, stdout=_mf, stderr=_dn2)
            finally:
                _mf.close(); _dn2.close()
            if os.path.isdir(_rawdir):
                _nd = "local"
                _dest = os.path.join(raw_out, "%s_raw_logs.tar.gz" % _nd)
                import tarfile
                _tf = tarfile.open(_dest, "w:gz")
                try:
                    _tf.add(_rawdir, arcname="raw")
                    if os.path.isfile(_man):
                        _tf.add(_man, arcname="raw_manifest.txt")
                finally:
                    _tf.close()
        except Exception:
            # Never fail the trace over the convenience copy.
            pass
    text = open(tl).read() if os.path.isfile(tl) else ""
    s, w = read_seeds(seeds) if seeds else (set(), [])
    return text, s, w


def run_ssh(spec, key, engine, cfg, out, msisdn, sessions, windows, tfrom, tto, tcorr, want_seeds, match=None, only_file=None, raw_out=None, raw_slicer=None):
    # maxsplit=4: the 5th field (pattern) is itself a comma-separated list of
    # globs, so it MUST keep its commas -- a plain split() would shred it and
    # leave only the first glob (the bug that made every run see just
    # ExternalTransaction_*.log and nothing else).
    host, user, port, rpath, pattern = (spec.split(",", 4) + ["", "", "", "", ""])[:5]
    user = user or "alepo"; port = port or "22"; pattern = pattern or "*"
    tgt = "%s@%s" % (user, host)
    # All of a node's matched files are copied under ONE subfolder so the engine
    # groups them into a single per-Session-Id transaction (diameter Request ->
    # PCRF policy -> diameter Answer), instead of one block per source file.
    nd = re.sub(r"[^0-9A-Za-z._-]", "_", host) or "node"
    opts = ["-p", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
    scpo = ["-P", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
    if key:
        opts += ["-i", key, "-o", "IdentitiesOnly=yes"]
        scpo += ["-i", key, "-o", "IdentitiesOnly=yes"]
    ssh = lambda c: _run(["ssh"] + opts + [tgt, c])
    os.makedirs(out)
    diag = []
    rc0, rpy, e0 = ssh("command -v python3 python2 python 2>/dev/null | head -1")
    rpy = rpy.strip() or "python"
    if rc0 != 0:
        return "[diag] %s: SSH failed (%s)\n" % (host, (e0.strip() or "connect/auth error")), set(), []
    _, rtmp, _ = ssh("mktemp -d /tmp/omnilog_ss.XXXXXX")
    rtmp = rtmp.strip()
    if not rtmp:
        return "[diag] %s: could not create temp dir on NE\n" % host, set(), []
    diag.append("python=%s" % rpy)
    try:
        # ---- FILE SELECTION: content-timestamp overlap (not mtime) ----------
        # Scoped strictly to the inventory path (cd rpath; find .), so it never
        # wanders into /home or other dirs. A tz-SAFE `-mmin -K` floor keeps only
        # files touched within K min of the NE's own clock (K = window age +
        # buffer) -- this both skips useless old rotations (days-old .gz, 2023
        # archives) AND avoids the earlier absolute -newermt tz-skew that dropped
        # the real segment. Per-pattern find loop (no `\( -o \)` grouping, which
        # some old finds mis-parse). Each record carries the file's first
        # time-bearing line; overlap is then decided locally by real content
        # timestamps. gz first block is inflated for one line only.
        pats = " ".join("'%s'" % p.strip() for p in pattern.split(",") if p.strip()) or "'*'"
        km = _mmin_floor(tfrom)
        mmin = ("-mmin -%d" % km) if km else ""
        listcmd = (
            "cd '%s' 2>/dev/null || { echo __CDFAIL__ >&2; exit 0; }; "
            "for pat in %s; do find . -maxdepth 3 -type f -name \"${pat}*\" ! -empty %s "
            "-printf '%%P\\n' 2>/dev/null; done | sort -u"
            % (rpath, pats, mmin))
        _, raw, e_l = ssh(listcmd)
        if "__CDFAIL__" in e_l:
            diag.append("PATH NOT FOUND on NE: %s" % rpath)
        cand = [ln.strip() for ln in raw.split("\n") if ln.strip()]
        keep = _select_by_filename(cand, tfrom, tto)
        ff_note = ""
        if only_file:
            _kept = [k for k in keep if only_file in os.path.basename(k)]
            if _kept:
                keep = _kept
                ff_note = " file-filter='%s'" % only_file
            else:
                # Filter matched nothing (typo, or that family absent in window):
                # fall back to ALL window files rather than returning zero.
                ff_note = " file-filter='%s' matched 0 -> searching ALL window files" % only_file
        diag.append("mmin=-%s candidates=%d selected(filename-ts)=%d%s"
                    % (km, len(cand), len(keep), ff_note))
        # show the files actually searched (the selected set), so a 0-match is
        # easy to explain (e.g. diameter.log absent, or the window has no data).
        diag.append("searched files: %s"
                    % ((", ".join(os.path.basename(k) for k in keep[:20]) or "(none)")[:600]))
        # ---- LOCATE + PULL (disk-friendly, formats like Subscriber Trace) ---
        # (A) copy the file(s) that hold the MSISDN (EDR/accounting, PCRF app
        # logs). (B) discover the Session-Ids inside those, then ALSO copy the
        # diameter/PCRF segments that carry those Session-Ids but not the MSISDN
        # -- that is what lets filter_logs render each transaction as diameter
        # Request -> PCRF policy -> diameter Answer. Only matching files are ever
        # copied, so /tmp stays small.
        ssh("mkdir -p %s/src/%s %s/out" % (rtmp, nd, rtmp))
        _run(["scp"] + scpo + [engine, "%s:%s/filter_logs.py" % (tgt, rtmp)])
        _run(["scp"] + scpo + [cfg, "%s:%s/filters.conf" % (tgt, rtmp)])

        def _locate(names, terms):
            # This grep only decides WHICH FILES to copy; filter_logs.py then
            # does the authoritative matching with Python's re. So the pattern
            # sent to the NE must be LOOSE -- it may over-match (harmless, one
            # extra file gets copied) but must never under-match.
            #
            # It used to strip backslashes to keep the shell happy, which
            # silently destroyed every regex escape: the documented
            # `TotalTime=1[0-9]{3}\b` arrived as `TotalTime=1[0-9]{3}b`,
            # matched nothing, no file was copied, and the search reported
            # "files with the pattern: 0" -- i.e. "your text isn't there",
            # the exact opposite of the truth.
            tset = []
            for t in terms:
                if not t:
                    continue
                s = t.replace("'", "")
                if "\\" in s or "{" in s or "(" in s or "?" in s:
                    # A real regex: reduce it to its literal fragments, the
                    # same trick used for process detection. Escapes are
                    # dropped (\b/\d are anchors/classes, not text), then the
                    # longest literal run is used as the file prefilter.
                    _s = re.sub(r"\\([A-Za-z])", " ", s)
                    _s = re.sub(r"\\(.)", lambda m: m.group(1), _s)
                    _s = re.sub(r"[\[\](){}?*+|^$.]+", " ", _s)
                    _lits = [x for x in re.split(r"\s+", _s) if len(x) >= 3]
                    if _lits:
                        s = max(_lits, key=len)
                    else:
                        # nothing literal to filter on -- copy every window
                        # file and let the engine decide
                        return list(names)
                tset.append(s)
            if not (tset and names):
                return []
            alt = "|".join(tset)
            gc = ("cd '%s' 2>/dev/null || exit 0; "
                  "while IFS= read -r _f; do [ -z \"$_f\" ] && continue; "
                  "case \"$_f\" in "
                  "*.gz|*.GZ) zcat -- \"$_f\" 2>/dev/null | grep -Eq -- '%s' && echo \"$_f\";; "
                  "*) grep -Eq -- '%s' \"$_f\" 2>/dev/null && echo \"$_f\";; "
                  "esac; done" % (rpath, alt, alt))
            _, ho, _e = _run_in(["ssh"] + opts + [tgt, gc], "\n".join(names) + "\n")
            return [x.strip() for x in ho.split("\n") if x.strip()]

        def _copy(names):
            if not names:
                return
            cc = ("cd '%s' 2>/dev/null || exit 0; "
                  "while IFS= read -r _f; do [ -n \"$_f\" ] && cp -p \"$_f\" %s/src/%s/ 2>/dev/null; done"
                  % (rpath, rtmp, nd))
            _run_in(["ssh"] + opts + [tgt, cc], "\n".join(names) + "\n")

        if match:
            # RAW GREP mode: copy only files that contain the pattern; no
            # subscriber correlation, no Session-Id carrier pull.
            hitsM = _locate(keep, [match])
            _copy(hitsM)
            diag.append("files with the pattern: %d" % len(hitsM))
        else:
            hitsA = _locate(keep, ([msisdn] if msisdn else []) + sorted(sessions or []))
            _copy(hitsA)
            diag.append("files holding the subscriber: %d" % len(hitsA))
            # (B) discover Session-Ids from the MSISDN hits, then pull their carriers
            # (diameter/PCRF). Skipped during phase-1 seed discovery (want_seeds).
            seed_sessions = set(sessions or [])
            if msisdn and hitsA and not want_seeds:
                # QUOTE the key: Session-Ids contain semicolons, which the
                # remote shell would otherwise treat as command separators --
                # truncating the search term to the host part and matching
                # (very expensively) far too much.
                _qm = "'%s'" % str(msisdn).replace("'", "'\\''")
                sd = ("%s %s/filter_logs.py %s/src --config %s/filters.conf --out %s/seedout "
                      "--correlate --msisdn %s --seeds-out %s/seeds_a.txt >/dev/null 2>&1; "
                      "cat %s/seeds_a.txt 2>/dev/null"
                      % (rpy, rtmp, rtmp, rtmp, rtmp, _qm, rtmp, rtmp))
                _, so, _e = ssh(sd)
                for ln in so.split("\n"):
                    p = ln.rstrip("\r").split("\t")
                    if len(p) >= 2 and p[0] == "SESSION":
                        seed_sessions.add(p[1])
                carriers = sorted(s for s in seed_sessions if s)
                if carriers:
                    rest = [k for k in keep if k not in hitsA]
                    hitsB = _locate(rest, carriers)
                    _copy(hitsB)
                    diag.append("session-carrier files: %d (sessions=%d)" % (len(hitsB), len(carriers)))
        _, cnt, _c = ssh("find %s/src -type f 2>/dev/null | wc -l" % rtmp)
        nfiles = cnt.strip() or "0"
        diag.append("files copied to temp: %s" % nfiles)
        _, _fls, _fe = ssh("find %s/src -type f -exec basename {} \\; 2>/dev/null" % rtmp)
        diag.append("files: %s" % _fls.strip().replace("\n", ", ")[:400])
        # ---- correlate over everything copied. --correlate rediscovers the
        # Session-Ids from the MSISDN and, now that the diameter/PCRF carriers
        # are present, lays out the full Request -> policy -> Answer timeline.
        seeds_r = ("%s/seeds.txt" % rtmp) if (want_seeds and not match) else None
        args = _engine_args("%s/src" % rtmp, "%s/out" % rtmp, "%s/filters.conf" % rtmp,
                            msisdn, sessions, windows, tfrom, tto, tcorr, seeds_r, match=match)
        q = " ".join("'%s'" % a.replace("'", "'\\''") for a in args)
        # EDR/accounting matches land in per-file <name>.filter companions but do
        # not always enter the correlated FILTER_TIMELINE.txt. If the engine wrote
        # no timeline, assemble one from the .filter files so real matches (e.g.
        # EDR-only) are never silently dropped as "no matches".
        eng = ("nice -n 10 ionice -c3 %s %s/filter_logs.py %s; "
               "if [ ! -s %s/out/FILTER_TIMELINE.txt ]; then "
               "for f in $(find %s/out -name '*.filter' 2>/dev/null | sort); do "
               "echo \"########## $(basename $f) ##########\"; cat \"$f\"; echo; "
               "done > %s/out/FILTER_TIMELINE.txt 2>/dev/null; fi"
               % (rpy, rtmp, q, rtmp, rtmp, rtmp))
        rc_run, _rout, rerr = ssh(eng)
        diag.append("engine rc=%d" % rc_run)
        if rerr.strip():
            diag.append("engine stderr: %s" % rerr.strip().replace("\n", " ")[-400:])
        _run(["scp"] + scpo + ["%s:%s/out/FILTER_TIMELINE.txt" % (tgt, rtmp), os.path.join(out, "FILTER_TIMELINE.txt")])
        if want_seeds:
            _run(["scp"] + scpo + ["%s:%s" % (tgt, seeds_r), os.path.join(out, "seeds.txt")])
        # ---- OPTIONAL: retrieve the RAW supporting logs -----------------
        # Opt-in only (--raw-out). The raw files the trace already copied are
        # window-sliced ON the NE (so only in-window lines cross the link),
        # gzipped, and pulled back as ONE tarball. This happens BEFORE the
        # `finally` wipes rtmp -- no second SSH pass, no re-scan of the NE.
        if raw_out and raw_slicer:
            try:
                _run(["scp"] + scpo + [raw_slicer, "%s:%s/raw_slice.py" % (tgt, rtmp)])
                _rc_args = ["--src", "%s/src" % rtmp, "--out", "%s/raw" % rtmp,
                            "--config", "%s/filters.conf" % rtmp]
                if tfrom:
                    _rc_args += ["--from", tfrom]
                if tto:
                    _rc_args += ["--to", tto]
                _rq = " ".join("'%s'" % a.replace("'", "'\\''") for a in _rc_args)
                rc_raw, _ro, _re2 = ssh(
                    "nice -n 10 ionice -c3 %s %s/raw_slice.py %s >%s/raw_manifest.txt 2>%s/raw_slice.err; "
                    "tar -czf %s/raw_logs.tar.gz -C %s raw raw_manifest.txt 2>/dev/null; "
                    "echo rc=$?" % (rpy, rtmp, _rq, rtmp, rtmp, rtmp, rtmp))
                _tarball = os.path.join(out, "raw_logs.tar.gz")
                _run(["scp"] + scpo + ["%s:%s/raw_logs.tar.gz" % (tgt, rtmp), _tarball])
                if os.path.isfile(_tarball) and os.path.getsize(_tarball) > 0:
                    try:
                        if not os.path.isdir(raw_out):
                            os.makedirs(raw_out)
                    except OSError:
                        pass
                    _dest = os.path.join(raw_out, "%s_raw_logs.tar.gz" % nd)
                    shutil.move(_tarball, _dest)
                    diag.append("raw logs retrieved: %s (%d bytes)"
                                % (os.path.basename(_dest), os.path.getsize(_dest)))
                else:
                    _, _err, _ = ssh("tail -3 %s/raw_slice.err 2>/dev/null" % rtmp)
                    diag.append("raw logs: NOT retrieved (%s)"
                                % ((_err.strip().replace("\n", " ")[:200]) or "empty tarball"))
            except Exception:
                _e = sys.exc_info()[1]
                # Raw retrieval is a convenience -- never fail the trace over it.
                diag.append("raw logs: failed (%s)" % str(_e)[:160])
    finally:
        ssh("rm -rf '%s'" % rtmp)
    tl = os.path.join(out, "FILTER_TIMELINE.txt")
    timeline = open(tl).read() if os.path.isfile(tl) else ""
    # ALWAYS return the search log (diagnostics + engine [filter] passes) after a
    # __SEARCHLOG__ marker, whether or not a timeline was produced -- so the UI
    # can offer the "search log" on found nodes too, not just no-match ones,
    # while keeping the comprehensive output (the timeline) clean above it.
    diagline = "[diag] " + " | ".join(diag)
    if timeline.strip():
        text = timeline.rstrip("\n") + "\n\n__SEARCHLOG__\n" + diagline + "\n"
    else:
        text = "__SEARCHLOG__\n" + diagline + "\n"
    s, w = read_seeds(os.path.join(out, "seeds.txt")) if want_seeds else (set(), [])
    return text, s, w


def _empty_analytics(tfrom, tto):
    return {"from": tfrom, "to": tto, "stats": [], "samples": 0,
            "result_codes": {}, "errors": [], "errors_total": 0,
            "errors_truncated": False, "errors_by_file": {},
            "errors_per_sec": {}, "rc_unparsed": 0, "rc_samples": [],
            "rc_peers": {}, "errors_by_kind": [], "ems_ops": {},
            "ems_stats": [], "api_ops": {}, "api_stats": [],
            "op_code_names": {}, "files": []}


def _walk_local(path, maxdepth=3):
    """Non-empty files under `path` (<=maxdepth deep), as relpaths."""
    out = []
    base = os.path.abspath(path)
    for root, dirs, files in os.walk(base):
        rel = os.path.relpath(root, base)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        if depth >= maxdepth:
            dirs[:] = []
        for fn in files:
            p = os.path.join(root, fn)
            try:
                if os.path.getsize(p) > 0:
                    out.append(os.path.relpath(p, base))
            except OSError:
                pass
    return sorted(out)


def run_analytics_local(path, agent, tfrom, tto, max_err):
    """Analytics over a LOCAL log dir: select window files by filename
    timestamp, run analytics_agent.py with cwd=path, return its JSON."""
    import json as _json
    keep = _select_by_filename(_walk_local(path), tfrom, tto)
    diag = ["local path=%s selected=%d" % (path, len(keep))]
    if not keep:
        return {"ok": True, "data": _empty_analytics(tfrom, tto), "diag": diag}
    p = subprocess.Popen([sys.executable, agent, "--from", tfrom, "--to", tto,
                          "--max-err", str(max_err)],
                         cwd=path, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    outb, errb = p.communicate(("\n".join(keep) + "\n").encode("utf-8")
                               if PY3_STR else "\n".join(keep) + "\n")
    outb = _u(outb)
    errb = _u(errb)
    diag.append("agent rc=%d" % p.returncode)
    if errb.strip():
        diag.append("agent stderr: %s" % errb.strip()[-300:])
    try:
        return {"ok": True, "data": _json.loads(outb), "diag": diag}
    except ValueError:
        return {"ok": False, "error": "agent returned no data (rc=%d)" % p.returncode,
                "diag": diag}


PY3_STR = sys.version_info[0] >= 3


def _u(s):
    """py2-safe text: byte strings with stray high bytes would crash
    json.dumps -- decode with replace so the analytics JSON always builds."""
    if isinstance(s, bytes):
        return s.decode("utf-8", "replace")
    return s


def run_analytics_ssh(spec, key, agent, tfrom, tto, max_err):
    """Analytics over ONE remote NE: list+select the window's files (same
    content/filename-ts selection the trace path uses), scp the agent, run it
    on the NE under nice/ionice (files are read in place -- the agent only
    ever RETURNS a small JSON aggregate, never the logs), return the JSON."""
    import json as _json
    host, user, port, rpath, pattern = (spec.split(",", 4) + ["", "", "", "", ""])[:5]
    user = user or "alepo"; port = port or "22"; pattern = pattern or "*"
    tgt = "%s@%s" % (user, host)
    opts = ["-p", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
    scpo = ["-P", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
    if key:
        opts += ["-i", key, "-o", "IdentitiesOnly=yes"]
        scpo += ["-i", key, "-o", "IdentitiesOnly=yes"]
    ssh = lambda c: _run(["ssh"] + opts + [tgt, c])
    diag = []
    rc0, rpy, e0 = ssh("command -v python3 python2 python 2>/dev/null | head -1")
    if rc0 != 0:
        return {"ok": False,
                "error": "SSH failed (%s)" % _u(e0.strip() or "connect/auth error"),
                "diag": diag}
    rpy = _u(rpy).strip() or "python"
    # ---- PRE-FLIGHT: how much headroom does this NE actually have? --------
    # The scan is single-process and nice'd, so it can only ever use one core
    # of many -- but on a node that is ALREADY saturated, even one more
    # runnable process adds latency, and a customer watchdog that restarts the
    # service on a slow health probe turns that into an outage. So measure
    # first, report it always, and refuse when the box is badly oversubscribed.
    _rc_l, _loadout, _ = ssh("read _l1 _rest < /proc/loadavg; "
                             "echo \"$_l1 $(getconf _NPROCESSORS_ONLN "
                             "2>/dev/null || nproc 2>/dev/null || echo 0)\"")
    _load1 = _ncpu = 0.0
    try:
        _lp = _u(_loadout).split()
        _load1 = float(_lp[0])
        _ncpu = float(_lp[1])
    except (ValueError, IndexError):
        pass
    if _ncpu > 0:
        _per = _load1 / _ncpu
        diag.append("pre-flight: load %.2f over %d core(s) = %d%% busy"
                    % (_load1, int(_ncpu), int(_per * 100)))
        if _per >= 2.0:
            # Already running 2x more work than it has cores for. Reading logs
            # is never worth risking the service.
            return {"ok": False,
                    "error": ("NE is heavily loaded (load %.2f on %d core(s) "
                              "= %d%%). Scan not started, to protect the "
                              "service. Use System Health instead, or retry "
                              "when the node is quieter."
                              % (_load1, int(_ncpu), int(_per * 100))),
                    "diag": diag}
        if _per >= 0.9:
            diag.append("WARNING: node is busy (%d%% of its cores); the scan "
                        "runs single-process at nice 10 but will be slow"
                        % int(_per * 100))
    _, rtmp, _ = ssh("mktemp -d /tmp/omnilog_an.XXXXXX")
    rtmp = _u(rtmp).strip()
    if not rtmp:
        return {"ok": False, "error": "could not create temp dir on NE", "diag": diag}
    diag.append("python=%s" % rpy)
    try:
        pats = " ".join("'%s'" % p.strip() for p in pattern.split(",") if p.strip()) or "'*'"
        km = _mmin_floor(tfrom)
        mmin = ("-mmin -%d" % km) if km else ""
        listcmd = (
            "cd '%s' 2>/dev/null || { echo __CDFAIL__ >&2; exit 0; }; "
            "for pat in %s; do find . -maxdepth 3 -type f -name \"${pat}*\" ! -empty %s "
            "-printf '%%P\\n' 2>/dev/null; done | sort -u"
            % (rpath, pats, mmin))
        _, raw, e_l = ssh(listcmd)
        raw = _u(raw)                 # py2: keep every derived string (diag,
        e_l = _u(e_l)                 # basenames) unicode so json.dumps of the
        if "__CDFAIL__" in e_l:       # nodes never hits an ascii decode
            return {"ok": False, "error": "PATH NOT FOUND on NE: %s" % rpath, "diag": diag}
        cand = [ln.strip() for ln in raw.split("\n") if ln.strip()]
        keep = _select_by_filename(cand, tfrom, tto)
        diag.append("candidates=%d selected(filename-ts)=%d" % (len(cand), len(keep)))
        diag.append("scanned files: %s"
                    % ((", ".join(os.path.basename(k) for k in keep[:20]) or "(none)")[:600]))
        if not keep:
            return {"ok": True, "data": _empty_analytics(tfrom, tto), "diag": diag}
        _run(["scp"] + scpo + [agent, "%s:%s/analytics_agent.py" % (tgt, rtmp)])
        # HARD resource limits, applied in the agent's own subshell so they
        # can never touch anything else on the NE:
        #   ulimit -v  1 GB address space  -> the agent dies rather than
        #              pressuring the box; it cannot trigger the OOM killer,
        #              which on a PCRF would target the LARGEST process
        #              (diameterd, often >10 GB) and take down the service.
        #   ulimit -t  300 s CPU time      -> a pathological scan self-limits.
        #   ulimit -f  262144 blocks(128MB) -> it can never fill a filesystem.
        # These are belt-and-braces on top of nice/ionice and the collector's
        # watchdog: measured usage is ~45 MB, so a healthy run is nowhere near
        # them. See docs/NE-SAFETY.md.
        runcmd = ("cd '%s' 2>/dev/null || exit 9; "
                  "( ulimit -v 1048576 2>/dev/null; ulimit -t 300 2>/dev/null; "
                  "ulimit -f 262144 2>/dev/null; "
                  "exec nice -n 10 ionice -c3 %s %s/analytics_agent.py "
                  "--from '%s' --to '%s' --max-err %d )"
                  % (rpath, rpy, rtmp, tfrom, tto, max_err))
        rc, outj, err = _run_in(["ssh"] + opts + [tgt, runcmd], "\n".join(keep) + "\n")
        outj = _u(outj)
        err = _u(err)
        diag.append("agent rc=%d" % rc)
        if err.strip():
            diag.append("agent stderr: %s" % err.strip().replace("\n", " ")[-300:])
        try:
            return {"ok": True, "data": _json.loads(outj), "diag": diag}
        except ValueError:
            return {"ok": False,
                    "error": ("log path not found on NE" if rc == 9
                              else "agent returned no data (rc=%d)" % rc),
                    "diag": diag}
    finally:
        ssh("rm -rf '%s'" % rtmp)


def parse(argv):
    o = {"pattern": None, "from": None, "to": None, "config": None, "engine": None,
         "out": None, "tcorr": None, "ssh_key": None, "match": None,
         "only_file": None, "targets": [], "analytics": False, "agent": None,
         "max_err": 5000, "raw_out": None, "raw_slicer": None}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--local":
            o["targets"].append(("local", argv[i + 1])); i += 2
        elif a == "--ne":
            o["targets"].append(("ssh", argv[i + 1])); i += 2
        elif a == "--ssh-key":
            o["ssh_key"] = argv[i + 1]; i += 2
        elif a == "--raw-out":
            # opt-in: retrieve the window-sliced RAW logs into this dir
            o["raw_out"] = argv[i + 1]; i += 2
        elif a == "--raw-slicer":
            o["raw_slicer"] = argv[i + 1]; i += 2
        elif a == "--only-file":
            o["only_file"] = argv[i + 1]; i += 2
        elif a == "--analytics":
            o["analytics"] = True; i += 1
        elif a == "--agent":
            o["agent"] = argv[i + 1]; i += 2
        elif a == "--max-err":
            o["max_err"] = int(argv[i + 1]); i += 2
        elif a in ("--pattern", "--from", "--to", "--config", "--engine", "--out", "--match"):
            o[a[2:]] = argv[i + 1]; i += 2
        elif a == "--tcorr":
            o["tcorr"] = int(argv[i + 1]); i += 2
        else:
            sys.stderr.write("unknown arg: %s\n" % a); sys.exit(2)
    return o


def _run_target(o, kind, spec, out, sessions, windows, want_seeds):
    # Raw retrieval only on the FINAL pass (want_seeds marks the throwaway
    # phase-1 seed-discovery pass in the multi-NE flow) -- otherwise a
    # multi-NE search would slice and ship the same logs twice.
    _raw = None if want_seeds else o.get("raw_out")
    if kind == "local":
        return run_local(o["engine"], spec, out, o["config"], o["pattern"],
                         sessions, windows, o["from"], o["to"], o["tcorr"], want_seeds,
                         match=o["match"], only_file=o["only_file"],
                         raw_out=_raw, raw_slicer=o.get("raw_slicer"))
    return run_ssh(spec, o["ssh_key"], o["engine"], o["config"], out, o["pattern"],
                   sessions, windows, o["from"], o["to"], o["tcorr"], want_seeds,
                   match=o["match"], only_file=o["only_file"],
                   raw_out=_raw, raw_slicer=o.get("raw_slicer"))


def main():
    o = parse(sys.argv[1:])
    if o["analytics"]:
        # Analytics mode: no engine/copy phase -- run the on-NE aggregator per
        # target and print ONE merged JSON to stdout for the GUI.
        import json as _json
        if not (o["agent"] and o["from"] and o["to"] and o["targets"]):
            sys.stderr.write("analytics needs --agent --from --to and >=1 target\n")
            sys.exit(2)
        nodes = []
        for idx, (kind, spec) in enumerate(o["targets"]):
            if kind == "local":
                r = run_analytics_local(spec, o["agent"], o["from"], o["to"], o["max_err"])
                r["host"] = "local"
            else:
                r = run_analytics_ssh(spec, o["ssh_key"], o["agent"], o["from"], o["to"], o["max_err"])
                r["host"] = spec.split(",", 1)[0]
            r["kind"] = kind
            r["target"] = spec
            log("NE%d (%s %s): analytics %s" % (idx, kind, spec,
                                                "ok" if r.get("ok") else ("FAILED: %s" % r.get("error"))))
            nodes.append(r)
        sys.stdout.write(_json.dumps({"nodes": nodes}))
        return
    for k in ("engine", "config", "out"):
        if not o[k]:
            sys.stderr.write("need --engine --config --out and >=1 target\n"); sys.exit(2)
    if not (o["pattern"] or o["match"]):
        sys.stderr.write("need --pattern (subscriber) or --match (grep pattern)\n"); sys.exit(2)
    if not o["targets"]:
        sys.stderr.write("need >=1 target (--local DIR or --ne host,user,port,rpath)\n"); sys.exit(2)
    os.makedirs(o["out"])
    tgs = list(enumerate(o["targets"]))
    merged = os.path.join(o["out"], "MERGED_TIMELINE.txt")
    mf = open(merged, "w")
    if len(tgs) == 1:
        # Single node (the GUI drives ONE node per request). filter_logs already
        # does MSISDN -> Session-Id -> correlate in a single invocation, so the
        # cross-NE seed phase is redundant here -- and its session-only phase 2
        # was dropping the MSISDN-only matches (e.g. EDR/accounting records) that
        # phase 1 had found, leaving an empty second temp dir and "no output".
        # Run once, by MSISDN, in a single temp dir.
        idx, (kind, spec) = tgs[0]
        mf.write("# Subscriber search  %s=%s  window=%s..%s\n\n"
                 % ("grep" if o["match"] else "msisdn", o["match"] or o["pattern"],
                    o["from"] or "-", o["to"] or "-"))
        text, _s, _w = _run_target(o, kind, spec,
                                   os.path.join(o["out"], "ne%d" % idx), None, None, False)
        mf.write("===== NE%d : %s %s =====\n" % (idx, kind, spec))
        mf.write(text if text else "(no matches)\n")
        mf.write("\n")
    else:
        # Multiple NEs: discover Session-Id seeds on each, union them, then pull
        # every correlated file across all NEs (true cross-NE correlation).
        all_sessions, all_windows = set(), []
        for idx, (kind, spec) in tgs:
            _t, s, w = _run_target(o, kind, spec, os.path.join(o["out"], "ne%d_p1" % idx), None, None, True)
            log("NE%d (%s %s): phase-1 -> %d session(s), %d window(s)" % (idx, kind, spec, len(s), len(w)))
            all_sessions |= s; all_windows += w
        log("UNION: %d session(s), %d window(s)" % (len(all_sessions), len(all_windows)))
        mf.write("# Subscriber search  msisdn=%s  window=%s..%s  seeds=%d session(s), %d window(s)\n\n"
                 % (o["pattern"], o["from"] or "-", o["to"] or "-", len(all_sessions), len(all_windows)))
        for idx, (kind, spec) in tgs:
            text, _s, _w = _run_target(o, kind, spec, os.path.join(o["out"], "ne%d_p2" % idx),
                                       all_sessions, all_windows, False)
            mf.write("===== NE%d : %s %s =====\n" % (idx, kind, spec))
            mf.write(text if text else "(no matches)\n")
            mf.write("\n")
    mf.close()
    log("merged -> %s" % merged)
    sys.stdout.write(open(merged).read())


if __name__ == "__main__":
    main()
