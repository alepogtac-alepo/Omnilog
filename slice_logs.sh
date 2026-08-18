#!/usr/bin/env bash
# =====================================================================
#  slice_logs.sh  -  gawk-based slicer fallback for monitoring nodes
#                    that don't have Python 3.6+
# =====================================================================
#  Same semantics as slice_logs.py:
#    * Read config/slicer.conf
#    * Walk every file under <run-dir>
#    * Pick the first matching rule by basename (.gz suffix stripped)
#    * If no rule matches and autodetect is enabled, try every regex
#      against the file's first 200 lines, pick the one with the
#      highest hit-rate (>=30%)
#    * Filter line-by-line: keep if timestamp in [from, to];
#      continuation lines (no timestamp) inherit prior decision
#    * Transparent .gz via `gunzip -c`
#    * Write each in-window file under the SLICE_<window>/ subtree,
#      mirroring the original relative path; print a one-line summary
#
#  Requirements: gawk (NOT mawk -- needs mktime() + 3-arg match()).
#  Most enterprise Linux base installs ship gawk as /usr/bin/awk.
# =====================================================================
set -u
set -o pipefail

# ---------------------------------------------------------------------
# Arg parsing
# ---------------------------------------------------------------------
RUN_DIR=""; FROM_TS=""; TO_TS=""; CONFIG=""; NO_AUTODETECT=0
usage_and_exit() {
    cat >&2 <<'EOF'
Usage: slice_logs.sh --run-dir DIR --from "YYYY-MM-DD HH:MM:SS" \
                     --to "YYYY-MM-DD HH:MM:SS" [--config FILE] [--no-autodetect]
EOF
    exit 2
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --run-dir)        [[ $# -ge 2 ]] || usage_and_exit; RUN_DIR="$2"; shift 2 ;;
        --run-dir=*)      RUN_DIR="${1#--run-dir=}"; shift ;;
        --from)           [[ $# -ge 2 ]] || usage_and_exit; FROM_TS="$2"; shift 2 ;;
        --from=*)         FROM_TS="${1#--from=}"; shift ;;
        --to)             [[ $# -ge 2 ]] || usage_and_exit; TO_TS="$2"; shift 2 ;;
        --to=*)           TO_TS="${1#--to=}"; shift ;;
        --config)         [[ $# -ge 2 ]] || usage_and_exit; CONFIG="$2"; shift 2 ;;
        --config=*)       CONFIG="${1#--config=}"; shift ;;
        --no-autodetect)  NO_AUTODETECT=1; shift ;;
        -j|--jobs)        [[ $# -ge 2 ]] || usage_and_exit; SLICE_JOBS="$2"; shift 2 ;;
        -j=*|--jobs=*)    SLICE_JOBS="${1#*=}"; shift ;;
        -h|--help)        usage_and_exit ;;
        *)                printf "[ERR ] unknown arg: %s\n" "$1" >&2; usage_and_exit ;;
    esac
done
# -j/--jobs: how many files to slice in parallel (default 1). This backend is
# pure bash+gawk, so it parallelizes on old nodes (OEL6 / Python 2.6) that
# can't run slice_logs.py.
SLICE_JOBS=${SLICE_JOBS:-1}
[[ "$SLICE_JOBS" =~ ^[0-9]+$ ]] && (( SLICE_JOBS >= 1 )) || SLICE_JOBS=1
[[ -z "$RUN_DIR" || -z "$FROM_TS" || -z "$TO_TS" ]] && usage_and_exit
[[ -d "$RUN_DIR" ]] || { printf "[ERR ] run-dir not found: %s\n" "$RUN_DIR" >&2; exit 2; }
SCRIPT_DIR_REAL="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -z "$CONFIG" ]] && CONFIG="${SCRIPT_DIR_REAL}/config/slicer.conf"
[[ -f "$CONFIG" ]] || { printf "[ERR ] config not found: %s\n" "$CONFIG" >&2; exit 2; }
command -v gawk >/dev/null 2>&1 || {
    printf "[ERR ] gawk not found -- the slicer fallback needs gawk (mktime + 3-arg match()).\n" >&2
    exit 4
}

# ---------------------------------------------------------------------
# strptime epoch parsing in gawk -- one big function, all formats we
# actually use across slicer.conf.
#
# The gawk script is fed exactly the lines + the format + the regex,
# and emits 0/1 in a way the wrapper can tally. This is reused per
# file, so it stays inline (avoids fork+exec startup cost in a loop).
# ---------------------------------------------------------------------
AWK_PROG=$(cat <<'AWK_EOF'
# Inputs:
#   ENVIRON["SLICER_REGEX"] -- ERE timestamp pattern (one+ capture group).
#                              MUST come via ENVIRON, not -v: gawk's -v
#                              parser strips backslashes, so "^\[" turns
#                              into "^[" silently.
#   ENVIRON["SLICER_FMT"]   -- strptime format string (single dollar
#                              characters survive ENVIRON cleanly).
#   start_epoch / end_epoch -- via -v (plain integers, no escaping).
#   out                     -- via -v (output path).
BEGIN {
    regex = ENVIRON["SLICER_REGEX"]
    fmt   = ENVIRON["SLICER_FMT"]
}
function strptime_epoch(str, fmt,    out_year, out_mon, out_mday, out_hour, out_min, out_sec,
                                     si, fi, c, n, w, look, has_year) {
    # If the strptime format has no %Y/%y, we'll substitute the current
    # year at the end. This is for year-less log formats (traditional
    # syslog: "May 26 15:39:00"). Detect upfront so we don't fight with
    # the parse loop later.
    has_year = (index(fmt, "%Y") || index(fmt, "%y")) ? 1 : 0
    # Initialize a sensible default (year is required -- mktime needs Y M D)
    out_year = 1970; out_mon = 1; out_mday = 1
    out_hour = 0;    out_min = 0; out_sec = 0
    si = 1; fi = 1
    while (fi <= length(fmt)) {
        c = substr(fmt, fi, 1)
        if (c == "%") {
            fi++
            c = substr(fmt, fi, 1); fi++
            if (c == "Y") { n = substr(str, si, 4); si += 4; out_year = n + 0 }
            else if (c == "y") { n = substr(str, si, 2); si += 2; out_year = n + 0; out_year += (out_year < 70) ? 2000 : 1900 }
            else if (c == "m") { n = substr(str, si, 2); si += 2; out_mon  = n + 0 }
            else if (c == "d") {
                # %d may be 1 or 2 digits in slicer.conf since we use
                # %d to match either; consume up to 2 digits, only the
                # ones that ARE digits.
                w = ""
                while (si <= length(str) && substr(str, si, 1) ~ /[0-9]/ && length(w) < 2) {
                    w = w substr(str, si, 1); si++
                }
                out_mday = w + 0
            }
            else if (c == "H") { n = substr(str, si, 2); si += 2; out_hour = n + 0 }
            else if (c == "M") { n = substr(str, si, 2); si += 2; out_min  = n + 0 }
            else if (c == "S") { n = substr(str, si, 2); si += 2; out_sec  = n + 0 }
            else if (c == "b") {
                w = toupper(substr(str, si, 3)); si += 3
                # Month name -> number
                look = "JAN.FEB.MAR.APR.MAY.JUN.JUL.AUG.SEP.OCT.NOV.DEC"
                n = index(look, w)
                if (n == 0) return -1
                out_mon = int(n / 4) + 1
            }
            else { return -1 }   # unsupported strptime spec
        }
        else {
            # Literal char in fmt -- must match exactly in str. We're
            # lenient about consecutive whitespace (treat " " as
            # "match any whitespace").
            if (c == " ") {
                # Skip optional whitespace on the input side
                while (si <= length(str) && substr(str, si, 1) ~ /[ \t]/) si++
            } else {
                if (substr(str, si, 1) != c) return -1
                si++
            }
            fi++
        }
    }
    # If the format had no %Y/%y, fall back to current year so the
    # timestamp compares meaningfully against the engineer's window.
    if (!has_year) {
        out_year = strftime("%Y", systime()) + 0
    }
    return mktime(sprintf("%d %d %d %d %d %d", out_year, out_mon, out_mday, out_hour, out_min, out_sec))
}

BEGIN {
    if (regex == "") { print "FATAL|SLICER_REGEX not set in environment" > "/dev/stderr"; exit 1 }
    if (fmt   == "") { print "FATAL|SLICER_FMT not set in environment" > "/dev/stderr"; exit 1 }
    keep = 0
    lines_in = 0; lines_out = 0; lines_unmatched = 0; saw_any = 0
}
{
    lines_in++
    # 3-arg match: arr will be populated with capture groups
    if (match($0, regex, arr)) {
        # Join all captures with single space (multi-capture concat)
        joined = ""
        for (i = 1; i in arr; i++) {
            if (i > 1) joined = joined " "
            joined = joined arr[i]
        }
        ts = strptime_epoch(joined, fmt)
        if (ts < 0) {
            lines_unmatched++
        } else {
            saw_any = 1
            keep = (ts >= start_epoch && ts <= end_epoch)
        }
    } else {
        lines_unmatched++
    }
    if (keep) {
        print $0 > out
        lines_out++
    }
}
END {
    # Emit stats to stderr in a parseable form
    printf "STATS|%d|%d|%d|%d\n", lines_in, lines_out, lines_unmatched, saw_any > "/dev/stderr"
}
AWK_EOF
)

# ---------------------------------------------------------------------
# slicer.conf loader -- parallel arrays G_GLOBS[], G_REGEX[], G_FMT[]
# ---------------------------------------------------------------------
declare -a G_GLOBS=() G_REGEX=() G_FMT=() G_APP=()
cur_app="*"   # rules apply to any app until an [app NAME] header narrows it
while IFS= read -r raw || [[ -n "$raw" ]]; do
    # Strip trailing CR (Windows line endings)
    raw="${raw%$'\r'}"
    [[ -z "${raw// }" ]] && continue
    trimmed="${raw#"${raw%%[![:space:]]*}"}"
    [[ "$trimmed" == \#* ]] && continue
    # [app NAME] header: scope following rules to that app (the run's
    # top-level category dir, e.g. AAA_EMS). "[app *]" resets to generic.
    if [[ "$trimmed" == \[app\ * ]]; then
        cur_app="${trimmed#\[app }"; cur_app="${cur_app%\]*}"
        cur_app="${cur_app#"${cur_app%%[![:space:]]*}"}"; cur_app="${cur_app%"${cur_app##*[![:space:]]}"}"
        continue
    fi
    # Split on | with awk-like field count check
    IFS='|' read -r f1 f2 f3 _ <<<"$raw"
    f1="${f1#"${f1%%[![:space:]]*}"}"; f1="${f1%"${f1##*[![:space:]]}"}"
    f2="${f2#"${f2%%[![:space:]]*}"}"; f2="${f2%"${f2##*[![:space:]]}"}"
    f3="${f3#"${f3%%[![:space:]]*}"}"; f3="${f3%"${f3##*[![:space:]]}"}"
    [[ -z "$f1" || -z "$f2" || -z "$f3" ]] && continue
    G_GLOBS+=("$f1"); G_REGEX+=("$f2"); G_FMT+=("$f3"); G_APP+=("$cur_app")
done < "$CONFIG"

(( ${#G_GLOBS[@]} > 0 )) || { printf "[ERR ] no rules in %s\n" "$CONFIG" >&2; exit 2; }

# ---------------------------------------------------------------------
# Window endpoints -> epoch (interpreted in monitoring node's local
# tz, same as Python version does. The customer-tz invariant comes
# from comparing to file content that's ALSO in the same tz.)
# ---------------------------------------------------------------------
START_EPOCH=$(date -d "$FROM_TS" '+%s') || {
    printf "[ERR ] --from is not a valid timestamp: %s\n" "$FROM_TS" >&2; exit 2; }
END_EPOCH=$(date -d "$TO_TS" '+%s') || {
    printf "[ERR ] --to is not a valid timestamp: %s\n" "$TO_TS" >&2; exit 2; }
(( END_EPOCH >= START_EPOCH )) || {
    printf "[ERR ] --to must be >= --from\n" >&2; exit 2; }

# ---------------------------------------------------------------------
# Filename -> rule lookup. Strip .gz before glob match (.gz rotations
# share the rule of the live file).
# ---------------------------------------------------------------------
match_basename_to_rule() {
    local bn="$1" app="${2:-*}"
    [[ "$bn" == *.gz ]] && bn="${bn%.gz}"
    local pass i j glob ruleapp
    # Pass 1: app-specific rules (so AAA_EMS/ase.log uses its OWN format,
    # not the generic ase.log rule). Pass 2: generic ([app *]) rules.
    for pass in 1 2; do
        for i in "${!G_GLOBS[@]}"; do
            ruleapp="${G_APP[$i]:-*}"
            if (( pass == 1 )); then
                [[ "$ruleapp" == "*" ]] && continue
                # shellcheck disable=SC2053
                [[ "$app" == $ruleapp ]] || continue
            else
                [[ "$ruleapp" == "*" ]] || continue
            fi
            IFS=',' read -ra parts <<<"${G_GLOBS[$i]}"
            for j in "${!parts[@]}"; do
                glob="${parts[$j]# }"; glob="${glob% }"
                [[ -z "$glob" ]] && continue
                # shellcheck disable=SC2053  -- intentional glob match
                if [[ "$bn" == $glob ]]; then
                    printf '%d' "$i"
                    return 0
                fi
            done
        done
    done
    return 1
}

# ---------------------------------------------------------------------
# Autodetect: try every rule against 200 sampled lines, pick best.
# Returns index or empty.
# ---------------------------------------------------------------------
autodetect_rule() {
    local src="$1"
    local sample
    if [[ "$src" == *.gz ]]; then
        sample=$(gunzip -c "$src" 2>/dev/null | head -200)
    else
        sample=$(head -200 "$src" 2>/dev/null)
    fi
    [[ -z "$sample" ]] && return 1
    local total
    total=$(printf '%s\n' "$sample" | wc -l)
    (( total == 0 )) && return 1
    local best=-1 best_rate=0 i rate hits
    for i in "${!G_REGEX[@]}"; do
        export SLICER_REGEX="${G_REGEX[$i]}"
        hits=$(printf '%s\n' "$sample" | gawk --re-interval \
            'BEGIN{re=ENVIRON["SLICER_REGEX"]} match($0, re, _){c++} END{print c+0}')
        rate=$(( hits * 100 / total ))
        if (( rate > best_rate )); then
            best=$i; best_rate=$rate
        fi
    done
    if (( best_rate >= 30 )); then
        printf '%d' "$best"
        return 0
    fi
    return 1
}

# Does a given rule's regex actually parse this file? Sample 200 lines and
# check for >=1 hit. Used to verify a name/app-matched rule really fits the
# content before trusting it (else we auto-detect the format instead).
rule_parses() {
    local src="$1" regex="$2" sample hits
    if [[ "$src" == *.gz ]]; then
        sample=$(gunzip -c "$src" 2>/dev/null | head -200)
    else
        sample=$(head -200 "$src" 2>/dev/null)
    fi
    [[ -z "$sample" ]] && return 1
    export SLICER_REGEX="$regex"
    hits=$(printf '%s\n' "$sample" | gawk --re-interval \
        'BEGIN{re=ENVIRON["SLICER_REGEX"]} match($0, re, _){c++} END{print c+0}')
    (( hits > 0 ))
}

# ---------------------------------------------------------------------
# Slice subdir name -- matches Python's slice_subdir_name() exactly
# ---------------------------------------------------------------------
FROM_YMD=$(date -d "$FROM_TS" '+%Y%m%d')
FROM_HM=$(date -d "$FROM_TS" '+%H%M')
TO_YMD=$(date -d "$TO_TS" '+%Y%m%d')
TO_HM=$(date -d "$TO_TS" '+%H%M')
if [[ "$FROM_YMD" == "$TO_YMD" ]]; then
    SLICE_SUBDIR="SLICE_${FROM_YMD}_${FROM_HM}-${TO_HM}"
else
    SLICE_SUBDIR="SLICE_${FROM_YMD}_${FROM_HM}-${TO_YMD}_${TO_HM}"
fi
SLICE_ROOT="$RUN_DIR/$SLICE_SUBDIR"
mkdir -p "$SLICE_ROOT"

# ---------------------------------------------------------------------
# Slice ONE file: match a rule (verify/auto-detect), gawk-slice it, drop the
# output if empty. Writes a single result line to $2 for the parent to tally:
#   RULE|<rel>|<in>|<out>|<unmatched>   sliced ok
#   EMPTY|<rel>                         no timestamp -> output removed
#   NORULE|<rel>                        no rule matched / gawk error
# Safe to run in parallel: each call writes a distinct output + result file,
# and uses its own exported SLICER_REGEX/FMT (separate subshell).
# ---------------------------------------------------------------------
slice_one_file() {
    local src="$1" resf="$2"
    local bn rel app idx d out out_rel stats stats_line li lo lu saw parent
    bn="$(basename "$src")"
    rel="${src#"$RUN_DIR"/}"
    app="${rel%%/*}"
    idx=""
    if idx=$(match_basename_to_rule "$bn" "$app"); then
        if (( ! NO_AUTODETECT )) && ! rule_parses "$src" "${G_REGEX[$idx]}"; then
            if d=$(autodetect_rule "$src"); then
                printf "[INFO] %s: configured rule didn't fit -> auto-detected format\n" "$rel" >&2
                idx="$d"
            fi
        fi
    elif (( ! NO_AUTODETECT )); then
        if idx=$(autodetect_rule "$src"); then
            printf "[INFO] autodetected rule for %s -> %s\n" "$rel" "${G_REGEX[$idx]}" >&2
        else
            printf 'NORULE|%s\n' "$rel" > "$resf"; return
        fi
    else
        printf 'NORULE|%s\n' "$rel" > "$resf"; return
    fi
    out_rel="$rel"
    [[ "$out_rel" == *.gz ]] && out_rel="${out_rel%.gz}"
    out="$SLICE_ROOT/$out_rel"
    mkdir -p "$(dirname "$out")"
    export SLICER_REGEX="${G_REGEX[$idx]}"
    export SLICER_FMT="${G_FMT[$idx]}"
    if [[ "$src" == *.gz ]]; then
        stats=$(gunzip -c "$src" | gawk --re-interval \
            -v start_epoch="$START_EPOCH" -v end_epoch="$END_EPOCH" \
            -v out="$out" "$AWK_PROG" 2>&1 1>/dev/null)
    else
        stats=$(gawk --re-interval \
            -v start_epoch="$START_EPOCH" -v end_epoch="$END_EPOCH" \
            -v out="$out" "$AWK_PROG" "$src" 2>&1 1>/dev/null)
    fi
    stats_line=$(printf '%s' "$stats" | grep -oE '^STATS\|[0-9]+\|[0-9]+\|[0-9]+\|[0-9]+$' | tail -1)
    if [[ -z "$stats_line" ]]; then
        printf "[WARN] %s: gawk error\n" "$rel" >&2
        printf 'NORULE|%s\n' "$rel" > "$resf"; return
    fi
    IFS='|' read -r _ li lo lu saw <<<"$stats_line"
    if (( saw == 0 )); then
        [[ -f "$out" ]] && rm -f "$out"   # empty slice; dirs pruned in post-pass
        printf "  %s: in=%d out=%d unmatched=%d (no ts found)\n" "$rel" "$li" "$lo" "$lu" >&2
        printf 'EMPTY|%s\n' "$rel" > "$resf"; return
    fi
    printf "  %s: in=%d out=%d unmatched=%d\n" "$rel" "$li" "$lo" "$lu" >&2
    printf 'RULE|%s|%d|%d|%d\n' "$rel" "$li" "$lo" "$lu" > "$resf"
}

# ---------------------------------------------------------------------
# Drive: walk run-dir, slice each file (up to SLICE_JOBS in parallel). Skip the
# slice tree itself so repeat runs never recursively process their own output.
# Bounded background batches -> portable to OEL6 bash (no `wait -n`).
# ---------------------------------------------------------------------
declare -a SKIPPED_NO_RULE=() SKIPPED_EMPTY=()
TOTAL_FILES=0 TOTAL_IN=0 TOTAL_OUT=0 TOTAL_UNMATCHED=0
STATSDIR=$(mktemp -d "${TMPDIR:-/tmp}/omnislice.XXXXXX")
trap 'rm -rf "$STATSDIR"' EXIT
(( SLICE_JOBS > 1 )) && printf "[INFO] slicing with %d parallel worker(s)\n" "$SLICE_JOBS" >&2

fidx=0 running=0
while IFS= read -r -d '' src; do
    bn="$(basename "$src")"
    case "$bn" in
        SUGGESTED_DIAGNOSTICS.txt|REPORT.txt) continue ;;
        *.slice) continue ;;  # skip slice companions from an older layout
    esac
    fidx=$((fidx + 1))
    if (( SLICE_JOBS > 1 )); then
        slice_one_file "$src" "$STATSDIR/$fidx" &
        running=$((running + 1))
        if (( running >= SLICE_JOBS )); then wait; running=0; fi
    else
        slice_one_file "$src" "$STATSDIR/$fidx"
    fi
done < <(find "$RUN_DIR" -type d \( -name 'SLICE_*' -o -name 'FILTER_*' \) -prune -o -type f -print0)
wait

# Tally per-file results.
for resf in "$STATSDIR"/*; do
    [[ -f "$resf" ]] || continue
    IFS='|' read -r kind rel li lo lu < "$resf"
    case "$kind" in
        RULE)   TOTAL_FILES=$((TOTAL_FILES + 1)); TOTAL_IN=$((TOTAL_IN + li))
                TOTAL_OUT=$((TOTAL_OUT + lo)); TOTAL_UNMATCHED=$((TOTAL_UNMATCHED + lu)) ;;
        EMPTY)  SKIPPED_EMPTY+=("$rel") ;;
        NORULE) SKIPPED_NO_RULE+=("$rel") ;;
    esac
done
# Single race-free pass: drop dirs left empty by dropped empty slices.
find "$SLICE_ROOT" -mindepth 1 -depth -type d -empty -delete 2>/dev/null

# A bare "0 files sliced" is otherwise a silent dead-end. Say WHY -- the usual
# cause is that the run holds only prior SLICE_/FILTER_ output, or none of its
# logs matched a slicer rule / fell inside the window.
if (( TOTAL_FILES == 0 )); then
    nrule=${#SKIPPED_NO_RULE[@]}; nempty=${#SKIPPED_EMPTY[@]}
    printf "\n[WARN]  Slice done: 0 files sliced, %d lines read, %d kept.\n" \
        "$TOTAL_IN" "$TOTAL_OUT" >&2
    printf "        Slice dir: %s\n" "$SLICE_ROOT" >&2
    if (( fidx == 0 )); then
        printf "        WHY: found no source files under the run -- the SLICE_*/FILTER_* dirs\n" >&2
        printf "             are skipped on purpose, so nothing was left to slice. This run\n" >&2
        printf "             holds only prior slice/trace output, or its raw logs were removed.\n" >&2
    else
        printf "        WHY: scanned %d file(s) but kept none: %d matched no slicer rule, %d had\n" \
            "$fidx" "$nrule" "$nempty" >&2
        printf "             no timestamp inside %s -> %s.\n" "$FROM_TS" "$TO_TS" >&2
        (( nrule  > 0 )) && printf "             no rule  : %s\n" "$(printf '%s ' "${SKIPPED_NO_RULE[@]:0:6}")" >&2
        (( nempty > 0 )) && printf "             no window: %s\n" "$(printf '%s ' "${SKIPPED_EMPTY[@]:0:6}")" >&2
    fi
    exit 3
fi
printf "\n[ OK ]  Slice done: %d files sliced, %d lines read, %d kept.\n" \
    "$TOTAL_FILES" "$TOTAL_IN" "$TOTAL_OUT" >&2
printf "        Slice dir: %s\n" "$SLICE_ROOT" >&2
exit 0
