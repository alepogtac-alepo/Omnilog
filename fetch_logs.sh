#!/usr/bin/env bash
# =====================================================================
#  fetch_logs.sh  -  Menu / CLI driven log retrieval over SSH-SCP
# =====================================================================
#  Author : GTAC
#  Purpose: Fetch logs from this customer's configured servers and copy
#           them to a local folder, filtered by a user-supplied timestamp.
#           Single-customer per node: customer identity comes from
#           config/local_env.conf (no -c flag).
#
#  Usage  :
#    Interactive (menu)        : ./fetch_logs.sh
#    Non-interactive (CLI mode):
#       ./fetch_logs.sh -t <Category> -s <Server|ALL> \
#                       -d "YYYY-MM-DD [HH:MM]" [-e "YYYY-MM-DD [HH:MM]"] \
#                       [-o <output_dir>] [-f <inventory.txt>] [-A] [-E] [-R] [-b N]
#
#  Options:
#    -t   Category / log type     (PCRF, OCS, AAA, ...)
#    -s   Server name or ALL
#    -d   START timestamp         (mandatory) "YYYY-MM-DD" or "YYYY-MM-DD HH:MM"
#    -e   END   timestamp         (optional) defaults to now
#    -o   Output directory        (default: ./logs/<CUSTOMER>/<run-timestamp>)
#    -f   Path to inventory.txt   (default: ./config/inventory.txt next to this script)
#    -A   Any-time-after          drop the END mtime check
#    -b   End buffer minutes      extend END forward by N minutes so the
#                                 rotation just past END (containing the
#                                 last minute of window content) is also
#                                 picked up. Default 5. Use -b 0 to disable.
#    -E   Include empty files     by default 0-byte files are skipped
#    -R   Raw patterns            disable auto-expansion of patterns
#    -T   Time-by-content         smart filter for filename-stamped logs
#                                 (e.g. Server_YYYYMMDD_HHMMSS_NNNNN.log).
#                                 Include files whose embedded date and
#                                 mtime together SPAN the requested
#                                 window, even if mtime is way past END.
#                                 Catches active/growing files the default
#                                 mtime-only filter would miss.
#    -K   StrictHostKeyChecking   yes|no|ask|accept-new (auto-detected)
#    -h   Show this help
#
#  File-pattern auto-expansion (default ON):
#    A pattern P like "PCRF*.log" auto-matches: P, P.gz, P.[0-9]*,
#    P.[0-9]*.gz, P-[0-9]*, P-[0-9]*.gz, P.20[0-9]*, P.20[0-9]*.gz.
#    Pass -R to match exactly.
#
#  inventory.txt format (pipe-separated, 7 cols + optional password):
#    Category|Server|Host|User|Port|RemotePath|FilePattern[|Password]
#    Password column non-empty => uses `sshpass`. Empty => keys/agent.
# =====================================================================
set -u
set -o pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${SCRIPT_DIR}/config"
CONF_FILE_DEFAULT="${CONFIG_DIR}/inventory.txt"
# Content-timestamp file selector (runs locally; remote only lists + reads one
# line per file). slicer.conf gives the per-file timestamp format.
SELECT_PY="${SCRIPT_DIR}/select_overlap.py"
SLICER_CONF="${CONFIG_DIR}/slicer.conf"
LOCAL_ENV_FILE="${CONFIG_DIR}/local_env.conf"
SSH_KEY="${SCRIPT_DIR}/.ssh/id_logcollect"
CONF_FILE=""; OUT_DIR=""; CATEGORY=""; SERVER=""
CUSTOMER_NAME=""; OUTPUT_ROOT=""
START_TS=""; END_TS=""; OPEN_ENDED=0
INCLUDE_EMPTY=0
RAW_PATTERNS=0
TIME_BY_CONTENT=0
# Parallel scp transfers per host (-j). 1 = sequential (default, safe for
# production). The GUI raises this to use more cores/bandwidth for a demo.
FETCH_JOBS=1
# Tail/head padding around the requested window (minutes). Small by default
# so we don't pull files that barely touch the edge; both are configurable
# (-b after, -B before, or from the GUI). Padding catches a rotation whose
# mtime sits just outside the window but whose content covers an edge minute.
END_BUFFER_MIN=1
START_BUFFER_MIN=1
# A file whose mtime is within this many seconds of "now" is treated as
# actively-growing under -T and always kept (then sliced down locally),
# regardless of the END bound.
ACTIVE_GROW_SEC=120
# For NON-filename-stamped rotated logs (e.g. diameter.log.N) the segment
# that covers the window closes a little AFTER the window (rotation lag).
# Keep such a segment when its mtime is within this many seconds past the
# window end. Must exceed one rotation period; slicing trims the extra.
NONSTAMP_GRACE_SEC=900
# Set by fetch_one() before each return so the caller's summary loop can
# tally files across hosts (bash return codes are 0-255 only).
FETCH_OK_FILES=0
STRICT_HKC_OVERRIDE=""
STRICT_HKC=""
if [[ -t 1 ]]; then
    C_RESET=$'\e[0m'; C_RED=$'\e[31m'; C_GREEN=$'\e[32m'
    C_YELLOW=$'\e[33m'; C_BLUE=$'\e[34m'; C_CYAN=$'\e[36m'; C_BOLD=$'\e[1m'
else
    C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_CYAN=""; C_BOLD=""
fi
log_info()  { printf "%s[INFO]%s  %s\n"  "$C_BLUE"   "$C_RESET" "$*"; }
log_ok()    { printf "%s[ OK ]%s  %s\n"  "$C_GREEN"  "$C_RESET" "$*"; }
log_warn()  { printf "%s[WARN]%s  %s\n"  "$C_YELLOW" "$C_RESET" "$*"; }
log_err()   { printf "%s[ERR ]%s  %s\n"  "$C_RED"    "$C_RESET" "$*" >&2; }
hr()        { printf "%s%s%s\n" "$C_CYAN" "----------------------------------------------------------------------" "$C_RESET"; }
usage() {
    sed -n '2,49p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

# ---------------------------------------------------------------------
# local_env.conf  -  single-customer identity for this deployment
# ---------------------------------------------------------------------
load_local_env() {
    [[ -f "$LOCAL_ENV_FILE" ]] || return 0
    local key val line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" ]] && continue
        key="${line%%=*}"; val="${line#*=}"
        key="${key#"${key%%[![:space:]]*}"}"; key="${key%"${key##*[![:space:]]}"}"
        val="${val#"${val%%[![:space:]]*}"}"; val="${val%"${val##*[![:space:]]}"}"
        val="${val#\"}"; val="${val%\"}"   # strip optional surrounding quotes (portable; ${v:1:-1} breaks on bash < 4.2)
        case "$key" in
            CUSTOMER_NAME) CUSTOMER_NAME="$val" ;;
            OUTPUT_ROOT)   OUTPUT_ROOT="$val" ;;
        esac
    done < "$LOCAL_ENV_FILE"
    [[ -z "$OUTPUT_ROOT" ]] && OUTPUT_ROOT="${SCRIPT_DIR}/logs"
}
clean_input() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    while [[ -n "$s" && ( "${s:0:1}" == "'" || "${s:0:1}" == '"' ) ]]; do
        s="${s:1}"
    done
    while [[ -n "$s" && ( "${s: -1}" == "'" || "${s: -1}" == '"' ) ]]; do
        s="${s:0:${#s}-1}"
    done
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}
detect_strict_hkc() {
    if [[ -n "$STRICT_HKC_OVERRIDE" ]]; then
        STRICT_HKC="$STRICT_HKC_OVERRIDE"
        return
    fi
    if ssh -o StrictHostKeyChecking=accept-new -G localhost >/dev/null 2>&1; then
        STRICT_HKC="accept-new"
    else
        STRICT_HKC="no"
    fi
}
build_find_name_expr() {
    local raw="$1"
    local IFS=','
    local -a parts
    read -ra parts <<< "$raw"
    local p first=1 expr="" v
    local -a variants
    for p in "${parts[@]}"; do
        p="${p#"${p%%[![:space:]]*}"}"
        p="${p%"${p##*[![:space:]]}"}"
        [[ -z "$p" ]] && continue
        if (( RAW_PATTERNS )); then
            variants=( "$p" )
        else
            variants=(
                "$p"
                "${p}.gz"
                "${p}.[0-9]*"
                "${p}.[0-9]*.gz"
                "${p}-[0-9]*"
                "${p}-[0-9]*.gz"
                "${p}.20[0-9]*"
                "${p}.20[0-9]*.gz"
            )
        fi
        for v in "${variants[@]}"; do
            if (( first )); then
                expr="-name '${v}'"
                first=0
            else
                expr="${expr} -o -name '${v}'"
            fi
        done
    done
    [[ -z "$expr" ]] && expr="-name '*'"
    printf '\\( %s \\)' "$expr"
}
preflight() {
    for bin in ssh scp awk sed grep date mktemp; do
        if ! command -v "$bin" >/dev/null 2>&1; then
            log_err "Required command not found: $bin"; exit 1
        fi
    done
}
load_conf() {
    [[ -z "$CONF_FILE" ]] && CONF_FILE="$CONF_FILE_DEFAULT"
    if [[ ! -f "$CONF_FILE" ]]; then
        log_err "Configuration file not found: $CONF_FILE"; exit 2
    fi
    log_info "Using config: $CONF_FILE"
}
conf_rows()       { grep -Ev '^\s*(#|$)' "$CONF_FILE"; }
list_categories() { conf_rows | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}' | sort -u; }
list_servers()    { conf_rows | awk -F'|' -v t="$1" '{gsub(/^ +| +$/,"",$1);gsub(/^ +| +$/,"",$2); if($1==t)print $2}' | sort -u; }
get_targets() {
    local cat="$1" srv="$2"
    conf_rows | awk -F'|' -v t="$cat" -v s="$srv" '
        { for(i=1;i<=NF;i++) gsub(/^ +| +$/,"",$i)
          if($1==t && (s=="ALL" || $2==s))
              printf "%s|%s|%s|%s|%s|%s|%s\n", $2,$3,$4,$5,$6,$7,$8 }'
}
prompt_choice() {
    local title="$1"; shift
    local -a opts=("$@")
    local i choice
    {
        hr
        printf "%s%s%s\n" "$C_BOLD" "$title" "$C_RESET"
        hr
        for i in "${!opts[@]}"; do
            printf "  %2d) %s\n" "$((i+1))" "${opts[$i]}"
        done
        printf "   q) Quit\n"
        hr
    } >&2
    while true; do
        printf "Enter option number: " >&2
        read -r choice
        [[ "$choice" == "q" || "$choice" == "Q" ]] && exit 0
        if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#opts[@]} )); then
            echo "${opts[$((choice-1))]}"; return 0
        fi
        printf "%sInvalid choice. Try again.%s\n" "$C_RED" "$C_RESET" >&2
    done
}
validate_ts() {
    local ts="$1"
    [[ -z "$ts" ]] && return 1
    date -d "$ts" "+%Y-%m-%d %H:%M:%S" >/dev/null 2>&1
}
norm_ts() { date -d "$1" "+%Y-%m-%d %H:%M:%S"; }
prompt_timestamp() {
    local ts
    while true; do
        printf "%sEnter START timestamp (YYYY-MM-DD or 'YYYY-MM-DD HH:MM') [MANDATORY]:%s " "$C_BOLD" "$C_RESET" >&2
        read -r ts
        ts="$(clean_input "$ts")"
        if validate_ts "$ts"; then START_TS="$(norm_ts "$ts")"; break; fi
        log_err "Invalid timestamp. Example: 2026-05-07  or  2026-05-07 09:30"
    done
    while true; do
        printf "Enter END timestamp [press Enter for NOW]: " >&2
        read -r ts
        ts="$(clean_input "$ts")"
        if [[ -z "$ts" ]]; then END_TS="$(date "+%Y-%m-%d %H:%M:%S")"; break; fi
        if validate_ts "$ts"; then END_TS="$(norm_ts "$ts")"; break; fi
        log_err "Invalid timestamp."
    done
}
fetch_one() {
    local srv="$1" host="$2" user="$3" port="$4" rpath="$5" pattern="$6" pass="${7:-}"
    local local_dir="${OUT_DIR}/${srv}_${host}"
    mkdir -p "$local_dir"
    # Reset per-call so caller-side accumulators don't carry stale counts
    # if this call returns early (host unreachable, no files, etc).
    FETCH_OK_FILES=0
    # Effective end = user END + buffer minutes (catches rotation whose
    # mtime is just past END but whose content covers the last minute).
    # IMPORTANT: do the arithmetic via epoch seconds, because passing
    # "$END_TS + N minutes" to `date -d` makes "+N" be parsed as a
    # timezone offset (e.g. +05:00) instead of an interval.
    local effective_end="$END_TS"
    if (( !OPEN_ENDED )) && (( END_BUFFER_MIN > 0 )); then
        local _end_epoch
        _end_epoch=$(date -d "$END_TS" '+%s')
        effective_end=$(date -d "@$((_end_epoch + END_BUFFER_MIN * 60))" '+%Y-%m-%d %H:%M:%S')
    fi
    # A rotated segment that COVERS the window closes a little after it (mtime
    # = close time). So the mtime upper bound is END + a rotation grace, not
    # just END -- otherwise the segment holding the window is missed. Slicing
    # trims the few extra segments afterwards.
    local effective_end_grace="$effective_end"
    if (( !OPEN_ENDED )); then
        local _eg_epoch
        _eg_epoch=$(date -d "$effective_end" '+%s')
        effective_end_grace=$(date -d "@$((_eg_epoch + NONSTAMP_GRACE_SEC))" '+%Y-%m-%d %H:%M:%S')
    fi
    # Pad the START side too (the "before" minutes) so a file last written a
    # little before the window -- but still containing edge content -- is kept.
    local effective_start="$START_TS"
    if (( START_BUFFER_MIN > 0 )); then
        local _start_epoch
        _start_epoch=$(date -d "$START_TS" '+%s')
        effective_start=$(date -d "@$((_start_epoch - START_BUFFER_MIN * 60))" '+%Y-%m-%d %H:%M:%S')
    fi
    hr
    log_info "Server   : ${C_BOLD}${srv}${C_RESET} (${user}@${host}:${port})"
    log_info "Remote   : ${rpath}/${pattern}"
    if (( OPEN_ENDED )); then
        log_info "Window   : ${START_TS}  ->  ${END_TS}  [open-ended]  (-${START_BUFFER_MIN}min head = ${effective_start})"
    elif (( END_BUFFER_MIN > 0 || START_BUFFER_MIN > 0 )); then
        log_info "Window   : ${START_TS}  ->  ${END_TS}  (-${START_BUFFER_MIN}min head=${effective_start}, +${END_BUFFER_MIN}min tail=${effective_end})"
    else
        log_info "Window   : ${START_TS}  ->  ${END_TS}"
    fi
    log_info "Local    : ${local_dir}"
    local -a ssh_cmd scp_cmd
    local auth_mode batch_mode
    if [[ -n "$pass" ]]; then
        if ! command -v sshpass >/dev/null 2>&1; then
            log_err "Row for ${host} has a password set but 'sshpass' is not installed."
            return 1
        fi
        ssh_cmd=( sshpass -p "$pass" ssh )
        scp_cmd=( sshpass -p "$pass" scp )
        auth_mode="sshpass (password from inventory.txt)"
        batch_mode="no"
    else
        ssh_cmd=( ssh )
        scp_cmd=( scp )
        auth_mode="ssh keys / agent"
        batch_mode="yes"
    fi
    log_info "Auth     : ${auth_mode}"
    local ssh_opts=( -o "BatchMode=${batch_mode}"
                     -o ConnectTimeout=15
                     -o "StrictHostKeyChecking=${STRICT_HKC}"
                     -o UserKnownHostsFile=/dev/null
                     -o LogLevel=ERROR
                     -p "$port" )
    local scp_opts=( -o "BatchMode=${batch_mode}"
                     -o ConnectTimeout=15
                     -o "StrictHostKeyChecking=${STRICT_HKC}"
                     -o UserKnownHostsFile=/dev/null
                     -o LogLevel=ERROR
                     -P "$port" -p )
    # Use the isolated key (from ssh-config) when present. Skip when not
    # available so an engineer who has system-wide keys can still operate.
    if [[ -f "$SSH_KEY" ]]; then
        ssh_opts+=( -i "$SSH_KEY" -o IdentitiesOnly=yes )
        scp_opts+=( -i "$SSH_KEY" -o IdentitiesOnly=yes )
    fi
    local probe_err
    if ! probe_err=$("${ssh_cmd[@]}" "${ssh_opts[@]}" "${user}@${host}" "test -d '${rpath}'" </dev/null 2>&1); then
        log_err "Cannot reach ${host} or path missing: ${rpath}"
        [[ -n "$probe_err" ]] && printf '       ssh stderr: %s\n' "$probe_err" >&2
        return 1
    fi
    local name_expr end_clause empty_clause
    name_expr="$(build_find_name_expr "$pattern")"
    if (( INCLUDE_EMPTY )); then empty_clause=""
    else empty_clause="! -empty"; fi
    # ----- FILE SELECTION (content-timestamp based) ---------------------------
    # The remote side stays minimal: it lists name-matching, non-empty files
    # whose mtime is at/after the (padded) window start -- a SAFE lower bound,
    # since a file holding window data cannot have been last written before the
    # window -- and reads only the FIRST time-bearing line of each (one grep
    # line per file; zcat|grep for .gz, so only the first block is inflated).
    #
    # The ACTUAL keep/drop decision runs LOCALLY (select_overlap.py), comparing
    # each file's real first timestamp against the window. This is what fixes
    # mtime lying about content -- e.g. a logrotate-recompressed segment whose
    # .gz mtime is "now" but whose data is days old (rm.log.gz), or the live
    # file that an mtime picker skipped. Compressed and uncompressed are treated
    # identically. No upper mtime bound: the live file (mtime = now) must remain
    # a candidate because it can still hold window data.
    local remote_cmd
    remote_cmd=$(cat <<EOF
cd '${rpath}' 2>/dev/null || exit 11
echo "[fetch] selection: content-timestamp overlap with [${START_TS} .. ${END_TS}] (compressed + uncompressed); mtime>=${effective_start} prefilter" >&2
echo "[fetch] candidate files (name match, non-empty): \$(find . -maxdepth 3 -type f ${name_expr} ${empty_clause} 2>/dev/null | wc -l)" >&2
find . -maxdepth 3 -type f ${name_expr} ${empty_clause} -newermt '${effective_start}' -printf '%P\n' 2>/dev/null |
while IFS= read -r _f; do
  [ -z "\$_f" ] && continue
  case "\$_f" in
    *.gz|*.GZ) _ln=\$(zcat -- "\$_f" 2>/dev/null | grep -m1 -E '[0-9][0-9]?:[0-9][0-9]' 2>/dev/null) ;;
    *)         _ln=\$(grep -m1 -E '[0-9][0-9]?:[0-9][0-9]' -- "\$_f" 2>/dev/null) ;;
  esac
  printf '%s\t%s\n' "\$_f" "\$_ln"
done
EOF
)
    local raw_list ssh_rc
    raw_list=$("${ssh_cmd[@]}" "${ssh_opts[@]}" "${user}@${host}" "$remote_cmd" </dev/null)
    ssh_rc=$?
    # Exit 11 from the heredoc means `cd '$rpath'` failed -- the directory
    # doesn't exist (or is unreadable). Distinct from "directory exists,
    # zero files match" -- which is just an empty raw_list with rc=0.
    if (( ssh_rc == 11 )); then
        log_err "Remote path is missing or unreadable: ${rpath}"
        log_err "  Fix with:  ./collect.sh setup  -> option 2 (Edit inventory rows)"
        return 1
    fi
    if (( ssh_rc == 12 )); then
        log_err "Remote host is missing gawk -- needed for -T (time-by-content) filter."
        log_err "  Either install gawk on ${host} or re-run without 'Include actively-growing logs'."
        return 1
    fi
    if (( ssh_rc == 13 )); then
        log_err "Remote 'date -d' could not parse window timestamps."
        return 1
    fi
    if (( ssh_rc != 0 )); then
        log_err "Remote find failed on ${host} (ssh exit=${ssh_rc})"
        return 1
    fi
    # raw_list = one "<relpath>\t<first time-line>" record per candidate file.
    # Decide which to actually copy LOCALLY, by real content timestamps -- this
    # is where a stale recompressed .gz is dropped and the live file is kept
    # (because mtime lies about content). Compressed + uncompressed alike.
    if [[ -z "$raw_list" ]]; then
        log_warn "No files matched on ${host} for the given window."
        return 3
    fi
    local file_list="" sel_rc=0
    # Pick a Python interpreter for the content selector. select_overlap.py is
    # written to run on Python 2.6 / 2.7 / 3, so ANY of them works -- telecom
    # NEs often ship only Python 2 with no `python3` on PATH. Order: an
    # interpreter handed down by the caller (OMNILOG_PY, e.g. the GUI's own
    # python), then python3 / python2 / python from PATH. If none is found we
    # fall back to copying every candidate (the over-download the user saw).
    local pybin="" _p
    if [[ -n "${OMNILOG_PY:-}" ]] && command -v "${OMNILOG_PY}" >/dev/null 2>&1; then
        pybin="${OMNILOG_PY}"
    else
        for _p in python3 python2 python; do
            if command -v "$_p" >/dev/null 2>&1; then pybin="$_p"; break; fi
        done
    fi
    if [[ -n "$pybin" ]] && [[ -f "$SELECT_PY" ]]; then
        file_list=$(printf '%s\n' "$raw_list" | "$pybin" "$SELECT_PY" \
                      --conf "$SLICER_CONF" --start "$START_TS" --end "$END_TS" 2>/dev/null)
        sel_rc=$?
        if (( sel_rc != 0 )); then
            log_warn "Content selector errored (rc=${sel_rc}, py=${pybin}) -- copying ALL window candidates (fail-safe)."
            file_list=$(printf '%s\n' "$raw_list" | cut -f1)
        else
            log_info "Content filter: kept $(printf '%s\n' "$file_list" | grep -c . ) of $(printf '%s\n' "$raw_list" | grep -c . ) candidates (py=${pybin})."
        fi
    else
        log_warn "No python (python3/python2/python) or select_overlap.py missing -- copying ALL window candidates (content filter SKIPPED; deploy select_overlap.py + a python)."
        file_list=$(printf '%s\n' "$raw_list" | cut -f1)
    fi
    if [[ -z "$file_list" ]]; then
        log_warn "No files overlap the window [${START_TS} .. ${END_TS}] on ${host}."
        # Distinct from "success" (return 0) and "error" (return 1).
        # Lets the caller report no_files separately in the summary.
        return 3
    fi
    local count
    count=$(printf '%s\n' "$file_list" | wc -l | awk '{print $1}')
    log_info "Files matched: ${count}"

    # ----- HOST-SIDE FILTER (opt-in, -Q) --------------------------------------
    # Rather than copying whole files, have the NE grep the selected files for the
    # subscriber pattern(s) and stream ONLY matching lines (optionally with -X
    # context) back over ssh. No temp files are written on the NE -- it does
    # zcat/cat + grep (read + CPU); the collector receives the filtered text and
    # correlates it locally. One combined file per (server,host).
    if (( HOST_FILTER )); then
        local hf_out="${local_dir}/HOSTFILTER_${srv}_${host}.log"
        local ctxflag=""
        (( HOST_CTX > 0 )) && ctxflag="-C ${HOST_CTX}"
        # Remote reads the selected relpaths on stdin; zcat for .gz, cat otherwise
        # (mirrors the selection stage); one grep on the NE over the whole stream.
        local rfilter
        rfilter="cd '${rpath}' 2>/dev/null || exit 11
while IFS= read -r _f; do
  [ -z \"\$_f\" ] && continue
  case \"\$_f\" in
    *.gz|*.GZ) zcat -- \"\$_f\" 2>/dev/null ;;
    *)         cat  -- \"\$_f\" 2>/dev/null ;;
  esac
done | grep -aE ${ctxflag} ${HOST_GREP_EARGS}"
        log_info "Host-filter: grepping ${count} file(s) on ${host} (context=${HOST_CTX}); streaming matches back."
        printf '%s\n' "$file_list" | "${ssh_cmd[@]}" "${ssh_opts[@]}" \
            "${user}@${host}" "$rfilter" > "$hf_out" 2>/dev/null
        if [[ -s "$hf_out" ]]; then
            local hf_lines
            hf_lines=$(wc -l < "$hf_out" 2>/dev/null | awk '{print $1}')
            log_ok "Host-filtered ${hf_lines} matching line(s) from ${host} -> $(basename "$hf_out")"
            FETCH_OK_FILES=1
            return 0
        fi
        log_warn "Host filter matched nothing on ${host} in this window."
        rm -f "$hf_out" 2>/dev/null
        FETCH_OK_FILES=0
        return 3
    fi

    local f rel_dir fail=0 empty_remote=0 corrupt=0 ok_files=0
    local base local_path local_size

    # Pre-create destination subdirs (cheap, sequential) so parallel scp
    # workers never race on mkdir.
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        mkdir -p "${local_dir}/$(dirname "$f")"
    done <<< "$file_list"

    # --- TRANSFER ---
    # Parallel (-j N) scp when asked, else the original one-at-a-time path.
    # Bounded background batches (portable: no `wait -n`, works on OEL6 bash).
    # scp's own exit code is ignored here on purpose -- the VERIFY pass below
    # is the source of truth (local presence + size, remote size for 0-byte),
    # which also de-races concurrent transfers.
    if (( FETCH_JOBS > 1 )); then
        log_info "Transferring with ${FETCH_JOBS} parallel scp worker(s)."
        local running=0
        while IFS= read -r f; do
            [[ -z "$f" ]] && continue
            "${scp_cmd[@]}" "${scp_opts[@]}" \
                "${user}@${host}:${rpath}/${f}" \
                "${local_dir}/${f}" </dev/null >/dev/null 2>&1 &
            running=$((running+1))
            if (( running >= FETCH_JOBS )); then
                wait; running=0
            fi
        done <<< "$file_list"
        wait
    else
        while IFS= read -r f; do
            [[ -z "$f" ]] && continue
            "${scp_cmd[@]}" "${scp_opts[@]}" \
                "${user}@${host}:${rpath}/${f}" \
                "${local_dir}/${f}" </dev/null >/dev/null 2>&1
        done <<< "$file_list"
    fi

    # --- VERIFY (sequential, fast) ---
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        base="$(basename "$f")"
        local_path="${local_dir}/$(dirname "$f")/${base}"
        if [[ -f "$local_path" ]]; then
            local_size=$(stat -c%s "$local_path" 2>/dev/null || echo "?")
        else
            local_size="__MISSING__"
        fi
        if [[ "$local_size" != "0" && "$local_size" != "__MISSING__" ]]; then
            printf "  %s+%s %s (%s bytes)\n" "$C_GREEN" "$C_RESET" "$f" "$local_size"
            ok_files=$((ok_files+1))
            continue
        fi
        # Local missing or 0 bytes: ask the remote how big it really is, to tell
        # a legitimately-empty file apart from a failed/corrupt transfer.
        local remote_size
        remote_size=$("${ssh_cmd[@]}" "${ssh_opts[@]}" "${user}@${host}" \
                      "stat -c %s '${rpath}/${f}' 2>/dev/null" </dev/null 2>/dev/null)
        remote_size="${remote_size:-?}"
        if [[ "$remote_size" == "0" ]]; then
            printf "  %s.%s %s (0 bytes - empty on remote too)\n" \
                "$C_YELLOW" "$C_RESET" "$f"
            empty_remote=$((empty_remote+1)); ok_files=$((ok_files+1))
        elif [[ "$local_size" == "__MISSING__" ]]; then
            printf "  %sx%s %s (scp failed - not transferred)\n" \
                "$C_RED" "$C_RESET" "$f"
            fail=$((fail+1))
        else
            printf "  %sx%s %s (CORRUPT: remote=%s bytes, local=0)\n" \
                "$C_RED" "$C_RESET" "$f" "$remote_size"
            corrupt=$((corrupt+1))
        fi
    done <<< "$file_list"
    (( empty_remote > 0 )) && log_info "${empty_remote} file(s) were 0 bytes on the remote (kept as-is)"
    FETCH_OK_FILES=$ok_files
    if (( fail > 0 || corrupt > 0 )); then
        (( fail    > 0 )) && log_warn "${fail} file(s) failed scp from ${host}"
        (( corrupt > 0 )) && log_err  "${corrupt} file(s) arrived as 0 bytes despite non-empty remote source"
        # If at least one file made it through, this host is PARTIAL --
        # not a hard fail. The successful files are on disk and usable.
        # Only when zero files succeeded do we treat the host as failed.
        if (( ok_files > 0 )); then
            return 2
        fi
        return 1
    fi
    log_ok "Completed ${host}"
    return 0
}
run_fetch() {
    local rows
    rows="$(get_targets "$CATEGORY" "$SERVER")"
    if [[ -z "$rows" ]]; then
        log_err "No matching configuration for ${CATEGORY}/${SERVER}"; exit 3
    fi
    # Default output path: logs/<CUSTOMER>/<run-timestamp>/<server>_<host>/.
    # Stamp is when the fetch was RUN (not the window start), so re-runs
    # never overwrite each other. Override with -o for a custom layout.
    local stamp; stamp="$(date "+%Y%m%d_%H%M")"
    local cust_label="${CUSTOMER_NAME:-unknown}"
    [[ -z "$OUT_DIR" ]] && OUT_DIR="${OUTPUT_ROOT:-${SCRIPT_DIR}/logs}/${cust_label}/${stamp}"
    mkdir -p "$OUT_DIR"
    hr
    log_info "Customer : ${C_BOLD}${cust_label}${C_RESET}"
    log_info "Category : ${C_BOLD}${CATEGORY}${C_RESET}"
    log_info "Server   : ${C_BOLD}${SERVER}${C_RESET}"
    log_info "Output   : ${OUT_DIR}"
    log_info "Open-ended=${OPEN_ENDED}  IncludeEmpty=${INCLUDE_EMPTY}  RawPatterns=${RAW_PATTERNS}  TimeByContent=${TIME_BY_CONTENT}  StartPad=${START_BUFFER_MIN}min  EndPad=${END_BUFFER_MIN}min  StrictHostKeyChecking=${STRICT_HKC}"
    hr
    local total=0 ok=0 partial=0 ko=0 nomatch=0 files=0 srv host user port rpath pattern pass rc
    while IFS='|' read -r srv host user port rpath pattern pass; do
        [[ -z "$srv" ]] && continue
        total=$((total+1))
        fetch_one "$srv" "$host" "$user" "$port" "$rpath" "$pattern" "$pass"
        rc=$?
        files=$((files + FETCH_OK_FILES))
        case $rc in
            0) ok=$((ok+1)) ;;
            2) partial=$((partial+1)) ;;
            3) nomatch=$((nomatch+1)) ;;
            *) ko=$((ko+1)) ;;
        esac
    done <<< "$rows"
    hr
    # Labels: hosts/ok/partial count inventory rows for this category.
    # files counts actual files downloaded across all hosts. The two are
    # reported on the same line so L1 doesn't confuse "1 host succeeded"
    # with "1 file got through". See README "Reading the summary line".
    printf "%sSummary:%s  hosts=%d  ok=%d  partial=%d  no_files=%d  failed=%d  files=%d\n" \
        "$C_BOLD" "$C_RESET" "$total" "$ok" "$partial" "$nomatch" "$ko" "$files"
    if (( ok > 0 && partial == 0 && ko == 0 )); then
        log_ok "Logs saved under: ${OUT_DIR}"
    elif (( ok > 0 || partial > 0 )); then
        log_warn "Logs PARTIALLY saved under: ${OUT_DIR}  (some files failed; check 'x' marks above)"
    elif (( nomatch > 0 && ko == 0 )); then
        log_warn "No files matched the window on any host. Empty dir at: ${OUT_DIR}"
    else
        log_err "Fetch failed. Output dir: ${OUT_DIR}"
    fi
    hr
    # Exit code carries enough detail for the caller (start_run_fetches)
    # to bucket the category. Don't conflate partial failure with success.
    #   0 -> all hosts clean
    #   2 -> partial: any host had a mixed file-level result OR some hosts
    #         clean + others fully failed
    #   4 -> all hosts reachable, zero files matched window (no_files)
    #   1 -> every host failed (or mix of failed + no_files only)
    if (( partial > 0 )); then
        return 2
    fi
    if (( ok > 0 )) && (( ko > 0 )); then
        return 2
    fi
    if (( ok == 0 )); then
        if (( ko > 0 )); then return 1; fi
        return 4
    fi
    return 0
}
menu_flow() {
    local -a categories servers
    mapfile -t categories < <(list_categories)
    (( ${#categories[@]} == 0 )) && { log_err "No categories defined in $CONF_FILE"; exit 2; }
    CATEGORY="$(prompt_choice "Select Log Category" "${categories[@]}")"
    mapfile -t servers < <(list_servers "$CATEGORY")
    (( ${#servers[@]} == 0 )) && { log_err "No servers for category ${CATEGORY}"; exit 2; }
    SERVER="$(prompt_choice "Select Server for ${CATEGORY}" "${servers[@]}" "ALL")"
    prompt_timestamp
    local ans
    printf "Pad BEFORE start by extra minutes (catch edge content) [%d]: " "$START_BUFFER_MIN" >&2
    read -r ans
    if [[ -n "$ans" ]]; then
        if [[ "$ans" =~ ^[0-9]+$ ]]; then
            START_BUFFER_MIN="$ans"
        else
            log_warn "Not a number, keeping default ${START_BUFFER_MIN}"
        fi
    fi
    printf "Pad AFTER end by extra minutes (catch rotation tail) [%d]: " "$END_BUFFER_MIN" >&2
    read -r ans
    if [[ -n "$ans" ]]; then
        if [[ "$ans" =~ ^[0-9]+$ ]]; then
            END_BUFFER_MIN="$ans"
        else
            log_warn "Not a number, keeping default ${END_BUFFER_MIN}"
        fi
    fi
    printf "Smart content-time filter (catches Server_YYYYMMDD_*.log files \n  whose content covers the window even if mtime is later)? [y/N]: " >&2
    read -r ans; [[ "$ans" =~ ^[Yy]$ ]] && TIME_BY_CONTENT=1
    printf "Include currently-active log file (mtime = now)? [y/N]: " >&2
    read -r ans; [[ "$ans" =~ ^[Yy]$ ]] && OPEN_ENDED=1
    printf "Include empty (0-byte) files? [y/N]: " >&2
    read -r ans; [[ "$ans" =~ ^[Yy]$ ]] && INCLUDE_EMPTY=1
}
parse_cli() {
    while getopts ":t:s:d:e:o:f:K:b:B:j:Q:X:AERTh" opt; do
        case "$opt" in
            t) CATEGORY="$OPTARG" ;;
            s) SERVER="$OPTARG"   ;;
            d) START_TS="$OPTARG" ;;
            e) END_TS="$OPTARG"   ;;
            o) OUT_DIR="$OPTARG"  ;;
            f) CONF_FILE="$OPTARG";;
            K) STRICT_HKC_OVERRIDE="$OPTARG" ;;
            b) END_BUFFER_MIN="$OPTARG" ;;
            B) START_BUFFER_MIN="$OPTARG" ;;
            j) FETCH_JOBS="$OPTARG" ;;
            Q) HOST_PATTERN_FILE="$OPTARG"; HOST_FILTER=1 ;;
            X) HOST_CTX="$OPTARG" ;;
            A) OPEN_ENDED=1       ;;
            E) INCLUDE_EMPTY=1    ;;
            R) RAW_PATTERNS=1     ;;
            T) TIME_BY_CONTENT=1  ;;
            h) usage              ;;
            \?) log_err "Unknown option: -$OPTARG"; usage ;;
            :)  log_err "Option -$OPTARG requires a value"; usage ;;
        esac
    done
}

# --- Host-side filter (opt-in, -Q) -----------------------------------------
# When -Q <patternfile> is given, fetch does NOT copy whole files. Instead each
# NE greps the selected files for the caller's subscriber pattern(s) and only the
# matching lines (optionally with -X context) stream back over ssh -- the NE does
# zcat+grep (read + CPU, no writes), and the collector receives just the relevant
# lines to correlate. Default (no -Q) keeps the raw find+scp path unchanged.
HOST_FILTER=0
HOST_PATTERN_FILE=""
HOST_CTX=0
HOST_GREP_EARGS=""
validate_cli() {
    if [[ ! "$FETCH_JOBS" =~ ^[0-9]+$ ]] || (( FETCH_JOBS < 1 )); then
        FETCH_JOBS=1
    fi
    if [[ ! "$END_BUFFER_MIN" =~ ^[0-9]+$ ]]; then
        log_err "Invalid -b value: ${END_BUFFER_MIN} (must be a non-negative integer)"
        exit 4
    fi
    if [[ ! "$START_BUFFER_MIN" =~ ^[0-9]+$ ]]; then
        log_err "Invalid -B value: ${START_BUFFER_MIN} (must be a non-negative integer)"
        exit 4
    fi
    if [[ -n "$CATEGORY$SERVER$START_TS" ]]; then
        if [[ -z "$CATEGORY" || -z "$SERVER" || -z "$START_TS" ]]; then
            log_err "CLI mode requires -t, -s and -d (timestamp is mandatory)"; usage
        fi
        START_TS="$(clean_input "$START_TS")"
        validate_ts "$START_TS" || { log_err "Invalid -d timestamp: $START_TS"; exit 4; }
        START_TS="$(norm_ts "$START_TS")"
        if [[ -n "$END_TS" ]]; then
            END_TS="$(clean_input "$END_TS")"
            validate_ts "$END_TS" || { log_err "Invalid -e timestamp: $END_TS"; exit 4; }
            END_TS="$(norm_ts "$END_TS")"
        else
            END_TS="$(date "+%Y-%m-%d %H:%M:%S")"
        fi
        if (( HOST_FILTER )); then
            if [[ ! -r "$HOST_PATTERN_FILE" ]]; then
                log_err "Host-filter (-Q) pattern file not readable: $HOST_PATTERN_FILE"; exit 4
            fi
            [[ "$HOST_CTX" =~ ^[0-9]+$ ]] || HOST_CTX=0
            HOST_GREP_EARGS=""
            while IFS= read -r _pat; do
                [[ -z "$_pat" ]] && continue
                _pat=${_pat//\'/\'\\\'\'}          # escape single quotes for the remote shell
                HOST_GREP_EARGS="$HOST_GREP_EARGS -e '$_pat'"
            done < "$HOST_PATTERN_FILE"
            if [[ -z "$HOST_GREP_EARGS" ]]; then
                log_err "Host-filter (-Q) pattern file is empty: $HOST_PATTERN_FILE"; exit 4
            fi
        fi
        return 0
    fi
    return 1
}
main() {
    preflight
    parse_cli "$@"
    load_local_env
    load_conf
    detect_strict_hkc
    if validate_cli; then
        log_info "Running in CLI mode"
    else
        log_info "Running in MENU mode"
        menu_flow
    fi
    run_fetch
}
main "$@"
