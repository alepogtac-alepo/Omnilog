#!/usr/bin/env bash
# =====================================================================
#  run_tests.sh  -  OmniLog Analyzer test suite
# =====================================================================
#  Static, unit, and integration tests for collect.sh / fetch_logs.sh.
#  Integration tests require SSH access (key auth) to TEST_HOST.
#
#  Usage:  ./run_tests.sh                     (run all)
#          ./run_tests.sh static unit         (run subset by tag)
# =====================================================================
set -u
set -o pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SUITE_DIR")"

# A real, reachable host used for integration tests. Override via env.
TEST_HOST="${TEST_HOST:-172.16.114.48}"
TEST_USER="${TEST_USER:-alepo}"
TEST_PORT="${TEST_PORT:-22}"

WORK_DIR="$(mktemp -d -t logcollect-tests-XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

# Pretty output
if [[ -t 1 ]]; then
    G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; X=$'\e[0m'
else
    G=""; R=""; Y=""; B=""; X=""
fi

PASS=0; FAIL=0; SKIP=0
declare -a FAILED=()
declare -a TAGS=("$@")

want_tag() {
    (( ${#TAGS[@]} == 0 )) && return 0
    local t
    for t in "${TAGS[@]}"; do [[ "$t" == "$1" ]] && return 0; done
    return 1
}

t_start() { printf "  %-65s " "$1"; CURRENT_TEST="$1"; }
t_pass()  { printf "${G}PASS${X}\n"; PASS=$((PASS+1)); }
t_fail()  {
    printf "${R}FAIL${X}\n"
    local line
    for line in "$@"; do printf "      ${R}${line}${X}\n"; done
    FAIL=$((FAIL+1))
    FAILED+=("$CURRENT_TEST")
}
t_skip()  {
    printf "${Y}SKIP${X} (%s)\n" "${1:-no reason}"
    SKIP=$((SKIP+1))
}

assert_eq() {
    local actual="$1" expected="$2" label="${3:-}"
    if [[ "$actual" == "$expected" ]]; then
        return 0
    fi
    t_fail "${label}: expected '$expected', got '$actual'"
    return 1
}

assert_file() {
    local f="$1" label="${2:-file}"
    if [[ -f "$f" ]]; then
        return 0
    fi
    t_fail "${label}: file missing: $f"
    return 1
}

assert_contains() {
    local file="$1" needle="$2" label="${3:-grep}"
    if grep -qF "$needle" "$file"; then
        return 0
    fi
    t_fail "${label}: '$needle' not found in $file"
    return 1
}

# Spin up a fresh, isolated install from the current source tree.
fresh_install() {
    local d="$WORK_DIR/$1"
    rm -rf "$d"
    mkdir -p "$d/config"
    cp "$PROJECT_DIR/collect.sh" "$PROJECT_DIR/fetch_logs.sh" "$d/"
    [[ -d "$PROJECT_DIR/lib" ]] && cp -r "$PROJECT_DIR/lib" "$d/"
    [[ -f "$PROJECT_DIR/slice_logs.py" ]] && cp "$PROJECT_DIR/slice_logs.py" "$d/"
    [[ -f "$PROJECT_DIR/slice_logs.sh" ]] && cp "$PROJECT_DIR/slice_logs.sh" "$d/"
    cp "$PROJECT_DIR/config/catalog.conf" "$d/config/"
    # inventory.txt is PER-INSTALL (created by setup/discovery, gitignored), so
    # it is absent on a fresh checkout -- guard it like every other optional
    # file here instead of failing the whole fixture.
    [[ -f "$PROJECT_DIR/config/inventory.txt" ]] && cp "$PROJECT_DIR/config/inventory.txt" "$d/config/"
    cp "$PROJECT_DIR/config/symptoms.conf" "$d/config/"
    [[ -f "$PROJECT_DIR/config/slicer.conf" ]] && cp "$PROJECT_DIR/config/slicer.conf" "$d/config/"
    chmod +x "$d/collect.sh" "$d/fetch_logs.sh"
    [[ -f "$d/slice_logs.py" ]] && chmod +x "$d/slice_logs.py"
    [[ -f "$d/slice_logs.sh" ]] && chmod +x "$d/slice_logs.sh"
    printf '%s' "$d"
}

_seed_local_env() {
    local d="$1" cust="$2"
    cat > "$d/config/local_env.conf" <<EOF
CUSTOMER_NAME=$cust
CUSTOMER_DISPLAY=$cust
ENV=prod
DEFAULT_SSH_USER=$TEST_USER
DEFAULT_SSH_PORT=$TEST_PORT
OUTPUT_ROOT=
EOF
}

# Check whether integration tests can reach the test host.
can_reach_test_host() {
    ssh -o BatchMode=yes -o ConnectTimeout=5 \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR \
        -p "$TEST_PORT" "${TEST_USER}@${TEST_HOST}" \
        'echo ok' >/dev/null 2>&1
}

# =====================================================================
#  STATIC TESTS
# =====================================================================

run_static() {
    want_tag static || return 0
    printf "\n${B}== Static tests ==${X}\n"

    t_start "T01: collect.sh and fetch_logs.sh syntax-check"
    if bash -n "$PROJECT_DIR/collect.sh" 2>&1 && \
       bash -n "$PROJECT_DIR/fetch_logs.sh" 2>&1; then
        t_pass
    else
        t_fail "bash -n failed"
    fi

    t_start "T01b: slice_logs.py compiles + argparse works"
    local py
    py="$(command -v python3 || command -v python || true)"
    if [[ -z "$py" ]]; then
        t_skip "python3 not installed"
    elif "$py" -c "import ast; ast.parse(open('$PROJECT_DIR/slice_logs.py').read())" 2>/dev/null && \
         "$py" "$PROJECT_DIR/slice_logs.py" --help >/dev/null 2>&1; then
        t_pass
    else
        t_fail "slice_logs.py: syntax or --help broke"
    fi

    t_start "T01c: slice_logs.sh (gawk fallback) bash-checks"
    if bash -n "$PROJECT_DIR/slice_logs.sh" 2>&1 && \
       bash "$PROJECT_DIR/slice_logs.sh" --help >/dev/null 2>&1 \
        || (( $? == 2 )); then
        # --help exits with usage_and_exit (rc 2). Both rc 0 and rc 2 mean
        # "the script parsed and printed help/usage". Anything else = broken.
        t_pass
    else
        t_fail "slice_logs.sh: bash -n failed or help broke"
    fi

    t_start "T02: help text lists setup / ssh-config / start / slice"
    local help_out
    help_out="$("$PROJECT_DIR/collect.sh" --help 2>&1)"
    if grep -q 'setup' <<<"$help_out" && \
       grep -q 'ssh-config' <<<"$help_out" && \
       grep -q '^  start' <<<"$help_out" && \
       grep -q '^  slice' <<<"$help_out"; then
        t_pass
    else
        t_fail "help missing one of: setup, ssh-config, start, slice"
    fi

    t_start "T03: removed commands absent from help"
    if grep -qE '\bfetch\b|\bvalidate\b|\bdebug-' <<<"$help_out"; then
        t_fail "help still mentions a removed command"
    else
        t_pass
    fi

    t_start "T04: catalog.conf has >=20 active entries"
    local cat_count
    cat_count=$(grep -cEv '^[[:space:]]*(#|$)' "$PROJECT_DIR/config/catalog.conf")
    if (( cat_count >= 20 )); then
        t_pass
    else
        t_fail "only $cat_count entries"
    fi

    t_start "T05: symptoms.conf has exactly 8 [ISSUE: ...] blocks"
    local sym_count
    sym_count=$(grep -cE '^\[ISSUE:' "$PROJECT_DIR/config/symptoms.conf")
    if [[ "$sym_count" -eq 8 ]]; then
        t_pass
    else
        t_fail "got $sym_count, expected 8"
    fi

    t_start "T06: every symptom row has APPS and DIAGNOSTICS"
    local missing=""
    while IFS= read -r issue; do
        local section
        section="$(awk -v i="$issue" '
            /^\[ISSUE:/ { in_sec=0 }
            $0 == i { in_sec=1; next }
            in_sec { print }
        ' "$PROJECT_DIR/config/symptoms.conf")"
        grep -q '^APPS='        <<<"$section" || missing="$missing ${issue}:APPS"
        grep -q '^DIAGNOSTICS=' <<<"$section" || missing="$missing ${issue}:DIAGNOSTICS"
    done < <(grep -E '^\[ISSUE:' "$PROJECT_DIR/config/symptoms.conf")
    if [[ -z "$missing" ]]; then
        t_pass
    else
        t_fail "missing keys: $missing"
    fi

    t_start "T07: catalog.conf has no stale learned-from-test rows"
    # Auto-learned rows from prior QA runs sometimes get left behind.
    # Customer-named usernames (milindjadkar etc.) and test-only paths
    # like /tmp/logcollect_test must NOT ship in the tarball.
    if grep -E 'milindjadkar|/tmp/logcollect_test/sim_app|learned from testdemo' \
        "$PROJECT_DIR/config/catalog.conf" >/dev/null 2>&1; then
        t_fail "catalog.conf still contains test-leaked rows"
    else
        t_pass
    fi

    t_start "T08: brand banner present in collect.sh"
    if grep -q 'brand_banner()' "$PROJECT_DIR/collect.sh" && \
       grep -q 'OmniLog Analyzer' "$PROJECT_DIR/collect.sh" && \
       grep -q 'Unified Log Collection for Faster Troubleshooting' "$PROJECT_DIR/collect.sh"; then
        t_pass
    else
        t_fail "brand banner / tagline strings missing in collect.sh"
    fi

    t_start "T09: setup --manage menu uses operations-focused wording"
    # Interactive editing now lives behind --manage; the default `setup`
    # path is the non-interactive JSON import.
    local help_out
    help_out="$("$PROJECT_DIR/collect.sh" setup --manage 2>&1 <<<q)"
    if grep -q 'Add Log Source' <<<"$help_out" && \
       grep -q 'Modify Log Source' <<<"$help_out" && \
       grep -q 'Remove Log Source' <<<"$help_out" && \
       grep -q 'View Active Configuration' <<<"$help_out"; then
        t_pass
    else
        t_fail "setup --manage menu does not show the operations-focused wording"
    fi

    t_start "T10: every cmd_* prints the brand banner via main()"
    # Driving setup with q should print the brand banner BEFORE the menu.
    # We need to see both the brand line AND the 'collect.sh setup' line.
    if grep -q 'OmniLog Analyzer' <<<"$help_out" && \
       grep -q 'Unified Log Collection' <<<"$help_out"; then
        t_pass
    else
        t_fail "brand banner not emitted on subcommand invocation"
    fi
}

# =====================================================================
#  UNIT TESTS  (source collect.sh, call individual functions)
# =====================================================================

run_unit() {
    want_tag unit || return 0
    printf "\n${B}== Unit tests ==${X}\n"

    # Source the script in a way that doesn't run main(). We do this by
    # exporting BASH_SOURCE-like guards: collect.sh ends with `main "$@"`,
    # so we just capture and then redefine main.
    local d
    d="$(fresh_install unit)"
    pushd "$d" >/dev/null

    # Run the body of collect.sh up to the dispatcher, then halt.
    # Easiest: source it but pass 'help' so main runs but does nothing
    # interesting. The functions remain in our shell.
    set +u
    # shellcheck disable=SC1090
    source ./collect.sh help >/dev/null 2>&1 || true
    set -u

    t_start "T07: catalog lookup -- AAA -> AAA"
    local hit
    hit="$(lookup_app_in_catalog AAA | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}')"
    if [[ "$hit" == "AAA" ]]; then t_pass; else t_fail "got '$hit'"; fi

    t_start "T08: catalog lookup -- CRM -> ASE (alias)"
    hit="$(lookup_app_in_catalog CRM | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}')"
    if [[ "$hit" == "ASE" ]]; then t_pass; else t_fail "got '$hit'"; fi

    t_start "T09: catalog lookup -- AAA1 -> AAA (numeric strip)"
    hit="$(lookup_app_in_catalog AAA1 | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}')"
    if [[ "$hit" == "AAA" ]]; then t_pass; else t_fail "got '$hit'"; fi

    t_start "T10: catalog lookup -- KC -> KEYCLOAK (alias)"
    hit="$(lookup_app_in_catalog KC | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}')"
    if [[ "$hit" == "KEYCLOAK" ]]; then t_pass; else t_fail "got '$hit'"; fi

    t_start "T10b: catalog lookup -- new entries (PPC, OMS, PMS, PMSS_RATING)"
    local missing=""
    for app in PPC OMS PMS PMSS_RATING; do
        hit="$(lookup_app_in_catalog "$app" | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}')"
        [[ "$hit" == "$app" ]] || missing="$missing $app"
    done
    if [[ -z "$missing" ]]; then t_pass; else t_fail "missing lookups:$missing"; fi

    t_start "T11: symptoms_load populates 8 issues in order"
    if symptoms_load; then
        if (( ${#SYMPTOM_ORDER[@]} == 8 )); then t_pass
        else t_fail "got ${#SYMPTOM_ORDER[@]} issues"; fi
    else
        t_fail "symptoms_load returned non-zero"
    fi

    t_start "T12: SYMPTOM_DIAGS carries free-form text (not lookup keys)"
    local first="${SYMPTOM_ORDER[0]:-}"
    if [[ -n "$first" ]] && [[ -n "${SYMPTOM_DIAGS[$first]:-}" ]]; then
        t_pass
    else
        t_fail "SYMPTOM_DIAGS empty for first symptom '$first'"
    fi

    # ---- Inventory helpers (added in setup-menu rework) ----
    t_start "T13b: inv_read_rows skips comments and blanks"
    cat > config/inventory.txt <<EOF
# leading comment
AAA|AAA|10.0.0.1|alepo|22|/opt/a/logs|*.log

# blank above, comment now
OCS|OCS|10.0.0.2|alepo|22|/opt/o/logs|*.log
EOF
    local -a _rows=()
    inv_read_rows _rows
    if (( ${#_rows[@]} == 2 )); then t_pass
    else t_fail "expected 2 rows, got ${#_rows[@]}"; fi

    t_start "T13c: inv_print_table prints all rows (no lim=10 truncation)"
    : > config/inventory.txt
    local _i
    for _i in $(seq 1 25); do
        printf 'APP%d|APP%d|10.0.0.%d|alepo|22|/opt/a%d|*.log\n' \
            "$_i" "$_i" "$_i" "$_i" >> config/inventory.txt
    done
    local tbl_out
    tbl_out="$(inv_print_table 2>&1)"
    local tbl_rows
    tbl_rows="$(printf '%s\n' "$tbl_out" | grep -cE '^  [0-9]+ +APP[0-9]+')"
    if (( tbl_rows == 25 )); then t_pass
    else t_fail "table printed $tbl_rows of 25 rows"; fi

    t_start "T13d: multi-select parses '1,3,5' across catalog list"
    local -a parsed=()
    mapfile -t parsed < <(start_parse_multiselect "1,3,5" "AAA" "OCS" "PCRF" "ASE" "BILLING")
    if [[ "${parsed[0]}" == "AAA" && "${parsed[1]}" == "PCRF" && "${parsed[2]}" == "BILLING" ]]; then
        t_pass
    else
        t_fail "got: ${parsed[*]}"
    fi

    t_start "T13e: multi-select 'all' returns every catalog item"
    mapfile -t parsed < <(start_parse_multiselect "all" "AAA" "OCS" "PCRF")
    if (( ${#parsed[@]} == 3 )); then t_pass
    else t_fail "expected 3, got ${#parsed[@]}"; fi

    t_start "T13f: multi-select rejects out-of-range '99'"
    local out
    out="$(start_parse_multiselect "1,99" "AAA" "OCS" 2>&1)"
    local rc=$?
    if (( rc != 0 )) && grep -q "Invalid selection" <<<"$out"; then t_pass
    else t_fail "expected non-zero rc + error msg, rc=$rc out='$out'"; fi

    # T13g: fetch_logs.sh uses exit code 2 for partial failure
    t_start "T13g: fetch_logs.sh return codes include partial=2"
    local fetcher="$PROJECT_DIR/fetch_logs.sh"
    if grep -q 'return 2' "$fetcher" && \
       grep -q 'partial' "$fetcher"; then
        t_pass
    else
        t_fail "partial return code 2 not wired up in fetch_logs.sh"
    fi

    # T13h: collect.sh start_run_fetches buckets a partial category
    t_start "T13h: start_run_fetches handles rc=2 as partial bucket"
    local collector="$PROJECT_DIR/collect.sh"
    if grep -q '2) partial=' "$collector" && grep -q 'partial_cats' "$collector"; then
        t_pass
    else
        t_fail "partial bucket not wired up in start_run_fetches"
    fi

    # T13r: single-host fetch_one returns 2 (partial), not 1, when SOME
    # files succeed and others fail. This is the fix for the L1 UX gap
    # where a single host with mixed file results was marked failed=1
    # even though ok_files arrived on disk.
    t_start "T13r: fetch_one returns partial=2 on single-host mixed result"
    if awk '/^fetch_one\(\)/ { in_fn=1 }
            in_fn && /if \(\( ok_files > 0 \)\); then/ { found_check=1 }
            in_fn && found_check && /return 2/ { found_ret=1 }
            /^}/ && in_fn { in_fn=0 }
            END { exit !found_ret }' "$fetcher"; then
        t_pass
    else
        t_fail "fetch_one no longer escalates partial -> rc=2 for single-host mixed"
    fi

    # T13s: run_fetch's Summary line includes the new partial= column.
    t_start "T13s: fetch_logs.sh Summary line includes partial= column"
    if grep -q 'hosts=%d  ok=%d  partial=%d  no_files=%d  failed=%d  files=%d' "$fetcher"; then
        t_pass
    else
        t_fail "Summary line missing partial= column"
    fi

    # T13j: prune_old_logs honors LOG_RETENTION_DAYS by deleting old
    # MANUAL_*/DIAG_* dirs and skipping recent ones + unrelated entries.
    t_start "T13j: prune_old_logs deletes only old MANUAL_*/DIAG_* dirs"
    local prune_root="$WORK_DIR/prune_test"
    rm -rf "$prune_root"
    mkdir -p "$prune_root/MANUAL_old"   "$prune_root/MANUAL_recent" \
             "$prune_root/DIAG_old"     "$prune_root/random_dir"   \
             "$prune_root/DIAG_recent"
    touch -d '60 days ago' "$prune_root/MANUAL_old" "$prune_root/DIAG_old"
    touch -d '60 days ago' "$prune_root/random_dir"
    # Reach into prune_old_logs() with controlled globals
    OUTPUT_ROOT="$WORK_DIR"
    CUSTOMER_NAME="prune_test"
    LOG_RETENTION_DAYS=7
    SCRIPT_DIR="$d"   # so the fallback under prune_old_logs uses a sane root
    prune_old_logs >/dev/null 2>&1
    local survived=""
    [[ -d "$prune_root/MANUAL_recent" ]] && survived+=" MANUAL_recent"
    [[ -d "$prune_root/DIAG_recent" ]]   && survived+=" DIAG_recent"
    [[ -d "$prune_root/random_dir" ]]    && survived+=" random_dir"
    local pruned=""
    [[ ! -d "$prune_root/MANUAL_old" ]]  && pruned+=" MANUAL_old"
    [[ ! -d "$prune_root/DIAG_old" ]]    && pruned+=" DIAG_old"
    if [[ "$survived" == " MANUAL_recent DIAG_recent random_dir" && \
          "$pruned"   == " MANUAL_old DIAG_old" ]]; then
        t_pass
    else
        t_fail "survived='$survived' pruned='$pruned'"
    fi

    # T13k: prune is a no-op when retention is 0 / empty (default).
    t_start "T13k: prune_old_logs is no-op when LOG_RETENTION_DAYS=0"
    rm -rf "$prune_root"
    mkdir -p "$prune_root/MANUAL_old"
    touch -d '60 days ago' "$prune_root/MANUAL_old"
    LOG_RETENTION_DAYS=0
    prune_old_logs >/dev/null 2>&1
    if [[ -d "$prune_root/MANUAL_old" ]]; then t_pass
    else t_fail "MANUAL_old should NOT be deleted when retention=0"; fi
    LOG_RETENTION_DAYS=""
    prune_old_logs >/dev/null 2>&1
    [[ -d "$prune_root/MANUAL_old" ]] || t_fail "MANUAL_old should NOT be deleted when retention empty"

    # T13l - T13p: slice_logs.py against synthetic fixtures. No real host
    # needed -- we fabricate AAA-format + Tomcat-JULI files locally and
    # assert the slicer's behavior end-to-end (rule lookup, window
    # filtering, continuation inheritance, .gz transparency).
    local py
    py="$(command -v python3 || command -v python || true)"
    if [[ -z "$py" ]]; then
        t_start "T13l-p: slice_logs.py tests"
        t_skip "python3 not installed -- slicer tests need Python 3"
    else
        # Fixture: a fake AAA Server log with 3 lines (mid-window, in window, after window)
        local slicebox="$WORK_DIR/slice_test/run"
        rm -rf "$WORK_DIR/slice_test"
        mkdir -p "$slicebox/AAA/AAA_1.1.1.1"
        cat > "$slicebox/AAA/AAA_1.1.1.1/Server_20260525_000000_00000.log" <<'EOF'
[2026-05-25 09:59:59.000000] [0x0] [level:2] BEFORE WINDOW -- should drop
[2026-05-25 10:00:00.000000] [0x0] [level:2] AT WINDOW START -- should keep
java.lang.NullPointerException
    at com.example.Foo.bar(Foo.java:42)
[2026-05-25 10:05:00.000000] [0x0] [level:2] INSIDE WINDOW -- should keep
[2026-05-25 10:10:00.000000] [0x0] [level:2] AT WINDOW END -- should keep
[2026-05-25 10:10:01.000000] [0x0] [level:2] AFTER WINDOW -- should drop
EOF
        t_start "T13l: slicer keeps in-window lines + drops out-of-window"
        "$py" "$PROJECT_DIR/slice_logs.py" \
            --run-dir "$slicebox" \
            --from "2026-05-25 10:00:00" --to "2026-05-25 10:10:00" \
            --config "$PROJECT_DIR/config/slicer.conf" >/dev/null 2>&1
        local slice_dir="$slicebox/SLICE_20260525_1000-1010"
        local slice_file="$slice_dir/AAA/AAA_1.1.1.1/Server_20260525_000000_00000.log"
        if [[ -f "$slice_file" ]]; then
            if grep -q 'BEFORE WINDOW' "$slice_file" || grep -q 'AFTER WINDOW' "$slice_file"; then
                t_fail "out-of-window lines leaked into slice"
            elif grep -q 'AT WINDOW START' "$slice_file" && \
                 grep -q 'INSIDE WINDOW' "$slice_file" && \
                 grep -q 'AT WINDOW END' "$slice_file"; then
                t_pass
            else
                t_fail "expected 3 in-window lines + stack trace, missing one"
            fi
        else
            t_fail ".slice file not created"
        fi

        t_start "T13m: stack-trace continuation lines inherit prior timestamp"
        # The stack lines after "AT WINDOW START" have no timestamp -- they
        # should be in the slice (inherited from the kept line above).
        if grep -q 'NullPointerException' "$slice_file" && \
           grep -q 'at com.example.Foo.bar' "$slice_file"; then
            t_pass
        else
            t_fail "continuation lines (stack trace) NOT inherited"
        fi

        t_start "T13n: .gz input is sliced transparently to plain text under SLICE_*/"
        local gzbox="$slicebox/gz_run"
        rm -rf "$gzbox"
        mkdir -p "$gzbox/AAA/AAA_gz"
        cp "$slicebox/AAA/AAA_1.1.1.1/Server_20260525_000000_00000.log" "$gzbox/AAA/AAA_gz/Server_x.log"
        gzip "$gzbox/AAA/AAA_gz/Server_x.log"
        "$py" "$PROJECT_DIR/slice_logs.py" \
            --run-dir "$gzbox" \
            --from "2026-05-25 10:00:00" --to "2026-05-25 10:10:00" \
            --config "$PROJECT_DIR/config/slicer.conf" >/dev/null 2>&1
        # Slice file lives in the SLICE_*/ subdir with the original
        # filename (no .gz suffix on the slice side).
        local gz_slice="$gzbox/SLICE_20260525_1000-1010/AAA/AAA_gz/Server_x.log"
        if [[ -f "$gz_slice" ]] && grep -q 'AT WINDOW START' "$gz_slice"; then
            if file "$gz_slice" 2>/dev/null | grep -qE 'gzip|compressed'; then
                t_fail "slice of .gz is itself compressed -- should be plain text"
            else
                t_pass
            fi
        else
            t_fail ".gz slice not produced or empty"
        fi

        t_start "T13o: unknown file basename is skipped (no rule, autodetect off)"
        local mybox="$slicebox/mystery_run"
        rm -rf "$mybox"
        mkdir -p "$mybox/MYSTERY/MYSTERY_x"
        printf 'mysterious line 1\nmysterious line 2\n' > "$mybox/MYSTERY/MYSTERY_x/weirdname.txt"
        "$py" "$PROJECT_DIR/slice_logs.py" \
            --run-dir "$mybox" \
            --from "2026-05-25 10:00:00" --to "2026-05-25 10:10:00" \
            --config "$PROJECT_DIR/config/slicer.conf" \
            --no-autodetect >"$WORK_DIR/slice_test/tc13o.log" 2>&1
        local mystery_rc=$?
        # Slicer should exit 3 (nothing sliced). The original must NOT have
        # a sibling slice in either layout (.slice extension OR mirror tree).
        if (( mystery_rc == 3 )) && \
           ! [[ -e "$mybox/SLICE_20260525_1000-1010/MYSTERY/MYSTERY_x/weirdname.txt" ]] && \
           ! [[ -e "$mybox/MYSTERY/MYSTERY_x/weirdname.txt.slice" ]]; then
            t_pass
        else
            t_fail "unknown file should produce exit=3 + no slice file (got rc=$mystery_rc)"
        fi


        # T13q: gawk fallback produces SAME results as Python slicer.
        # We run slice_logs.sh directly on a fresh copy of the AAA
        # fixture and assert the .slice file is byte-identical to the
        # Python output above.
        t_start "T13t: year-less syslog format gets current-year auto-fill"
        # Build a tiny syslog-style fixture + slice. The window deliberately
        # uses the CURRENT year so a year=1900 default parse would drop
        # the lines entirely. If auto-fill works, the line is kept.
        local syslogbox="$WORK_DIR/slice_test/syslog_run"
        rm -rf "$syslogbox"
        mkdir -p "$syslogbox/SYSLOG/SYSLOG_h1"
        local now_year now_month now_day
        now_year=$(date '+%Y'); now_month=$(date '+%b'); now_day=$(date '+%-d')
        # One line tagged with right-now month/day in syslog format
        printf '%s %s 12:00:00 localhost systemd: in-window syslog line\n' \
            "$now_month" "$now_day" > "$syslogbox/SYSLOG/SYSLOG_h1/messages"
        "$py" "$PROJECT_DIR/slice_logs.py" \
            --run-dir "$syslogbox" \
            --from "${now_year}-$(date '+%m')-$(date '+%d') 11:00:00" \
            --to   "${now_year}-$(date '+%m')-$(date '+%d') 13:00:00" \
            --config "$PROJECT_DIR/config/slicer.conf" >/dev/null 2>&1
        # Output path: SLICE_<yyyymmdd>_1100-1300/SYSLOG/SYSLOG_h1/messages
        local stamp="${now_year}$(date '+%m')$(date '+%d')"
        local syslog_slice="$syslogbox/SLICE_${stamp}_1100-1300/SYSLOG/SYSLOG_h1/messages"
        if [[ -f "$syslog_slice" ]] && grep -q 'in-window syslog line' "$syslog_slice"; then
            t_pass
        else
            t_fail "year-less syslog line was not kept (auto-fill broken or rule missing)"
        fi

        t_start "T13u: cross-midnight slice keeps in-window lines spanning days"
        # Window 2026-05-25 23:55 -> 2026-05-26 00:10. Fixture has lines
        # before, inside (both sides of midnight), and after the window.
        # Asserts (1) cross-day output dir name and (2) only in-window
        # lines survive, including the ones AFTER midnight on day+1.
        local xmidbox="$WORK_DIR/slice_test/xmid_run"
        rm -rf "$xmidbox"
        mkdir -p "$xmidbox/AAA/AAA_xmid"
        cat > "$xmidbox/AAA/AAA_xmid/Server_20260525_000000_00000.log" <<'EOF'
[2026-05-25 23:54:59.000000] [0x0] [level:2] BEFORE WINDOW -- should drop
[2026-05-25 23:55:00.000000] [0x0] [level:2] AT WINDOW START -- should keep
[2026-05-25 23:59:30.000000] [0x0] [level:2] PRE-MIDNIGHT IN-WINDOW -- should keep
[2026-05-26 00:00:00.000000] [0x0] [level:2] AT MIDNIGHT -- should keep
[2026-05-26 00:05:00.000000] [0x0] [level:2] POST-MIDNIGHT IN-WINDOW -- should keep
[2026-05-26 00:10:00.000000] [0x0] [level:2] AT WINDOW END -- should keep
[2026-05-26 00:10:01.000000] [0x0] [level:2] AFTER WINDOW -- should drop
EOF
        "$py" "$PROJECT_DIR/slice_logs.py" \
            --run-dir "$xmidbox" \
            --from "2026-05-25 23:55:00" --to "2026-05-26 00:10:00" \
            --config "$PROJECT_DIR/config/slicer.conf" >/dev/null 2>&1
        local xmid_dir="$xmidbox/SLICE_20260525_2355-20260526_0010"
        local xmid_slice="$xmid_dir/AAA/AAA_xmid/Server_20260525_000000_00000.log"
        if [[ ! -d "$xmid_dir" ]]; then
            t_fail "cross-day SLICE_ dir not created at $xmid_dir"
        elif [[ ! -f "$xmid_slice" ]]; then
            t_fail "slice file missing at $xmid_slice"
        elif grep -q 'BEFORE WINDOW' "$xmid_slice" || grep -q 'AFTER WINDOW' "$xmid_slice"; then
            t_fail "out-of-window lines leaked across midnight"
        elif grep -q 'AT WINDOW START' "$xmid_slice" && \
             grep -q 'PRE-MIDNIGHT IN-WINDOW' "$xmid_slice" && \
             grep -q 'AT MIDNIGHT' "$xmid_slice" && \
             grep -q 'POST-MIDNIGHT IN-WINDOW' "$xmid_slice" && \
             grep -q 'AT WINDOW END' "$xmid_slice"; then
            t_pass
        else
            t_fail "missing one or more in-window lines across the day boundary"
        fi

        t_start "T13q: gawk slicer fallback matches Python output (same fixture)"
        if ! command -v gawk >/dev/null 2>&1; then
            t_skip "gawk not installed"
        else
            local gawkbox="$WORK_DIR/slice_test/gawk"
            rm -rf "$gawkbox"
            mkdir -p "$gawkbox/AAA/AAA_1.1.1.1"
            cat > "$gawkbox/AAA/AAA_1.1.1.1/Server_20260525_000000_00000.log" <<'EOF'
[2026-05-25 09:59:59.000000] [0x0] [level:2] BEFORE WINDOW -- should drop
[2026-05-25 10:00:00.000000] [0x0] [level:2] AT WINDOW START -- should keep
java.lang.NullPointerException
    at com.example.Foo.bar(Foo.java:42)
[2026-05-25 10:05:00.000000] [0x0] [level:2] INSIDE WINDOW -- should keep
[2026-05-25 10:10:00.000000] [0x0] [level:2] AT WINDOW END -- should keep
[2026-05-25 10:10:01.000000] [0x0] [level:2] AFTER WINDOW -- should drop
EOF
            bash "$PROJECT_DIR/slice_logs.sh" \
                --run-dir "$gawkbox" \
                --from "2026-05-25 10:00:00" --to "2026-05-25 10:10:00" \
                --config "$PROJECT_DIR/config/slicer.conf" >/dev/null 2>&1
            local gawk_slice="$gawkbox/SLICE_20260525_1000-1010/AAA/AAA_1.1.1.1/Server_20260525_000000_00000.log"
            local py_slice="$slicebox/SLICE_20260525_1000-1010/AAA/AAA_1.1.1.1/Server_20260525_000000_00000.log"
            if [[ -f "$gawk_slice" && -f "$py_slice" ]] && cmp -s "$gawk_slice" "$py_slice"; then
                t_pass
            else
                t_fail "gawk slice output differs from python slice (or missing)"
            fi
        fi
    fi

    popd >/dev/null
}

# =====================================================================
#  JSON IMPORT TESTS  (offline -- no SSH host needed)
# =====================================================================
# The JSON inventory import expands rows purely from catalog.conf, so it
# runs without touching a remote host. These guard the primary onboarding
# path (`setup <file.json>`) end-to-end on dummy IPs.
run_json() {
    want_tag json || return 0
    printf "\n${B}== JSON import tests (offline) ==${X}\n"

    # ---------- TJ1: valid JSON expands rows + learns unknown app ----------
    t_start "TJ1: setup <file.json> expands known apps, overrides, per-host user, learns unknown"
    local dj1; dj1="$(fresh_install tj1)"
    pushd "$dj1" >/dev/null
    cat > inv.json <<'EOF'
{
  "site": "Acme Telecom (PROD)",
  "retention_days": 7,
  "ssh": { "user": "alepo", "port": 22 },
  "hosts": [
    { "host": "10.0.0.1", "apps": ["AAA", "OCS"] },
    { "host": "10.0.0.2", "user": "root", "apps": [
        { "app": "WSO2", "path": "/opt/wso2/logs", "patterns": ["wso2carbon.log*", "audit.log"] },
        { "app": "CUSTOMAPP", "path": "/var/log/customapp", "patterns": ["app.log*"] }
    ] }
  ]
}
EOF
    # </dev/null: the flow ends with an interactive "push the SSH key now?"
    # prompt -- without a closed stdin it blocks until the timeout kills it
    # (rc=124) and the test reports a false failure.
    timeout 30 ./collect.sh setup inv.json >tj1.log 2>&1 </dev/null
    local rcj1=$?
    local ok=1 why=""
    (( rcj1 == 0 )) || { ok=0; why="exit=$rcj1"; }
    # Known app -> catalog default path
    grep -qE "^AAA\|AAA\|10\.0\.0\.1\|alepo\|22\|/home/alepo/alepoaaa/Logs\|" config/inventory.txt || { ok=0; why="$why AAA-row"; }
    # Override path + patterns honoured, per-host user=root applied
    grep -qE "^WSO2\|WSO2\|10\.0\.0\.2\|root\|22\|/opt/wso2/logs\|wso2carbon.log\*,audit.log$" config/inventory.txt || { ok=0; why="$why WSO2-override"; }
    # Unknown app with path -> row created AND learned into catalog
    grep -qE "^CUSTOMAPP\|CUSTOMAPP\|10\.0\.0\.2\|root\|22\|/var/log/customapp\|app.log\*$" config/inventory.txt || { ok=0; why="$why CUSTOMAPP-row"; }
    grep -qE "^CUSTOMAPP \| /var/log/customapp \|" config/catalog.conf || { ok=0; why="$why CUSTOMAPP-learned"; }
    # Identity derived from file (no prompts), site slugified, retention captured
    grep -qx "CUSTOMER_NAME=acme_telecom_prod" config/local_env.conf || { ok=0; why="$why slug"; }
    grep -qx "LOG_RETENTION_DAYS=7" config/local_env.conf || { ok=0; why="$why retention"; }
    if (( ok )); then t_pass; else t_fail "JSON import expansion wrong: $why" "tail: $(tail -6 tj1.log)"; fi
    popd >/dev/null

    # ---------- TJ2: unknown app without a path fails fast ----------
    t_start "TJ2: setup <file.json> exits non-zero on unknown app with no path"
    local dj2; dj2="$(fresh_install tj2)"
    pushd "$dj2" >/dev/null
    echo '{ "hosts": [ { "host": "10.0.0.9", "apps": ["NOSUCHAPP_XYZ"] } ] }' > bad.json
    timeout 20 ./collect.sh setup bad.json >tj2.log 2>&1
    local rcj2=$?
    local rows_after2; rows_after2=$(grep -cvE '^[[:space:]]*(#|$)' config/inventory.txt)
    if (( rcj2 != 0 )) && grep -q 'NOSUCHAPP_XYZ' tj2.log && (( rows_after2 == 0 )); then
        t_pass
    else
        t_fail "expected non-zero + app named + no rows written (rc=$rcj2 rows=$rows_after2)" "tail: $(tail -6 tj2.log)"
    fi
    popd >/dev/null

    # ---------- TJ3: malformed JSON fails fast, writes nothing ----------
    t_start "TJ3: setup <file.json> rejects malformed JSON and writes nothing"
    local dj3; dj3="$(fresh_install tj3)"
    pushd "$dj3" >/dev/null
    echo '{ "hosts": [ { "host": "10.0.0.9", "apps": ["AAA",] } ] }' > mal.json
    timeout 20 ./collect.sh setup mal.json >tj3.log 2>&1
    local rcj3=$?
    local rows_after3; rows_after3=$(grep -cvE '^[[:space:]]*(#|$)' config/inventory.txt)
    if (( rcj3 != 0 )) && grep -qi 'could not parse' tj3.log && (( rows_after3 == 0 )) \
       && [[ ! -f config/local_env.conf ]]; then
        t_pass
    else
        t_fail "expected parse failure + nothing written (rc=$rcj3 rows=$rows_after3)" "tail: $(tail -6 tj3.log)"
    fi
    popd >/dev/null

    # ---------- TJ4: bare `setup` prints usage and exits non-zero ----------
    t_start "TJ4: setup with no args shows usage and exits non-zero"
    local dj4; dj4="$(fresh_install tj4)"
    pushd "$dj4" >/dev/null
    timeout 20 ./collect.sh setup </dev/null >tj4.log 2>&1
    local rcj4=$?
    if (( rcj4 != 0 )) && grep -qi 'Usage: collect.sh setup' tj4.log; then
        t_pass
    else
        t_fail "expected usage + non-zero exit (rc=$rcj4)" "tail: $(tail -6 tj4.log)"
    fi
    popd >/dev/null

    # ---------- TJ5: setup --help and main help advertise JSON, not CSV ----------
    t_start "TJ5: help advertises JSON import and no longer mentions --csv"
    local hmain hsetup
    hmain="$("$PROJECT_DIR/collect.sh" --help 2>&1)"
    hsetup="$("$PROJECT_DIR/collect.sh" setup --help 2>&1)"
    if grep -qi 'json' <<<"$hsetup" && ! grep -q -- '--csv' <<<"$hmain" \
       && ! grep -q -- '--csv' <<<"$hsetup"; then
        t_pass
    else
        t_fail "help still references --csv or omits JSON"
    fi
}

# =====================================================================
#  INSTANCE NAMING TESTS  (offline; exercise omnilog_gui directly)
# =====================================================================
#  Instances used to be labelled PCRF1/PCRF2 from digits dug out of the
#  hostname, falling back to counting. With several instances of one app
#  that produced names nobody could map back to a real machine. They are
#  now named after the box, so these guard the rule and its fallbacks.
# =====================================================================

run_naming() {
    want_tag naming || return 0
    printf "\n${B}== Instance naming tests (offline) ==${X}\n"

    local py
    py="$(command -v python3 || command -v python || true)"
    if [[ -z "$py" ]]; then
        t_start "TN: instance naming"
        t_skip "python3 not installed"
        return 0
    fi

    # Shared harness: import the GUI, point it at a scratch config dir, and
    # replay the labelling rule job_discover() applies (that loop itself
    # needs live SSH, so the rule is exercised, not the ssh plumbing).
    local harness
    harness=$(cat <<'PYEOF'
import json, os, sys, tempfile
sys.path.insert(0, PROJECT)
import omnilog_gui as G
tmp = tempfile.mkdtemp(prefix="omnilog_naming_")
G.SCRIPT_DIR = tmp
G.CONFIG_DIR = os.path.join(tmp, "config")
os.makedirs(G.CONFIG_DIR)
G.WORKER_USER = None

def label_all(proposals, host_hostname):
    # Calls the REAL rule, so a change to job_discover's labelling is caught
    # here rather than passing against a copy of the old logic.
    G.label_instances(proposals, host_hostname)
    return [(p["category"], p["server"]) for p in proposals]
PYEOF
)

    # ---------- TN1: several instances of one app ----------
    t_start "TN1: multiple PCRFs are named after their own hosts"
    local out
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
got = label_all([{"category": "PCRF", "host": "10.0.0.1"},
                 {"category": "PCRF", "host": "10.0.0.2"},
                 {"category": "PCRF", "host": "10.0.0.3"}],
                {"10.0.0.1": "alepopcrf1", "10.0.0.2": "alepopcrf2",
                 "10.0.0.3": "alepopcrf3"})
print(got == [("PCRF", "alepopcrf1"), ("PCRF", "alepopcrf2"),
              ("PCRF", "alepopcrf3")] and "RESULT_OK" or "RESULT_BAD %s" % (got,))
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi

    # ---------- TN2: one box, several apps ----------
    # The old trailing-digit rule read the HOST's number, so a box called
    # alepoapp02 running three apps reported PCRF2 / AAA2 / RM2 -- three
    # "instance 2"s where there was one of each.
    t_start "TN2: one host running 3 apps names all 3 rows after that host"
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
got = label_all([{"category": "PCRF", "host": "10.0.0.9"},
                 {"category": "AAA", "host": "10.0.0.9"},
                 {"category": "RM", "host": "10.0.0.9"}],
                {"10.0.0.9": "alepoapp02"})
want = [("PCRF", "alepoapp02"), ("AAA", "alepoapp02"), ("RM", "alepoapp02")]
print(got == want and "RESULT_OK" or "RESULT_BAD %s" % (got,))
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi

    # ---------- TN3: fallbacks ----------
    t_start "TN3: no hostname falls back to numbering; duplicates stay distinct"
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
a = label_all([{"category": "PCRF", "host": "1.1.1.1"},
               {"category": "PCRF", "host": "1.1.1.2"}], {})
b = label_all([{"category": "PCRF", "host": "2.2.2.1"},
               {"category": "PCRF", "host": "2.2.2.2"}],
              {"2.2.2.1": "pcrf", "2.2.2.2": "pcrf"})
c = label_all([{"category": "PCRF", "host": "3.3.3.1"}],
              {"3.3.3.1": "alepopcrf1.core.example.net"})
ok = (a == [("PCRF", "PCRF1"), ("PCRF", "PCRF2")]
      and b == [("PCRF", "pcrf"), ("PCRF", "PCRF1")]
      and c == [("PCRF", "alepopcrf1")])
print(ok and "RESULT_OK" or "RESULT_BAD %s %s %s" % (a, b, c))
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi

    # ---------- TN4: hostnames.conf is written and MERGED ----------
    # Discovery already runs `hostname -s`; it must persist what it learned,
    # and a later partial discovery must not blank hosts it did not visit.
    t_start "TN4: save_hostnames writes, and merges instead of clobbering"
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
G.save_hostnames({"10.0.0.1": "alepopcrf1", "10.0.0.2": "alepopcrf2"})
G.save_hostnames({"10.0.0.3": "alepoaaa1"})
got = G.parse_hostnames()
want = {"10.0.0.1": "alepopcrf1", "10.0.0.2": "alepopcrf2",
        "10.0.0.3": "alepoaaa1"}
print(got == want and G.save_hostnames({}) == 0
      and "RESULT_OK" or "RESULT_BAD %s" % (got,))
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi

    # ---------- TN5: apply_discovered ----------
    t_start "TN5: apply_discovered is per-app unique and refreshes in place"
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
open(os.path.join(G.CONFIG_DIR, "inventory.txt"), "w").write("")
rows = [{"category": "PCRF", "server": "alepopcrf1", "host": "10.0.0.1",
         "user": "alepo", "port": "22", "path": "/l/pcrf",
         "pattern": "*.log", "password": ""},
        {"category": "AAA", "server": "alepopcrf1", "host": "10.0.0.1",
         "user": "alepo", "port": "22", "path": "/l/aaa",
         "pattern": "*.log", "password": ""}]
drp = os.path.join(G.CONFIG_DIR, "discovered_rows.json")
json.dump(rows, open(drp, "w"))
a1 = G.apply_discovered()
names = [(r["category"], r["server"]) for r in G.parse_inventory()]
rows[0]["path"] = "/l/pcrf/corrected"
json.dump(rows, open(drp, "w"))
a2 = G.apply_discovered()
inv = G.parse_inventory()
paths = [r["path"] for r in inv if r["category"] == "PCRF"]
ok = (names == [("PCRF", "alepopcrf1"), ("AAA", "alepopcrf1")]
      and a1[:2] == (2, 0) and a2[:2] == (0, 1)
      and len(inv) == 2 and paths == ["/l/pcrf/corrected"])
print(ok and "RESULT_OK" or "RESULT_BAD %s %s %s %s" % (names, a1, a2, paths))
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi
    # ---------- TN6: shell noise must not become a hostname ----------
    # run_cmd() merges stderr into stdout, so `ssh host 'hostname -s'` returns
    # whatever the remote login scripts printed first. A real install reported
    # "/etc/bashrc: line 95: PROMPT_COMMAND: readonly variable" as the name of
    # two of its PCRFs. `2>/dev/null` cannot fix it -- that noise is emitted
    # before the command runs -- so the answer is picked out by shape.
    t_start "TN6: a noisy remote bashrc does not become the server name"
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
noise = "/etc/bashrc: line 95: PROMPT_COMMAND: readonly variable"
ok = (G.clean_hostname(noise + "\nalepopcrf1\n") == "alepopcrf1"
      and G.clean_hostname("-bash: warning: setlocale\nalepoaaa2\n") == "alepoaaa2"
      and G.clean_hostname(noise + "\n") == ""
      and G.clean_hostname("") == ""
      and not G.valid_hostname(noise)
      and not G.valid_hostname("two words")
      and not G.valid_hostname("a/b")
      and G.valid_hostname("alepopcrf1")
      and G.valid_hostname("pcrf-primary"))
print(ok and "RESULT_OK" or "RESULT_BAD")
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi

    # ---------- TN7: garbage never stored, and existing garbage ignored ----
    t_start "TN7: noise is never written, and an install with it self-heals"
    out="$("$py" - <<PYEOF 2>&1
PROJECT = "$PROJECT_DIR"
$harness
noise = "/etc/bashrc: line 95: PROMPT_COMMAND: readonly variable"
G.save_hostnames({"10.0.0.1": noise, "10.0.0.2": "alepopcrf2"})
a = G.parse_hostnames()
hp = os.path.join(G.CONFIG_DIR, "hostnames.conf")
open(hp, "w").write("10.0.0.9|" + noise + "\n10.0.0.8|alepopcrf8\n")
b = G.parse_hostnames()
# and a label that would become a directory name must never carry a slash
props = [{"category": "PCRF", "host": "10.0.0.1"},
         {"category": "PCRF", "host": "10.0.0.2"}]
G.label_instances(props, {"10.0.0.1": noise, "10.0.0.2": "alepopcrf2"})
c = [(p["category"], p["server"]) for p in props]
ok = (a == {"10.0.0.2": "alepopcrf2"}
      and b == {"10.0.0.8": "alepopcrf8"}
      and c == [("PCRF", "PCRF1"), ("PCRF", "alepopcrf2")])
print(ok and "RESULT_OK" or "RESULT_BAD %s %s %s" % (a, b, c))
PYEOF
)"
    if grep -q RESULT_OK <<<"$out"; then t_pass; else t_fail "$out"; fi
}

# =====================================================================
#  INTEGRATION TESTS  (require SSH access to TEST_HOST)
# =====================================================================

run_integration() {
    want_tag integration || return 0
    printf "\n${B}== Integration tests (host: ${TEST_HOST}) ==${X}\n"

    if ! can_reach_test_host; then
        printf "  ${Y}SKIP all integration tests (cannot reach $TEST_HOST)${X}\n"
        SKIP=$((SKIP+15))
        return 0
    fi

    # ---------- T14: setup <file.json> against the real host (full path) ----------
    t_start "T14: setup <file.json> imports inventory rows with right format"
    local d
    d="$(fresh_install t14)"
    pushd "$d" >/dev/null

    cat > inv.json <<EOF
{
  "site": "testcust",
  "ssh": { "user": "${TEST_USER}", "port": ${TEST_PORT} },
  "hosts": [ { "host": "${TEST_HOST}", "apps": ["AAA"] } ]
}
EOF
    timeout 30 ./collect.sh setup inv.json >tc14.log 2>&1
    local row
    row="$(grep -E "^AAA\|" config/inventory.txt | head -1)"
    if [[ "$row" == "AAA|AAA|${TEST_HOST}|${TEST_USER}|${TEST_PORT}|/home/alepo/alepoaaa/Logs|"* ]] \
       && grep -qx "CUSTOMER_NAME=testcust" config/local_env.conf; then
        t_pass
    else
        t_fail "row or local_env not as expected" "got: $row"
    fi
    popd >/dev/null

    # ---------- T15: ssh-config generates isolated key ----------
    t_start "T15: ssh-config generates isolated key at .ssh/id_logcollect"
    d="$(fresh_install t15)"
    _seed_local_env "$d" testcust
    cat >> "$d/config/inventory.txt" <<EOF
AAA|AAA|${TEST_HOST}|${TEST_USER}|${TEST_PORT}|/home/alepo/alepoaaa/Logs|Server_*.log
EOF
    pushd "$d" >/dev/null
    echo y | timeout 60 ./collect.sh ssh-config >tc15.log 2>&1
    if [[ -f .ssh/id_logcollect && -f .ssh/id_logcollect.pub ]]; then
        t_pass
    else
        t_fail "isolated key not created"
    fi
    popd >/dev/null

    # ---------- T16: ssh-config verifies passwordless access ----------
    t_start "T16: ssh-config verifies passwordless against real host"
    if grep -qE "Keys      : copied=1  failed=0  verified=1  unverified=0" "$d/tc15.log"; then
        t_pass
    else
        t_fail "verification summary missing" "last log line: $(tail -1 "$d/tc15.log")"
    fi

    # ---------- T16b: ssh-config also verifies the remote LOG PATH ----------
    t_start "T16b: ssh-config verifies remote log path with isolated key"
    if grep -qE "Paths     : ok=1  missing=0  var_unresolved=0  host_down=0" "$d/tc15.log" \
       && grep -q "All hosts AND paths ready for collection" "$d/tc15.log"; then
        t_pass
    else
        t_fail "path verification line missing" "tail: $(tail -10 "$d/tc15.log")"
    fi

    # ---------- T17: ssh-config reuses existing key on second run ----------
    t_start "T17: ssh-config reuses existing key (doesn't overwrite)"
    pushd "$d" >/dev/null
    local orig_sha
    orig_sha="$(sha256sum .ssh/id_logcollect | awk '{print $1}')"
    echo y | timeout 60 ./collect.sh ssh-config >tc17.log 2>&1
    local new_sha
    new_sha="$(sha256sum .ssh/id_logcollect | awk '{print $1}')"
    if [[ "$orig_sha" == "$new_sha" ]] && grep -q "Using existing key" tc17.log; then
        t_pass
    else
        t_fail "key changed or 'Using existing key' not logged"
    fi
    popd >/dev/null

    # ---------- T18: start Path 1 (manual) end-to-end ----------
    t_start "T18: start Path 1 fetches from real host"
    # 2-min window in the recent past to actually hit some files
    {
        echo 1                   # Path 1
        echo                     # categories: default 'all'
        echo                     # date default today
        echo                     # start time default
        echo                     # end time default
        echo y                   # include actively-growing logs (-T)
        echo y                   # proceed
    } | timeout 180 "$d/collect.sh" start >"$d/tc18.log" 2>&1
    # 180s allows for fetch + auto-slice on a real host (slice is the new
    # tail step in cmd_start as of 2026-05-25)
    # Just check it didn't blow up and produced an output directory
    if [[ -d "$d/logs/testcust" ]] && find "$d/logs/testcust" -mindepth 1 -maxdepth 2 -type d -name 'MANUAL_*' | grep -q .; then
        t_pass
    else
        t_fail "no MANUAL_* output dir created" "tail: $(tail -3 "$d/tc18.log")"
    fi

    # ---------- T19: start Path 2 (symptom) writes SUGGESTED_DIAGNOSTICS.txt ----------
    t_start "T19: start Path 2 writes SUGGESTED_DIAGNOSTICS.txt"
    # Pick symptom #5 = "RADIUS authentication failure ..." (APPS=AAA only).
    # T15's sandbox has only AAA configured, so this is the only symptom
    # in the current set that maps cleanly to one app + actually fetches.
    {
        echo 2                   # Path 2 (symptom-driven)
        echo 5                   # symptom #5: RADIUS ... (APPS=AAA)
        echo                     # date default
        echo                     # start time default
        echo                     # end time default
        echo y                   # include actively-growing logs (-T)
        echo y                   # proceed
    } | timeout 180 "$d/collect.sh" start >"$d/tc19.log" 2>&1
    local diag_file
    diag_file="$(find "$d/logs/testcust" -name SUGGESTED_DIAGNOSTICS.txt | head -1)"
    if [[ -f "$diag_file" ]] && \
       grep -q "RADIUS authentication failure" "$diag_file" && \
       grep -q "Take PCAP for additional troubleshooting" "$diag_file"; then
        t_pass
    else
        t_fail "missing or empty SUGGESTED_DIAGNOSTICS.txt" \
               "head: $(head -20 "$diag_file" 2>/dev/null)"
    fi

    # ---------- T20: setup --manage per-host multi-select (interactive editor) ----------
    t_start "T20: setup --manage per-host onboards AAA + BILLING for one host"
    local d20
    d20="$(fresh_install t20)"
    pushd "$d20" >/dev/null
    {
        echo 1                          # manage menu: Add Log Source (interactive)
        echo "$TEST_HOST"               # IP
        echo "3,20"                     # multi-select: AAA (3) + BILLING (20)
        echo                            # no custom apps
        echo Y                          # accept AAA (catalog path verified)
        echo                            # SSH user for AAA: accept default (alepo)
        echo Y                          # accept BILLING
        echo                            # SSH user for BILLING: accept default (alepo)
        echo                            # blank IP -> finish IP loop
        echo y                          # final write
        echo q                          # quit menu
    } | timeout 45 ./collect.sh setup --manage >tc20.log 2>&1
    local row_count
    row_count=$(grep -cE '^(AAA|BILLING)\|' config/inventory.txt)
    if (( row_count == 2 )); then
        t_pass
    else
        t_fail "expected 2 rows for AAA + BILLING, got $row_count" \
               "tail: $(tail -8 tc20.log)"
    fi
    popd >/dev/null

    # ---------- T21: setup --manage per-host multi-select end-to-end ----------
    t_start "T21: setup --manage onboards AAA + BILLING for one host"
    local d21
    d21="$(fresh_install t21)"
    pushd "$d21" >/dev/null
    {
        echo 1                          # manage menu: Add Log Source (interactive)
        echo "$TEST_HOST"               # IP
        echo "3,20"                     # multi-select: AAA (3) + BILLING (20)
        echo                            # no custom apps
        echo Y                          # accept AAA (catalog path verified)
        echo                            # SSH user for AAA: accept default (alepo)
        echo Y                          # accept BILLING
        echo                            # SSH user for BILLING: accept default (alepo)
        echo                            # blank IP -> finish IP loop
        echo y                          # final write
        echo q                          # quit menu
    } | timeout 45 ./collect.sh setup --manage >tc21.log 2>&1
    local aaa_row billing_row
    aaa_row=$(grep -cE '^AAA\|AAA\|'"$TEST_HOST"'\|' config/inventory.txt)
    billing_row=$(grep -cE '^BILLING\|BILLING\|'"$TEST_HOST"'\|' config/inventory.txt)
    if (( aaa_row == 1 && billing_row == 1 )); then
        t_pass
    else
        t_fail "expected 1 AAA + 1 BILLING, got aaa=$aaa_row billing=$billing_row" \
               "tail: $(tail -8 tc21.log)"
    fi
    popd >/dev/null

    # ---------- T21b: --manage per-host aborts cleanly when first IP is blank ----------
    t_start "T21b: setup --manage aborts cleanly when first IP is blank"
    local d21b
    d21b="$(fresh_install t21b)"
    pushd "$d21b" >/dev/null
    {
        echo 1                          # manage menu: Add Log Source
        echo                            # blank IP -> should abort gracefully
        echo q                          # quit menu
    } | timeout 30 ./collect.sh setup --manage >tc21b.log 2>&1
    if grep -q 'unbound variable' tc21b.log; then
        t_fail "regression: 'unbound variable' resurfaced on empty WIZ_HOST_APPS"
    elif grep -q 'No hosts entered' tc21b.log; then
        t_pass
    else
        t_fail "expected clean 'No hosts entered. Aborting' message" \
               "tail: $(tail -8 tc21b.log)"
    fi
    popd >/dev/null

    # ---------- T21c: --manage per-host rejects garbage in IP field ----------
    t_start "T21c: setup --manage re-prompts on invalid IP/hostname"
    local d21c
    d21c="$(fresh_install t21c)"
    pushd "$d21c" >/dev/null
    {
        echo 1                          # manage menu: Add Log Source
        echo '9 PCRF 1 /home/alepo/pcrf/Logs alepo:22'   # paste of catalog row -> reject
        echo                            # blank IP -> abort cleanly
        echo q                          # quit menu
    } | timeout 30 ./collect.sh setup --manage >tc21c.log 2>&1
    if grep -q 'Not a valid IP or hostname' tc21c.log && \
       grep -q 'No hosts entered' tc21c.log; then
        t_pass
    else
        t_fail "expected validation reject + clean abort" \
               "tail: $(tail -10 tc21c.log)"
    fi
    popd >/dev/null

    # ---------- T21g: --manage save default is Y (don't lose work on blank Enter) ----------
    t_start "T21g: setup --manage save prompt defaults to Y (Enter saves)"
    local d21g
    d21g="$(fresh_install t21g)"
    pushd "$d21g" >/dev/null
    {
        echo 1                          # manage menu: Add Log Source
        echo "$TEST_HOST"               # IP
        echo "3"                        # multi-select: AAA only
        echo                            # no custom apps
        echo Y                          # accept AAA config
        echo                            # SSH user default
        echo                            # blank IP -> finish loop
        echo                            # BLANK final write -> should DEFAULT TO Y AND SAVE
        echo q                          # quit menu
    } | timeout 30 ./collect.sh setup --manage >tc21g.log 2>&1
    # Pass if the row got written to inventory.txt (i.e., default Y took effect).
    if grep -qE "^AAA\|AAA\|${TEST_HOST}\|" config/inventory.txt 2>/dev/null; then
        t_pass
    else
        t_fail "blank-Enter at save prompt aborted instead of saving (default-N regression)" \
               "tail: $(tail -10 tc21g.log)"
    fi
    popd >/dev/null

    # ---------- T22: symptom with orphan apps is warned and skipped ----------
    t_start "T22: symptom with orphan apps shows 'NOT deployed here' WARN"
    # Reuse t15's installation (AAA-only inventory). Symptom #1 (eSIM ...)
    # references APPS=ASE,WSO2 -- neither is deployed in this sandbox, so
    # the resolver should list both as orphans and the run aborts with
    # exit 3 ("None of the symptom's apps are in this customer's inventory").
    {
        echo 2                          # Path 2
        echo 1                          # symptom #1: eSIM / pSIM ... (APPS=ASE,WSO2)
    } | timeout 30 "$d/collect.sh" start >"$d/tc22.log" 2>&1
    if grep -q "NOT deployed here, will skip" "$d/tc22.log" && \
       grep -qE "ASE|WSO2" "$d/tc22.log"; then
        t_pass
    else
        t_fail "expected WARN naming ASE/WSO2, not found" "tail: $(tail -8 "$d/tc22.log")"
    fi

    # ---------- T24: empty window reports no_files in summary ----------
    t_start "T24: empty-window fetch reports no_files (not success) in summary"
    # Use t15 install which has AAA configured. Pick a window guaranteed
    # to have zero matches (1970) so we exercise the no_files code path.
    # Use -T=n so the 1970 window REALLY catches nothing (-T would
    # otherwise still pull active logs whose filename_ts >= 1970).
    {
        echo 1                          # Path 1
        echo                            # all categories
        echo 1970-01-01                 # start date
        echo 00:00                      # start time
        echo                            # end date: default to start date
        echo 00:05                      # end time
        echo n                          # do NOT include actively-growing (need empty result)
        echo y                          # proceed
    } | timeout 30 "$d/collect.sh" start >"$d/tc24.log" 2>&1
    if grep -q 'hosts=1  ok=0  partial=0  no_files=1  failed=0  files=0' "$d/tc24.log" && \
       grep -q 'No files matched on any category' "$d/tc24.log"; then
        t_pass
    else
        t_fail "summary did not report no_files=1" \
               "tail: $(tail -5 "$d/tc24.log")"
    fi

    # ---------- T23: actual log files arrive after Path 1 fetch ----------
    t_start "T23: Path 1 actually downloads files (>=1 file in output dir)"
    # Use the t15 install which has AAA configured and a verified path on real host.
    # Discover a date that actually has AAA log activity so the window
    # filter catches something. Validates the fetcher really pulls bytes.
    local active_date
    active_date=$(ssh -o BatchMode=yes -o ConnectTimeout=10 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -p "$TEST_PORT" "${TEST_USER}@${TEST_HOST}" \
        'find /home/alepo/alepoaaa/Logs -maxdepth 1 -type f -printf "%TY-%Tm-%Td\n" 2>/dev/null | sort -u | tail -1')
    if [[ -z "$active_date" ]]; then
        t_skip "no AAA logs on host to test against"
        return 0
    fi
    {
        echo 1                          # Path 1
        echo                            # all categories
        echo "$active_date"             # start date
        echo "00:00"                    # start time
        echo                            # end date: default to start date
        echo "23:59"                    # end time
        echo y                          # include actively-growing logs (-T)
        echo y                          # proceed
    } | timeout 300 "$d/collect.sh" start >"$d/tc23.log" 2>&1
    # 300s: T23 uses 00:00-23:59 window which catches the full active
    # AAA Server log (~200 MB) and auto-slice walks all 2M+ lines.
    # Match T23's unique 00:00-23:59 window suffix so we don't pick up
    # T18's MANUAL_ dir (which uses default last-hour window).
    local our_dir file_count
    our_dir="$(find "$d/logs/testcust" -maxdepth 1 -type d -name 'MANUAL_*_0000-2359' | head -1)"
    if [[ -n "$our_dir" ]]; then
        file_count="$(find "$our_dir" -type f | wc -l)"
        if (( file_count >= 1 )); then
            t_pass
        else
            t_fail "no files downloaded into $our_dir" "tail: $(tail -5 "$d/tc23.log")"
        fi
    else
        t_fail "T23's MANUAL_* dir not created" "tail: $(tail -5 "$d/tc23.log")"
    fi

    # ---------- T25: slice against a real fetched dir ----------
    t_start "T25: slice command creates SLICE_<window>/ subdir with sliced files"
    local py
    py="$(command -v python3 || command -v python || true)"
    if [[ -z "$py" ]]; then
        t_skip "python3 not installed"
    elif [[ -z "$our_dir" ]]; then
        t_skip "no T23 run dir to slice from"
    else
        # Pick a narrow window inside T23's broad 00:00-23:59 fetch. T23 already
        # discovered active_date for AAA. The active log keeps writing all day,
        # so a 5-minute window during high activity will produce a non-empty
        # slice. We use the host's real "now" remote time.
        local remote_hhmm remote_to
        remote_hhmm="$(ssh -o BatchMode=yes -o ConnectTimeout=10 \
            -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -p "$TEST_PORT" "${TEST_USER}@${TEST_HOST}" \
            'date "+%H:%M:00"' 2>/dev/null)"
        # Build a 5-minute past window ending at remote_hhmm
        local start_min end_min
        end_min=$(date -d "$active_date $remote_hhmm" '+%s' 2>/dev/null)
        if [[ -n "$end_min" ]]; then
            start_min=$((end_min - 300))
            local from_str to_str
            from_str=$(date -d "@$start_min" '+%Y-%m-%d %H:%M:%S')
            to_str=$(date -d "@$end_min" '+%Y-%m-%d %H:%M:%S')
            "$d/collect.sh" slice "$our_dir" --from "$from_str" --to "$to_str" \
                >"$d/tc25.log" 2>&1
            local rc=$?
            # Derive the slice subdir name the same way the slicer does.
            local from_yMd from_HM to_HM expected_subdir
            from_yMd=$(date -d "$from_str" '+%Y%m%d')
            from_HM=$(date -d "$from_str" '+%H%M')
            to_HM=$(date -d "$to_str" '+%H%M')
            expected_subdir="$our_dir/SLICE_${from_yMd}_${from_HM}-${to_HM}"
            # Accept rc=0 (sliced something) or rc=3 (nothing in window).
            # Either way, the slice subdir should exist.
            if (( rc == 0 || rc == 3 )) && [[ -d "$expected_subdir" ]]; then
                t_pass
            else
                t_fail "slice failed (rc=$rc) or slice dir missing at $expected_subdir" \
                       "tail: $(tail -8 "$d/tc25.log")"
            fi
        else
            t_skip "couldn't compute remote test window"
        fi
    fi
}

# =====================================================================
#  Main
# =====================================================================

main() {
    printf "${B}OmniLog Analyzer -- test suite${X}\n"
    printf "  Project   : %s\n" "$PROJECT_DIR"
    printf "  Workspace : %s\n" "$WORK_DIR"
    printf "  Test host : %s@%s:%s\n" "$TEST_USER" "$TEST_HOST" "$TEST_PORT"
    if (( ${#TAGS[@]} > 0 )); then
        printf "  Tags      : %s\n" "${TAGS[*]}"
    fi

    run_static
    run_unit
    run_json
    run_naming
    run_integration

    printf "\n${B}== Summary ==${X}\n"
    printf "  PASS: %s%d%s   FAIL: %s%d%s   SKIP: %s%d%s\n" \
        "$G" "$PASS" "$X" "$R" "$FAIL" "$X" "$Y" "$SKIP" "$X"
    if (( FAIL > 0 )); then
        printf "  Failed: %s\n" "${FAILED[*]}"
        exit 1
    fi
    printf "  ${G}All tests passed.${X}\n"
}

main
