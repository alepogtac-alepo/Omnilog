#!/usr/bin/env bash
# =====================================================================
#  collect.sh  -  OmniLog Analyzer entrypoint
#  Unified Log Collection for Faster Troubleshooting.
# =====================================================================
#  Subcommands:
#    setup <file.json>     Import this customer's inventory from JSON.
#    ssh-config            Generate isolated SSH key + push to all hosts.
#    start                 Collect logs (manual app pick or symptom-driven).
#
#  Constraints:
#    - Pure bash + coreutils + openssh. No yaml, no python, no internet.
#    - Files use LF line endings only.
#    - All configuration files are pipe-delimited and parsed with awk.
# =====================================================================
set -u
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${SCRIPT_DIR}/config"
CATALOG_FILE="${CONFIG_DIR}/catalog.conf"
INVENTORY_FILE="${CONFIG_DIR}/inventory.txt"
LOCAL_ENV_FILE="${CONFIG_DIR}/local_env.conf"
SYMPTOMS_FILE="${CONFIG_DIR}/symptoms.conf"
FETCH_SCRIPT="${SCRIPT_DIR}/fetch_logs.sh"
JSON2INV_AWK="${SCRIPT_DIR}/lib/json2inv.awk"

# Isolated SSH key for THIS deployment. Lives inside the script dir so
# it's never confused with the engineer's personal ~/.ssh keys, and so
# each customer monitoring node has its own keypair (security boundary).
SSH_KEY_DIR="${SCRIPT_DIR}/.ssh"
SSH_KEY="${SSH_KEY_DIR}/id_logcollect"

# Customer identity + SSH defaults, loaded from $LOCAL_ENV_FILE.
# Populated by load_local_env(); written by write_local_env().
CUSTOMER_NAME=""; CUSTOMER_DISPLAY=""; ENVIRONMENT=""
DEFAULT_SSH_USER=""; DEFAULT_SSH_PORT=""; OUTPUT_ROOT=""
# Retention policy: keep N days of collected logs; older MANUAL_* /
# DIAG_* dirs auto-pruned at the start of every `start` run. Empty
# (or 0) = retention disabled (no auto-prune).
LOG_RETENTION_DAYS=""

# ---------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_RESET=$'\e[0m'; C_RED=$'\e[31m'; C_GREEN=$'\e[32m'
    C_YELLOW=$'\e[33m'; C_BLUE=$'\e[34m'; C_CYAN=$'\e[36m'; C_BOLD=$'\e[1m'
else
    C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""
    C_BLUE=""; C_CYAN=""; C_BOLD=""
fi
log_info()  { printf "%s[INFO]%s  %s\n" "$C_BLUE"   "$C_RESET" "$*"; }
log_ok()    { printf "%s[ OK ]%s  %s\n" "$C_GREEN"  "$C_RESET" "$*"; }
log_warn()  { printf "%s[WARN]%s  %s\n" "$C_YELLOW" "$C_RESET" "$*"; }
log_err()   { printf "%s[ERR ]%s  %s\n" "$C_RED"    "$C_RESET" "$*" >&2; }
hr()        { printf "%s%s%s\n" "$C_CYAN" \
              "----------------------------------------------------------------------" \
              "$C_RESET"; }

# Brand banner. Printed once at the top of every invocation by main()
# so the engineer always sees the product name + tagline before any
# subcommand output. Subcommands themselves don't reprint it.
brand_banner() {
    printf "%s======================================================================%s\n" "$C_CYAN" "$C_RESET"
    printf "  %sOmniLog Analyzer%s\n" "$C_BOLD" "$C_RESET"
    printf "  %sUnified Log Collection for Faster Troubleshooting.%s\n" "$C_CYAN" "$C_RESET"
    printf "%s======================================================================%s\n" "$C_CYAN" "$C_RESET"
}

# Trim leading/trailing whitespace
_trim() { printf '%s' "$1" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g'; }

# Yes/no prompt with default ("y" or "n")
yes_no() {
    local prompt="$1" default="${2:-n}" ans
    if [[ "$default" == "y" ]]; then
        printf "%s [Y/n]: " "$prompt" >&2
    else
        printf "%s [y/N]: " "$prompt" >&2
    fi
    read -r ans
    if [[ -z "$ans" ]]; then
        [[ "$default" == "y" ]]
        return $?
    fi
    [[ "$ans" =~ ^[Yy]$ ]]
}

read_with_default() {
    local prompt="$1" default="$2" var
    if [[ -n "$default" ]]; then
        printf "%s [%s]: " "$prompt" "$default" >&2
    else
        printf "%s: " "$prompt" >&2
    fi
    read -r var
    [[ -z "$var" ]] && var="$default"
    printf '%s' "$var"
}

read_required() {
    local prompt="$1" var
    while true; do
        printf "%s: " "$prompt" >&2
        read -r var
        if [[ -n "$var" ]]; then
            printf '%s' "$var"
            return 0
        fi
        log_warn "Required - please enter a value."
    done
}

# Accept IPv4 dotted-quad (each octet 0-255) or a DNS-style hostname/FQDN
# (alnum, dots, hyphens; no leading/trailing hyphen per label). Rejects
# slashes, spaces, colons, and any other punctuation -- catches the
# common L1 mistake of pasting a catalog row or a user@host:port string
# into the host prompt.
_valid_host() {
    local h="$1"
    if [[ "$h" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        local IFS=. o
        for o in $h; do (( o >= 0 && o <= 255 )) || return 1; done
        return 0
    fi
    [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

# Unix username: letters, digits, _, -, $; first char must be letter or _.
# Bounds match useradd(8) / NAME_REGEX defaults.
_valid_user() {
    [[ "$1" =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,31}\$?$ ]]
}

# TCP port: integer in [1, 65535].
_valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 ))
}

# Absolute remote path: must start with `/`, OR start with `$VAR/` /
# `$VAR` (resolved on the remote at ssh-config time per existing
# convention -- see wiz_onboard_app). Rejects relative paths and the
# common L1 mistake of typing `~/logs` (tilde isn't expanded by ssh in
# non-interactive mode).
_valid_remote_path() {
    local p="$1"
    [[ "$p" == /* || "$p" =~ ^\$[A-Za-z_][A-Za-z0-9_]*(/.*)?$ ]]
}

# App ID convention: catalog.conf uses [A-Z][A-Z0-9_]* (e.g. AAA, PCRF,
# PMSS_RATING). Mirror that for custom apps so they live alongside
# catalog entries cleanly. Lowercase tokens get uppercased by the caller.
_valid_app_id() {
    [[ "$1" =~ ^[A-Z][A-Z0-9_]*$ ]]
}

# ---------------------------------------------------------------------
# local_env.conf  -  single-customer identity for this deployment
# ---------------------------------------------------------------------
# Returns 0 if file exists and was loaded; 1 otherwise.
load_local_env() {
    [[ -f "$LOCAL_ENV_FILE" ]] || return 1
    local key val line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="$(_trim "$line")"
        [[ -z "$line" ]] && continue
        key="${line%%=*}"; val="${line#*=}"
        key="$(_trim "$key")"; val="$(_trim "$val")"
        # Strip surrounding double-quotes if present (portable; ${v:1:-1} breaks on bash < 4.2)
        val="${val#\"}"; val="${val%\"}"
        case "$key" in
            CUSTOMER_NAME)      CUSTOMER_NAME="$val" ;;
            CUSTOMER_DISPLAY)   CUSTOMER_DISPLAY="$val" ;;
            ENV|ENVIRONMENT)    ENVIRONMENT="$val" ;;
            DEFAULT_SSH_USER)   DEFAULT_SSH_USER="$val" ;;
            DEFAULT_SSH_PORT)   DEFAULT_SSH_PORT="$val" ;;
            OUTPUT_ROOT)        OUTPUT_ROOT="$val" ;;
            LOG_RETENTION_DAYS) LOG_RETENTION_DAYS="$val" ;;
        esac
    done < "$LOCAL_ENV_FILE"
    [[ -z "$OUTPUT_ROOT" ]] && OUTPUT_ROOT="${SCRIPT_DIR}/logs"
    return 0
}

write_local_env() {
    mkdir -p "$CONFIG_DIR"
    {
        printf '# =====================================================================\n'
        printf '# local_env.conf  -  identity of THIS customer monitoring node\n'
        printf '# =====================================================================\n'
        printf '# Written automatically by `collect.sh setup <file.json>` from the\n'
        printf '# JSON file (site / ssh / env / retention_days). Do not hand-edit.\n'
        printf '# Format: KEY=value (one per line). Lines starting with # are ignored.\n'
        printf '# =====================================================================\n\n'
        printf 'CUSTOMER_NAME=%s\n'      "$CUSTOMER_NAME"
        printf 'CUSTOMER_DISPLAY=%s\n'   "$CUSTOMER_DISPLAY"
        printf 'ENV=%s\n'                "$ENVIRONMENT"
        printf 'DEFAULT_SSH_USER=%s\n'   "$DEFAULT_SSH_USER"
        printf 'DEFAULT_SSH_PORT=%s\n'   "$DEFAULT_SSH_PORT"
        printf 'OUTPUT_ROOT=%s\n'        "${OUTPUT_ROOT:-${SCRIPT_DIR}/logs}"
        printf '# Auto-prune older collected logs at the start of every `start` run.\n'
        printf '# Empty or 0 = retention disabled (logs accumulate forever).\n'
        printf 'LOG_RETENTION_DAYS=%s\n' "${LOG_RETENTION_DAYS:-}"
    } > "$LOCAL_ENV_FILE"
    log_ok "Wrote $LOCAL_ENV_FILE"
}

require_local_env() {
    if ! load_local_env; then
        log_err "Not configured yet. Run:  ./collect.sh setup"
        exit 2
    fi
    # The file existing is NOT enough. A GUI Settings toggle creates
    # local_env.conf to store its one key, so the file can be present while
    # carrying no identity at all -- which used to sail through this check and
    # then silently collapse OUTPUT_ROOT/<customer> to OUTPUT_ROOT/.
    if [[ -z "$CUSTOMER_NAME" ]]; then
        log_err "config/local_env.conf exists but CUSTOMER_NAME is not set."
        log_err "  Collected runs would lose their per-customer folder."
        log_err "  Fix: re-run 'Set up new hosts' in the GUI (it now fills in"
        log_err "  the missing keys), or add CUSTOMER_NAME=<site> to the file."
        exit 2
    fi
}

# ---------------------------------------------------------------------
# symptoms.conf parser  -  issue -> APPS + DIAGNOSTICS
# ---------------------------------------------------------------------
# After symptoms_load:
#   SYMPTOM_ORDER     = (issue1, issue2, ...) in file order
#   SYMPTOM_APPS[i]   = "AAA,PCRF"
#   SYMPTOM_DIAGS[i]  = free-form engineer-facing instruction text
#
# DIAGNOSTICS used to be a list of canned keys (threaddump/gdb_process/
# heap_dump/tcpdump). It now carries the full guidance text written by
# the engineer who curates the file -- giving them flexibility to
# describe app-specific or vendor-specific diagnostics without code
# changes. A line whose first character is whitespace is treated as a
# continuation of the previous KEY=VAL.
declare -A SYMPTOM_APPS
declare -A SYMPTOM_DIAGS
SYMPTOM_ORDER=()

symptoms_load() {
    if [[ ! -f "$SYMPTOMS_FILE" ]]; then
        return 1
    fi
    # Reset (allows re-loading without stale state)
    SYMPTOM_ORDER=()
    local k
    for k in "${!SYMPTOM_APPS[@]}";  do unset 'SYMPTOM_APPS[$k]';  done
    for k in "${!SYMPTOM_DIAGS[@]}"; do unset 'SYMPTOM_DIAGS[$k]'; done

    local current="" last_key=""
    local line trimmed key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        # Strip trailing CR (in case of CRLF) but keep leading whitespace
        line="${line%$'\r'}"
        trimmed="${line#"${line%%[![:space:]]*}"}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
        [[ -z "$trimmed" ]] && continue
        [[ "${trimmed:0:1}" == "#" ]] && continue

        if [[ "$trimmed" =~ ^\[ISSUE:[[:space:]]*(.*)\][[:space:]]*$ ]]; then
            current="$(_trim "${BASH_REMATCH[1]}")"
            SYMPTOM_ORDER+=("$current")
            SYMPTOM_APPS[$current]=""
            SYMPTOM_DIAGS[$current]=""
            last_key=""
            continue
        fi
        [[ -z "$current" ]] && continue

        # Continuation: original line starts with whitespace AND there is a previous key
        if [[ "$line" =~ ^[[:space:]] ]] && [[ -n "$last_key" ]]; then
            case "$last_key" in
                APPS)        SYMPTOM_APPS[$current]="${SYMPTOM_APPS[$current]} ${trimmed}" ;;
                DIAGNOSTICS) SYMPTOM_DIAGS[$current]="${SYMPTOM_DIAGS[$current]} ${trimmed}" ;;
            esac
            continue
        fi

        if [[ "$trimmed" == *=* ]]; then
            key="${trimmed%%=*}"; val="${trimmed#*=}"
            key="$(_trim "$key")"; val="$(_trim "$val")"
            case "$key" in
                APPS)        SYMPTOM_APPS[$current]="$val";  last_key="APPS" ;;
                DIAGNOSTICS) SYMPTOM_DIAGS[$current]="$val"; last_key="DIAGNOSTICS" ;;
                *) log_warn "symptoms.conf: unknown key '$key' in [ISSUE: $current]" ;;
            esac
        fi
    done < "$SYMPTOMS_FILE"

    if (( ${#SYMPTOM_ORDER[@]} == 0 )); then
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------
# Usage / help
# ---------------------------------------------------------------------
usage() {
    cat <<'EOF'
collect.sh  -  OmniLog Analyzer entrypoint
              Unified Log Collection for Faster Troubleshooting.

Usage:
  collect.sh <subcommand> [args...]

Subcommands:
  setup <file.json>            Onboard this customer from an inventory
                               JSON file (primary path). Expands every
                               (host, app) into config/inventory.txt using
                               catalog defaults; reads the site name + SSH
                               defaults from the file -- NO interactive
                               prompts, NO customer questions. NO SSH
                               happens here (pure offline data entry).
                                 --view    print current config and exit
                                 --manage  interactive add/edit/delete
                                           (support-only inventory editor)

  ssh-config                   Generate an isolated ed25519 keypair for
                               this deployment, push it to every host
                               in config/inventory.txt, AND verify each
                               remote log path with the new key. Run
                               this once after setup and again any time
                               you add/change inventory rows.

  start                        Collect logs. Two paths inside:
                                 1) Pick applications manually.
                                 2) Pick by current symptom (guided).

  slice <run-dir>              Local post-collection slicing. Walks an
        --from "YYYY-MM-DD HH:MM:SS"  already-downloaded run dir, applies
        --to   "YYYY-MM-DD HH:MM:SS"  per-file timestamp rules from
                               config/slicer.conf, writes <file>.slice
                               companions with only the lines whose
                               embedded timestamp is in [--from,--to].
                               Multi-line stack traces inherit the
                               previous timestamped line's window.
                               .gz files are handled transparently
                               (output is plain text). Originals are
                               never modified. A one-line summary (files
                               / lines in / lines kept) prints at the end.

  filter <run-dir>             Field/correlation filter over a run dir.
         --session V             Pull the records (whole multi-line blocks)
         --msisdn  V             for a Session-Id, MSISDN, or thread. MSISDN
         --thread  V             is matched plain in PCRF_*.log and in hex
         --match   REGEX         form in diameter.log automatically.
         --correlate           With --correlate, expands an MSISDN/thread
                               match out to every record sharing the same
                               Session-Id (full request/response + stats).
                               Writes <file>.filter under FILTER_<stamp>/
                               plus FILTER_SUMMARY.txt. Field patterns live
                               in config/filters.conf (tunable per app).

  gui [--port N]               Web GUI (open from your desktop browser).
  tui                          Interactive terminal console (no browser).
  discover [--hosts A,B]       Auto-detect apps + log paths on hosts from
           [--apply]           their login env; --apply merges results
                               into config/inventory.txt.
                               (gui/tui/discover pick the best python on
                               this host automatically; 2.6 minimum.)

  -h, --help, help             Show this help.

Files:
  config/local_env.conf   customer identity + SSH defaults (single-customer)
  config/catalog.conf     application catalog (defaults)
  config/inventory.txt    this customer's host/app mapping (from `setup`)
  config/symptoms.conf    symptom -> apps + diagnostic suggestions
  logs/<CUSTOMER>/...     collected logs (MANUAL_* or DIAG_* per run)
EOF
}

# ---------------------------------------------------------------------
# Catalog parsing utilities
# ---------------------------------------------------------------------
require_catalog() {
    if [[ ! -f "$CATALOG_FILE" ]]; then
        log_err "Catalog file not found: $CATALOG_FILE"
        exit 2
    fi
}

# Strip parenthesized notes, trim, uppercase, spaces/hyphens -> underscore.
normalize_app_name() {
    local raw="$1"
    raw="$(printf '%s' "$raw" | sed -E 's/[[:space:]]*\([^)]*\)//g')"
    raw="$(_trim "$raw")"
    raw="$(printf '%s' "$raw" | tr '[:lower:]' '[:upper:]')"
    raw="$(printf '%s' "$raw" | tr ' -' '__')"
    printf '%s' "$raw"
}

# Look up an inventory token in the catalog.
# Strategy: (1) exact APP_ID, (2) any ALIAS, (3) strip optional _<digits>$ and retry.
# Prints the matching catalog line (pipe-delimited, trimmed) on stdout.
lookup_app_in_catalog() {
    local query="$1"
    local q_norm
    q_norm="$(normalize_app_name "$query")"

    _find_in_catalog() {
        local needle="$1"
        # BEGIN{OFS="|"} so $0 stays pipe-delimited after we trim fields.
        awk -F'|' -v q="$needle" '
            BEGIN { OFS = "|" }
            /^[[:space:]]*(#|$)/ { next }
            {
                for (i=1; i<=NF; i++) {
                    sub(/^[[:space:]]+/, "", $i)
                    sub(/[[:space:]]+$/, "", $i)
                }
                if ($1 == q) { print; exit }
                n = split($6, aliases, /,[[:space:]]*/)
                for (i=1; i<=n; i++) {
                    sub(/^[[:space:]]+/, "", aliases[i])
                    sub(/[[:space:]]+$/, "", aliases[i])
                    if (aliases[i] == q) { print; exit }
                }
            }
        ' "$CATALOG_FILE"
    }

    local hit
    hit="$(_find_in_catalog "$q_norm")"
    if [[ -n "$hit" ]]; then printf '%s\n' "$hit"; return 0; fi

    local q_stripped
    q_stripped="$(printf '%s' "$q_norm" | sed -E 's/_?[0-9]+$//')"
    if [[ -n "$q_stripped" && "$q_stripped" != "$q_norm" ]]; then
        hit="$(_find_in_catalog "$q_stripped")"
        if [[ -n "$hit" ]]; then printf '%s\n' "$hit"; return 0; fi
    fi
    return 1
}

# Resolve a token to canonical fields. Outputs 4 lines: app_id, log_dir,
# patterns, owner. Returns 1 if not in catalog.
resolve_inventory_token() {
    local token="$1" hit
    local app_id log_dir patterns owner sudo aliases notes
    if hit="$(lookup_app_in_catalog "$token")"; then
        IFS='|' read -r app_id log_dir patterns owner sudo aliases notes <<< "$hit"
        printf '%s\n%s\n%s\n%s\n' \
            "$(_trim "$app_id")" "$(_trim "$log_dir")" \
            "$(_trim "$patterns")" "$(_trim "$owner")"
        return 0
    fi
    return 1
}

# ---------------------------------------------------------------------
# SSH helpers (used by setup + ssh-config)
# ---------------------------------------------------------------------
# accept-new needs OpenSSH >= 7.6; older clients (RHEL 5/6) reject the
# option and EVERY ssh call fails. Detect once, fall back to 'no'.
# (Same detection fetch_logs.sh already uses.)
if ssh -o StrictHostKeyChecking=accept-new -G localhost >/dev/null 2>&1; then
    STRICT_HKC="accept-new"
else
    STRICT_HKC="no"
fi
SSH_OPTS_BASE=( -o BatchMode=yes -o ConnectTimeout=10
               -o "StrictHostKeyChecking=${STRICT_HKC}"
               -o UserKnownHostsFile=/dev/null
               -o LogLevel=ERROR )

# Build SSH_OPTS dynamically. If the isolated key exists (ssh-config
# has been run), use ONLY that key (IdentitiesOnly=yes). If not, fall
# back to whatever ssh would normally try (system keys in ~/.ssh,
# ssh-agent) so first-time setup can still verify paths on hosts the
# engineer already has manual SSH access to.
build_ssh_opts() {
    SSH_OPTS=( "${SSH_OPTS_BASE[@]}" )
    if [[ -f "$SSH_KEY" ]]; then
        SSH_OPTS+=( -o IdentitiesOnly=yes -i "$SSH_KEY" )
    fi
}
# Initial value (may be rebuilt later when SSH_KEY appears mid-run).
build_ssh_opts

ssh_probe() {
    local user="$1" host="$2" port="$3"
    build_ssh_opts
    ssh "${SSH_OPTS[@]}" -p "$port" "${user}@${host}" 'echo OK' \
        </dev/null >/dev/null 2>&1
}

ssh_get_var() {
    local user="$1" host="$2" port="$3" var="$4"
    build_ssh_opts
    ssh "${SSH_OPTS[@]}" -p "$port" "${user}@${host}" \
        "printf '%s' \"\${$var:-}\"" </dev/null 2>/dev/null
}

ssh_test_dir() {
    local user="$1" host="$2" port="$3" path="$4"
    # Quote the remote path; escape single quotes inside it.
    local q
    q="${path//\'/\'\\\'\'}"
    build_ssh_opts
    ssh "${SSH_OPTS[@]}" -p "$port" "${user}@${host}" \
        "test -d '$q'" </dev/null 2>/dev/null
}

# Expand $VARs in a path via remote env. Echoes resolved path on stdout.
# Returns 1 if any $VAR comes back empty (unset on remote).
resolve_remote_path() {
    local user="$1" host="$2" port="$3" path="$4"
    if [[ "$path" != *'$'* ]]; then
        printf '%s' "$path"
        return 0
    fi
    local -a vars=()
    local v
    while read -r v; do
        [[ -n "$v" ]] && vars+=("${v#\$}")
    done < <(printf '%s\n' "$path" | grep -oE '\$[A-Za-z_][A-Za-z0-9_]*' | sort -u)
    local resolved="$path" var val
    for var in "${vars[@]}"; do
        val="$(ssh_get_var "$user" "$host" "$port" "$var")"
        if [[ -z "$val" ]]; then
            return 1
        fi
        resolved="${resolved//\$$var/$val}"
    done
    printf '%s' "$resolved"
}

# ---------------------------------------------------------------------
# ssh-config  -  generate isolated keypair + push to inventory hosts
# ---------------------------------------------------------------------
# Key lives at $SSH_KEY (inside the script dir, NOT in ~/.ssh).
# Each customer monitoring node gets its own keypair -- never shared.
# Reads the host list from $INVENTORY_FILE (no ip-list-file argument).
cmd_ssh_config() {
    require_local_env
    # Args: optional explicit targets ("user@host:port" or bare "host", e.g.
    # the one-shot setup chain for IP-only hosts) plus an optional -y/--yes to
    # skip the confirmation prompt (used when run non-interactively, e.g. from
    # the GUI). Already-keyed hosts then verify with no password; a brand-new
    # host still needs an interactive password push from the CLI.
    local assume_yes=0 PASS_FILE=""
    local -a extra_targets=()
    local _a
    for _a in "$@"; do
        case "$_a" in
            -y|--yes)        assume_yes=1 ;;
            --pass-file=*)   PASS_FILE="${_a#*=}" ;;
            *)               extra_targets+=( "$_a" ) ;;
        esac
    done
    # Non-interactive key push (e.g. triggered from the GUI): read the host
    # password from PASS_FILE via sshpass. Needs sshpass installed.
    local -a SSHPASS=()
    if [[ -n "$PASS_FILE" ]]; then
        if command -v sshpass >/dev/null 2>&1 && [[ -r "$PASS_FILE" ]]; then
            SSHPASS=( sshpass -f "$PASS_FILE" )
        else
            log_warn "sshpass not available (or pass-file unreadable) -- key push will need a manual/CLI password."
        fi
    fi
    if [[ ! -f "$INVENTORY_FILE" ]] && (( ${#extra_targets[@]} == 0 )); then
        log_err "Inventory not found: $INVENTORY_FILE"
        log_err "Run:  ./collect.sh setup   first."
        exit 2
    fi
    local bin
    for bin in ssh ssh-keygen; do
        if ! command -v "$bin" >/dev/null 2>&1; then
            log_err "Required command not found: $bin"
            exit 2
        fi
    done

    hr
    printf "%s%s%s\n" "$C_BOLD" "ssh-config — isolated keypair for ${CUSTOMER_NAME}" "$C_RESET"
    hr

    mkdir -p "$SSH_KEY_DIR" && chmod 700 "$SSH_KEY_DIR"
    if [[ -f "$SSH_KEY" ]]; then
        log_info "Using existing key: $SSH_KEY"
    else
        # Prefer ed25519; old OpenSSH (< 6.5, e.g. RHEL 5/6) doesn't know
        # it ("unknown key type ed25519") -> fall back to rsa 4096.
        log_info "Generating new keypair at $SSH_KEY ..."
        if ssh-keygen -t ed25519 -f "$SSH_KEY" -N '' -q \
                -C "logcollect@${CUSTOMER_NAME}-monitoring" 2>/dev/null; then
            log_ok "Generated $SSH_KEY (ed25519)"
        else
            log_warn "ed25519 unsupported by this OpenSSH -- falling back to rsa-4096"
            ssh-keygen -t rsa -b 4096 -f "$SSH_KEY" -N '' -q \
                -C "logcollect@${CUSTOMER_NAME}-monitoring"
        fi
        if [[ ! -f "$SSH_KEY" || ! -f "${SSH_KEY}.pub" ]]; then
            log_err "Key generation failed -- cannot continue."
            log_err "  Try manually: ssh-keygen -t rsa -b 4096 -f $SSH_KEY -N ''"
            exit 2
        fi
        chmod 600 "$SSH_KEY"
        log_ok "Generated $SSH_KEY"
    fi

    # Distinct (host, user, port) tuples from inventory.txt PLUS any
    # explicit targets passed by the caller.
    local -a targets=()
    declare -A seen
    local row stripped f1 f2 host user port rest key
    if [[ -f "$INVENTORY_FILE" ]]; then
        while IFS= read -r row; do
            stripped="${row%%#*}"
            stripped="$(_trim "$stripped")"
            [[ -z "$stripped" ]] && continue
            IFS='|' read -r f1 f2 host user port rest <<< "$stripped"
            host="$(_trim "$host")"; user="$(_trim "$user")"; port="$(_trim "$port")"
            [[ -z "$host" ]] && continue
            key="${user}@${host}:${port}"
            if [[ -z "${seen[$key]:-}" ]]; then
                seen[$key]=1
                targets+=("$key")
            fi
        done < "$INVENTORY_FILE"
    fi

    # Fold in explicit targets. Normalise a bare "host" into
    # "<default_user>@host:<default_port>" so dedupe keys line up.
    local t
    for t in ${extra_targets[*]+"${extra_targets[@]}"}; do
        t="$(_trim "$t")"
        [[ -z "$t" ]] && continue
        if [[ "$t" != *@* ]]; then
            t="${DEFAULT_SSH_USER:-alepo}@${t}:${DEFAULT_SSH_PORT:-22}"
        elif [[ "$t" != *:* ]]; then
            t="${t}:${DEFAULT_SSH_PORT:-22}"
        fi
        if [[ -z "${seen[$t]:-}" ]]; then
            seen[$t]=1
            targets+=("$t")
        fi
    done

    if (( ${#targets[@]} == 0 )); then
        log_err "No hosts found (inventory empty and no hosts passed)."
        exit 2
    fi

    hr
    log_info "Public key to be distributed:"
    printf "  %s\n" "$(cat "${SSH_KEY}.pub")"
    hr
    log_info "Hosts (${#targets[@]} unique):"
    printf "  %s\n" "${targets[@]}"
    hr
    if (( assume_yes == 0 )) && \
       ! yes_no "Proceed with ssh-copy-id to each host (passwords prompted)?" "n"; then
        log_warn "Aborted by user."
        exit 0
    fi

    # When invoked non-interactively (--yes, e.g. from the GUI) AND sshpass is
    # not available, there is no way to supply a password -- so force BatchMode
    # to FAIL FAST instead of blocking forever on the password prompt. An
    # interactive operator (no --yes) keeps the normal prompt so they can type.
    local -a push_opts=()
    if (( ${#SSHPASS[@]} == 0 )) && (( assume_yes == 1 )); then
        push_opts+=( -o BatchMode=yes -o ConnectTimeout=10 )
        log_warn "Non-interactive + no sshpass: key push will fail fast (it"
        log_warn "cannot type a password). Use the GUI 'Set up new hosts' (it"
        log_warn "pushes the key without sshpass) or install sshpass for CLI."
    fi
    local t copied=0 failed=0
    for t in "${targets[@]}"; do
        user="${t%%@*}"
        local rest_t="${t#*@}"
        host="${rest_t%%:*}"
        port="${rest_t##*:}"
        hr
        log_info "Host: ${user}@${host}:${port}"
        if ssh_probe "$user" "$host" "$port"; then
            log_ok "Key already works on ${host} -- skipping copy"
            copied=$((copied+1))
            continue
        fi
        # Portable install: old ssh-copy-id (RHEL 5/6) can't handle -p/-o
        # ("Bad port ..."), so append the key over plain ssh instead.
        # ssh prompts for the password once per host.
        if "${SSHPASS[@]+"${SSHPASS[@]}"}" ssh -p "$port" \
                -o "StrictHostKeyChecking=${STRICT_HKC}" \
                -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
                ${push_opts[*]+"${push_opts[@]}"} \
                ${SSHPASS[*]+-o PreferredAuthentications=password -o PubkeyAuthentication=no} \
                "${user}@${host}" \
                'umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys' \
                < "${SSH_KEY}.pub"; then
            log_ok "Key installed on ${host}"
            copied=$((copied+1))
        else
            log_err "Key install failed for ${host} (wrong password / ssh blocked?)"
            failed=$((failed+1))
        fi
    done

    hr
    log_info "Verifying passwordless SSH (using $SSH_KEY) ..."
    local verified=0 unverified=0
    declare -A reachable
    for t in "${targets[@]}"; do
        user="${t%%@*}"; rest_t="${t#*@}"; host="${rest_t%%:*}"; port="${rest_t##*:}"
        if ssh_probe "$user" "$host" "$port"; then
            printf "  %s+%s %s\n" "$C_GREEN" "$C_RESET" "$t"
            verified=$((verified+1))
            reachable["$t"]=1
        else
            printf "  %sx%s %s   (prompts or unreachable)\n" "$C_RED" "$C_RESET" "$t"
            unverified=$((unverified+1))
        fi
    done

    # ---- Path verification pass (per inventory row) ----
    # For every inventory row whose host is reachable, probe the remote
    # log directory using the isolated key. Three outcomes:
    #   +  exists
    #   x  missing (cd failed on remote)
    #   ?  $VAR in path did not resolve (remote env doesn't export it)
    # Soft fail: we don't abort; instead the final summary tells the
    # engineer which row(s) to fix in setup -> option 2.
    hr
    printf "%s%s%s\n" "$C_BOLD" "Verifying remote log paths" "$C_RESET"
    printf "  Legend:  %s+%s found    %sx%s missing/unreachable    %s?%s \$VAR unresolved on remote\n" \
        "$C_GREEN" "$C_RESET" "$C_RED" "$C_RESET" "$C_YELLOW" "$C_RESET"
    hr
    local row stripped cat server inv_host inv_user inv_port inv_path _rest
    local resolved status
    local path_ok=0 path_missing=0 path_vars_unresolved=0 path_host_down=0
    local -a fix_hints=()
    # No inventory file yet (e.g. IP-only setup before discovery has run):
    # nothing to path-verify -- keys are pushed and discovery comes next.
    if [[ ! -f "$INVENTORY_FILE" ]]; then
        log_info "No inventory rows yet -- skipping path verification (run discovery to populate apps)."
    else
    while IFS= read -r row; do
        stripped="${row%%#*}"
        stripped="$(_trim "$stripped")"
        [[ -z "$stripped" ]] && continue
        [[ "$stripped" == *'|'* ]] || continue
        IFS='|' read -r cat server inv_host inv_user inv_port inv_path _rest <<< "$stripped"
        cat="$(_trim "$cat")"; inv_host="$(_trim "$inv_host")"
        inv_user="$(_trim "$inv_user")"; inv_port="$(_trim "$inv_port")"
        inv_path="$(_trim "$inv_path")"
        local rkey="${inv_user}@${inv_host}:${inv_port}"
        if [[ -z "${reachable[$rkey]:-}" ]]; then
            printf "  %sx%s %-10s %-15s %s   (host not reachable)\n" \
                "$C_RED" "$C_RESET" "$cat" "$inv_host" "$inv_path"
            path_host_down=$((path_host_down+1))
            fix_hints+=("${cat} @ ${inv_host}:${inv_port}: host unreachable (check port / firewall, or edit row)")
            continue
        fi
        # Resolve $VAR via remote shell if needed.
        resolved="$inv_path"
        if [[ "$inv_path" == *'$'* ]]; then
            if ! resolved="$(resolve_remote_path "$inv_user" "$inv_host" "$inv_port" "$inv_path")"; then
                printf "  %s?%s %-10s %-15s %s   (\$VAR not exported in remote ~/.bashrc)\n" \
                    "$C_YELLOW" "$C_RESET" "$cat" "$inv_host" "$inv_path"
                path_vars_unresolved=$((path_vars_unresolved+1))
                fix_hints+=("${cat} @ ${inv_host}: \$VAR in '${inv_path}' unresolved on remote")
                continue
            fi
        fi
        if ssh_test_dir "$inv_user" "$inv_host" "$inv_port" "$resolved"; then
            if [[ "$resolved" == "$inv_path" ]]; then
                printf "  %s+%s %-10s %-15s %s\n" \
                    "$C_GREEN" "$C_RESET" "$cat" "$inv_host" "$resolved"
            else
                printf "  %s+%s %-10s %-15s %s   (resolved from %s)\n" \
                    "$C_GREEN" "$C_RESET" "$cat" "$inv_host" "$resolved" "$inv_path"
            fi
            path_ok=$((path_ok+1))
        else
            printf "  %sx%s %-10s %-15s %s   (path missing on remote)\n" \
                "$C_RED" "$C_RESET" "$cat" "$inv_host" "$resolved"
            path_missing=$((path_missing+1))
            fix_hints+=("${cat} @ ${inv_host}: path '${resolved}' missing on remote")
        fi
    done < "$INVENTORY_FILE"
    fi   # end: inventory present -> path verification

    hr
    printf "%sSummary:%s\n" "$C_BOLD" "$C_RESET"
    printf "  Keys      : copied=%d  failed=%d  verified=%d  unverified=%d\n" \
        "$copied" "$failed" "$verified" "$unverified"
    printf "  Paths     : ok=%d  missing=%d  var_unresolved=%d  host_down=%d\n" \
        "$path_ok" "$path_missing" "$path_vars_unresolved" "$path_host_down"
    hr
    if (( ${#fix_hints[@]} > 0 )); then
        log_warn "Rows to fix in setup -> option 2 (Edit inventory rows):"
        local h
        for h in "${fix_hints[@]}"; do printf "    - %s\n" "$h"; done
        hr
    fi
    if (( unverified == 0 )) && (( path_missing == 0 )) && \
       (( path_vars_unresolved == 0 )) && (( path_host_down == 0 )); then
        log_ok "All hosts AND paths ready for collection."
        printf "%s[ NEXT ]%s  Run a collection:\n" "$C_BOLD" "$C_RESET"
        printf "           ./collect.sh start\n"
    else
        log_warn "Some rows need attention. Fix them, then re-run ./collect.sh ssh-config."
        printf "%s[ NEXT ]%s  ./collect.sh setup   (option 2 to edit any broken rows)\n" "$C_BOLD" "$C_RESET"
        printf "%s[ THEN ]%s  ./collect.sh ssh-config   (re-verify)\n" "$C_BOLD" "$C_RESET"
    fi
    hr
}

# =====================================================================
#  setup wizard
# =====================================================================
# Wizard state (globals)
declare -A WIZ_HOST_APPS
WIZ_PENDING_ROWS=()
# Hosts to drive ssh-config + discovery against (from HOST records in the
# JSON). Covers app-less "IP-only" hosts as well as hosts that do list apps.
WIZ_DISCOVER_HOSTS=()
WIZ_LEARNED=()
WIZ_INVENTORY_RAW=""
WIZ_CUSTOMER_ID=""
WIZ_CUSTOMER_NAME=""
WIZ_ENV=""
WIZ_USER=""
WIZ_PORT=""

# Count of hosts collected so far. Empty associative arrays trip
# `set -u` in bash 5.x when expanded via ${#arr[@]} or ${!arr[@]},
# so we gate the expansion with the ${arr[*]+s} set-test.
_wiz_host_count() {
    local n=0
    [[ "${WIZ_HOST_APPS[*]+s}" == s ]] && n=${#WIZ_HOST_APPS[@]}
    printf '%s' "$n"
}

# ---------- Phase B: inventory input ----------
# Identity + SSH defaults now come from the JSON file (see cmd_setup_json),
# NOT from interactive customer prompts. The only interactive inventory
# path left is the support-only per-host editor below, reached via
# `setup --manage`.

# Print every APP_ID from catalog.conf as a numbered 4-column list.
# Returns the array of app IDs via a side-effect (sets WIZ_CAT_PICKLIST).
WIZ_CAT_PICKLIST=()
wiz_print_catalog_picker() {
    WIZ_CAT_PICKLIST=()
    while IFS= read -r app; do
        [[ -n "$app" ]] && WIZ_CAT_PICKLIST+=("$app")
    done < <(awk -F'|' '
        /^[[:space:]]*(#|$)/ { next }
        { gsub(/^ +| +$/,"",$1); print $1 }
    ' "$CATALOG_FILE")
    local n=${#WIZ_CAT_PICKLIST[@]}
    local cols=4
    local rows=$(( (n + cols - 1) / cols ))
    local r c idx
    log_info "Available applications (from catalog.conf):" >&2
    for ((r=0; r<rows; r++)); do
        printf "  " >&2
        for ((c=0; c<cols; c++)); do
            idx=$(( c * rows + r ))
            if (( idx < n )); then
                printf "%3d) %-17s" "$((idx+1))" "${WIZ_CAT_PICKLIST[$idx]}" >&2
            fi
        done
        printf "\n" >&2
    done
}

# Per-host mode: enter IP, multi-select the apps on that host in one go
# (e.g. "1,3,5" or "all"), then walk each picked app through onboarding
# (path / patterns / save). Faster than one-pick-then-onboard for hosts
# running many apps.
#
# NOTE: no SSH probing here. Remote reachability + path verification is
# done by `./collect.sh ssh-config` once the isolated key is installed.
# This keeps `setup` an offline data-entry step (no surprise password
# prompts, no fallback to engineer's ~/.ssh/ keys).
wiz_collect_per_host() {
    hr
    log_info "Per-host mode. For each IP:"
    log_info "  1. Type the host IP (or hostname)"
    log_info "  2. Pick all apps on that host at once (e.g. 1,3,5 or 'all')"
    log_info "  3. Wizard walks each picked app: confirm path / patterns / save"
    log_info "Enter blank IP to finish. SSH/path checks run later in ssh-config."
    hr
    while true; do
        local ip
        printf "IP (blank to finish): " >&2
        read -r ip
        ip="$(printf '%s' "$ip" | tr -d '[:space:]')"
        [[ -z "$ip" ]] && break
        if ! _valid_host "$ip"; then
            log_warn "Not a valid IP or hostname: '$ip'"
            log_warn "  Expected e.g. 10.0.0.1 or app-srv-01.customer.local"
            continue
        fi

        # Mark host as seen so the dedupe check below doesn't fire empty.
        # Apps recorded inline go straight to WIZ_PENDING_ROWS via wiz_onboard_app,
        # so we leave WIZ_HOST_APPS[$ip] empty -- wiz_walk_inventory skips it.
        WIZ_HOST_APPS["$ip"]=""

        wiz_print_catalog_picker
        hr >&2

        # Multi-select from the catalog list. Re-prompts on bad input.
        local -a picked_apps=()
        local n=${#WIZ_CAT_PICKLIST[@]}
        while true; do
            local raw
            printf "Pick apps for %s (comma-separated, e.g. 1,3,5 or 'all', blank=skip host): " "$ip" >&2
            read -r raw
            raw="$(_trim "$raw")"
            if [[ -z "$raw" ]]; then
                break
            fi
            # Reuse start_parse_multiselect: prints picked tokens, one per line.
            local -a parsed=()
            if mapfile -t parsed < <(start_parse_multiselect "$raw" "${WIZ_CAT_PICKLIST[@]}") \
                    && (( ${#parsed[@]} > 0 )); then
                picked_apps=("${parsed[@]}")
                break
            fi
            log_warn "Try again: comma-separated numbers (1-${n}), 'all', or blank to skip."
        done

        # Optional: tack on custom apps not in the catalog (rare; e.g. one-off
        # bespoke service the customer runs). Comma-separated names. Re-prompt
        # if any token isn't a valid app ID -- the engineer's typo would
        # otherwise become a permanent catalog row.
        while true; do
            local custom_raw
            printf "Add custom apps not in catalog? (comma-separated names, blank=skip): " >&2
            read -r custom_raw
            custom_raw="$(_trim "$custom_raw")"
            [[ -z "$custom_raw" ]] && break
            local -a custom_tokens=()
            local bad_tokens=""
            local IFS=','
            local tok
            for tok in $custom_raw; do
                tok="$(_trim "$tok")"
                [[ -z "$tok" ]] && continue
                tok="${tok^^}"
                if _valid_app_id "$tok"; then
                    custom_tokens+=("$tok")
                else
                    bad_tokens="${bad_tokens} ${tok}"
                fi
            done
            unset IFS
            if [[ -n "$bad_tokens" ]]; then
                log_warn "Invalid app ID(s):${bad_tokens}"
                log_warn "  Use uppercase letters, digits, underscore. Start with a letter."
                continue
            fi
            picked_apps+=("${custom_tokens[@]}")
            break
        done

        local apps_recorded=0
        if (( ${#picked_apps[@]} == 0 )); then
            log_warn "No apps selected for $ip."
        else
            hr
            log_info "Now configuring ${#picked_apps[@]} app(s) for $ip:"
            log_info "  ${picked_apps[*]}"
            hr
            local token
            for token in "${picked_apps[@]}"; do
                wiz_onboard_app "$ip" "$token"
                apps_recorded=$((apps_recorded+1))
            done
        fi
        if (( apps_recorded == 0 )); then
            log_warn "No apps recorded for $ip."
        else
            log_ok "Done with $ip: $apps_recorded app(s) recorded."
        fi
        WIZ_INVENTORY_RAW+="${ip}	(per-host inline, ${apps_recorded} apps)"$'\n'
        hr
    done
    if (( $(_wiz_host_count) == 0 )); then
        log_err "No hosts entered. Aborting."
        exit 1
    fi
}

# ---------- Phase C: per (host, app) interactive ----------
wiz_onboard_app() {
    local ip="$1" token="$2"
    local app_id log_dir patterns owner
    hr
    printf "%s[%s] %s%s\n" "$C_BOLD" "$ip" "$token" "$C_RESET"

    local resolved
    if resolved="$(resolve_inventory_token "$token")"; then
        app_id="$(printf '%s' "$resolved" | sed -n '1p')"
        log_dir="$(printf '%s' "$resolved" | sed -n '2p')"
        patterns="$(printf '%s' "$resolved" | sed -n '3p')"
        owner="$(printf '%s' "$resolved" | sed -n '4p')"
        log_info "Found ${app_id} in catalog"
        log_info "  default dir : ${log_dir}"
        log_info "  patterns    : ${patterns}"
        log_info "  owner       : ${owner}"
    else
        log_warn "Unknown app: ${token} -- prompting for details"
        app_id="$(printf '%s' "$(normalize_app_name "$token")" | sed -E 's/_?[0-9]+$//')"
        local custom_path custom_pat custom_owner
        while true; do
            custom_path="$(read_required "  Log directory on remote (absolute path, e.g. /var/log/app)")"
            custom_path="$(_trim "$custom_path")"
            if _valid_remote_path "$custom_path"; then break; fi
            log_warn "  Path must be absolute (start with /) or \$VAR. Got: '$custom_path'"
        done
        custom_pat="$(read_with_default "  File patterns (comma-separated)" "*.log")"
        while true; do
            custom_owner="$(read_with_default "  Owner user" "alepo")"
            custom_owner="$(_trim "$custom_owner")"
            if _valid_user "$custom_owner"; then break; fi
            log_warn "  Bad owner username: '$custom_owner'"
        done
        log_dir="$custom_path"
        patterns="$custom_pat"
        owner="$custom_owner"
        local cat_row
        cat_row="$(printf '%s | %s | %s | %s | no | | learned from %s onboarding' \
            "$app_id" "$log_dir" "$patterns" "$owner" "$WIZ_CUSTOMER_ID")"
        WIZ_LEARNED+=("$cat_row")
        log_ok "Will append ${app_id} to catalog.conf at end"
    fi

    # Local-only sanity check on the path. Remote verification (does this
    # directory exist on the customer host?) happens later in `ssh-config`
    # once the isolated key has been installed.
    local resolved_dir="$log_dir"
    if [[ "$resolved_dir" == *'$'* ]]; then
        log_warn "  path contains \$VAR -- will be resolved on the remote at ssh-config time"
    elif [[ "$resolved_dir" != /* ]]; then
        log_warn "  path is not absolute: ${resolved_dir}"
    fi

    local action prompt_str
    prompt_str="Use this configuration?  [Y]es / [e]dit path / [p]atterns / [s]kip: "
    while true; do
        printf "%s" "$prompt_str" >&2
        read -r action
        action="${action:-Y}"
        case "$action" in
            Y|y) break ;;
            E|e)
                local new_path
                while true; do
                    new_path="$(read_required "  New log directory (absolute path)")"
                    new_path="$(_trim "$new_path")"
                    if _valid_remote_path "$new_path"; then break; fi
                    log_warn "  Path must be absolute (start with /) or \$VAR. Got: '$new_path'"
                done
                resolved_dir="$new_path"
                if [[ "$resolved_dir" == *'$'* ]]; then
                    log_warn "  path contains \$VAR -- resolution deferred to ssh-config"
                fi
                ;;
            P|p)
                patterns="$(read_with_default "  Patterns (comma-separated)" "$patterns")"
                ;;
            S|s)
                log_warn "  skipped"
                return 0
                ;;
            *) log_warn "  pick Y, e, p, or s" ;;
        esac
    done

    # Per-row SSH user override. Default is DEFAULT_SSH_USER (typically
    # 'alepo'). Engineer types 'root' for apps whose logs are owned by
    # root and not readable by the default user. The same isolated SSH
    # key is pushed to whatever user@host combinations exist in
    # inventory.txt at ssh-config time; authorization is bounded per-
    # user by which authorized_keys file the key lives in.
    local row_user
    while true; do
        row_user="$(read_with_default "  SSH user (alepo / root / other)" "$WIZ_USER")"
        row_user="$(_trim "$row_user")"
        [[ -z "$row_user" ]] && row_user="$WIZ_USER"
        if _valid_user "$row_user"; then break; fi
        log_warn "  Bad SSH username: '$row_user'"
    done

    # Row format: Category|Server|Host|User|Port|RemotePath|FilePattern
    local row
    row="$(printf '%s|%s|%s|%s|%s|%s|%s' \
        "$app_id" "$token" \
        "$ip" "$row_user" "$WIZ_PORT" \
        "$resolved_dir" "$patterns")"
    WIZ_PENDING_ROWS+=("$row")
    log_ok "  recorded: ${app_id}|${token}|${ip} (ssh user=${row_user})"
}

wiz_walk_inventory() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Per-app onboarding" "$C_RESET"
    hr
    if (( $(_wiz_host_count) == 0 )); then
        log_warn "No hosts in inventory; nothing to onboard."
        return 0
    fi
    local -a ips=()
    local k
    while IFS= read -r k; do ips+=("$k"); done < <(
        for k in "${!WIZ_HOST_APPS[@]}"; do printf '%s\n' "$k"; done | sort -V
    )
    local ip apps token
    for ip in "${ips[@]}"; do
        apps="${WIZ_HOST_APPS[$ip]}"
        local IFS=','
        for token in $apps; do
            token="$(_trim "$token")"
            [[ -z "$token" ]] && continue
            wiz_onboard_app "$ip" "$token"
        done
    done
}

# ---------- Phase E: dedupe + write ----------
wiz_dedupe_rows() {
    if [[ ! -f "$INVENTORY_FILE" ]] || (( ${#WIZ_PENDING_ROWS[@]} == 0 )); then
        return 0
    fi
    # New 7-col format: Category|Server|Host|User|Port|RemotePath|FilePattern
    # Dedupe key = Category|Server|Host|Port|RemotePath  (a row is "the same
    # target"; port matters because the same host can serve multiple ports).
    declare -A existing_keys
    local existing stripped f1 f2 f3 f4 f5 f6 f7 rest
    while IFS= read -r existing; do
        stripped="${existing%%#*}"
        stripped="$(_trim "$stripped")"
        [[ -z "$stripped" ]] && continue
        IFS='|' read -r f1 f2 f3 f4 f5 f6 f7 rest <<< "$stripped"
        existing_keys["${f1}|${f2}|${f3}|${f5}|${f6}"]=1
    done < "$INVENTORY_FILE"

    local -a kept=()
    local row key
    for row in "${WIZ_PENDING_ROWS[@]}"; do
        IFS='|' read -r f1 f2 f3 f4 f5 f6 f7 rest <<< "$row"
        key="${f1}|${f2}|${f3}|${f5}|${f6}"
        if [[ -n "${existing_keys[$key]:-}" ]]; then
            log_warn "  skip duplicate: $key"
        else
            kept+=("$row")
        fi
    done
    WIZ_PENDING_ROWS=("${kept[@]+"${kept[@]}"}")
}

# Merge WIZ_PENDING_ROWS into $INVENTORY_FILE keyed on (Category,Host,Port)
# -- the same "one app instance per host:port" rule the GUI discovery uses.
# An existing row whose key matches a pending row is REPLACED in place
# (refreshing its path/pattern/label) instead of leaving the old row and
# appending a second one. If the file already had >1 row for a key being
# touched, the extras are collapsed to the single pending version. Keys
# NOT present in the pending batch are left exactly as-is (we never drop a
# row we weren't asked to touch). Comments and blank lines are preserved.
# Caller is responsible for backing up the file first. $1 = tag comment
# placed above any brand-new rows that get appended.
_merge_pending_into_inventory() {
    local tag="$1"
    declare -A pend_by_key
    local row a b c d e f g rest key
    for row in ${WIZ_PENDING_ROWS[*]+"${WIZ_PENDING_ROWS[@]}"}; do
        IFS='|' read -r a b c d e f g rest <<< "$row"
        key="$(_trim "$a")|$(_trim "$c")|$(_trim "$e")"
        pend_by_key["$key"]="$row"
    done
    (( ${#pend_by_key[@]} == 0 )) && return 0

    local tmp="${INVENTORY_FILE}.tmp.$$"
    : > "$tmp"
    declare -A pend_emitted
    local refreshed=0 dropped=0 line stripped
    if [[ -f "$INVENTORY_FILE" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            stripped="${line%%#*}"; stripped="$(_trim "$stripped")"
            if [[ -z "$stripped" ]]; then
                printf '%s\n' "$line" >> "$tmp"; continue
            fi
            IFS='|' read -r a b c d e f g rest <<< "$stripped"
            key="$(_trim "$a")|$(_trim "$c")|$(_trim "$e")"
            if [[ -n "${pend_by_key[$key]:-}" ]]; then
                if [[ -z "${pend_emitted[$key]:-}" ]]; then
                    printf '%s\n' "${pend_by_key[$key]}" >> "$tmp"
                    pend_emitted["$key"]=1
                    refreshed=$((refreshed+1))
                else
                    dropped=$((dropped+1))   # collapse extra row for same key
                fi
            else
                printf '%s\n' "$line" >> "$tmp"
            fi
        done < "$INVENTORY_FILE"
    fi
    local appended=0 first=1
    for key in "${!pend_by_key[@]}"; do
        [[ -n "${pend_emitted[$key]:-}" ]] && continue
        if (( first )); then
            printf '\n# --- %s on %s ---\n' "$tag" "$(date)" >> "$tmp"
            first=0
        fi
        printf '%s\n' "${pend_by_key[$key]}" >> "$tmp"
        pend_emitted["$key"]=1
        appended=$((appended+1))
    done
    mv "$tmp" "$INVENTORY_FILE"
    log_ok "Inventory merged: ${appended} new, ${refreshed} refreshed, ${dropped} duplicate row(s) collapsed"
}

wiz_review_and_write() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Review and confirm" "$C_RESET"
    hr
    wiz_dedupe_rows
    local row_count=${#WIZ_PENDING_ROWS[@]}
    local learn_count=${#WIZ_LEARNED[@]}
    log_info "inventory.txt rows to append : $row_count"
    log_info "catalog.conf rows to append : $learn_count"
    hr
    if (( row_count == 0 )) && (( learn_count == 0 )); then
        log_warn "Nothing to write. Done."
        return 0
    fi
    if (( row_count > 0 )); then
        log_info "All ${row_count} inventory.txt row(s) to append:"
        local i
        for ((i=0; i<row_count; i++)); do
            printf "  %s\n" "${WIZ_PENDING_ROWS[$i]}"
            # Pause every 30 rows so engineer can scroll back.
            if (( (i+1) % 30 == 0 )) && (( i+1 < row_count )); then
                printf "  -- press Enter for more (%d remaining) -- " \
                    "$((row_count - i - 1))" >&2
                read -r _
            fi
        done
    fi
    if (( learn_count > 0 )); then
        hr
        log_info "catalog.conf rows to append:"
        local r
        for r in "${WIZ_LEARNED[@]}"; do
            printf "  %s\n" "$r"
        done
    fi
    hr
    if ! yes_no "Save these rows to inventory.txt?" "y"; then
        log_warn "Aborted. No files modified."
        return 0
    fi

    local ts
    ts="$(date '+%Y%m%d_%H%M%S')"
    if [[ -f "$INVENTORY_FILE" ]] && (( row_count > 0 )); then
        cp "$INVENTORY_FILE" "${INVENTORY_FILE}.bak.${ts}"
        log_info "Backup: ${INVENTORY_FILE}.bak.${ts}"
    fi
    if [[ -f "$CATALOG_FILE" ]] && (( learn_count > 0 )); then
        cp "$CATALOG_FILE" "${CATALOG_FILE}.bak.${ts}"
        log_info "Backup: ${CATALOG_FILE}.bak.${ts}"
    fi

    if (( row_count > 0 )); then
        _merge_pending_into_inventory "onboarded ${WIZ_CUSTOMER_ID} (env=${WIZ_ENV})"
    fi

    if (( learn_count > 0 )); then
        {
            printf '\n# --- learned from %s onboarding on %s ---\n' \
                "$WIZ_CUSTOMER_ID" "$(date)"
            local r
            for r in "${WIZ_LEARNED[@]}"; do
                printf '%s\n' "$r"
            done
        } >> "$CATALOG_FILE"
        log_ok "Appended $learn_count row(s) to $CATALOG_FILE"
    fi

    local inv_file="${CONFIG_DIR}/inventory_raw.txt"
    {
        printf '# Customer    : %s (%s)\n' "$WIZ_CUSTOMER_ID" "$WIZ_CUSTOMER_NAME"
        printf '# Environment : %s\n' "$WIZ_ENV"
        printf '# Onboarded   : %s\n' "$(date)"
        printf '# SSH default : %s@<ip>:%s\n' "$WIZ_USER" "$WIZ_PORT"
        printf '# (raw paste below)\n\n'
        printf '%s' "$WIZ_INVENTORY_RAW"
    } > "$inv_file"
    log_ok "Saved inventory: $inv_file"

    if (( row_count > 0 )); then
        hr
        printf "%s[ NEXT ]%s  Now distribute the SSH key:\n" "$C_BOLD" "$C_RESET"
        printf "           ./collect.sh ssh-config\n"
        printf "%s[ THEN ]%s  Run a collection:\n" "$C_BOLD" "$C_RESET"
        printf "           ./collect.sh start\n"
        hr
    fi
}

# Non-interactive committer shared by the JSON importer. Backs up and
# appends WIZ_PENDING_ROWS to inventory.txt and WIZ_LEARNED to
# catalog.conf, tagging each block with $label. Unlike wiz_review_and_write
# it does NOT prompt -- JSON import is meant to run unattended (L1 path).
_commit_inventory_rows() {
    local label="$1"
    local ts; ts="$(date '+%Y%m%d_%H%M%S')"
    local rc=0 lc=0
    [[ "${WIZ_PENDING_ROWS[*]+s}" == s ]] && rc=${#WIZ_PENDING_ROWS[@]}
    [[ "${WIZ_LEARNED[*]+s}"      == s ]] && lc=${#WIZ_LEARNED[@]}

    if (( rc > 0 )) && [[ -f "$INVENTORY_FILE" ]]; then
        cp "$INVENTORY_FILE" "${INVENTORY_FILE}.bak.${ts}"
        log_info "Backup: ${INVENTORY_FILE}.bak.${ts}"
    fi
    if (( lc > 0 )) && [[ -f "$CATALOG_FILE" ]]; then
        cp "$CATALOG_FILE" "${CATALOG_FILE}.bak.${ts}"
        log_info "Backup: ${CATALOG_FILE}.bak.${ts}"
    fi
    if (( rc > 0 )); then
        _merge_pending_into_inventory "$label"
    fi
    if (( lc > 0 )); then
        {
            printf '\n# --- learned from %s on %s ---\n' "$label" "$(date)"
            local r
            for r in "${WIZ_LEARNED[@]}"; do printf '%s\n' "$r"; done
        } >> "$CATALOG_FILE"
        log_ok "Appended $lc row(s) to $CATALOG_FILE"
    fi
}

# Slugify a free-form site name into a filesystem-safe customer id used
# for output dir grouping (logs/<slug>/...) and the SSH key comment.
_site_slug() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]' \
        | sed -E 's/[^a-z0-9_-]+/_/g; s/^_+|_+$//g'
}

# Pick the best python on this host (>= 2.6). Prints its path on stdout;
# returns 1 if none found. Mirrors the selection in main()'s gui/tui/
# discover dispatch so the one-shot setup chain uses the same interpreter.
_pick_python() {
    local cand
    for cand in python3 python2.7 python2.6 python2 python; do
        if command -v "$cand" >/dev/null 2>&1 && \
           "$cand" -c 'import sys; sys.exit(sys.version_info < (2, 6))' \
               >/dev/null 2>&1; then
            command -v "$cand"
            return 0
        fi
    done
    return 1
}

# Run omnilog_gui.py discovery across the inventory's hosts and merge the
# results into inventory.txt in place (--apply). Discovery auto-pulls the
# host list from inventory.txt when --hosts is omitted, and apply_discovered
# refreshes existing rows by (Category,Host,Port) -- so re-running it when a
# server gets new applications adds only the new ones, never duplicates.
# Used by the one-shot setup chain; the standalone `./collect.sh discover`
# path is unchanged.
_run_discovery_apply() {
    # $@ = optional bare hosts to scan. If none are given, discovery pulls
    # its host list from inventory.txt. Explicit hosts are needed for the
    # IP-only flow where no app rows exist yet.
    if [[ ! -f "${SCRIPT_DIR}/omnilog_gui.py" ]]; then
        log_warn "omnilog_gui.py not found next to collect.sh -- skipping discovery."
        return 1
    fi
    local py
    if ! py="$(_pick_python)"; then
        log_warn "No usable python (>= 2.6) found -- skipping discovery."
        log_warn "  You can run it later: ./collect.sh discover --apply"
        return 1
    fi
    local -a dargs=( --discover --apply )
    local nhosts=$#
    if (( nhosts > 0 )); then
        local joined; joined="$(IFS=','; printf '%s' "$*")"
        dargs+=( --hosts "$joined"
                 --ssh-user "${DEFAULT_SSH_USER:-alepo}"
                 --ssh-port "${DEFAULT_SSH_PORT:-22}" )
    fi
    hr
    if (( nhosts > 0 )); then
        log_info "Discovery: scanning ${nhosts} host(s) from setup, merging in place (--apply)"
    else
        log_info "Discovery: scanning inventory hosts, merging in place (--apply)"
    fi
    hr
    "$py" "${SCRIPT_DIR}/omnilog_gui.py" "${dargs[@]}"
}

# =====================================================================
#  setup <file.json>  -  primary onboarding path (non-interactive)
# =====================================================================
# Reads a host-grouped inventory JSON, expands each (host, app) into an
# inventory.txt row via the catalog, and writes local_env.conf from the
# file's own "site"/"ssh"/"env"/"retention_days" -- NO interactive
# customer prompts. Sample shape: config/inventory_sample.json.
cmd_setup_json() {
    local json_file="$1"
    require_catalog
    if [[ ! -f "$json_file" ]]; then
        log_err "JSON file not found: $json_file"
        exit 2
    fi
    if [[ ! -f "$JSON2INV_AWK" ]]; then
        log_err "JSON parser not found: $JSON2INV_AWK"
        exit 2
    fi

    hr
    printf "%s%s%s\n" "$C_BOLD" "Import inventory from JSON" "$C_RESET"
    hr
    log_info "Reading: $json_file"

    # Parse. The awk parser prints "ROW\t..." records on stdout and
    # "ERROR\t<msg>" on stderr with a non-zero exit on any structural
    # problem. We treat any non-zero exit as a hard failure (write nothing).
    local err_out parsed rc
    err_out="$(mktemp)"
    parsed="$(awk -f "$JSON2INV_AWK" "$json_file" 2>"$err_out")"
    rc=$?
    if (( rc != 0 )); then
        log_err "Could not parse JSON inventory: $json_file"
        local tag msg
        while IFS=$'\t' read -r tag msg; do
            [[ "$tag" == "ERROR" ]] && printf "        - %s\n" "$msg" >&2
        done < "$err_out"
        rm -f "$err_out"
        hr
        log_err "Fix the file and retry. Expected shape:"
        log_err "  config/inventory_sample.json"
        exit 2
    fi
    rm -f "$err_out"

    setup_reset_wizard_state
    local site="" jenv="" retention="" duser="" dport=""
    local total=0
    local -a unknown_apps=() bad_paths=()
    local tag host ruser rport app rpath rpat
    local resolved app_id def_dir def_pat fpath fpat
    # Records are unit-separated (0x1f) so empty fields survive (see json2inv.awk).
    while IFS=$'\037' read -r tag host ruser rport app rpath rpat; do
        case "$tag" in
            SITE)      site="$host" ;;
            ENV)       jenv="$host" ;;
            RETENTION) retention="$host" ;;
            SSHUSER)   duser="$host" ;;
            SSHPORT)   dport="$host" ;;
            HOST)
                # Every host announced by the JSON (app-less or not). Recorded
                # so ssh-config + discovery can target it even when it has no
                # app rows. ($host carries the IP for a HOST record.)
                [[ -n "$host" ]] && WIZ_DISCOVER_HOSTS+=("$host")
                ;;
            ROW)
                total=$((total+1))
                # Fall back to file-level SSH defaults (or alepo/22) when a
                # row carries no user/port of its own.
                [[ -z "$ruser" ]] && ruser="${duser:-alepo}"
                [[ -z "$rport" ]] && rport="${dport:-22}"
                if resolved="$(resolve_inventory_token "$app")"; then
                    app_id="$(printf '%s' "$resolved" | sed -n '1p')"
                    def_dir="$(printf '%s' "$resolved" | sed -n '2p')"
                    def_pat="$(printf '%s' "$resolved" | sed -n '3p')"
                    fpath="${rpath:-$def_dir}"
                    fpat="${rpat:-$def_pat}"
                else
                    # Unknown app: only acceptable if the JSON supplies a path
                    # (we then learn it into catalog.conf). Otherwise fail-fast.
                    if [[ -z "$rpath" ]]; then
                        unknown_apps+=("${host}:${app}")
                        continue
                    fi
                    app_id="$(normalize_app_name "$app" | sed -E 's/_?[0-9]+$//')"
                    fpath="$rpath"
                    fpat="${rpat:-*.log}"
                    WIZ_LEARNED+=("$(printf '%s | %s | %s | %s | no | | learned from %s JSON import' \
                        "$app_id" "$fpath" "$fpat" "$ruser" "${site:-json}")")
                fi
                if ! _valid_remote_path "$fpath"; then
                    bad_paths+=("${host}:${app} -> '${fpath}'")
                    continue
                fi
                # Row: Category|Server|Host|User|Port|RemotePath|FilePattern
                WIZ_PENDING_ROWS+=("$(printf '%s|%s|%s|%s|%s|%s|%s' \
                    "$app_id" "$app" "$host" "$ruser" "$rport" "$fpath" "$fpat")")
                ;;
        esac
    done <<< "$parsed"

    # Fail-fast on unknown apps (no path) and invalid paths.
    if (( ${#unknown_apps[@]} > 0 )); then
        hr
        log_err "${#unknown_apps[@]} app(s) not in catalog.conf and no \"path\" given:"
        local u
        for u in "${unknown_apps[@]}"; do printf "        %s\n" "$u" >&2; done
        log_err "Fix: add a \"path\" (and optional \"patterns\") for these apps in"
        log_err "     the JSON, or add them to config/catalog.conf first."
        hr
        exit 2
    fi
    if (( ${#bad_paths[@]} > 0 )); then
        hr
        log_err "${#bad_paths[@]} app(s) have an invalid remote path"
        log_err "(must be absolute, start with / or \$VAR):"
        local b
        for b in "${bad_paths[@]}"; do printf "        %s\n" "$b" >&2; done
        hr
        exit 2
    fi

    # Identity + defaults come from the FILE, not from prompts.
    local site_slug=""
    [[ -n "$site" ]] && site_slug="$(_site_slug "$site")"
    [[ -z "$site_slug" ]] && site_slug="default"
    CUSTOMER_NAME="$site_slug"
    CUSTOMER_DISPLAY="${site:-$site_slug}"
    ENVIRONMENT="${jenv:-prod}"
    DEFAULT_SSH_USER="${duser:-alepo}"
    DEFAULT_SSH_PORT="${dport:-22}"
    if [[ -n "$retention" && "$retention" =~ ^[0-9]+$ ]]; then
        LOG_RETENTION_DAYS="$retention"
    else
        LOG_RETENTION_DAYS=""
    fi
    [[ -z "$OUTPUT_ROOT" ]] && OUTPUT_ROOT="${SCRIPT_DIR}/logs"
    write_local_env

    wiz_dedupe_rows
    local row_count=0
    [[ "${WIZ_PENDING_ROWS[*]+s}" == s ]] && row_count=${#WIZ_PENDING_ROWS[@]}
    local host_count=0
    [[ "${WIZ_DISCOVER_HOSTS[*]+s}" == s ]] && host_count=${#WIZ_DISCOVER_HOSTS[@]}
    hr
    log_info "Site            : ${CUSTOMER_DISPLAY}  (slug: ${CUSTOMER_NAME})"
    log_info "Default SSH      : ${DEFAULT_SSH_USER}@<host>:${DEFAULT_SSH_PORT}"
    log_info "Hosts in file    : ${host_count}"
    log_info "Rows parsed      : ${total}"
    log_info "Rows to write    : ${row_count}  (after de-duplicating existing)"
    hr
    if (( row_count == 0 && host_count == 0 )); then
        log_warn "Nothing to do: no app rows and no hosts found in the JSON."
        return 0
    fi

    if (( row_count > 0 )); then
        _commit_inventory_rows "imported ${CUSTOMER_NAME} from $(basename "$json_file")"
    else
        log_info "No app rows listed -- discovery will populate apps/paths for the ${host_count} host(s)."
    fi

    # SSH targets for hosts named in the JSON (covers IP-only hosts that
    # have no inventory rows yet). ssh-config merges these with whatever it
    # finds in inventory.txt and dedupes.
    local -a host_specs=()
    local _h
    for _h in ${WIZ_DISCOVER_HOSTS[*]+"${WIZ_DISCOVER_HOSTS[@]}"}; do
        host_specs+=("${DEFAULT_SSH_USER}@${_h}:${DEFAULT_SSH_PORT}")
    done

    # ---- One-shot onboarding chain: ssh-config -> discover --apply ----
    # "Run setup once and it does everything." Each step is confirmable so
    # the engineer stays in control: ssh-config prompts for host passwords,
    # and discovery only works once the key is in place (hence this order).
    hr
    printf "%s%s%s\n" "$C_BOLD" "Finish onboarding" "$C_RESET"
    hr
    if yes_no "Push the SSH key to these hosts now (ssh-config)?" "y"; then
        cmd_ssh_config ${host_specs[*]+"${host_specs[@]}"}
        if yes_no "Auto-discover apps & refresh log paths on these hosts now (discover)?" "y"; then
            _run_discovery_apply ${WIZ_DISCOVER_HOSTS[*]+"${WIZ_DISCOVER_HOSTS[@]}"}
        else
            hr
            printf "%s[ LATER ]%s  Discover new/changed apps any time:  ./collect.sh discover --apply\n" \
                "$C_BOLD" "$C_RESET"
        fi
    else
        hr
        printf "%s[ NEXT ]%s  When ready, finish onboarding:\n" "$C_BOLD" "$C_RESET"
        printf "           ./collect.sh ssh-config        # push keys\n"
        printf "           ./collect.sh discover --apply  # auto-find/refresh paths\n"
    fi
    hr
    printf "%s[ DONE ]%s  Collect logs any time:  ./collect.sh start\n" "$C_BOLD" "$C_RESET"
    printf "%s[ TIP  ]%s  When a server gets NEW apps, just re-run:\n" "$C_BOLD" "$C_RESET"
    printf "           ./collect.sh discover --apply   (merges in place, no duplicates)\n"
    hr
}

# ---------- Setup management menu (subsequent runs) ----------
# Read every non-comment, non-blank line from inventory.txt into the
# named array. Each element is the trimmed raw line (still pipe-delimited).
# Caller decides whether to parse fields.
inv_read_rows() {
    local -n _out="$1"
    _out=()
    [[ -f "$INVENTORY_FILE" ]] || return 0
    local line stripped
    while IFS= read -r line || [[ -n "$line" ]]; do
        stripped="${line%%#*}"
        stripped="$(_trim "$stripped")"
        [[ -z "$stripped" ]] && continue
        # Sanity: must contain at least one pipe (otherwise it's noise).
        [[ "$stripped" == *'|'* ]] || continue
        _out+=("$stripped")
    done < "$INVENTORY_FILE"
}

# Print a numbered table of all inventory rows. Caller can use the row
# count returned via stdout's last line (we just print and rely on
# inv_read_rows for the count separately).
inv_print_table() {
    local -a rows=()
    inv_read_rows rows
    local n=${#rows[@]}
    if (( n == 0 )); then
        log_warn "No inventory rows yet."
        return 1
    fi
    local i row cat host user port path
    printf "  %-4s %-10s %-15s %-30s %s\n" "#" "App" "Host" "Path" "User:Port"
    printf "  %-4s %-10s %-15s %-30s %s\n" "----" "---" "----" "----" "----"
    for ((i=0; i<n; i++)); do
        row="${rows[$i]}"
        IFS='|' read -r cat _ host user port path _ <<< "$row"
        cat="$(_trim "$cat")"; host="$(_trim "$host")"; user="$(_trim "$user")"
        port="$(_trim "$port")"; path="$(_trim "$path")"
        printf "  %-4d %-10s %-15s %-30s %s:%s\n" \
            "$((i+1))" "$cat" "$host" "$path" "$user" "$port"
    done
    return 0
}

# Rewrite inventory.txt with one row removed (1-indexed). Preserves
# comments and blank lines. Makes a .bak.<ts> first.
inv_delete_row() {
    local target="$1"
    [[ -f "$INVENTORY_FILE" ]] || { log_err "Inventory not found"; return 1; }
    local ts; ts="$(date '+%Y%m%d_%H%M%S')"
    cp "$INVENTORY_FILE" "${INVENTORY_FILE}.bak.${ts}"
    log_info "Backup: ${INVENTORY_FILE}.bak.${ts}"
    local tmp; tmp="$(mktemp)"
    local idx=0 line stripped
    while IFS= read -r line || [[ -n "$line" ]]; do
        stripped="${line%%#*}"
        stripped="$(_trim "$stripped")"
        if [[ -n "$stripped" && "$stripped" == *'|'* ]]; then
            idx=$((idx+1))
            if (( idx == target )); then
                continue
            fi
        fi
        printf '%s\n' "$line" >> "$tmp"
    done < "$INVENTORY_FILE"
    mv "$tmp" "$INVENTORY_FILE"
    log_ok "Deleted row $target."
}

# Rewrite a specific row (1-indexed) with a new pipe-delimited line.
inv_replace_row() {
    local target="$1" newrow="$2"
    [[ -f "$INVENTORY_FILE" ]] || { log_err "Inventory not found"; return 1; }
    local ts; ts="$(date '+%Y%m%d_%H%M%S')"
    cp "$INVENTORY_FILE" "${INVENTORY_FILE}.bak.${ts}"
    log_info "Backup: ${INVENTORY_FILE}.bak.${ts}"
    local tmp; tmp="$(mktemp)"
    local idx=0 line stripped
    while IFS= read -r line || [[ -n "$line" ]]; do
        stripped="${line%%#*}"
        stripped="$(_trim "$stripped")"
        if [[ -n "$stripped" && "$stripped" == *'|'* ]]; then
            idx=$((idx+1))
            if (( idx == target )); then
                printf '%s\n' "$newrow" >> "$tmp"
                continue
            fi
        fi
        printf '%s\n' "$line" >> "$tmp"
    done < "$INVENTORY_FILE"
    mv "$tmp" "$INVENTORY_FILE"
    log_ok "Updated row $target."
}

# View current configuration: customer details + all inventory rows.
# Pass "menu" as first arg to wait for Enter at the end (so the menu
# doesn't redraw before the engineer has read the screen). Pass nothing
# (or "exit") when invoked from `setup --view` so the script exits cleanly.
setup_view_config() {
    local mode="${1:-exit}"
    hr
    printf "%s%s%s\n" "$C_BOLD" "Current configuration" "$C_RESET"
    hr
    if load_local_env; then
        printf "  Customer slug    : %s\n" "$CUSTOMER_NAME"
        printf "  Display name     : %s\n" "$CUSTOMER_DISPLAY"
        printf "  Environment      : %s\n" "$ENVIRONMENT"
        printf "  Default SSH user : %s\n" "$DEFAULT_SSH_USER"
        printf "  Default SSH port : %s\n" "$DEFAULT_SSH_PORT"
        printf "  Output root      : %s\n" "$OUTPUT_ROOT"
        if [[ -n "$LOG_RETENTION_DAYS" && "$LOG_RETENTION_DAYS" != "0" ]]; then
            printf "  Log retention    : %s day(s)\n" "$LOG_RETENTION_DAYS"
        else
            printf "  Log retention    : OFF (logs kept forever)\n"
        fi
    else
        log_warn "No local_env.conf yet."
    fi
    hr
    if [[ -f "$INVENTORY_FILE" ]]; then
        local -a rows=()
        inv_read_rows rows
        printf "  Inventory rows   : %d\n" "${#rows[@]}"
        if (( ${#rows[@]} > 0 )); then
            hr
            inv_print_table
        fi
    else
        log_warn "No inventory.txt yet."
    fi
    hr
    if [[ "$mode" == "menu" ]]; then
        printf "Press Enter to return to menu... " >&2
        read -r _
    fi
}

# Edit a single inventory row: pick by number, then prompt for each field
# with the current value as the default. Saves with a .bak.<ts>.
setup_edit_row() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Edit an inventory row" "$C_RESET"
    hr
    local -a rows=()
    inv_read_rows rows
    if (( ${#rows[@]} == 0 )); then
        log_warn "No inventory rows to edit."
        return 0
    fi
    inv_print_table
    hr
    local pick
    printf "Pick row to edit (1-%d, q to cancel): " "${#rows[@]}" >&2
    read -r pick
    pick="$(_trim "$pick")"
    case "$pick" in
        ""|q|Q) return 0 ;;
    esac
    if ! [[ "$pick" =~ ^[0-9]+$ ]] || (( pick < 1 || pick > ${#rows[@]} )); then
        log_warn "Invalid selection."
        return 0
    fi

    local row="${rows[$((pick-1))]}"
    local cat server host user port path patterns
    IFS='|' read -r cat server host user port path patterns <<< "$row"
    cat="$(_trim "$cat")"; server="$(_trim "$server")"; host="$(_trim "$host")"
    user="$(_trim "$user")"; port="$(_trim "$port")"; path="$(_trim "$path")"
    patterns="$(_trim "$patterns")"

    hr
    log_info "Editing row $pick: $cat on $host"
    hr
    local new_host new_user new_port new_path new_patterns
    while true; do
        new_host="$(read_with_default "  Host (IP or hostname)" "$host")"
        if _valid_host "$new_host"; then break; fi
        log_warn "  Not a valid IP or hostname: '$new_host'"
    done
    while true; do
        new_user="$(read_with_default "  SSH user" "$user")"
        new_user="$(_trim "$new_user")"
        if _valid_user "$new_user"; then break; fi
        log_warn "  Bad SSH username: '$new_user'"
    done
    while true; do
        new_port="$(read_with_default "  SSH port" "$port")"
        new_port="$(_trim "$new_port")"
        if _valid_port "$new_port"; then break; fi
        log_warn "  Bad SSH port: '$new_port' (must be 1-65535)"
    done
    while true; do
        new_path="$(read_with_default "  Remote log directory" "$path")"
        if _valid_remote_path "$new_path"; then break; fi
        log_warn "  Path must be absolute (start with /) or \$VAR. Got: '$new_path'"
    done
    new_patterns="$(read_with_default "  File patterns"     "$patterns")"

    if [[ "$new_path" == *'$'* ]]; then
        log_warn "  path contains \$VAR -- resolution happens at ssh-config time"
    elif [[ "$new_path" != /* ]]; then
        log_warn "  path is not absolute -- you may want to fix this"
    fi

    local newrow
    newrow="$(printf '%s|%s|%s|%s|%s|%s|%s' \
        "$cat" "$server" "$new_host" "$new_user" "$new_port" "$new_path" "$new_patterns")"
    hr
    log_info "  before : $row"
    log_info "  after  : $newrow"
    hr
    if yes_no "Save this change?" "y"; then
        inv_replace_row "$pick" "$newrow"
    else
        log_warn "Discarded; row unchanged."
    fi
}

# Delete a single inventory row.
setup_delete_row() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Delete an inventory row" "$C_RESET"
    hr
    local -a rows=()
    inv_read_rows rows
    if (( ${#rows[@]} == 0 )); then
        log_warn "No inventory rows to delete."
        return 0
    fi
    inv_print_table
    hr
    local pick
    printf "Pick row to delete (1-%d, q to cancel): " "${#rows[@]}" >&2
    read -r pick
    pick="$(_trim "$pick")"
    case "$pick" in
        ""|q|Q) return 0 ;;
    esac
    if ! [[ "$pick" =~ ^[0-9]+$ ]] || (( pick < 1 || pick > ${#rows[@]} )); then
        log_warn "Invalid selection."
        return 0
    fi
    log_info "Will delete row $pick: ${rows[$((pick-1))]}"
    if yes_no "Really delete this row?" "n"; then
        inv_delete_row "$pick"
    else
        log_warn "Cancelled; nothing changed."
    fi
}

# Reset wizard state between menu iterations so a second "Add" doesn't
# accumulate rows from the first one.
setup_reset_wizard_state() {
    WIZ_PENDING_ROWS=()
    WIZ_DISCOVER_HOSTS=()
    WIZ_LEARNED=()
    WIZ_INVENTORY_RAW=""
    local k
    for k in "${!WIZ_HOST_APPS[@]}"; do unset 'WIZ_HOST_APPS[$k]'; done
}

# Add inventory rows interactively (support-team path, behind --manage).
# Reuses identity/SSH defaults from local_env.conf if a JSON import has
# already written it; otherwise falls back to sane defaults so the
# editor works even before any import.
setup_add_inventory() {
    setup_reset_wizard_state
    load_local_env >/dev/null 2>&1 || true
    WIZ_CUSTOMER_ID="${CUSTOMER_NAME:-manual}"
    WIZ_CUSTOMER_NAME="${CUSTOMER_DISPLAY:-$WIZ_CUSTOMER_ID}"
    WIZ_ENV="${ENVIRONMENT:-prod}"
    WIZ_USER="${DEFAULT_SSH_USER:-alepo}"
    WIZ_PORT="${DEFAULT_SSH_PORT:-22}"
    wiz_collect_per_host
    wiz_walk_inventory
    wiz_review_and_write
}

# Support-team inventory editor. Reached only via `setup --manage` (not
# advertised in the main help). The primary onboarding path is the
# non-interactive JSON import (`setup <file.json>`); this menu exists for
# GTAC/support to hand-tweak rows on a live node. Loops until 'q'.
setup_manage_menu() {
    local choice
    while true; do
        load_local_env >/dev/null 2>&1 || true
        local -a rows=()
        inv_read_rows rows
        local row_count=0
        [[ "${rows[*]+s}" == s ]] && row_count=${#rows[@]}
        local host_count=0
        if (( row_count > 0 )); then
            host_count="$(printf '%s\n' "${rows[@]}" \
                | awk -F'|' '{gsub(/^ +| +$/,"",$3); print $3}' \
                | sort -u | wc -l)"
        fi
        hr
        printf "%s%s%s\n" "$C_BOLD" "collect.sh setup --manage  (support-only)" "$C_RESET"
        if [[ -n "$CUSTOMER_NAME" ]]; then
            printf "Site: %s (%s) — %d host(s), %d inventory row(s)\n" \
                "$CUSTOMER_NAME" "$ENVIRONMENT" "$host_count" "$row_count"
        else
            printf "%sNo inventory imported yet — import with: setup <file.json>%s\n" \
                "$C_YELLOW" "$C_RESET"
        fi
        hr
        cat >&2 <<'EOF'
  1) Add Log Source (interactive)
  2) Modify Log Source
  3) Remove Log Source
  4) View Active Configuration
  q) Quit
EOF
        choice="$(read_with_default "Choice" "q")"
        case "$choice" in
            1) setup_add_inventory ;;
            2) setup_edit_row ;;
            3) setup_delete_row ;;
            4) setup_view_config menu ;;
            q|Q|"") return 0 ;;
            *) log_warn "Pick 1-4 or q." ;;
        esac
    done
}

setup_print_prereqs() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Prerequisites (quick reference)" "$C_RESET"
    hr
    cat >&2 <<'EOF'
  Monitoring node : bash 4+, ssh, scp, find, gawk, date, coreutils
                    + python3 >=3.6 OR gawk (slicer auto-detects)
  App servers     : SSH key access (run 'ssh-config' after setup),
                    read perms on log dirs, GNU find with -newermt
                    gawk 4+ only if using -T time-by-content filter
  Network         : SSH reachability (IP or hostname)
                    Fully air-gapped -- no internet, no installs
  Supported OS    : RHEL/Oracle Linux 7/8/9, SUSE 15,
                    Ubuntu 18.04+ / Debian 10+   (not AIX/Solaris)
EOF
}

setup_usage() {
    cat >&2 <<'EOF'
Usage: collect.sh setup <file.json>      Import inventory from JSON (primary)
       collect.sh setup --json <file>    Same, explicit flag
       collect.sh setup --view           Print current configuration and exit
       collect.sh setup --manage         Interactive add/edit/delete (support)

Primary path: hand the collector a host-grouped inventory JSON and it
expands every (host, app) into config/inventory.txt -- no prompts, no
customer questions. The site name + SSH defaults are read from the file.

JSON shape (see config/inventory_sample.json):
  {
    "site": "acme-prod",
    "ssh":  { "user": "alepo", "port": 22 },
    "hosts": [
      { "host": "10.0.0.1", "apps": ["AAA", "OCS"] },
      { "host": "10.0.0.2", "apps": [
          { "app": "WSO2", "path": "/opt/wso2/logs",
            "patterns": ["wso2carbon.log*", "audit.log"] } ] }
    ]
  }
EOF
}

cmd_setup() {
    require_catalog
    local json_path=""
    local view_only=0
    local manage=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json)
                [[ $# -ge 2 ]] || { log_err "--json requires a path"; exit 2; }
                json_path="$2"; shift 2 ;;
            --json=*)
                json_path="${1#--json=}"; shift ;;
            --manage)
                manage=1; shift ;;
            --view)
                view_only=1; shift ;;
            -h|--help)
                setup_usage; exit 0 ;;
            -*)
                log_err "Unknown setup option: $1"
                setup_usage; exit 2 ;;
            *)
                # First bare positional is treated as the JSON inventory path.
                if [[ -z "$json_path" ]]; then
                    json_path="$1"; shift
                else
                    log_err "Unexpected argument: $1"; exit 2
                fi
                ;;
        esac
    done

    # --view: print config and exit, no prompts.
    if (( view_only )); then
        setup_view_config
        return 0
    fi

    # --manage: interactive support-only editor.
    if (( manage )); then
        setup_print_prereqs
        setup_manage_menu
        return 0
    fi

    # Primary path: JSON import.
    if [[ -n "$json_path" ]]; then
        cmd_setup_json "$json_path"
        return 0
    fi

    # No args: show how to use setup. (Interactive editing is intentionally
    # behind --manage so L1 lands on the JSON import path by default.)
    setup_usage
    exit 2
}

# =====================================================================
#  start  -  collect logs (Path 1 = manual, Path 2 = symptom-driven)
# =====================================================================
# Distinct app categories defined for this customer, in order.
start_list_categories() {
    awk -F'|' '
        /^[[:space:]]*(#|$)/ { next }
        { gsub(/^ +| +$/,"",$1); print $1 }
    ' "$INVENTORY_FILE" | awk '!seen[$0]++'
}

# Per-category instance (Server) selection chosen by the engineer in the
# manual pick flow. Maps Category -> Server label, or the literal "ALL"
# to collect every instance of that app. Defaults to ALL when unset, so
# the symptom-driven path (which never touches this) is unchanged.
declare -A START_CAT_SERVER

# Distinct Server (instance) labels for one category, in inventory order.
# Inventory row format: Category|Server|Host|User|Port|RemotePath|Pattern
# So a customer with two PCRF nodes has two rows, Category=PCRF, Server=
# PCRF1 / PCRF2 -- those Server labels are what we list here.
start_list_servers() {
    local cat="$1"
    awk -F'|' -v t="$cat" '
        /^[[:space:]]*(#|$)/ { next }
        { gsub(/^ +| +$/,"",$1); gsub(/^ +| +$/,"",$2)
          if ($1 == t && $2 != "") print $2 }
    ' "$INVENTORY_FILE" | awk '!seen[$0]++'
}

# Ask which instance of a picked app to collect: a specific Server label
# or ALL instances. Records the answer in START_CAT_SERVER[$cat]. When the
# app has 0 or 1 instance there is nothing to choose, so we silently use
# ALL (fetch_logs.sh treats ALL == the only server).
start_prompt_server_for_cat() {
    local cat="$1"
    local -a servers
    mapfile -t servers < <(start_list_servers "$cat")
    local ns=${#servers[@]}
    if (( ns <= 1 )); then
        START_CAT_SERVER[$cat]="ALL"
        return 0
    fi
    hr
    log_info "${C_BOLD}${cat}${C_RESET} has ${ns} instances. Collect a specific one or all?"
    local i
    for i in "${!servers[@]}"; do
        printf "  %2d) %s\n" "$((i+1))" "${servers[$i]}" >&2
    done
    printf "  %2d) %s\n" "$((ns+1))" "ALL ${cat} instances" >&2
    local choice
    while true; do
        choice="$(read_with_default "Select instance for ${cat} [1-$((ns+1))]" "$((ns+1))")"
        if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ns+1 )); then
            break
        fi
        log_warn "Pick a number between 1 and $((ns+1))."
    done
    if (( choice == ns+1 )); then
        START_CAT_SERVER[$cat]="ALL"
    else
        START_CAT_SERVER[$cat]="${servers[$((choice-1))]}"
    fi
    log_ok "  ${cat} -> ${START_CAT_SERVER[$cat]}"
}

# Parse a multi-select choice ("1,3,5" or "all") against a 1-indexed list.
# Prints selected items (one per line) on stdout. Returns 1 on bad input.
start_parse_multiselect() {
    local raw="$1"; shift
    local -a items=("$@")
    local n=${#items[@]}
    raw="$(_trim "$raw")"
    [[ -z "$raw" ]] && return 1
    if [[ "$raw" == "all" || "$raw" == "ALL" ]]; then
        printf '%s\n' "${items[@]}"
        return 0
    fi
    local -a picked=()
    declare -A seen
    local IFS=','
    local tok
    for tok in $raw; do
        tok="$(_trim "$tok")"
        [[ -z "$tok" ]] && continue
        if ! [[ "$tok" =~ ^[0-9]+$ ]] || (( tok < 1 || tok > n )); then
            log_err "Invalid selection: '$tok' (pick 1..$n or 'all')"
            return 1
        fi
        if [[ -z "${seen[$tok]:-}" ]]; then
            seen[$tok]=1
            picked+=("${items[$((tok-1))]}")
        fi
    done
    (( ${#picked[@]} == 0 )) && return 1
    printf '%s\n' "${picked[@]}"
}

# Prompt: start date + start time, then end date (default = start date) +
# end time. Defaults: start date = today, start time = 1h ago, end time
# = now. End date defaults to start date so the common single-day case
# is just <Enter>; for cross-midnight windows the engineer enters the
# next day's date. Sets globals START_DATE, START_TIME, END_DATE,
# END_TIME, START_TS, END_TS.
start_prompt_window() {
    local today; today="$(date '+%Y-%m-%d')"
    local now_hhmm; now_hhmm="$(date '+%H:%M')"
    local one_hr_ago_hhmm; one_hr_ago_hhmm="$(date -d '1 hour ago' '+%H:%M')"
    while true; do
        START_DATE="$(read_with_default "Start date (YYYY-MM-DD)" "$today")"
        if [[ "$START_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && \
           date -d "$START_DATE" '+%Y-%m-%d' >/dev/null 2>&1; then break; fi
        log_warn "Bad date: $START_DATE (use YYYY-MM-DD)"
    done
    while true; do
        START_TIME="$(read_with_default "Start time (HH:MM)" "$one_hr_ago_hhmm")"
        if [[ "$START_TIME" =~ ^[0-2][0-9]:[0-5][0-9]$ ]] && \
           date -d "$START_DATE $START_TIME" >/dev/null 2>&1; then break; fi
        log_warn "Bad time: $START_TIME (use HH:MM 24-hour)"
    done
    while true; do
        END_DATE="$(read_with_default "End date   (YYYY-MM-DD, same as start for single-day)" "$START_DATE")"
        if [[ "$END_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && \
           date -d "$END_DATE" '+%Y-%m-%d' >/dev/null 2>&1; then break; fi
        log_warn "Bad date: $END_DATE (use YYYY-MM-DD)"
    done
    while true; do
        END_TIME="$(read_with_default "End time (HH:MM)" "$now_hhmm")"
        if [[ ! "$END_TIME" =~ ^[0-2][0-9]:[0-5][0-9]$ ]] || \
           ! date -d "$END_DATE $END_TIME" >/dev/null 2>&1; then
            log_warn "Bad time: $END_TIME"
            continue
        fi
        # Guard: full end timestamp must be after full start timestamp.
        # Cross-midnight is fine (END_DATE > START_DATE); only reject
        # actually-inverted windows. Avoids the L1 trap where the remote
        # find returns nothing and the engineer thinks "no logs."
        local _start_epoch _end_epoch
        _start_epoch=$(date -d "${START_DATE} ${START_TIME}" '+%s')
        _end_epoch=$(date   -d "${END_DATE} ${END_TIME}"     '+%s')
        if (( _end_epoch <= _start_epoch )); then
            log_warn "End (${END_DATE} ${END_TIME}) is not after start (${START_DATE} ${START_TIME})."
            log_warn "Pick a later end, or change the start."
            continue
        fi
        break
    done
    START_TS="${START_DATE} ${START_TIME}"
    END_TS="${END_DATE} ${END_TIME}"
}

# Print free disk on the filesystem that hosts $1. Informational only --
# the engineer eyeballs the number against expected fetch size. We don't
# threshold or block; high-volume customers vary too widely for one rule.
_print_disk_free() {
    local target="$1"
    local probe="$target"
    while [[ -n "$probe" && ! -d "$probe" ]]; do probe="${probe%/*}"; done
    [[ -z "$probe" ]] && probe="/"
    local row
    row="$(df -h "$probe" 2>/dev/null | awk 'NR==2 {printf "%s free of %s (on %s)", $4, $2, $6}')"
    if [[ -n "$row" ]]; then
        log_info "Available disk : ${row}"
        log_info "Reminder       : high-volume apps can produce GB-sized files per run"
    fi
}

# Stamp label for the run directory. Same-day windows keep the compact
# YYYYMMDD_HHMM-HHMM form; cross-day windows include both dates so the
# directory name is unambiguous and sorts correctly. Matches the
# slicer's SLICE_* naming convention (slice_logs.py:slice_subdir_name).
_run_window_stamp() {
    if [[ "$START_DATE" == "$END_DATE" ]]; then
        printf '%s_%s-%s' "${START_DATE//-/}" "${START_TIME//:/}" "${END_TIME//:/}"
    else
        printf '%s_%s-%s_%s' \
            "${START_DATE//-/}" "${START_TIME//:/}" \
            "${END_DATE//-/}"   "${END_TIME//:/}"
    fi
}

# Pick the best slicer backend on this host. Prints two lines on stdout:
#   <kind>      python | gawk
#   <backend>   absolute path to the slice script
# Returns 0 on success, 1 if neither backend is available.
# Reused by cmd_slice AND by start_run_fetches' auto-slice tail step.
_pick_slicer_backend() {
    local py
    py="$(command -v python3 || command -v python || true)"
    if [[ -n "$py" ]] && [[ -f "${SCRIPT_DIR}/slice_logs.py" ]] && \
       "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3,6) else 1)' 2>/dev/null; then
        printf 'python\n%s\n%s\n' "${SCRIPT_DIR}/slice_logs.py" "$py"
        return 0
    elif command -v gawk >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/slice_logs.sh" ]]; then
        printf 'gawk\n%s\n%s\n' "${SCRIPT_DIR}/slice_logs.sh" "$(command -v gawk)"
        return 0
    fi
    return 1
}

# Run the slicer on a populated run-dir with the given window. Used both
# by `collect.sh slice` directly and by `start` auto-slicing after fetch.
# Args: <run_dir> <from_ts> <to_ts> [<extra-flag>...]
# Returns the slicer's exit code (0=ok, 3=nothing sliced, 4=no backend, *=err).
_run_slicer() {
    local run_dir="$1" from_ts="$2" to_ts="$3"; shift 3
    local backend_info backend_kind backend_path py_path
    if ! backend_info=$(_pick_slicer_backend); then
        log_err "Slicer needs EITHER Python 3.6+ OR gawk. Neither was found."
        log_err "  Most Alepo / RHEL hosts ship one of them by default."
        return 4
    fi
    backend_kind=$(printf '%s' "$backend_info" | sed -n '1p')
    backend_path=$(printf '%s' "$backend_info" | sed -n '2p')
    py_path=$(printf '%s' "$backend_info" | sed -n '3p')
    log_info "Backend        : ${backend_kind} (${backend_path})"
    hr
    if [[ "$backend_kind" == "python" ]]; then
        "$py_path" "$backend_path" \
            --run-dir "$run_dir" --from "$from_ts" --to "$to_ts" \
            --config "${CONFIG_DIR}/slicer.conf" \
            "$@"
    else
        bash "$backend_path" \
            --run-dir "$run_dir" --from "$from_ts" --to "$to_ts" \
            --config "${CONFIG_DIR}/slicer.conf" \
            "$@"
    fi
}

# Shell out to fetch_logs.sh once per category. Each category gets its
# own subdir under $out_root so that two categories with the same Server
# label don't collide. Tracks PER-CATEGORY outcomes (not just totals) so
# the summary names exactly which category failed -- L1 doesn't have to
# scroll back through screens of output to figure that out.
start_run_fetches() {
    local out_root="$1" time_by_content="$2"; shift 2
    local -a cats=("$@")
    local cat rc total=0 ok=0 partial=0 ko=0 nomatch=0
    local -a ok_cats=() partial_cats=() ko_cats=() nomatch_cats=()
    local -a tbc_flag=()
    [[ "$time_by_content" == "y" ]] && tbc_flag=( -T )
    # Parallel scp per host (CLI: `start -j N`; GUI passes -j to fetch directly).
    local -a jobs_flag=()
    [[ "${START_JOBS:-1}" =~ ^[0-9]+$ ]] && (( ${START_JOBS:-1} > 1 )) && \
        jobs_flag=( -j "$START_JOBS" )

    for cat in "${cats[@]}"; do
        hr
        # Instance chosen in the manual flow (specific Server or ALL).
        # Defaults to ALL when unset -- e.g. the symptom-driven path,
        # which collects every instance of each app it resolves.
        local srv="${START_CAT_SERVER[$cat]:-ALL}"
        log_info "Category: ${C_BOLD}${cat}${C_RESET}  (instance: ${srv})"
        mkdir -p "${out_root}/${cat}"
        total=$((total+1))
        "$FETCH_SCRIPT" \
            -t "$cat" -s "$srv" \
            -d "$START_TS" -e "$END_TS" \
            -o "${out_root}/${cat}" \
            "${jobs_flag[@]+"${jobs_flag[@]}"}" \
            "${tbc_flag[@]+"${tbc_flag[@]}"}"
        rc=$?
        case $rc in
            0) ok=$((ok+1));           ok_cats+=("$cat") ;;
            2) partial=$((partial+1)); partial_cats+=("$cat") ;;
            4) nomatch=$((nomatch+1)); nomatch_cats+=("$cat") ;;
            *) ko=$((ko+1));           ko_cats+=("$cat") ;;
        esac
    done
    hr
    printf "%sCategories:%s  total=%d  ok=%d  partial=%d  no_files=%d  failed=%d\n" \
        "$C_BOLD" "$C_RESET" "$total" "$ok" "$partial" "$nomatch" "$ko"
    (( ok      > 0 )) && printf "  %sok%s        : %s\n" "$C_GREEN"  "$C_RESET" "${ok_cats[*]}"
    (( partial > 0 )) && printf "  %spartial%s   : %s   (some files within a host failed; check per-host marks above)\n" \
                                "$C_YELLOW" "$C_RESET" "${partial_cats[*]}"
    (( nomatch > 0 )) && printf "  %sno_files%s  : %s\n" "$C_YELLOW" "$C_RESET" "${nomatch_cats[*]}"
    (( ko      > 0 )) && printf "  %sfailed%s    : %s\n" "$C_RED"    "$C_RESET" "${ko_cats[*]}"
    if (( ok > 0 )) || (( partial > 0 )); then
        log_ok "Output under: $out_root"
    elif (( nomatch > 0 && ko == 0 )); then
        log_warn "No files matched on any category. Empty output dir: $out_root"
    else
        log_err "Fetch failed on every category. Output dir: $out_root"
    fi

    # Auto-slice: if we downloaded anything, narrow it to the same window
    # the engineer asked for so they get both whole files AND a focused
    # slice in one shot. Slice is best-effort -- if it fails we still
    # leave the whole files in place and surface a warning.
    if (( ok > 0 )) || (( partial > 0 )); then
        hr
        log_info "Auto-slice    : applying same window to downloaded files"
        log_info "Window         : ${START_TS}  ->  ${END_TS}"
        _run_slicer "$out_root" "$START_TS" "$END_TS"
        local slice_rc=$?
        hr
        case $slice_rc in
            0)
                # Compute the slice subdir name the same way the slicer
                # does, so the message points at the exact path on disk.
                local _from_ymd _from_hm _to_ymd _to_hm _slice_subdir
                _from_ymd=$(date -d "$START_TS" '+%Y%m%d')
                _from_hm=$(date -d "$START_TS" '+%H%M')
                _to_ymd=$(date -d "$END_TS" '+%Y%m%d')
                _to_hm=$(date -d "$END_TS" '+%H%M')
                if [[ "$_from_ymd" == "$_to_ymd" ]]; then
                    _slice_subdir="SLICE_${_from_ymd}_${_from_hm}-${_to_hm}"
                else
                    _slice_subdir="SLICE_${_from_ymd}_${_from_hm}-${_to_ymd}_${_to_hm}"
                fi
                log_ok "Output ready:"
                log_ok "  Whole logs : ${out_root}/"
                log_ok "  Sliced logs: ${out_root}/${_slice_subdir}/"
                local _cat_dir
                while IFS= read -r _cat_dir; do
                    [[ -n "$_cat_dir" ]] || continue
                    log_ok "    $(basename "$_cat_dir")/"
                done < <(find "$out_root" -mindepth 1 -maxdepth 1 -type d \
                    -not -name 'SLICE_*' 2>/dev/null | sort)
                ;;
            3)
                log_warn "Auto-slice produced no .slice files (no rule matched any file, or no timestamps in window)."
                log_warn "  Whole logs are still available under: $out_root"
                ;;
            4)
                log_warn "Skipping auto-slice -- neither Python 3.6+ nor gawk found."
                log_warn "  Whole logs are under: $out_root"
                log_warn "  Install python3 or gawk and re-run: ./collect.sh slice $out_root --from \"$START_TS\" --to \"$END_TS\""
                ;;
            *)
                log_warn "Auto-slice failed (rc=$slice_rc). Whole logs are still under: $out_root"
                log_warn "  Re-run manually: ./collect.sh slice $out_root --from \"$START_TS\" --to \"$END_TS\""
                ;;
        esac
    fi
}

start_path_manual() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Manual app pick" "$C_RESET"
    hr
    local -a cats
    mapfile -t cats < <(start_list_categories)
    if (( ${#cats[@]} == 0 )); then
        log_err "No categories in $INVENTORY_FILE. Run setup first."
        exit 2
    fi
    log_info "Categories defined for ${CUSTOMER_NAME}:"
    local i
    for i in "${!cats[@]}"; do
        printf "  %2d) %s\n" "$((i+1))" "${cats[$i]}"
    done
    hr
    local -a chosen
    while true; do
        local raw
        raw="$(read_with_default "Pick categories (comma list e.g. '1,3' or 'all')" "all")"
        if mapfile -t chosen < <(start_parse_multiselect "$raw" "${cats[@]}"); then
            (( ${#chosen[@]} > 0 )) && break
        fi
    done
    log_info "Selected: ${chosen[*]}"
    hr
    # For each picked app, let the engineer narrow to one instance (Server)
    # or keep ALL instances. e.g. picking PCRF asks "PCRF1 / PCRF2 / ALL".
    local _c
    for _c in "${chosen[@]}"; do
        start_prompt_server_for_cat "$_c"
    done
    hr
    start_prompt_window
    # Include actively-growing logs (mtime "now" but filename date in the past).
    # Default Y because the common L1 case -- "give me logs from earlier today"
    # -- needs the currently-appending file to be included even though its mtime
    # is past the window. Maps to fetch_logs.sh -T (time-by-content).
    local tbc="n"
    if yes_no "Include actively-growing log files?" "y"; then tbc="y"; fi

    local stamp_label="MANUAL_$(_run_window_stamp)"
    local out_root="${OUTPUT_ROOT:-${SCRIPT_DIR}/logs}/${CUSTOMER_NAME}/${stamp_label}"
    mkdir -p "$out_root"
    hr
    log_info "Window     : ${START_TS}  ->  ${END_TS}"
    log_info "Output dir : ${out_root}"
    log_info "Categories : ${chosen[*]}"
    local _disp=""
    for _c in "${chosen[@]}"; do
        _disp+="${_c}=${START_CAT_SERVER[$_c]:-ALL}  "
    done
    log_info "Instances  : ${_disp}"
    _print_disk_free "$out_root"
    hr
    if ! yes_no "Proceed with collection?" "y"; then
        log_warn "Aborted by user."
        return 0
    fi
    start_run_fetches "$out_root" "$tbc" "${chosen[@]}"
}

# Write a checklist into <out_dir>/SUGGESTED_DIAGNOSTICS.txt that the
# engineer should run by hand. The script DOES NOT run these on remotes.
write_diag_suggestions() {
    local out_dir="$1" symptom_name="$2" apps_csv="$3" diags_csv="$4"
    local f="${out_dir}/SUGGESTED_DIAGNOSTICS.txt"
    {
        printf '======================================================================\n'
        printf '  Suggested diagnostics for: %s\n' "$symptom_name"
        printf '  Customer  : %s (%s)\n' "$CUSTOMER_NAME" "${CUSTOMER_DISPLAY:-$CUSTOMER_NAME}"
        printf '  Window    : %s  ->  %s\n' "$START_TS" "$END_TS"
        printf '  Generated : %s\n' "$(date)"
        printf '======================================================================\n\n'

        printf 'APPS for which logs were fetched:\n  %s\n\n' "$apps_csv"

        printf 'DIAGNOSTICS to run MANUALLY on the relevant host(s):\n'
        printf '(The collector did NOT run any of these on the remote processes.)\n\n'
        printf '%s\n\n' "$diags_csv"

        printf -- '----------------------------------------------------------------------\n'
        printf 'After capturing the above on the remote(s), copy the files into:\n'
        printf '  %s\n' "$out_dir"
        printf 'so the whole investigation is in one folder.\n'
    } > "$f"
    log_ok "Wrote diagnostic checklist: $f"
}

# Phase 6: symptom-driven flow.
start_path_symptom() {
    hr
    printf "%s%s%s\n" "$C_BOLD" "Symptom-driven collection" "$C_RESET"
    hr
    if ! symptoms_load; then
        log_err "No symptoms loaded from $SYMPTOMS_FILE"
        exit 2
    fi
    log_info "What issue is currently being faced?"
    local i
    for i in "${!SYMPTOM_ORDER[@]}"; do
        printf "  %2d) %s\n" "$((i+1))" "${SYMPTOM_ORDER[$i]}"
    done
    hr
    local n=${#SYMPTOM_ORDER[@]} choice
    while true; do
        choice="$(read_with_default "Select option [1-${n}]" "1")"
        if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= n )); then
            break
        fi
        log_warn "Pick a number between 1 and ${n}."
    done
    local picked="${SYMPTOM_ORDER[$((choice-1))]}"
    local apps_csv="${SYMPTOM_APPS[$picked]}"
    local diags_csv="${SYMPTOM_DIAGS[$picked]}"

    # Translate the symptom's APPS list against THIS customer's inventory.
    # Apps the customer doesn't deploy get skipped with a clear message.
    local -A inv_cats
    local c
    while read -r c; do
        [[ -n "$c" ]] && inv_cats[$c]=1
    done < <(start_list_categories)

    local -a cats_present=() cats_missing=()
    local app
    local IFS=','
    for app in $apps_csv; do
        app="$(_trim "$app")"
        [[ -z "$app" ]] && continue
        if [[ -n "${inv_cats[$app]:-}" ]]; then
            cats_present+=("$app")
        else
            cats_missing+=("$app")
        fi
    done
    unset IFS

    hr
    printf "%sResolved for [%s]%s\n" "$C_BOLD" "$picked" "$C_RESET"
    log_info "Apps from symptom : ${apps_csv}"
    if (( ${#cats_present[@]} > 0 )); then
        log_ok  "  in this customer's inventory : ${cats_present[*]}"
    fi
    if (( ${#cats_missing[@]} > 0 )); then
        log_warn "  NOT deployed here, will skip : ${cats_missing[*]}"
    fi
    hr
    printf "%sSuggested diagnostics:%s\n" "$C_BOLD" "$C_RESET"
    printf '  %s\n' "$diags_csv"
    hr

    if (( ${#cats_present[@]} == 0 )); then
        log_err "None of the symptom's apps are in this customer's inventory."
        exit 3
    fi

    start_prompt_window
    local tbc="n"
    if yes_no "Include actively-growing log files?" "y"; then tbc="y"; fi

    # Slug-ify the symptom name for the folder ("Call Drop / Auth..." -> "Call_Drop_Auth")
    local slug
    slug="$(printf '%s' "$picked" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/_/g; s/^_+|_+$//g')"
    local stamp_label="DIAG_$(_run_window_stamp)_${slug}"
    local out_root="${OUTPUT_ROOT:-${SCRIPT_DIR}/logs}/${CUSTOMER_NAME}/${stamp_label}"
    mkdir -p "$out_root"

    hr
    log_info "Window     : ${START_TS}  ->  ${END_TS}"
    log_info "Output dir : ${out_root}"
    log_info "Categories : ${cats_present[*]}"
    _print_disk_free "$out_root"
    hr
    if ! yes_no "Proceed with collection?" "y"; then
        log_warn "Aborted by user."
        return 0
    fi
    start_run_fetches "$out_root" "$tbc" "${cats_present[@]}"

    # Always write the suggestions file, even if some fetches failed -- the
    # engineer still wants the checklist to run by hand.
    local present_csv
    present_csv="$(IFS=','; printf '%s' "${cats_present[*]}")"
    write_diag_suggestions "$out_root" "$picked" "$present_csv" "$diags_csv"
}

# Auto-prune collected log directories older than LOG_RETENTION_DAYS.
# Targets only MANUAL_* / DIAG_* dirs directly under logs/<CUSTOMER>/,
# so unrelated files an engineer dropped there are untouched.
# Silent by design (one log line per pruned dir + a summary). The
# user opted in via local_env.conf, so no per-run confirmation.
prune_old_logs() {
    local days="${LOG_RETENTION_DAYS:-}"
    # Empty, 0, or non-integer = retention disabled.
    if [[ -z "$days" || ! "$days" =~ ^[0-9]+$ ]] || (( days == 0 )); then
        return 0
    fi
    local root="${OUTPUT_ROOT:-${SCRIPT_DIR}/logs}/${CUSTOMER_NAME}"
    [[ -d "$root" ]] || return 0
    # mtime +N means strictly older than N*24h. With days=3, a dir
    # whose mtime is 3-4 days ago counts. Safer than -mtime $days.
    local -a victims=()
    local d
    while IFS= read -r d; do
        [[ -n "$d" ]] && victims+=("$d")
    done < <(find "$root" -mindepth 1 -maxdepth 1 -type d \
        \( -name 'RUN_*' -o -name 'MANUAL_*' -o -name 'DIAG_*' \) \
        -mtime "+${days}" 2>/dev/null | sort)
    if (( ${#victims[@]} == 0 )); then
        return 0
    fi
    hr
    log_info "Retention: pruning ${#victims[@]} run(s) older than ${days} days"
    for d in "${victims[@]}"; do
        log_info "  rm -rf $(basename "$d")"
        rm -rf "$d"
    done
    log_ok "Retention prune complete (kept runs newer than ${days} days)"
    hr
}

cmd_start() {
    require_local_env
    require_catalog
    if [[ ! -f "$INVENTORY_FILE" ]]; then
        log_err "Inventory missing: $INVENTORY_FILE -- run ./collect.sh setup"
        exit 2
    fi
    # Prune BEFORE the new fetch so today's collection is never caught
    # by the retention sweep, and so disk space is freed before we
    # potentially write a large new collection.
    prune_old_logs
    hr
    printf "%s%s%s\n" "$C_BOLD" "collect.sh start — log collection for ${CUSTOMER_NAME}" "$C_RESET"
    hr
    cat >&2 <<EOF
  1) Select Applications Manually   (multi-select from inventory)
  2) Select by Current Issue        (symptom-driven, guided)
EOF
    while true; do
        local choice
        choice="$(read_with_default "Choice" "1")"
        case "$choice" in
            1) start_path_manual; return 0 ;;
            2) start_path_symptom; return 0 ;;
            *) log_warn "Pick 1 or 2." ;;
        esac
    done
}

# ---------------------------------------------------------------------
# slice  -  Post-fetch log slicing. Pure bash arg-parse + validation;
# the actual line-by-line filtering happens in slice_logs.py so we can
# use real strptime + a state machine for stack-trace inheritance.
# ---------------------------------------------------------------------
cmd_slice() {
    local run_dir="" from_ts="" to_ts="" no_autodetect=0 jobs=1
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --from) [[ $# -ge 2 ]] || { log_err "--from requires a value"; exit 2; }
                    from_ts="$2"; shift 2 ;;
            --from=*) from_ts="${1#--from=}"; shift ;;
            --to)   [[ $# -ge 2 ]] || { log_err "--to requires a value"; exit 2; }
                    to_ts="$2"; shift 2 ;;
            --to=*) to_ts="${1#--to=}"; shift ;;
            --no-autodetect) no_autodetect=1; shift ;;
            -j|--jobs) [[ $# -ge 2 ]] || { log_err "-j requires a value"; exit 2; }
                    jobs="$2"; shift 2 ;;
            -j=*|--jobs=*) jobs="${1#*=}"; shift ;;
            -h|--help)
                cat <<'EOF' >&2
Usage: collect.sh slice <run-dir> --from "YYYY-MM-DD HH:MM:SS" --to "YYYY-MM-DD HH:MM:SS" [--no-autodetect]

  <run-dir>          A MANUAL_* or DIAG_* dir from a prior fetch.
  --from / --to      Window endpoints (inclusive). Interpreted in the
                     SAME timezone the log lines were written in (the
                     customer app server's local tz).
  --no-autodetect    If a file's basename matches no rule in
                     config/slicer.conf, skip it (don't probe its
                     content against other rules).
EOF
                exit 0
                ;;
            --) shift; break ;;
            -*)
                log_err "Unknown option: $1"
                exit 2
                ;;
            *)
                if [[ -z "$run_dir" ]]; then
                    run_dir="$1"; shift
                else
                    log_err "Unexpected positional argument: $1"
                    exit 2
                fi
                ;;
        esac
    done
    if [[ -z "$run_dir" || -z "$from_ts" || -z "$to_ts" ]]; then
        log_err "Missing required args. Try: ./collect.sh slice --help"
        exit 2
    fi
    if [[ ! -d "$run_dir" ]]; then
        log_err "run-dir not found: $run_dir"
        exit 2
    fi
    hr
    log_info "Slicing run dir: $run_dir"
    log_info "Window         : ${from_ts}  ->  ${to_ts}"
    log_info "slicer.conf    : ${CONFIG_DIR}/slicer.conf"
    local -a extra=()
    (( no_autodetect )) && extra+=( --no-autodetect )
    [[ "$jobs" =~ ^[0-9]+$ ]] && (( jobs > 1 )) && extra+=( --jobs "$jobs" )
    _run_slicer "$run_dir" "$from_ts" "$to_ts" "${extra[@]+"${extra[@]}"}"
    local rc=$?
    case $rc in
        0) hr; log_ok "Slice complete. See the slice dir path printed above."; hr ;;
        3) hr; log_warn "Slice ran but produced no output (no rule matched any file, or no timestamps in window)."; hr ;;
        *) hr; log_err "Slice failed (exit=$rc)."; hr; exit "$rc" ;;
    esac
}

# ---------------------------------------------------------------------
# Run-dir resolution helpers (so engineers don't type long paths).
# ---------------------------------------------------------------------
# Base dir that holds this customer's collected runs.
_runs_base() {
    load_local_env >/dev/null 2>&1 || true
    local root="${OUTPUT_ROOT:-${SCRIPT_DIR}/logs}"
    if [[ -n "${CUSTOMER_NAME:-}" && -d "${root}/${CUSTOMER_NAME}" ]]; then
        printf '%s' "${root}/${CUSTOMER_NAME}"
    else
        printf '%s' "$root"
    fi
}

# Print MANUAL_*/DIAG_* run dirs newest-first, one absolute path per line.
# Recursive find so it works regardless of how deep runs are nested.
list_runs() {
    local base; base="$(_runs_base)"
    [[ -d "$base" ]] || return 0
    find "$base" -type d \( -name 'RUN_*' -o -name 'MANUAL_*' -o -name 'DIAG_*' \) \
        -printf '%T@\t%p\n' 2>/dev/null | sort -rn | cut -f2-
}

# Numbered list of runs for the engineer.
print_runs() {
    local -a runs=(); local r
    while IFS= read -r r; do [[ -n "$r" ]] && runs+=("$r"); done < <(list_runs)
    if (( ${#runs[@]} == 0 )); then
        log_warn "No runs found under $(_runs_base). Run ./collect.sh start first."
        return 0
    fi
    log_info "Available runs (newest first) under $(_runs_base):"
    local i
    for i in "${!runs[@]}"; do
        printf "  %2d) %s\n" "$((i+1))" "$(basename "${runs[$i]}")" >&2
    done
    printf "%sUse:%s ./collect.sh filter [N|name|latest] --msisdn ...   (no arg = latest)\n" \
        "$C_BOLD" "$C_RESET" >&2
}

# Resolve a user token to a run dir path (printed on stdout). Accepts:
#   (empty) / latest / last  -> newest run
#   <N>                       -> Nth newest (1-based, see --list)
#   <name or substring>       -> first run whose basename matches
#   <existing path>           -> used as-is
resolve_run_dir() {
    local arg="$1"
    if [[ -n "$arg" && -d "$arg" ]]; then printf '%s' "$arg"; return 0; fi
    local -a runs=(); local r
    while IFS= read -r r; do [[ -n "$r" ]] && runs+=("$r"); done < <(list_runs)
    if (( ${#runs[@]} == 0 )); then
        log_err "No runs found under $(_runs_base). Run ./collect.sh start first."
        return 1
    fi
    if [[ -z "$arg" || "$arg" == "latest" || "$arg" == "last" ]]; then
        printf '%s' "${runs[0]}"; return 0
    fi
    if [[ "$arg" =~ ^[0-9]+$ ]]; then
        if (( arg < 1 || arg > ${#runs[@]} )); then
            log_err "Run index $arg out of range (1..${#runs[@]}). Try: ./collect.sh filter --list"
            return 1
        fi
        printf '%s' "${runs[$((arg-1))]}"; return 0
    fi
    for r in "${runs[@]}"; do
        if [[ "$(basename "$r")" == "$arg" || "$(basename "$r")" == *"$arg"* ]]; then
            printf '%s' "$r"; return 0
        fi
    done
    log_err "No run matches '$arg'. Try: ./collect.sh filter --list"
    return 1
}

# ---------------------------------------------------------------------
# filter  -  field / correlation filter over a downloaded run dir.
# Delegates to filter_logs.py (handles .gz, both log formats, and the
# MSISDN->Session-Id->all-records correlation). See docs/FILTER_DESIGN.md.
# ---------------------------------------------------------------------
cmd_filter() {
    local run_dir=""
    local NO_NICE=0
    local -a fargs=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --session|--msisdn|--thread|--match|--out|--scope|--host|--server|--from|--to|--app)
                [[ $# -ge 2 ]] || { log_err "$1 requires a value"; exit 2; }
                fargs+=( "$1" "$2" ); shift 2 ;;
            --session=*|--msisdn=*|--thread=*|--match=*|--out=*|--scope=*|--host=*|--server=*|--from=*|--to=*|--app=*)
                fargs+=( "${1%%=*}" "${1#*=}" ); shift ;;
            --correlate)        fargs+=( --correlate ); shift ;;
            --time-correlate)
                [[ $# -ge 2 ]] || { log_err "--time-correlate requires a value (seconds; 0=exact FACADE bracket)"; exit 2; }
                fargs+=( --time-correlate "$2" ); shift 2 ;;
            -i|--ignore-case)   fargs+=( --ignore-case ); shift ;;
            --throttle)
                [[ $# -ge 2 ]] || { log_err "--throttle requires a value (ms)"; exit 2; }
                fargs+=( --throttle "$2" ); shift 2 ;;
            --no-nice)          NO_NICE=1; fargs+=( --no-nice ); shift ;;
            --list|--runs)      print_runs; exit 0 ;;
            -h|--help)
                cat <<'EOF' >&2
Usage: collect.sh filter [run] [--session V] [--msisdn V] [--thread V]
                          [--match REGEX] [--correlate] [-i]
       collect.sh filter --list          # show available runs, newest first

  run           Which collection to filter. OPTIONAL -- defaults to the
                LATEST run. May be: a number from --list, a run name or
                part of it, the word 'latest', or a full path.
  --session V   Diameter Session-Id (repeatable)
  --msisdn  V   Subscriber MSISDN (matched plain in PCRF_*.log and in hex
                form in diameter.log automatically) (repeatable)
  --thread  V   Thread id/name: Dispatch#N (diameter) or 0x... (PCRF)
  --match   R   Free-form regex on the record text (repeatable)
  --correlate   Expand matches to every record sharing a matched Session-Id
                (MSISDN -> Session-Id -> full request/response + EXT STATS).
  -i            Case-insensitive value matching.
  --throttle MS Sleep MS ms every ~20k lines to cap CPU on a busy 1-core
                node (0 = off, the default).
  --no-nice     Don't lower priority. By default the filter runs at idle
                CPU + IO priority (nice 19 + ionice -c3) so it never
                starves production.

Writes <file>.filter companions under <run-dir>/FILTER_<stamp>/ plus a
FILTER_SUMMARY.txt. Records keep their full multi-line context.
EOF
                exit 0 ;;
            --) shift; break ;;
            -*) log_err "Unknown filter option: $1"; exit 2 ;;
            *)
                if [[ -z "$run_dir" ]]; then run_dir="$1"; shift
                else log_err "Unexpected argument: $1"; exit 2; fi ;;
        esac
    done
    # Smart run-dir resolution: no arg = latest run, a number = Nth most
    # recent (see --list), a name/substring = match, a real path = as-is.
    local resolved
    if ! resolved="$(resolve_run_dir "$run_dir")"; then exit 2; fi
    run_dir="$resolved"
    if [[ ! -f "${SCRIPT_DIR}/filter_logs.py" ]]; then
        log_err "filter_logs.py not found next to collect.sh"; exit 2
    fi
    local py
    if ! py="$(_pick_python)"; then
        log_err "No usable python (>= 2.6) found for filtering."; exit 2
    fi
    # Run at idle CPU + IO priority so the filter never starves production
    # on a shared / single-core node. --no-nice opts out. (filter_logs.py
    # also self-nices, so direct invocations are covered too.)
    local -a wrap=()
    if (( NO_NICE == 0 )); then
        command -v nice   >/dev/null 2>&1 && wrap+=( nice -n 19 )
        command -v ionice >/dev/null 2>&1 && wrap+=( ionice -c3 )
    fi
    hr
    log_info "Run    : $(basename "$run_dir")"
    log_info "Path   : $run_dir"
    (( ${#wrap[@]} > 0 )) && log_info "Priority: ${wrap[*]} (idle; use --no-nice to disable)"
    hr
    "${wrap[@]+"${wrap[@]}"}" "$py" "${SCRIPT_DIR}/filter_logs.py" "$run_dir" \
        --config "${CONFIG_DIR}/filters.conf" \
        "${fargs[@]+"${fargs[@]}"}"
}

# ---------------------------------------------------------------------
# learn  -  detect per-app slice/filter patterns from a collected run and
# propose/append them to config/filters.conf + config/slicer.conf. Run it
# whenever a new app or log format shows up to keep the configs current.
# ---------------------------------------------------------------------
cmd_learn() {
    local run_dir="" apply=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --apply) apply=1; shift ;;
            -h|--help)
                printf 'Usage: collect.sh learn [run|latest] [--apply]\n' >&2
                printf '  Scans a run, prints proposed per-app filters.conf/slicer.conf\n' >&2
                printf '  entries; --apply appends the NEW ones (configs backed up first).\n' >&2
                exit 0 ;;
            -*) log_err "Unknown learn option: $1"; exit 2 ;;
            *) [[ -z "$run_dir" ]] && run_dir="$1"; shift ;;
        esac
    done
    local resolved
    if ! resolved="$(resolve_run_dir "$run_dir")"; then exit 2; fi
    if [[ ! -f "${SCRIPT_DIR}/learn_patterns.py" ]]; then
        log_err "learn_patterns.py not found next to collect.sh"; exit 2
    fi
    local py
    if ! py="$(_pick_python)"; then log_err "No usable python (>= 2.6)."; exit 2; fi
    hr; log_info "Learning patterns from: $(basename "$resolved")"; hr
    local -a la=( "${SCRIPT_DIR}/learn_patterns.py" "$resolved" --config-dir "$CONFIG_DIR" )
    (( apply )) && la+=( --apply )
    "$py" "${la[@]}"
}

# ---------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------
main() {
    local cmd="${1:-help}"
    [[ $# -gt 0 ]] && shift
    case "$cmd" in
        setup|ssh-config|start|slice|filter|learn)
            # Brand banner for real subcommand runs. Skip for --help (its
            # own usage text already starts with the brand line) and for
            # unknown subcommands (we want the error to be the headline).
            brand_banner
            case "$cmd" in
                setup)      cmd_setup "$@" ;;
                ssh-config) cmd_ssh_config "$@" ;;
                start)      cmd_start "$@" ;;
                slice)      cmd_slice "$@" ;;
                filter)     cmd_filter "$@" ;;
                learn)      cmd_learn "$@" ;;
            esac
            ;;
        discover|gui|tui)
            # Delegate to omnilog_gui.py, picking the best python on this
            # host (python3 preferred, 2.6 minimum -- the GUI runs on both):
            #   ./collect.sh tui                      terminal console
            #   ./collect.sh gui [--port N]           web GUI
            #   ./collect.sh discover [--hosts A,B] [--apply]
            if [[ ! -f "${SCRIPT_DIR}/omnilog_gui.py" ]]; then
                log_err "omnilog_gui.py not found next to collect.sh"
                exit 2
            fi
            local py cand
            py=""
            for cand in python3 python2.7 python2.6 python2 python; do
                if command -v "$cand" >/dev/null 2>&1 && \
                   "$cand" -c 'import sys; sys.exit(sys.version_info < (2, 6))' \
                       >/dev/null 2>&1; then
                    py="$(command -v "$cand")"
                    break
                fi
            done
            if [[ -z "$py" ]]; then
                log_err "No usable python (>= 2.6) found on this host."
                exit 2
            fi
            case "$cmd" in
                discover) exec "$py" "${SCRIPT_DIR}/omnilog_gui.py" --discover "$@" ;;
                tui)      exec "$py" "${SCRIPT_DIR}/omnilog_gui.py" --tui "$@" ;;
                gui)      exec "$py" "${SCRIPT_DIR}/omnilog_gui.py" "$@" ;;
            esac
            ;;
        -h|--help|help) usage ;;
        *) log_err "Unknown subcommand: $cmd"; usage; exit 2 ;;
    esac
}
main "$@"
