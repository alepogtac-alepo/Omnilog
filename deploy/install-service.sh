#!/bin/sh
# =====================================================================
#  install-service.sh  -  install OmniLog Analyzer as a system service
# =====================================================================
#  Multi-distro / multi-init. Auto-detects:
#    - init system : systemd (RHEL7+/Ubuntu/Debian/SUSE) or SysV (RHEL5/6)
#    - python      : python3 preferred, 2.6 minimum
#    - service user: --user, else SUDO_USER, else owner of the source dir
#
#  One-time setup. Re-runnable (idempotent). Run as root (or via sudo).
#
#  Usage:
#    sudo ./deploy/install-service.sh [options]
#      --port N        listen port            (default 8088)
#      --bind ADDR     bind address           (default 0.0.0.0; reachable
#                                              over the VPN. Use 127.0.0.1
#                                              to force SSH-tunnel-only.)
#      --token TOK     login token            (default: random, printed)
#      --user USER     run the service (bind) as USER (default: see above;
#                      pass 'root' to bind as root)
#      --run-as USER   run spawned scripts (filter/collect/...) AS USER so
#                      their output stays owned by that account. Auto-set to
#                      your login user when --user root is used.
#      --python PATH   python interpreter     (default: autodetect)
#      --dir PATH      collector source dir   (default: parent of deploy/)
#      --no-auth       disable the login token (NOT recommended)
#      --max-runtime N auto-shutdown the service N minutes after start
#                      (default 60; 0 = never). Security control: the
#                      key-bearing GUI self-terminates instead of staying up.
#      --no-tls        serve plain HTTP. Default is HTTPS: a self-signed
#                      certificate is generated into <dir>/config/.ssl/ on
#                      first install (needs openssl; falls back to HTTP
#                      with a warning if openssl is missing).
#      --cert PEM      use an EXISTING certificate instead of generating
#      --key PEM       private key for --cert
#      --status        show service status and exit
#      --uninstall     stop, disable and remove the service
#      -h | --help     this help
#
#  Pure POSIX sh + coreutils so it runs on old (bash 3 / RHEL5) hosts too.
# =====================================================================
set -u

SERVICE_NAME="omnilog-gui"
CONF="/etc/omnilog-gui.conf"
SYSTEMD_UNIT="/etc/systemd/system/${SERVICE_NAME}.service"
SYSV_SCRIPT="/etc/init.d/${SERVICE_NAME}"
PIDFILE="/var/run/${SERVICE_NAME}.pid"
LOGFILE="/var/log/${SERVICE_NAME}.log"

# ---- tiny UI helpers ----
if [ -t 1 ]; then B="$(printf '\033[1m')"; G="$(printf '\033[32m')"; Y="$(printf '\033[33m')"; R="$(printf '\033[31m')"; Z="$(printf '\033[0m')"; else B=""; G=""; Y=""; R=""; Z=""; fi
info(){ printf '%s[INFO]%s %s\n' "$B" "$Z" "$*"; }
ok(){   printf '%s[ OK ]%s %s\n' "$G" "$Z" "$*"; }
warn(){ printf '%s[WARN]%s %s\n' "$Y" "$Z" "$*"; }
err(){  printf '%s[ERR ]%s %s\n' "$R" "$Z" "$*" 1>&2; }
die(){  err "$@"; exit 1; }

usage(){ sed -n '2,46p' "$0" | sed 's/^#//; s/^ //'; exit 0; }

# ---- defaults / arg parse ----
PORT=8088; BIND="0.0.0.0"; TOKEN=""; SVC_USER=""; PYTHON=""; SRC_DIR=""
NO_AUTH=0; DO_UNINSTALL=0; DO_STATUS=0; RUN_AS=""
MAX_RUNTIME_MIN=60   # auto-shutdown N minutes after start (security). 0 = never.
TLS=1; CERT_FILE=""; KEY_FILE=""   # HTTPS by default (self-signed on first run)

while [ $# -gt 0 ]; do
    case "$1" in
        --port)   PORT="$2"; shift 2 ;;
        --bind)   BIND="$2"; shift 2 ;;
        --token)  TOKEN="$2"; shift 2 ;;
        --user)   SVC_USER="$2"; shift 2 ;;
        --run-as) RUN_AS="$2"; shift 2 ;;
        --python) PYTHON="$2"; shift 2 ;;
        --dir)    SRC_DIR="$2"; shift 2 ;;
        --max-runtime) MAX_RUNTIME_MIN="$2"; shift 2 ;;
        --no-auth) NO_AUTH=1; shift ;;
        --no-tls) TLS=0; shift ;;
        --tls)    TLS=1; shift ;;
        --cert)   CERT_FILE="$2"; shift 2 ;;
        --key)    KEY_FILE="$2"; shift 2 ;;
        --status) DO_STATUS=1; shift ;;
        --uninstall) DO_UNINSTALL=1; shift ;;
        -h|--help) usage ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

# ---- must be root ----
if [ "$(id -u)" -ne 0 ]; then
    die "Run as root:  sudo $0 $*"
fi

# ---- detect init system ----
detect_init() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        echo systemd
    elif command -v chkconfig >/dev/null 2>&1 || command -v update-rc.d >/dev/null 2>&1 || [ -d /etc/init.d ]; then
        echo sysv
    else
        echo unknown
    fi
}
INIT="$(detect_init)"

# ---------------------------------------------------------------------
# uninstall / status short-circuits
# ---------------------------------------------------------------------
if [ "$DO_UNINSTALL" -eq 1 ]; then
    info "Uninstalling ${SERVICE_NAME} (init=${INIT})..."
    if [ "$INIT" = systemd ]; then
        systemctl stop "$SERVICE_NAME" 2>/dev/null
        systemctl disable "$SERVICE_NAME" 2>/dev/null
        rm -f "$SYSTEMD_UNIT"; systemctl daemon-reload
    else
        [ -x "$SYSV_SCRIPT" ] && "$SYSV_SCRIPT" stop 2>/dev/null
        if command -v chkconfig >/dev/null 2>&1; then chkconfig --del "$SERVICE_NAME" 2>/dev/null; fi
        if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f "$SERVICE_NAME" remove 2>/dev/null; fi
        rm -f "$SYSV_SCRIPT"
    fi
    rm -f "$CONF" "$PIDFILE"
    ok "Removed service (left $LOGFILE in place)."
    exit 0
fi

if [ "$DO_STATUS" -eq 1 ]; then
    if [ "$INIT" = systemd ]; then systemctl status "$SERVICE_NAME" --no-pager
    elif [ -x "$SYSV_SCRIPT" ]; then "$SYSV_SCRIPT" status
    else warn "service not installed"; fi
    exit 0
fi

# ---------------------------------------------------------------------
# resolve source dir / python / user / token
# ---------------------------------------------------------------------
# Source dir = parent of this script's deploy/ dir, unless --dir given.
if [ -z "$SRC_DIR" ]; then
    here="$(cd "$(dirname "$0")" && pwd)"
    SRC_DIR="$(cd "$here/.." && pwd)"
fi
[ -f "$SRC_DIR/omnilog_gui.py" ] || die "omnilog_gui.py not found in $SRC_DIR (use --dir)"

if [ -z "$PYTHON" ]; then
    for c in python3 python2.7 python2.6 python2 python; do
        if command -v "$c" >/dev/null 2>&1 && \
           "$c" -c 'import sys; sys.exit(sys.version_info < (2,6))' >/dev/null 2>&1; then
            PYTHON="$(command -v "$c")"; break
        fi
    done
fi
[ -n "$PYTHON" ] || die "no usable python (>=2.6) found; pass --python /path/to/python"

if [ -z "$SVC_USER" ]; then
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        SVC_USER="$SUDO_USER"
    else
        SVC_USER="$(ls -ld "$SRC_DIR" | awk '{print $3}')"
    fi
fi
id "$SVC_USER" >/dev/null 2>&1 || die "service user '$SVC_USER' does not exist (use --user)"

# Worker user: when the bind service runs as root, spawned scripts (filter /
# collect / discover / slice) are dropped to this account so their output
# stays owned by a normal user, not root. If the service is root and
# --run-as was not given, default to a sensible non-root account.
if [ -z "$RUN_AS" ] && [ "$SVC_USER" = root ]; then
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        RUN_AS="$SUDO_USER"
    else
        RUN_AS="$(ls -ld "$SRC_DIR" | awk '{print $3}')"
    fi
    [ "$RUN_AS" = root ] && RUN_AS=""
    # Source dir is root-owned (common when extracted as root) and no sudo
    # user -- fall back to a well-known Alepo app account so output is NOT
    # left owned by root. Override anytime with --run-as USER.
    if [ -z "$RUN_AS" ]; then
        for u in alepo alepoapp aaa; do
            if id "$u" >/dev/null 2>&1; then RUN_AS="$u"; break; fi
        done
        [ -n "$RUN_AS" ] && info "auto-selected run-as user: $RUN_AS (override with --run-as)"
    fi
fi
if [ -n "$RUN_AS" ]; then
    id "$RUN_AS" >/dev/null 2>&1 || die "run-as user '$RUN_AS' does not exist"
elif [ "$SVC_USER" = root ]; then
    warn "No --run-as user resolved: the service will run EVERYTHING as root,"
    warn "so collected files, keys and inventory will be ROOT-OWNED and SSH will"
    warn "use root's identity (setup/discovery to alepo hosts will likely fail)."
    warn "Re-run:  sudo bash deploy/install-service.sh --run-as alepo"
fi
RUNAS_ARG=""
if [ -n "$RUN_AS" ]; then
    RUNAS_ARG="--run-as ${RUN_AS}"
    # The service runs as root but works as $RUN_AS, so $RUN_AS must own the
    # collector tree (logs/, config/, .ssh/) -- otherwise its writes hit
    # "Permission denied" on dirs a prior root run created. One-time fixup.
    mkdir -p "${SRC_DIR}/logs" 2>/dev/null || true
    chown -R "$RUN_AS" "$SRC_DIR" 2>/dev/null \
        && info "chowned ${SRC_DIR} to ${RUN_AS} (worker can write its output)" \
        || warn "could not chown ${SRC_DIR} to ${RUN_AS} -- do it manually if writes fail"
fi

if [ "$NO_AUTH" -eq 1 ]; then
    TOKEN=""
elif [ -z "$TOKEN" ]; then
    # random-ish token without depending on openssl
    TOKEN="$("$PYTHON" -c 'import random,string; print("".join(random.choice(string.ascii_letters+string.digits) for _ in range(16)))' 2>/dev/null)"
    [ -n "$TOKEN" ] || TOKEN="$(date +%s | md5sum 2>/dev/null | cut -c1-16)"
    [ -n "$TOKEN" ] || TOKEN="omnilog$$"
fi

AUTH_ARG=""
[ "$NO_AUTH" -eq 1 ] && AUTH_ARG="--no-auth"
TOKEN_ARG=""
[ -n "$TOKEN" ] && TOKEN_ARG="--token ${TOKEN}"

# ---- TLS: generate a self-signed pair on first install (unless --no-tls
# or an existing --cert/--key was given). Lives with the collector so a
# re-install reuses it and the browser exception only has to be added once.
TLS_ARG=""
if [ "$TLS" -eq 1 ]; then
    if [ -n "$CERT_FILE" ]; then
        [ -f "$CERT_FILE" ] || die "--cert file not found: $CERT_FILE"
        [ -z "$KEY_FILE" ] || [ -f "$KEY_FILE" ] || die "--key file not found: $KEY_FILE"
    elif command -v openssl >/dev/null 2>&1; then
        SSL_DIR="${SRC_DIR}/config/.ssl"
        CERT_FILE="${SSL_DIR}/omnilog.crt"
        KEY_FILE="${SSL_DIR}/omnilog.key"
        if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
            mkdir -p "$SSL_DIR"
            host_cn="$(hostname 2>/dev/null || echo omnilog)"
            ip_cn="$(hostname -I 2>/dev/null | awk '{print $1}')"
            # SAN needs openssl 1.1.1+ (-addext); retry without it on old builds
            openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
                -keyout "$KEY_FILE" -out "$CERT_FILE" \
                -subj "/CN=${host_cn}/O=OmniLog Analyzer" \
                -addext "subjectAltName=DNS:${host_cn}${ip_cn:+,IP:${ip_cn}}" \
                >/dev/null 2>&1 \
            || openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
                -keyout "$KEY_FILE" -out "$CERT_FILE" \
                -subj "/CN=${host_cn}/O=OmniLog Analyzer" >/dev/null 2>&1 \
            || { warn "openssl could not generate a certificate -- TLS disabled"; TLS=0; }
            if [ "$TLS" -eq 1 ]; then
                chmod 600 "$KEY_FILE"; chmod 644 "$CERT_FILE"
                chown "$SVC_USER" "$KEY_FILE" "$CERT_FILE" 2>/dev/null
                ok "Generated self-signed certificate: $CERT_FILE (825 days)"
            fi
        else
            chown "$SVC_USER" "$KEY_FILE" "$CERT_FILE" 2>/dev/null
            info "reusing existing certificate: $CERT_FILE"
        fi
    else
        warn "openssl not found -- TLS disabled (install openssl or pass --cert/--key)"
        TLS=0
    fi
fi
if [ "$TLS" -eq 1 ] && [ -n "$CERT_FILE" ]; then
    TLS_ARG="--cert ${CERT_FILE}${KEY_FILE:+ --key ${KEY_FILE}}"
else
    TLS=0; CERT_FILE=""; KEY_FILE=""
fi

# ---- auto-shutdown (security): GUI self-terminates after MAX_RUNTIME_MIN ----
case "$MAX_RUNTIME_MIN" in
    ''|*[!0-9]*) warn "invalid --max-runtime '$MAX_RUNTIME_MIN'; using 60"; MAX_RUNTIME_MIN=60 ;;
esac
SHUTDOWN_ARG=""
if [ "$MAX_RUNTIME_MIN" -gt 0 ]; then
    SHUTDOWN_ARG="--shutdown-after $((MAX_RUNTIME_MIN * 60))"
fi

info "init system : $INIT"
info "source dir  : $SRC_DIR"
info "python      : $PYTHON"
info "service user: $SVC_USER"
[ -n "$RUN_AS" ] && info "run scripts as: $RUN_AS (service drops privilege for filter/collect/...)"
info "listen      : ${BIND}:${PORT}"
[ "$TLS" -eq 1 ] && info "TLS         : ENABLED (${CERT_FILE})" || warn "TLS         : OFF (plain http; use --cert/--key or install openssl)"
[ "$MAX_RUNTIME_MIN" -gt 0 ] && info "auto-shutdown: ${MAX_RUNTIME_MIN} min after start (security; restart to reuse)" || info "auto-shutdown: disabled (runs until stopped)"
[ "$NO_AUTH" -eq 1 ] && warn "AUTH DISABLED (--no-auth)" || info "login token : $TOKEN"

# ---------------------------------------------------------------------
# write the env/config file (shared by both init flavours)
# ---------------------------------------------------------------------
umask 077
cat > "$CONF" <<EOF
# ${CONF} - environment for the ${SERVICE_NAME} service (generated $(date))
PYTHON=${PYTHON}
DIR=${SRC_DIR}
PORT=${PORT}
BIND=${BIND}
TOKEN=${TOKEN}
SVC_USER=${SVC_USER}
RUN_AS=${RUN_AS}
NO_AUTH=${NO_AUTH}
MAX_RUNTIME_MIN=${MAX_RUNTIME_MIN}
CERT_FILE=${CERT_FILE}
KEY_FILE=${KEY_FILE}
EOF
ok "Wrote $CONF"

# ---------------------------------------------------------------------
# install for systemd
# ---------------------------------------------------------------------
install_systemd() {
    cat > "$SYSTEMD_UNIT" <<EOF
[Unit]
Description=OmniLog Analyzer Web GUI
After=network.target

[Service]
Type=simple
User=${SVC_USER}
WorkingDirectory=${SRC_DIR}
EnvironmentFile=${CONF}
ExecStart=/usr/bin/env \${PYTHON} \${DIR}/omnilog_gui.py --port \${PORT} --bind \${BIND} ${TOKEN_ARG} ${AUTH_ARG} ${RUNAS_ARG} ${SHUTDOWN_ARG} ${TLS_ARG}
# Auto-shutdown exits cleanly (code 0), so on-failure does NOT restart it after
# the planned stop; only a real crash (non-zero exit) within the window restarts.
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    ok "Wrote $SYSTEMD_UNIT"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
    systemctl restart "$SERVICE_NAME"
    sleep 1
    systemctl --no-pager status "$SERVICE_NAME" | sed -n '1,5p'
}

# ---------------------------------------------------------------------
# install for SysV init
# ---------------------------------------------------------------------
install_sysv() {
    cat > "$SYSV_SCRIPT" <<'EOS'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          omnilog-gui
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: OmniLog Analyzer Web GUI
### END INIT INFO
CONF=/etc/omnilog-gui.conf
[ -r "$CONF" ] && . "$CONF"
NAME=omnilog-gui
PIDFILE=/var/run/${NAME}.pid
LOGFILE=/var/log/${NAME}.log
USER="${SVC_USER:-root}"
AUTH=""
[ "${NO_AUTH:-0}" = "1" ] && AUTH="--no-auth"
TOK=""
[ -n "${TOKEN:-}" ] && TOK="--token ${TOKEN}"
RUNAS=""
[ -n "${RUN_AS:-}" ] && RUNAS="--run-as ${RUN_AS}"
SD=""
[ "${MAX_RUNTIME_MIN:-0}" -gt 0 ] 2>/dev/null && SD="--shutdown-after $((MAX_RUNTIME_MIN * 60))"
TLSA=""
[ -n "${CERT_FILE:-}" ] && TLSA="--cert ${CERT_FILE}${KEY_FILE:+ --key ${KEY_FILE}}"
CMD="${PYTHON:-python} ${DIR}/omnilog_gui.py --port ${PORT:-8088} --bind ${BIND:-0.0.0.0} ${TOK} ${AUTH} ${RUNAS} ${SD} ${TLSA}"

is_running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

start() {
    if is_running; then echo "$NAME already running (pid $(cat "$PIDFILE"))"; return 0; fi
    echo "Starting $NAME..."
    if command -v runuser >/dev/null 2>&1; then
        runuser -s /bin/sh "$USER" -c "cd '$DIR'; exec $CMD" >>"$LOGFILE" 2>&1 &
    else
        su -s /bin/sh "$USER" -c "cd '$DIR'; exec $CMD" >>"$LOGFILE" 2>&1 &
    fi
    echo $! > "$PIDFILE"
    sleep 1
    if is_running; then echo "started (pid $(cat "$PIDFILE")); log: $LOGFILE"; else echo "FAILED -- see $LOGFILE"; return 1; fi
}
stop() {
    if is_running; then
        echo "Stopping $NAME..."; kill "$(cat "$PIDFILE")" 2>/dev/null; sleep 1
        is_running && kill -9 "$(cat "$PIDFILE")" 2>/dev/null
    fi
    rm -f "$PIDFILE"; echo "stopped"
}
status() { if is_running; then echo "$NAME running (pid $(cat "$PIDFILE"))"; else echo "$NAME not running"; return 3; fi; }

case "$1" in
    start) start ;;
    stop) stop ;;
    restart) stop; start ;;
    status) status ;;
    *) echo "Usage: $0 {start|stop|restart|status}"; exit 1 ;;
esac
EOS
    chmod 755 "$SYSV_SCRIPT"
    ok "Wrote $SYSV_SCRIPT"
    if command -v chkconfig >/dev/null 2>&1; then
        chkconfig --add "$SERVICE_NAME" 2>/dev/null
        chkconfig "$SERVICE_NAME" on 2>/dev/null
    elif command -v update-rc.d >/dev/null 2>&1; then
        update-rc.d "$SERVICE_NAME" defaults 2>/dev/null
    fi
    "$SYSV_SCRIPT" restart
}

case "$INIT" in
    systemd) install_systemd ;;
    sysv)    install_sysv ;;
    *) die "could not detect init system; install manually (see deploy/README.md)" ;;
esac

# ---------------------------------------------------------------------
# firewall hint (informational; over VPN you usually just need the port open)
# ---------------------------------------------------------------------
echo
ok "Service '${SERVICE_NAME}' installed and started."
ip_guess="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -z "$ip_guess" ] && ip_guess="<node-ip>"
SCHEME=http; [ "$TLS" -eq 1 ] && SCHEME=https
info "Open in your browser (over the VPN):  ${SCHEME}://${ip_guess}:${PORT}/"
[ "$TLS" -eq 1 ] && info "Self-signed cert: the browser will warn ONCE -- accept the exception (or import ${CERT_FILE})."
[ "$NO_AUTH" -eq 1 ] || info "Login token: ${TOKEN}"
if command -v firewall-cmd >/dev/null 2>&1; then
    info "If blocked:  firewall-cmd --permanent --add-port=${PORT}/tcp && firewall-cmd --reload"
elif command -v ufw >/dev/null 2>&1; then
    info "If blocked:  ufw allow ${PORT}/tcp"
fi
info "Manage:  $( [ "$INIT" = systemd ] && echo "systemctl {status|restart|stop} ${SERVICE_NAME}" || echo "service ${SERVICE_NAME} {status|restart|stop}" )"
