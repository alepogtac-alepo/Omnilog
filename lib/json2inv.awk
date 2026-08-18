# =====================================================================
#  json2inv.awk  -  JSON inventory parser for OmniLog Analyzer
# =====================================================================
#  Reads a flat, host-grouped inventory JSON on stdin / as a file arg and
#  emits a simple TAB-delimited stream that collect.sh expands into
#  config/inventory.txt rows. Pure awk -- no jq, no python, no internet
#  (air-gapped monitoring nodes only have base-OS tools).
#
#  Expected JSON shape:
#    {
#      "site": "acme-prod",                 (optional, groups output dirs)
#      "env":  "prod",                      (optional, default prod)
#      "retention_days": 7,                 (optional, default off)
#      "ssh":  { "user": "alepo", "port": 22 },   (optional defaults)
#      "hosts": [
#        { "host": "10.0.0.1", "apps": ["AAA", "OCS"] },
#        { "host": "10.0.0.2", "user": "root",
#          "apps": [
#            "BILLING",
#            { "app": "WSO2", "path": "/opt/wso2/logs",
#              "patterns": ["wso2carbon.log*", "audit.log"] }
#          ]
#        }
#      ]
#    }
#
#  apps[] is OPTIONAL. A host with no apps (or an empty apps array) means
#  "let discovery find the apps/paths on this host" (hybrid mode). Such a
#  host still produces a HOST record so the caller can run ssh-config +
#  discovery against it.
#
#  Output stream (one record per line, 0x1f-separated):
#    SITE\t<site>
#    ENV\t<env>
#    RETENTION\t<retention_days>
#    SSHUSER\t<default ssh user>
#    SSHPORT\t<default ssh port>
#    HOST\t<host>\t<user>\t<port>                          (every host)
#    ROW\t<host>\t<user>\t<port>\t<app>\t<path>\t<patterns_csv>  (per app)
#
#  On any structural error: prints "ERROR\t<message>" to stderr and exits
#  non-zero (2). collect.sh treats a non-zero exit as a hard failure and
#  writes nothing.
# =====================================================================

# Slurp the whole document; parse in END so we have the full token stream.
{ doc = doc $0 "\n" }

function err(msg) {
    print "ERROR\t" msg > "/dev/stderr"
    errflag = 1
    exit 2
}

function hex2dec(h,   i,c,d,v) {
    v = 0
    for (i = 1; i <= length(h); i++) {
        c = tolower(substr(h, i, 1))
        if      (c >= "0" && c <= "9") d = index("0123456789", c) - 1
        else if (c >= "a" && c <= "f") d = 10 + index("abcdef", c) - 1
        else return -1
        v = v * 16 + d
    }
    return v
}

# ---- tokenizer: fills TOK[1..ntok] (text) and TTYPE[] (p|s|n|b|z) ----
function tokenize(   i, n, c, s, hex, code) {
    i = 1; n = length(doc); ntok = 0
    while (i <= n) {
        c = substr(doc, i, 1)
        if (c == " " || c == "\t" || c == "\n" || c == "\r") { i++; continue }
        if (c == "{" || c == "}" || c == "[" || c == "]" || c == ":" || c == ",") {
            ntok++; TOK[ntok] = c; TTYPE[ntok] = "p"; i++; continue
        }
        if (c == "\"") {
            s = ""; i++
            while (i <= n) {
                c = substr(doc, i, 1)
                if (c == "\\") {
                    i++; c = substr(doc, i, 1)
                    if      (c == "n") s = s "\n"
                    else if (c == "t") s = s "\t"
                    else if (c == "r") s = s "\r"
                    else if (c == "b") s = s "\b"
                    else if (c == "f") s = s "\f"
                    else if (c == "/") s = s "/"
                    else if (c == "\\") s = s "\\"
                    else if (c == "\"") s = s "\""
                    else if (c == "u") {
                        hex = substr(doc, i + 1, 4); i += 4
                        code = hex2dec(hex)
                        if (code >= 32 && code < 127) s = s sprintf("%c", code)
                        else s = s "?"
                    }
                    else s = s c
                    i++
                } else if (c == "\"") {
                    i++; break
                } else {
                    s = s c; i++
                }
            }
            ntok++; TOK[ntok] = s; TTYPE[ntok] = "s"; continue
        }
        # number / true / false / null literal
        s = ""
        while (i <= n) {
            c = substr(doc, i, 1)
            if (c ~ /[-+0-9.eEa-zA-Z_]/) { s = s c; i++ } else break
        }
        if (s == "") err("unexpected character '" substr(doc, i, 1) "' at offset " i)
        ntok++; TOK[ntok] = s
        if (s == "true" || s == "false") TTYPE[ntok] = "b"
        else if (s == "null")            TTYPE[ntok] = "z"
        else                             TTYPE[ntok] = "n"
    }
}

# ---- recursive-descent parser: fills V[path]/SET[path]/LEN[arraypath] ----
function is_p(ch) { return (TTYPE[ti] == "p" && TOK[ti] == ch) }
function adv()    { ti++ }

function parse_value(path) {
    if (ti > ntok) err("unexpected end of JSON")
    if (is_p("{")) { adv(); parse_object(path); return }
    if (is_p("[")) { adv(); parse_array(path);  return }
    if (TTYPE[ti] == "p") err("unexpected '" TOK[ti] "'")
    V[path] = TOK[ti]; SET[path] = 1; adv()
}

function parse_object(path,   key, cp) {
    if (is_p("}")) { adv(); return }
    while (1) {
        if (TTYPE[ti] != "s") err("expected string key in object")
        key = TOK[ti]; adv()
        if (!is_p(":")) err("expected ':' after key '" key "'")
        adv()
        cp = (path == "" ? key : path "." key)
        parse_value(cp)
        if (is_p(",")) { adv(); continue }
        if (is_p("}")) { adv(); break }
        err("expected ',' or '}' in object")
    }
}

function parse_array(path,   idx, cp) {
    if (is_p("]")) { adv(); LEN[path] = 0; return }
    idx = 0
    while (1) {
        cp = path "." idx
        parse_value(cp)
        idx++
        if (is_p(",")) { adv(); continue }
        if (is_p("]")) { adv(); break }
        err("expected ',' or ']' in array")
    }
    LEN[path] = idx
}

function emit_patterns(base,   pp, out, k) {
    pp = base ".patterns"
    if (SET[pp]) return V[pp]
    if (pp in LEN) {
        out = ""
        for (k = 0; k < LEN[pp]; k++) out = out (k > 0 ? "," : "") V[pp "." k]
        return out
    }
    return ""
}

END {
    if (errflag) exit 2
    tokenize()
    if (ntok == 0) err("empty input (no JSON found)")
    ti = 1
    parse_value("")
    if (ti <= ntok) err("trailing data after top-level JSON value")

    # Validate structure BEFORE emitting any stdout, so a failed parse
    # produces no partial output for the caller to misread.
    if (!("hosts" in LEN)) err("missing \"hosts\": [...] array at top level")
    nh = LEN["hosts"] + 0
    if (nh == 0) err("\"hosts\" array is empty")
    for (i = 0; i < nh; i++) {
        hb = "hosts." i
        if (!(hb ".host" in V) || V[hb ".host"] == "") err("hosts[" i "] is missing \"host\"")
        # apps[] is OPTIONAL: a host with no apps means "let discovery find
        # them" (hybrid mode). Only validate apps when some are listed.
        if ((hb ".apps" in LEN) && (LEN[hb ".apps"] + 0 > 0)) {
            na = LEN[hb ".apps"] + 0
            for (j = 0; j < na; j++) {
                ab = hb ".apps." j
                if (!SET[ab] && !(ab ".app" in V)) err("host " V[hb ".host"] ": apps[" j "] is missing \"app\"")
            }
        }
    }

    # Fields are joined with the ASCII unit separator (0x1f), NOT tab:
    # tab is an IFS-whitespace char, so bash `read` would collapse runs
    # of empty fields (e.g. when ssh user/port are omitted) and shift
    # columns. 0x1f is non-whitespace, so empty fields are preserved.
    S = sprintf("%c", 31)
    print "SITE"      S (("site" in V)           ? V["site"]           : "")
    print "ENV"       S (("env" in V)            ? V["env"]            : "")
    print "RETENTION" S (("retention_days" in V) ? V["retention_days"] : "")
    print "SSHUSER"   S (("ssh.user" in V)       ? V["ssh.user"]       : "")
    print "SSHPORT"   S (("ssh.port" in V)       ? V["ssh.port"]       : "")

    duser = ("ssh.user" in V) ? V["ssh.user"] : ""
    dport = ("ssh.port" in V) ? V["ssh.port"] : ""

    for (i = 0; i < nh; i++) {
        hb = "hosts." i
        host = (hb ".host" in V) ? V[hb ".host"] : ""
        if (host == "") err("hosts[" i "] is missing \"host\"")
        hu = (hb ".user" in V) ? V[hb ".user"] : duser
        hp = (hb ".port" in V) ? V[hb ".port"] : dport
        # Announce every host (with its resolved ssh user/port) so the
        # caller can run ssh-config + discovery against it -- even when no
        # apps are listed. Empty user/port are preserved via the 0x1f sep.
        print "HOST" S host S hu S hp
        na = (hb ".apps" in LEN) ? (LEN[hb ".apps"] + 0) : 0
        for (j = 0; j < na; j++) {
            ab = hb ".apps." j
            if (SET[ab]) {
                # bare string app -> catalog defaults
                app = V[ab]; apath = ""; apat = ""; au = hu; ap = hp
            } else {
                app  = (ab ".app" in V)  ? V[ab ".app"]  : ""
                apath = (ab ".path" in V) ? V[ab ".path"] : ""
                au   = (ab ".user" in V) ? V[ab ".user"] : hu
                ap   = (ab ".port" in V) ? V[ab ".port"] : hp
                apat = emit_patterns(ab)
            }
            if (app == "") err("host " host ": apps[" j "] is missing \"app\"")
            print "ROW" S host S au S ap S app S apath S apat
        }
    }
}
