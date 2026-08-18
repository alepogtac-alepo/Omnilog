# CLAUDE.md — working notes for OmniLog Analyzer

Guidance for anyone (human or AI assistant) making changes to this codebase.
Read this **before** editing. It records the constraints that are not obvious
from the code and that have caused real production-affecting bugs when broken.

---

## 1. What this is

**OmniLog Analyzer** is a log collection, tracing and analysis tool for Alepo
telecom network elements (PCRF, FACADE, PPC, RM, RPM, AAA, EMS, Billing…).
An engineer points it at a customer's estate and asks questions like "what
happened to subscriber 243901425332 between 14:10 and 14:15, across every
node?" — and gets one correlated, time-ordered timeline.

Two audiences, deliberately:

- **L1 / newer engineers** — a guided web GUI that produces expert-grade
  output without needing to know the log layouts.
- **Senior engineers** — a CLI (`collect.sh`) with the same engine underneath.

---

## 2. Non-negotiable constraints

These are the rules that break things when ignored.

### 2.1 Production safety — what may touch a network element

The NEs are **live production telecom nodes**. A mistake here is a customer
outage, not a failed test.

Only these are ever allowed to run on an NE:

| Allowed | Why it's safe |
|---|---|
| `find` (scoped to the configured log dir, `-maxdepth 3`) | read-only listing |
| `grep` / `zcat \| grep` | read-only |
| `scp` **from** the NE | read-only |
| `tail -F` | read-only, streaming |
| A short-lived Python script in `mktemp -d`, always `nice -n 10 ionice -c3`, always `rm -rf`'d in a `finally:` | bounded, cleans up after itself |

**Invariants:**

- **Nothing is installed on an NE. Nothing is left running on an NE.** After
  any operation the NE is byte-identical to before, minus nothing.
- **Never write to the customer's log directories.** All work happens in a
  temp dir under `/tmp`.
- Every remote engine invocation is `nice`/`ionice`-wrapped so it loses to the
  production application on a busy box.
- Long operations are watchdog-limited (`SEARCH_TIMEOUT_S`) and killable from
  the GUI (`/api/analytics/stop`), including the on-NE process.

If you are adding a feature that runs something new on an NE, it must satisfy
all of the above, and the cleanup must be in a `finally:` block.

### 2.2 Python 2.6 compatibility

Some NEs are RHEL 6 with **Python 2.6**. Any file that can be shipped to and
executed on an NE must parse and run under 2.6:

- `filter_logs.py`
- `analytics_agent.py`
- `raw_slice.py`
- `select_overlap.py`
- `subsearch.py`
- `omnilog_gui.py` (also runs on old collectors)

**Exempt:** `slice_logs.py` uses `argparse` and requires python3 — that is
deliberate. It only ever runs on the collector, and `collect.sh` falls back to
`slice_logs.sh` (gawk) when python3 is unavailable.

**Forbidden in those files:**

| Don't | Use instead |
|---|---|
| `{1, 2, 3}` set literal | `set([1, 2, 3])` |
| `{k: v for ...}` / `{x for ...}` comprehension | `dict((k, v) for ...)` / `set(...)` |
| `f"{x}"` f-string | `"%s" % x` |
| `min(..., default=0)` / `max(..., default=0)` | guard the empty case yourself |
| `str.format` auto-numbering `"{}"` | `"{0}"` or `%` |
| `argparse` | hand-rolled `while i < len(argv)` loop (see `raw_slice.py`) |
| `except X as e:` where you need `e` later in 2.6-safe code | fine in 2.6, but `sys.exc_info()[1]` is used in places for clarity |

Note: a **dict literal** `{"a": 1}` is fine — only *set* literals are 2.7+.

`ast.parse()` under python3 will **not** catch these (they're valid py3). The
real check is reading the diff with this table in hand.

### 2.3 Standard library only

No pip installs, anywhere. Many NEs are air-gapped and the collector often is
too. If a feature needs a third-party library, it doesn't ship.

Frontend follows the same rule: no CDN, no bundler. The GUI is HTML + CSS +
vanilla JS embedded inside `omnilog_gui.py`, served from memory.

### 2.4 Single-file GUI

`omnilog_gui.py` is intentionally one ~490KB file containing the HTTP server,
all API endpoints, and the entire frontend as template strings. Don't split it
— deployment is "copy one file", which is a feature in restricted customer
environments.

Practical consequence: **`grep` before you add.** With this much in one file
it is easy to add a second function that does what an existing one already
does.

---

## 3. Layout

```
omnilog_gui.py        Web GUI + HTTP API + embedded frontend. The main entry point.
collect.sh            CLI entry point. Subcommands: setup, ssh-config, start,
                      slice, filter, learn, discover, gui, tui. Bare invocation
                      prints help; `tui` is the interactive menu.
filter_logs.py        THE correlation engine. Runs locally or shipped to an NE.
subsearch.py          Orchestrates a trace across N nodes (local + SSH), merges results.
analytics_agent.py    On-NE metrics aggregator -> JSON (TPS, errors, Result-Codes).
raw_slice.py          On-NE raw-log window slicer (feeds the raw-log download).
slice_logs.py         Post-collection time-slicer. Needs python3 (uses argparse).
slice_logs.sh         gawk fallback slicer, used when python3 is absent on the box.
select_overlap.py     Picks files by real CONTENT timestamps, not mtime.
fetch_logs.sh         Parallel scp fetch stage.
learn_patterns.py     Infers log patterns from samples (backs `collect.sh learn`).
lib/json2inv.awk      Converts an inventory JSON into inventory.txt (used by setup).

config/
  catalog.conf        Per-app TEMPLATE: log dir, file globs, owner, sudo, process regex.
  filters.conf        Per-family parsing rules: record grouping, time, session, msisdn.
  slicer.conf         Timestamp rules for slice_logs.py.
  symptoms.conf       Symptom -> app mapping for symptom-driven collection.
  inventory_sample.json   Reference input shape for `collect.sh setup <file.json>`.
  inventory.txt       THIS install's hosts. Not in git; created by setup/discovery.
  local_env.conf      THIS install's settings. Not in git.

deploy/
  install-service.sh        One-command installer (systemd or SysV). Writes its
                            unit inline -- the .service file below is reference only.
  omnilog-gui.service       Reference unit (host-independent, reads /etc/omnilog-gui.conf).
  omnilog-gui.conf.example  Reference EnvironmentFile.

docs/                       Architecture + design records (see section 7).
tests/run_tests.sh          Test suite.
```

---

## 4. The config model — read this before "adding config"

There are two layers and they are **not** the same thing:

- **Templates** (`catalog.conf`, `filters.conf`, `slicer.conf`, `symptoms.conf`)
  = shared knowledge about *how an application behaves*. The same across
  customers. Editing these affects future onboardings.
- **Per-install** (`inventory.txt`, `local_env.conf`) = *this deployment's*
  hosts and settings. Never shared, never committed.

Before inventing a new config file or a new JSON schema, check whether
`catalog.conf` already covers it. It has repeatedly turned out to already be
the right mechanism — the `PROCESS_PATTERN` field (v2.7.73) was added to it
rather than creating a parallel template system, and the multi-variant
`time`/`time_fmt` support (v2.7.75) extended `filters.conf` rather than
duplicating a family.

`catalog.conf` format:

```
APP_ID | LOG_DIR | PATTERNS | OWNER | SUDO | ALIASES | NOTES | PROCESS_PATTERN
```

`PROCESS_PATTERN` is last **on purpose**: it's a regex that may itself contain
`|` (e.g. `pcrf|diameter`), so the parser rejoins everything from field 8
onward instead of assuming one more token.

`inventory.txt` format:

```
Category | Server | Host | User | Port | RemotePath | Pattern [| Password]
```

---

## 5. Gotchas that have actually caused bugs

### 5.1 `@@SECTION` markers in the System Health script

System Health builds one shell script, runs it over SSH, and splits the output
on `@@NAME` markers. The splitter is dumb: every line is attributed to
**whatever marker appeared most recently**.

> **Rule: a marker must be emitted strictly BEFORE or AFTER another section's
> commands — never interleaved in the middle of them.**

In v2.7.69 an `echo @@CPUINFO` was inserted between the `@@CPU` section's own
output lines. The CPU%/idle line silently landed in the wrong bucket and the
CPU pie chart vanished with no error. Fixed in v2.7.71.

Related defensive habit: any `awk` computing a delta should guard division
(`if (d <= 0) d = 1`) so it always emits a line, and the frontend should show
"unavailable this scan" rather than rendering an empty gap.

### 5.2 Never dump unbounded text into the DOM

A 32k-line saved search assigned straight to `.textContent` froze the browser
tab ("Page Unresponsive", v2.7.76).

> **Rule: cap what's DISPLAYED; never cap what's AVAILABLE.**

Established pattern across this codebase:

| Panel | On-screen cap | Full data still reachable via |
|---|---|---|
| Subscriber Search output | first/last 3000 lines (`renderSsOut`) | Download (reads `_ssFull`) |
| dmesg / messages | last 60 lines | the collected run |
| sar charts | downsampled to ~150 points | the raw sar file |
| Analytics | 30-minute window cap | narrower re-runs |
| Raw log bundles | never rendered at all | streamed download |

Large downloads must **stream from disk** (`Content-Length` +
`shutil.copyfileobj`), never be built client-side from DOM text and never pass
through JSON.

### 5.3 `grep -E` on the NE is not Python `re`

Anything sent to a network element runs through **POSIX ERE**, which has no
`(?:...)` and no guaranteed `\b`. Handing it a Python regex fails *silently* —
processes are dropped before the collector ever sees them (v2.8.3).

> **Rule: the NE gets a loose LITERAL prefilter; precise matching happens in
> Python on the collector.**

Over-matching on the NE is fine (the collector narrows it). Under-matching
loses evidence you will never know was missing. When extracting literals from
a regex, strip escape sequences first — `\baag\b` naively yields the token
`baag`, which matches nothing.

Related: process→app attribution must be decided **once**, on the collector.
Doing it per-app on the NE means N independent greps over the same process
list, so a process matching two apps is reported under both.

And attribute a process by **what it is** (its executable), never by which
paths appear in its command line. `logrotate --state .../pcrf/x.status`
mentions PCRF but is not PCRF (v2.8.4). `process_exe()` /
`is_helper_process()` implement this; interpreters (java/python/node) are
exempt because the app identity genuinely lives in their arguments.

### 5.4 Find an app by its INSTALL PATH, not its name

These apps are not named after their binaries — they run as `java`, `node`,
`python`, `diameterd`. Searching for the app id in the command line fails for
most of them: RPM runs as `node /home/alepo/recharge-promotion-manager/app.js`
and contains no "rpm" at all.

> **Rule: the inventory's resolved log path IS the identity.** Strip the
> trailing `logs/` and the leading generic components, and what remains
> (`recharge-promotion-manager`, `ffm/pycore`, `alepocgw`) appears verbatim in
> the process's argv on any customer, at any install location.

`install_path_signals()` does this. Match fragments as **whole path segments**
so `pc` cannot hit inside `pcrf`. Attribution runs install-paths first and only
falls back to name patterns for apps still unmatched — name matching caused
`rabbit@alepopcrf1` (hostname) and `/home/PCAPS/PCRF1_….pcap` (filename) to be
reported as PCRF processes (v2.8.5).

Finally, **report the master process, not every worker** (v2.8.6). These apps
fork heavily — BillingApp 8 workers, gunicorn 15, celery 60 — and listing all
of them buried the real parent below the display cap.
`collapse_to_parents()` keeps processes whose PPID is not itself in the app's
own set, annotating each with its worker count. This is why `ps` captures
PPID; the process row layout is
`[pid, ppid, stat, etime, pcpu, pmem, cmd, workers?]`.

### 5.5 File selection is by CONTENT timestamp, not mtime

`select_overlap.py` exists because mtime lies: a rotated file's mtime is when
rotation *finished*, and NE/collector clocks skew. Selecting by mtime silently
missed the file that actually held the incident. Don't "simplify" this back to
mtime.

### 5.6 Field separators vs. regex alternation

Several config files use `|` as the field separator while the values are
regexes that also use `|`. Always put such a field **last** and rejoin
(`"|".join(parts[7:])`). See `parse_catalog()`.

### 5.7 Time formats are per-family and repeatable

`filters.conf` families support **multiple** `time`/`time_fmt` pairs, tried in
order (added v2.7.75, so one `[family ems]` can serve PCRF_EMS, ASE/CRM *and*
AAA_EMS). If a new app is "the same but stamps time differently", add a
variant — don't clone the family.

> **Open item:** the AAA_EMS ISO timestamp regex in `[family ems]` is a
> best-effort guess, flagged as unverified in the file itself. Confirm it
> against a real AAA_EMS log sample before relying on it.

---

## 6. Conventions

- **Version** lives in one place: `VERSION` at the top of `omnilog_gui.py`.
  Bump it for every user-visible change and add a `CHANGELOG.md` entry that
  explains *why*, not just *what*.
- **Comments explain the trap, not the syntax.** The valuable comments in this
  codebase say "this is here because mtime lies" — keep that style.
- **Fail soft on convenience features.** Raw-log retrieval, analytics and
  saving all record their failure into the visible search log and let the
  primary result succeed. Never let an optional extra fail a trace.
- **Path safety.** Anything taking a filename from a request is
  `os.path.basename()`-guarded (see `read_subsearch`, `raw_bundle_path`).
  Preserve this on every new endpoint.
- **Verify with a real run, not just a syntax check.** `ast.parse()` proves
  nothing about py2.6 or behaviour. Feed the code representative log lines.

### Verification commands

```bash
# Python parse check (all shippable files)
for f in omnilog_gui.py subsearch.py filter_logs.py raw_slice.py \
         analytics_agent.py select_overlap.py; do
  python3 -c "import ast;ast.parse(open('$f').read());print('OK  $f')"
done

# Frontend JS syntax (extract the <script> blocks first)
python3 - <<'EOF'
import re
s = re.findall(r'<script[^>]*>(.*?)</script>',
               open('omnilog_gui.py').read(), re.S)
open('/tmp/gui.js', 'w').write("\n".join(s))
EOF
node --check /tmp/gui.js

# Test suite
./tests/run_tests.sh
```

---

## 7. Design records

| Document | Status |
|---|---|
| `docs/ARCHITECTURE.md` | current system design |
| `docs/FILTER_DESIGN.md` | correlation engine internals |
| `docs/APP-TEMPLATES.md` | app templates (built) + per-customer layer (design only) |
| `docs/ADR-agent-server-model.md` | proposal — **not built**, awaiting a decision |
| `docs/BSS-Integration-Requirements.md` | proposal — **not built**, blocked on BSS log samples |

The last two describe futures, not the system. Don't implement from them
without confirming the decision was actually taken.

---

## 8. Known open items

- **RHEL 6.9 process detection** — a fix was made but never confirmed against
  a real 6.9 host. Verify before assuming System Health process detection
  works there.
- **CHANGELOG gap** — entries jump 2.4.7 → 2.7.51. History for that range was
  not reconstructed.
- **AAA_EMS timestamp regex** — unverified (see section 5.7).
- **Per-customer config layer** (`docs/APP-TEMPLATES.md` section 3) — designed,
  not built. Blocks the centralized multi-customer GUI and template
  drag-and-drop.
