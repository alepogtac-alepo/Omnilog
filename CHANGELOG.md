# OmniLog Analyzer — Changelog

The running build is shown in the GUI header (click it to open this page).
Newest first.

> **Note on history:** entries jump from 2.4.7 to 2.7.51. That range was not
> reconstructed and is a known gap.

## 2.9.8 — 2026-08-19
- **Fixed: a noisy remote `.bashrc` was being stored as the server's name.**
  Found in testing 2.9.7 — the PCRF instance picker listed
  `/etc/bashrc: line 95: PROMPT_COMMAND: readonly variable` where two
  hostnames should have been.
  - `run_cmd()` merges stderr into stdout, so `ssh <host> 'hostname -s'`
    comes back with whatever the remote login scripts wrote **first**.
    Discovery took `splitlines()[0]`, which on any host with a chatty
    `/etc/bashrc` is the warning, not the hostname. The existing
    `2>/dev/null` cannot help: that noise is emitted by the shell *before*
    the command runs. 2.9.7 then made this visible by persisting what
    discovery captured.
  - The answer is now picked out **by shape** rather than by position:
    `valid_hostname()` requires a single token (`^[A-Za-z0-9][A-Za-z0-9._-]*$`),
    which every form of shell noise fails on — they all carry a space, slash
    or colon — and `clean_hostname()` scans from the **end**, because the
    command's own output comes after the startup noise.
  - Applied at four layers, so no single caller has to get it right:
    the capture in discovery, the capture in **Resolve hostnames** (whose
    old filter only rejected lines containing a space), `save_hostnames()`
    which now refuses to write a non-name, and `parse_hostnames()` which
    **skips invalid entries already on disk** — so an install that already
    stored garbage repairs itself on restart, with no migration to run.
- **A captured-noise value can no longer become an instance label.** The
  label is used as a directory name (`<label>_<host>`), so a value carrying
  a slash would have scattered a collection across nested folders. Such a
  label now falls back to numbering, and `apply_discovered()` replaces an
  existing unusable label rather than preserving it — the one case where
  overwriting a stored label is safe, since nobody typed it.
- **Resolve hostnames** and discovery now share one extractor as well as one
  writer, so the two paths cannot drift apart again.
- Tests: TN6 and TN7 cover the reported capture verbatim, both fallbacks and
  the self-heal. Suite is 49 pass / 0 fail.

## 2.9.7 — 2026-08-19
- **Instances are now named after the server they run on, not PCRF1/PCRF2.**
  Reported from the field: with several instances of one application the
  names were confusing and did not map back to any real machine. Discovery
  used to dig a number out of the hostname and fall back to counting, which
  broke in three ways:
  - **hostnames carrying no number** (`pcrf-primary`, `pcrf-standby`) were
    numbered in the order their IPs happened to be typed into the setup box,
    so the same machine came back as PCRF1 one day and PCRF2 the next;
  - **the trailing-digit rule read the HOST's number**, so a single box called
    `alepoapp02` running three applications reported `PCRF2`, `AAA2` and
    `RM2` — three "instance 2"s where there was exactly one of each;
  - `alepopcrf04` became `PCRF4`, which is not what the customer calls it.

  The application still groups the picker (**PCRF**), and underneath it the
  instances are now the real hostnames (**alepopcrf1**, **alepopcrf2**) in
  Trace, Analytics, Collect, the Trace-in-Local-Logs scope list and the
  per-node search status rows. Hovering one shows its IP, log path and stored
  label. Uniqueness is now **per application** rather than global, because one
  box legitimately runs PCRF *and* AAA and both rows should name that box —
  globally-unique labels were what forced the second one to a different name.
  The rule moved out of `job_discover()` into `label_instances()` so it can be
  tested without SSH.
- **Discovery now records the hostnames it already learned.** It runs
  `hostname -s` on every box it visits and used to throw the answer away, so
  `hostnames.conf` stayed empty and nothing in the UI could show a server
  name until someone knew to press **Resolve hostnames** separately. It now
  writes them (`save_hostnames()`, merging rather than clobbering, so
  discovering two of five hosts does not blank the other three).
- The inventory table gained a read-only **Hostname** column, and its
  **Server** column is now labelled **Instance** with a tooltip explaining
  that the label keys saved searches and the collected run folder.
- **Existing inventories are untouched.** A row that already says `PCRF1`
  keeps that label — it names the collected run folder (`PCRF1_<host>`) and
  keys saved searches, so renaming it would orphan both. Only newly
  discovered rows get hostnames; re-running discovery refreshes a known row
  in place rather than renaming it.
- Fixed: tooltips built from data now go through an attribute-safe escaper
  (`escA`). `esc()` deliberately leaves `"` alone, which is correct between
  tags and wrong inside an attribute — and the new tooltip carries a log path.
- **Resolve hostnames** and discovery now share one writer
  (`save_hostnames()`) instead of each formatting `hostnames.conf`
  themselves. A side effect worth having: a host that resolved last
  time but times out on this pass keeps its known name rather than
  silently reverting to a bare IP.
- Removed `server_label_from_host()`, the digit-extraction helper the old
  scheme depended on; nothing calls it now.
- Tests: five offline naming tests (TN1-TN5) covering the multi-instance case,
  one host running several applications, both fallbacks (no hostname,
  duplicate hostnames), hostname persistence and merge, and
  `apply_discovered()` refreshing in place. Suite is 47 pass / 0 fail.

## 2.9.6 — 2026-08-18
- **README rewritten for someone using the tool for the first time.** The
  previous guide was already plain English, but it assumed the reader knew
  which of the three questions (subscriber / application / machine) they were
  asking, and it described the GUI in general terms rather than naming the
  fields you actually type into.
  - Setup is now a straight line: prerequisites you can check off, the exact
    installer output you should see, the certificate warning explained before
    you hit it, and the one-hour auto-shutdown explained *before* it surprises
    you rather than in the security section afterwards.
  - Host onboarding lists the five form fields by name with an example for
    each, and explains what the job is doing while you watch its log.
  - The first trace is step-numbered against the real labels (Key, From/To,
    Applications, Search), and the "I got nothing back" path now leads with
    *read the search log first* — the single habit that resolves most empty
    results.
  - Every cross-reference, and the whole contents table, is a working in-page
    link -- on a 760-line guide a table of contents that cannot be clicked is
    decoration. They also read "section 12" now rather than the section sign,
    which renders as junk to anyone who has not met it before. (The contents
    table skipped section 14 and numbered "Change the code" 14 when it is 15.)
  - **New section 8, "Working efficiently"** — eleven habits that separate a five-
    minute investigation from a forty-minute one, including using Show From/To
    instead of re-searching, reopening past searches instead of re-running
    them, and matching the feature to the question being asked.
  - Corrections found while cross-checking the guide against the code: HTTPS
    is automatic only via `install-service.sh` (a hand-started GUI is plain
    HTTP), the installer needs `openssl` for that certificate and falls back
    to HTTP without it, `sshpass` is *not* required on the collector (the key
    is pushed over a PTY), App Templates lives under Settings -> Edit config
    files, System Health is reached from the Overview card, and remote traces
    are cut off by a 20-minute watchdog.
- **Fixed a false safety claim printed on every startup.** The banner said
  `Remote impact : find+scp+tail only. No grep ever runs on prod.` and the
  file header said `NO grep / NO parsing ever runs remotely` -- both untrue
  since remote tracing existed: the NE runs a read-only `grep` prefilter to
  decide which files to copy, and `filter_logs.py` / `analytics_agent.py` /
  `raw_slice.py` are shipped there and parse in place. Both now state what
  actually runs (read-only find/grep/cp/scp/tail plus a short-lived temp-dir
  engine, all under nice+ionice, nothing installed or left behind) and point
  at `docs/NE-SAFETY.md`, which had it right all along. A safety claim that
  overstates the guarantee is worse than none -- it is the sentence an
  engineer would quote to a customer.
- **Added `.gitignore`; the repo had none.** The tool writes its runtime state
  into its own folder, so a `git add -A` on a collector that had actually been
  used would have committed `.ssh/id_logcollect` -- the private key that opens
  every customer NE -- along with `config/.ssl/omnilog.key`, `inventory.txt`
  (whose last field may hold a password), `local_env.conf`, `hostnames.conf`,
  `discovered_rows.json`, `activity.log`, every `.bak.<timestamp>` and the
  whole of `logs/`. The shared templates (`catalog.conf`, `filters.conf`,
  `slicer.conf`, `symptoms.conf`, `inventory_sample.json`) stay tracked, which
  is the split CLAUDE.md section 4 describes. Also untracked the committed
  `__pycache__/omnilog_gui.cpython-310.pyc`.



## 2.9.5 — 2026-08-12
- **Fixed: a regex in the Match/grep box silently found nothing on a remote
  trace.** Any pattern containing a backslash escape was broken before it
  reached the NE.
  - The on-NE `grep` that decides *which files to copy* stripped every
    backslash from the pattern (`t.replace("\\", "")`), to keep the shell
    happy. So the documented `TotalTime=1[0-9]{3}\b` arrived as
    `TotalTime=1[0-9]{3}b`, matched nothing, no file was copied, and the
    search log reported **"files with the pattern: 0"** — which reads as
    "your text isn't in the logs", the exact opposite of the truth.
    Confirmed against GNU grep: with `\b` it matches, backslash-stripped it
    does not. Local tracing was unaffected (it uses Python's `re` directly).
  - **Fix:** that grep is only a *prefilter* — `filter_logs.py` does the real
    matching afterwards — so it no longer needs the user's exact regex. A
    pattern containing regex syntax is now reduced to its longest literal
    fragment (`TotalTime=1[0-9]{3}\b` → `TotalTime=1`), which cannot
    under-match; if nothing literal can be extracted, every file in the
    window is passed to the engine instead. Same principle as the process-
    detection prefilter (CLAUDE.md section 5.3): loose on the NE, exact in
    Python.
- **NEW: Analytics checks the NE's load before it starts.** The scan is
  single-process at `nice 10` (the engine is never given `--jobs` on a remote
  node, and the analytics agent has no parallelism at all), so it can only
  ever occupy one core of many. But on a node that is *already* saturated even
  one more runnable process adds latency — and a customer watchdog that
  restarts a service on a slow health probe turns that into an outage.
  - Reads `/proc/loadavg` and the core count first (one cheap command), and
    records `pre-flight: load 2.93 over 12 core(s) = 24% busy` in the search
    log every time.
  - **Refuses to start** above 200% (load ≥ 2× cores), telling you the numbers
    and suggesting System Health instead.
  - **Warns** above 90% but proceeds.
- **README rewritten as a plain-English user guide** — for someone who has
  never used the tool. Explains the *why* before the *how*, keeps jargon to
  five defined words, and covers everything current: raw log retrieval,
  dashboard downloads, automatic application discovery, all the settings and
  their defaults, and what actually runs on a production server.
- Documentation corrections found by cross-checking the guide against the
  code: the `learn` CLI command was undocumented; "shuts itself down after an
  hour" is true of the installed service but not of a hand-started GUI; and
  "no process is ever signalled" needed qualifying (the tool does tear down
  its *own* on-NE helper when you press Stop).

## 2.9.4 — 2026-08-12
- **Hard resource limits on the on-NE Analytics agent**, after a PCRF was
  observed restarting around the time a scan was run.
  - **No mechanism was found in the code by which a scan could restart a
    service.** Audited the whole remote path: there is no `kill`/`pkill`/
    `killall` anywhere on the NE (Stop kills the *collector's* process group,
    which closes the SSH session), log files are opened read-only, and the
    agent is already `nice -n 10 ionice -c3`. Memory is bounded — per-second
    buckets are limited by the 30-minute window, errors are capped, and error
    signatures are normalised — with ~45 MB measured on a real scan.
  - **Added limits anyway, because the failure mode would be severe.** The
    agent now runs inside a subshell with `ulimit -v 1GB`, `ulimit -t 300s`
    and `ulimit -f 128MB`. The address-space cap is the important one: if an
    NE runs out of memory the kernel OOM killer targets the **largest RSS
    process**, which on a PCRF is `diameterd` (10–40 GB) — so any
    memory-hungry helper would take down the *service* rather than itself.
    The agent now dies instead. Verified that the limits bind and that a
    runaway 3 GB allocation raises `MemoryError` rather than pressuring the
    host.
  - New **`docs/NE-SAFETY.md`**: exactly what runs on an NE per feature, the
    invariants, the limits, and a step-by-step procedure for investigating a
    restart seen near a scan (reboot vs service restart, OOM evidence, the
    app's own logs, watchdog scripts, and correlating with the Activity log).

## 2.9.3 — 2026-08-12
- **Fixed: instance labels took the wrong number out of the hostname.**
  `alepopcrf1` (10.1.35.15) was labelled **PCRF95**, and every app on that
  host inherited it — MGMTC95, PPC95, RPM95, VMS95.
  - **Cause:** `server_label_from_host()` used `re.search(r"(\d+)")`, i.e. the
    **first digits anywhere** in the short hostname. That works only while a
    hostname contains exactly one number. Any other number in the name — a
    site code, rack id, VM id, OS version — wins over the instance number,
    because it appears earlier.
  - **Fix — look for the number in a defined order:** (1) the digits
    immediately after the app name (`pcrf1` → 1), wherever they sit in the
    hostname; (2) the *trailing* digits of the short hostname, for boxes not
    named after the app (ASE runs on `alepocrm2` → ASE2); (3) nothing, and
    the caller numbers sequentially as before. App ids containing `_`
    (PCRF_EMS, FFM_PYCORE) also try their leading token.
  - Verified against 14 hostname shapes including `alepo95pcrf1`,
    `vm95-alepopcrf1`, `rhel7-pcrf1` and `pcrf1-prod` — all now yield PCRF1.

> **Existing inventories are not rewritten.** Labels already stored in
> `inventory.txt` stay as they are. To correct them, either edit the Server
> column in **Servers & Apps**, or re-run **Set up new hosts** for that host
> and let discovery relabel it.

## 2.9.2 — 2026-08-12
- **Every optional page is now OFF by default.** `Show Collect Logs Locally`,
  `Show Trace in Local Logs` and `Enable Analytics` all defaulted to ON, so a
  fresh install started cluttered with features most operators never open.
  They are now opt-in, consistent with Symptom mode (2.9.0).
  - A new install shows only the core workflow — **Trace Remotely** and
    **System Health** — and an engineer switches on what their team actually
    uses, in Settings → Trace pages.
  - **Existing installs are unaffected**: anything explicitly set to `1` in
    `local_env.conf` stays on. Only the *absence* of a setting now means off
    rather than on.
  - Frontend visibility checks changed from "not explicitly false" to
    "explicitly true" in all 11 places, so a missing value can't leak a page
    back into view.
- Fresh-install defaults are now, in full: Collect Logs Locally **off**,
  Trace in Local Logs **off**, Analytics **off**, Symptom mode **off**,
  Learn new applications **on**.

## 2.9.1 — 2026-08-12
- **Fixed: auto-learning invented three apps that don't exist.** First real
  run on alepointcon2 added `AUDIT_TRAIL_SERVER`, `NVM` and `LOCAL` to the
  catalog. Three separate causes, all mine:
  - **`AUDIT_TRAIL_SERVER`** — a duplicate of `AUDIT_TRAIL`, which was already
    detected and displayed in the very same table. `catalog_known_paths()`
    only read `catalog.conf`, but AUDIT_TRAIL exists solely in
    `inventory.txt` (an app can be onboarded without ever getting a catalog
    row). Discovery therefore believed it was new. It now reads **both**
    catalog and inventory, so anything this install already knows — from
    either source — is recognised.
  - **`NVM`** — from `~/.nvm/versions/node/…`, a Node *version manager*. A
    hidden toolchain directory looks exactly like an application directory.
    Hidden directories and known version managers/tool caches (nvm, rvm,
    pyenv, sdkman, conda, .m2, .gradle, .cache, …) are now excluded. Note the
    interpreter living under `.nvm` no longer disqualifies the app it runs:
    `~/.nvm/…/bin/node /home/alepo/myapp/app.js` still resolves to `myapp`.
  - **`LOCAL`** — from `/usr/local/bin/…`. `/usr/local` was treated as a
    one-level prefix, so "local" itself became the app name. It is now
    two-level (`/usr/local/<app>`), matching `/home/<user>/<app>`.
  - Added two independent safety nets: an app id that is really a generic
    filesystem word (LOCAL, USR, BIN, TMP, NODE, JAVA, NVM, …) is never
    written, and nothing under a hidden or toolchain path is catalogued
    regardless of the name derived for it.
  - Re-verified against the reported host: the four real apps (AUDIT_TRAIL,
    BILLING, PMS, RATING) are all recognised as **already known**, and
    **nothing** would be auto-added.

> **Action required on installs that already ran 2.9.0:** delete the bogus
> `AUDIT_TRAIL_SERVER`, `NVM` and `LOCAL` entries under Settings → Configs →
> App Templates. They are inert, but they clutter the app list.

## 2.9.0 — 2026-08-12
- **NEW: the tool now works out which applications are running, by itself.**
  Until now detection could only find what someone had already configured. A
  System Health scan now identifies the applications on a host from their
  processes alone — no catalog entry, no inventory row, no pattern required —
  and **learns anything new into the catalog**.
  - **How it decides.** A process is an application when it is a *master*
    (workers folded in), has been up more than 5 minutes, is not an OS helper
    (shell/logrotate/cron/…), is not a known system service (mysqld, nginx,
    rabbitmq, sshd, auditd, kernel threads…), and runs from a customer
    application directory (`/home`, `/opt`, `/usr/local`, `/srv`, `/data`).
    Everything else is ignored.
  - **Install root inference** stops at the app's own directory rather than
    its internals: `/home/alepo/ffm/pycore/venv/bin/python …` yields
    `/home/alepo/ffm/pycore`, and `.../partner-management-system/apis-backend/
    apis/app.js` yields `/home/alepo/partner-management-system`. Depth adapts
    per directory — it descends only where one parent genuinely holds several
    apps (`ffm/pycore` vs `ffm/management-console`), so siblings are never
    merged and internal folders are never mistaken for apps.
  - **Known apps are recognised by path prefix**, so a catalog entry recorded
    at `.../alepopcrfems/liferay-portal-5.2.3/tomcat-5.5.35` still matches a
    discovery of `/home/alepo/alepopcrfems`.
  - **Auto-learning.** Unknown apps at ≥70% confidence are written into
    `catalog.conf` with the derived log directory and a NOTES entry recording
    the host, date, PID and executable, plus "VERIFY log dir and patterns".
    Every write is backed up, and entries are editable or removable from
    Settings → Configs → App Templates. Confidence rises with uptime, with
    running under a real interpreter, and with having a worker pool.
  - One row per **application**, not per master process — FFM_PYCORE runs both
    gunicorn and celery, and that is still one app.
  - Verified against the reported hosts' real process lists: 13 applications
    identified with zero configuration, including 10 the install had never
    heard of, with RabbitMQ, mysqld, auditd, kernel threads, logrotate and
    tcpdump all correctly excluded.
- **Settings: two new controls.**
  - **Learn new applications** (Application discovery) — on by default.
    Detection always runs; this governs only whether unknown apps are written
    to `catalog.conf`.
  - **Enable Symptom selection** — now **off by default**, and it governs
    *both* Collection and Analytics. Previously the toggle only hid the
    collection mode, so the Symptom picker stayed visible on the Analytics
    page even with symptoms switched off. One switch, both places.

## 2.8.6 — 2026-08-12
- **One row per application, not one per worker.** Multi-process apps were
  listing every forked child: BILLING filled its table with 8 workers
  (23074-23081) while the **actual master, pid 23066, was pushed off the list
  entirely** by the 8-row display cap. RATING showed 6 rows, FFM_PYCORE would
  have shown dozens (gunicorn runs 15 workers, celery 60).
  - `ps` now also captures **PPID**, and `collapse_to_parents()` keeps only
    processes whose parent is not itself one of that app's processes. Each
    master shows **`+N`** beside its PID — the size of its worker tree — so
    the fan-out is still visible without listing it. Hover gives the detail.
  - This also makes the numbers meaningful: the master is the process with the
    real uptime and the aggregate role, which is what you want to see at a
    glance in a health check.
  - Legitimately independent processes are still listed separately — RATING
    correctly keeps both `RatingApp.py` (with 4 workers) and `Watcher.py`,
    since both are children of init, not of each other.
  - The NE-side candidate cap was raised 150 → 400 lines to accommodate large
    worker pools before collapsing (celery alone can be 60+ processes).
- **Apps sharing one install path are now explained, not reported missing.**
  `FFM_MGMT` and `MGMTC` both resolve to `.../ffm/management-console`
  (`FFM_HOME` and `MGMTC_HOME` overlap), so only one can own the process. The
  other now reads **"same install path as FFM_MGMT — counted there"** instead
  of the misleading "no matching process found".
- Verified against the reported process trees: BILLING 9 rows → 1 master
  (+9 workers), FFM_PYCORE 134 processes → 2 masters (gunicorn +58, celery
  +73), and the 7-column `ps` output was parsed back through the real parser
  on a live host.

## 2.8.5 — 2026-08-12
- **Apps are now found by their INSTALL PATH, not by guessing from their
  name.** This is the fix that makes process detection work across customers
  without editing anything.
  - **The problem with name-guessing:** Alepo apps are not named after their
    binaries — they run as `java`, `node`, `python`, `diameterd`. Looking for
    the app id in the command line therefore fails outright for most of them:
    RPM runs as `node /home/alepo/recharge-promotion-manager/app.js` and
    contains no "rpm" anywhere (`ps -ef | grep rpm` returns nothing on a
    healthy host). Same for PMS (`partner-management-system`), RATING
    (`ratingengine`), CGW (`alepocgw`), MGMTC (`management-console`), PPC
    (`/home/alepo/pc`) and FFM_PYCORE (`ffm/pycore`).
  - **The signal that always works:** every one of them carries its **install
    path** in argv — and the inventory already stores that path, *resolved
    for that specific host*. New `install_path_signals()` turns
    `/home/alepo/recharge-promotion-manager/logs` into the path fragment
    `recharge-promotion-manager`, which finds the process regardless of what
    the app is called or where the customer installed it.
  - Fragments are matched as **whole path segments** (bounded by `/`, space or
    `=`), so `pc` cannot match inside `pcrf` and `rm` cannot match inside
    `rpm`. Deeper paths win over shallower ones, so `ffm/pycore` and
    `ffm/management-console` are told apart correctly.
  - **Matching is now two-pass.** Pass 1 uses install paths only. Pass 2
    falls back to the name pattern **only for apps that are still empty**, and
    can never steal a process pass 1 already attributed.
  - **This removed two more false positives** that name-matching caused on
    alepopcrf1: RabbitMQ (`-sname rabbit@alepopcrf1`) and a tcpdump capture
    (`/home/PCAPS/PCRF1_….pcap`) were both being counted as PCRF processes,
    because the substring "pcrf" appears inside an unrelated hostname and
    filename. A path segment cannot collide that way.
  - Fixed `process_exe()` skipping a wrapper's numeric argument: `timeout 598
    /usr/sbin/tcpdump …` resolved to the executable "598", which is not a
    known helper, so the capture counted as an application. It now resolves
    to `tcpdump` and is correctly excluded.
  - The NE-side prefilter now includes install-path fragments too — otherwise
    a process with no trace of the app id in its command line would be
    filtered out on the host before the collector could match it by path.
    Verified: all 16 real application processes from the reported hosts
    survive the prefilter.
  - **Result on the reported hosts:** CGW, PMS, RATING, AUDIT_TRAIL, BILLING,
    RPM, PPC, FFM_MGMT, FFM_PYCORE, AAG, VMS, KEYCLOAK and ACTIVEMQ are all
    detected — every one of which previously reported "no matching process
    found" — with zero duplicates and zero false positives. KEYCLOAK
    correctly reports the JVM rather than its `/bin/sh` launcher.

## 2.8.4 — 2026-08-12
- **Fixed: helper processes were counted as the application.** After 2.8.3
  removed the duplicate PIDs, every PCRF host still showed phantom rows —
  e.g. alepopcrf3 listed PCRF three times: the real `diameterd` (up 4 days,
  1.6% CPU) plus two 38-second-old PIDs at 0% CPU and 0.0% memory.
  - **Root cause:** attribution matched the app pattern anywhere in the
    **command line**, so any process that merely *mentions* the app's path
    was counted as that app. On these hosts it was log rotation:
    `logrotate --state /home/alepo/alp-scripts/pcrf/PCRFlogrotate.status`
    contains "pcrf", so logrotate and its shell wrapper were both reported as
    PCRF processes. The same would happen for any cron job, backup script or
    monitoring wrapper that touches an app directory.
  - **Fix — identify a process by WHAT IT IS, not by which paths it
    mentions.** New `process_exe()` resolves the actual executable (stepping
    over `VAR=value` prefixes and wrappers, so `/usr/bin/env java -jar app.jar`
    and `nice -n 10 java ...` both resolve to `java`), and
    `is_helper_process()` excludes OS utilities — shells, logrotate, cron,
    run-parts, find/awk/sed/grep/tail, tar/gzip, ssh/scp/rsync, systemctl,
    bare `*.sh` scripts, and this tool's own scripts.
  - **Interpreters are never helpers.** `java`, `python`, `node`, `erl`,
    `ruby`, `perl`, `php`, `mono`, `dotnet`, `gunicorn`, `uwsgi` legitimately
    *run* an application, so they stay matched on their full arguments — the
    app identity lives there.
  - **Safety net:** if excluding helpers would leave an app with *nothing*,
    the helper rows are shown anyway, tagged **(wrapper)** with a tooltip. An
    application genuinely launched through a shell script is never reported as
    "no matching process found" just because of this rule.
  - Verified against the reported `ps -ef` output from alepopcrf3: 3 rows
    become 1 (the real `diameterd` only), while `env java`, `nice java`, and a
    wrapper-only app all behave correctly.

## 2.8.3 — 2026-08-12
- **Fixed: System Health reported the same PID under two applications, and
  missed processes that were plainly running.** Both traced to the same
  design flaw — process attribution was done by N independent greps ON the NE.
  - **Duplicate PIDs.** Each app's pattern was grepped over the whole process
    list separately, so a process matching two patterns was reported twice.
    Seen on alepopcrf1/alepopcrf2: the PCRF_EMS JVM (pid 8541 / 13877) has
    both `ems` and `pcrf` in its argv, so it appeared under **PCRF_EMS *and*
    PCRF** with identical PID, CPU and MEM — making it look like two
    processes and double-counting the app's footprint.
  - **Fix:** the NE now does ONE pass and the collector decides ownership once
    (`attribute_processes()`). A PID has exactly one owner. When several apps
    match, the winner is: an explicit `catalog.conf` PROCESS_PATTERN over a
    generated fallback, then the longer app id (PCRF_EMS is more specific
    than PCRF), then alphabetical for stability. Collisions are recorded in
    `apps_ambiguous` rather than silently resolved.
  - **Missing processes, cause 1 — the fallback pattern was too literal.** An
    app with no PROCESS_PATTERN fell back to `\bAPP_ID\b`, so `FFM_MGMT`
    matched only the exact string `ffm_mgmt` and missed `ffm-mgmt`,
    `ffm.mgmt`, `ffmmgmt` or `ffm mgmt`. `default_process_pattern()` now
    builds `ffm[_. -]?mgmt`, matching all of them.
  - **Missing processes, cause 2 — a Python regex was being handed to
    `grep -E`.** The two engines are not the same: `grep -E` is POSIX ERE,
    with no `(?:...)` and no guaranteed `\b`. `grep_prefilter()` now sends the
    NE only plain literal alternation (portable to RHEL 6 grep) and leaves
    precise matching to `re` on the collector. Caught in testing: AAG and
    KEYCLOAK were being dropped before the collector ever saw them, because
    `(?:\baag\b)` is not valid ERE — and the literal extractor was producing
    the token `baag` (the `b` of `\b` glued to the word), which matches
    nothing. The prefilter is deliberately loose; over-matching is harmless
    because Python narrows it, whereas under-matching loses evidence.
  - **Missing processes, cause 3 — some genuinely cannot be guessed.** A CRM
    JVM launched as `java -jar /opt/alepo/crm/webapps/app.war` contains no
    trace of "ASE" or "CMENGINE". For these, System Health now shows the
    **largest processes that matched nothing** under the app table, with a
    pointer to Settings → Configs → App Templates. The operator can see the
    real 40%-memory JVM and add a pattern for it **without a code change** —
    which is the point of the app-template model, and what makes the tool work
    across customers whose deployments differ.
  - Verified end-to-end by replaying the reported hosts' process lists through
    the real shell pipeline and the real parser: zero duplicate PIDs, PCRF
    keeps both its own processes, PCRF_EMS keeps its JVM exclusively, and the
    unrecognised CRM JVM is surfaced as an actionable candidate. Also asserted
    that every process the Python patterns match survives the ERE prefilter
    (no silent drops).

## 2.8.2 — 2026-08-12
- **Fixed: a new install could end up with an incomplete `local_env.conf`** —
  reported from a fresh node whose file held only the six Settings keys
  (`SHOW_COLLECT_TAB`, `SHOW_LOCALTRACE_TAB`, `SHOW_ANALYTICS`,
  `SHOW_SYMPTOM_MODE`, `WORKER_BUDGET`, `FETCH_PER_HOST`) and **none** of the
  identity keys.
  - **Root cause — a file-level check guarding a key-level need.** Every
    Settings toggle goes through `set_local_env_flag()` / `set_retention()`,
    which happily *create* `local_env.conf` from nothing to store their single
    key. The first-time bootstrap in "Set up new hosts" was gated on
    `if not os.path.isfile(local_env.conf)`. So on a fresh node, touching any
    Setting *before* running setup produced a file containing just that one
    key; setup then saw a file, skipped its bootstrap entirely, and
    `CUSTOMER_NAME` / `OUTPUT_ROOT` / `DEFAULT_SSH_*` / `LOG_RETENTION_DAYS`
    were never written.
  - **It failed silently.** `collect.sh`'s `require_local_env()` only checked
    that `load_local_env` succeeded — i.e. that the file *existed* — so an
    identity-less file sailed through. Downstream, an empty `CUSTOMER_NAME`
    collapses `logs_root()` from `<output>/<customer>/` to `<output>/`, so
    collected runs quietly lose their per-customer folder.
  - **Fix, in four parts:**
    1. New `ensure_local_env_identity()` fills in **only the missing** identity
       keys, whether or not the file exists — replacing the file-level gate.
       Existing values are never overwritten; a present-but-empty line is
       replaced in place, so hand-written ordering and comments survive.
    2. `set_local_env_flag()` and `set_retention()` now call it first, so a
       Settings write can no longer be the thing that births an identity-less
       config.
    3. `require_local_env()` in `collect.sh` now also rejects an empty
       `CUSTOMER_NAME`, with a message that says what breaks and how to fix it
       — loud instead of silent.
    4. The GUI shows a persistent warning banner listing exactly which keys are
       missing, and the header now distinguishes **"(setup not finished)"**
       from **"(local_env.conf missing)"** — the old wording sent people
       looking for a file that was sitting right there.
  - An explicitly entered Customer name now also replaces the `default`
    **placeholder** (which a Settings-first bootstrap may have written before
    anyone named the site) — but never a real name someone chose. The "Set up
    new hosts" Customer field is no longer labelled first-time-only, because
    it now also repairs a partially-configured node.
  - Verified against a reproduction of the reported file: repair adds all
    seven keys, preserves the six existing ones, is idempotent on re-run, and
    the toggle-then-setup ordering that caused the bug now yields a complete
    config.

## 2.8.1 — 2026-07-29
- **NEW: download saved results straight from the Overview dashboard.** Saved
  searches, saved analytics and saved System Health snapshots could all be
  *re-opened* in the GUI, but the only way to get one as a **file** was to
  open it first and use the panel's own Download — or go find it on disk.
  - **Per-row `download` link** in all three dashboard tables, next to the
    existing `delete`. Saved searches download as `.txt`, analytics and
    system health as `.json`.
  - **"Download selected (N)"** button in each panel, appearing next to
    "Delete selected (N)" as soon as rows are ticked — the same selection can
    now be either removed or packaged. Produces one
    `OmniLog_<kind>_<timestamp>.tar.gz`, which is what you want when handing a
    whole investigation to someone else or attaching it to a ticket.
  - Both stream **from disk** (`Content-Length` + `copyfileobj`), so a large
    saved search never passes through JSON or the DOM — same discipline as the
    raw-log bundles, and immune to the freeze fixed in 2.7.76.
  - New endpoints `GET /api/saved/download` and `GET /api/saved/bundle`, both
    driven by ONE `saved_kinds()` table rather than three near-identical
    branches — adding a new saved-item kind later means adding a row, not
    another endpoint. The frontend mirrors this: `DASH_GROUPS` gained a `kind`
    and `dl` entry per group.
  - **Path safety is enforced on three axes**, not one: the kind must be
    known, the name is reduced to a basename, *and* the extension must match
    that kind — so a saved search can only ever resolve to a `.txt` inside
    `subsearches/`. Verified against a live server: `../../../../etc/passwd`,
    its URL-encoded form, a wrong-extension name, an unknown kind and a
    missing file all return 404; a bulk request mixing a valid name with a
    traversal attempt returns a tarball containing **only** the valid file.
  - `download` is styled with the neutral accent colour, not the red used for
    `delete` — red/amber/green stay reserved for health status and destructive
    actions.

## 2.8.0 — 2026-07-29
- **NEW: retrieve the RAW supporting logs for offline analysis.** Until now a
  remote trace returned only the *correlated* timeline (`FILTER_TIMELINE.txt`)
  and then deleted its NE temp dir — so the raw evidence behind a finding never
  reached the engineer, and getting it meant a manual SSH + `scp` round trip.
  - **Opt-in checkbox** "retrieve raw logs" next to "with Analytics" on
    Trace Remotely. Off by default: a normal trace stays exactly as light as
    it is today.
  - **Window-sliced on the NE, not on the wire.** New `raw_slice.py` runs on
    the NE inside the temp dir the trace already created, keeping only the
    lines whose timestamp falls in the From/To window, then gzips them. A
    multi-GB `diameter.log` rotation crosses the link as a few hundred KB.
  - Reuses `filter_logs.py` (already shipped to the NE) for filters.conf
    parsing, family matching, gz-aware reading and the per-family timestamp
    variants — **no duplicated timestamp knowledge, no second config**.
  - **Nothing is filtered by content**: every original line in the window is
    kept, byte-for-byte as the NE wrote it. This is raw evidence, not a
    second filtered view.
  - **Continuation lines stay attached** — a line with no parseable timestamp
    inherits the previous line's keep/drop decision, so stack traces and
    multi-line records are never decapitated.
  - **A file whose lines never parse is kept WHOLE** rather than silently
    emptied: losing evidence is worse than shipping a few extra KB.
  - Retrieval happens **before** the temp dir is wiped, in the same SSH pass —
    no second connection, no re-scan, no extra load on the NE.
  - **Never fails the trace.** Any error in the raw phase is recorded in that
    node's search log ("raw logs: NOT retrieved (…)") and the trace result is
    returned normally.
  - Also works for **local** targets (logs already on the collector) — same
    output shape, no transfer.
  - **New "Raw supporting logs" panel** under Trace Remotely: bundles newest
    first, one `.tar.gz` per node, with sizes and a Delete per bundle.
    Downloads **stream straight from disk** (`GET /api/rawlogs/download`,
    `Content-Length` + `copyfileobj`) — a large bundle never passes through
    JSON or the DOM, so it can't repeat the freeze fixed in 2.7.76.
  - Bundles live in `<output>/rawlogs/<bundle>/`, deliberately OUTSIDE
    `subsearches/` so saved searches stay text-only and the (larger) raw
    bundles can be pruned independently.
  - New endpoints: `GET /api/rawlogs`, `GET /api/rawlogs/download`,
    `POST /api/rawlogs/delete`. New `subsearch.py` flags: `--raw-out`,
    `--raw-slicer`. Both `bundle` and `file` are basename-guarded, so a
    crafted name cannot escape the rawlogs directory.
  - In a multi-NE search the raw pull runs **only on the final pass** — the
    throwaway phase-1 seed-discovery pass never slices or ships anything.

- **Handover preparation** (documentation + repo hygiene, no behaviour change):
  - **`README.md` rewritten for a new engineer** — added the "what this is and
    why" framing, a vocabulary section (collector / NE / app / instance /
    family / window / correlation), an explicit first-trace walkthrough,
    a "search returned nothing" diagnosis table keyed to what the search log
    actually prints, and a regex section covering the `.`-vs-quantifier trap
    that makes `TotalTime=1..` silently match 5-digit values.
  - **`CLAUDE.md` added** — the constraints that are not visible in the code:
    what may run on a production NE, Python 2.6 rules, the two-layer config
    model, and the specific traps behind past bugs (`@@SECTION` marker
    ordering, unbounded DOM writes, content-timestamp vs mtime selection,
    `|` separators vs regex alternation).
  - **Repo cleanup:** removed `__pycache__/`, `backups/` (3.5 MB of `.bak`
    snapshots), a stale `collect.sh.bak.20260612_085102`, and the dead `.git`
    skeleton — 5.5 MB down to 1.1 MB. Added `.gitignore` (build artifacts,
    backups, runtime output, **the SSH key**, per-install config).
  - Removed the legacy root `omnilog-gui.service`: it hardcoded `/opt/omnilog`,
    was referenced by nothing, and contradicted the README's own "never
    hand-edit paths" rule. `deploy/omnilog-gui.service` (host-independent) is
    the real reference unit.
  - Moved `SYMPTOM_FLOW.txt` into `docs/`.
  - **Fixed two pre-existing test-harness bugs** that made `tests/run_tests.sh`
    fail on a clean checkout: the fixture builder `cp`'d `config/inventory.txt`
    unguarded (it is per-install and correctly absent — every neighbouring
    optional file was already guarded), and TJ1 ran `collect.sh setup` without
    closing stdin, so it blocked on the final "push the SSH key now?" prompt
    until the 30 s timeout killed it and reported a false failure.
    Suite now: **42 passed, 0 failed**.
  - Corrected documentation that did not match the code: the storage-layout
    tree (`RUN_*` sits under `<customer>/`, not beside it; `OUTPUT_ROOT`
    defaults to `<collector-dir>/logs` **without** the customer segment),
    `./collect.sh` bare invocation prints help rather than opening a menu
    (`tui` is the interactive one), the undocumented `learn` and `tui`
    subcommands and the `--tls` installer flag, and `catalog.conf`'s header
    referring 4× to a `hosts.conf` that has never existed in this codebase
    (the real file is `inventory.txt`).
  - Removed the stale "Unreleased (in progress)" CHANGELOG block: it listed
    Subscriber Search as unreleased (it shipped long ago) and advertised
    `--tls-cert`, `--tls-key` and `--access tunnel|direct`, none of which
    exist in any code path. The shipped equivalents are `--cert`, `--key`
    and `--bind`.

## 2.7.76 — 2026-07-21
- **Fixed: Subscriber Search "Comprehensive logs" could freeze the browser tab**
  ("Page Unresponsive") when opening a large saved search -- reported against a
  32242-line saved output. Root cause: the on-screen preview rendered the
  ENTIRE file straight into a `<pre>` via `.textContent` in one synchronous
  step (`loadPastSubSearch()`/`openSavedSearch()`/`renderSubOut()`/
  `ssAllTime()`/`ssApplyTime()`), with no size cap -- for tens of thousands of
  lines this blocked the main thread long enough to trigger Chrome's hang
  detector.
  - Added `renderSsOut()`: for output at or under 6000 lines, renders exactly
    as before (no behavior change for the vast majority of searches). Past
    that, shows only the first/last 3000 lines with a clear
    "N of M lines omitted from this preview -- use Show From/To to narrow by
    time, or Download for the complete file" notice in place of the omitted
    middle.
  - The full text is unaffected -- `_ssFull` always holds the complete
    content, so **Download**, **Show From/To**, and **All** keep working
    against the whole file; only what gets drawn into the DOM is capped.
  - **Fixed a related risk while in there:** `downloadSubSearch()` used to
    read from the on-screen `<pre>`'s `textContent` -- once previews can be
    capped, that would have silently downloaded a truncated file. Changed it
    to always read from `_ssFull` instead, so Download always delivers the
    complete saved search regardless of what's shown on screen.

## 2.7.75 — 2026-07-14
- **Trace/correlation template now shared across EMS-family apps**
  (docs/APP-TEMPLATES.md, extending the templatization work). Investigated
  filters.conf/analytics_agent.py for the same "one template, multiple
  similar apps" gap already fixed in catalog.conf:
  - **analytics_agent.py's EMS performance-stat parser was already
    app-agnostic** (matches `[Class=...] ... Total Processing Time: N ms`
    content directly, not by app id) -- confirmed it already serves
    PCRF_EMS / AAA_EMS / ASE("CRM") with zero duplication. No change
    needed there.
  - **filters.conf's `[family ems]` was already shared by file-glob** across
    PCRF_EMS and ASE/CRM, but explicitly excluded AAA_EMS ("uses an ISO
    timestamp instead; add a variant if you trace it" -- a known,
    documented gap) because the engine only supported ONE timestamp format
    per family.
  - **Fixed the actual gap:** `filter_logs.py`'s `time`/`time_fmt` are now
    REPEATABLE per family (same pattern already used for `session`/
    `msisdn`/`thread`) -- `record_time()` tries each variant in order and
    uses the first that matches AND parses. `[family ems]` now has two
    variants (PCRF_EMS/ASE's confirmed format, plus a best-effort ISO
    variant for AAA_EMS). Verified end-to-end: both variants parse
    correctly, `family_for()` already routed AAA_EMS's actual log
    filenames (performance.log/ase.log/notification.log) into `ems`, and
    every pre-existing single-variant family (pcrf, facade, ...) is
    unaffected. **Caveat, stated plainly in filters.conf itself:** the
    AAA_EMS timestamp regex is an educated guess, not yet confirmed
    against a real AAA_EMS log sample -- verify before relying on it.

## 2.7.74 — 2026-07-14
- **App Templates card editor** (Settings -> Configs, above the raw config
  editor). Replaces hand-editing catalog.conf's pipe-delimited text as the
  primary way to manage app templates: one card per app (Log directory,
  File patterns, Owner, Sudo, Aliases, Process pattern, Notes), Save per
  card, "+ Add app template" for onboarding a new app, Delete with a
  confirm. Writes go through the same surgical line-replace the backend
  already needed to preserve catalog.conf's hand-curated section comments
  (a full regenerate-from-scratch would have flattened them) -- every
  other line in the file is left untouched, and saves get the existing
  automatic `.bak.<timestamp>` (via `config_write`). New API:
  `GET /api/templates`, `POST /api/templates/save`,
  `POST /api/templates/delete`; new backend `save_catalog_row()` /
  `delete_catalog_row()`; `parse_catalog()` now also returns owner/sudo/
  aliases (previously only app/log_dir/patterns/notes/process_pattern).
  This is the foundation for the drag-a-template-onto-a-customer flow
  planned once the per-customer config layer (docs/APP-TEMPLATES.md section 3)
  is built -- not implemented yet, since there's no "customer" to drop
  onto today.

## 2.7.73 — 2026-07-14
- **First step of application templatization (see docs/APP-TEMPLATES.md):**
  `catalog.conf` gains an 8th field, `PROCESS_PATTERN` -- the regex System
  Health uses to recognize an app's running process, previously hardcoded
  in `omnilog_gui.py` as `_pmap`. Seeded with today's exact values for
  PCRF/PCRF_EMS/FACADE/PPC/RM/RPM/BILLING/AAA/AAA_EMS, so behavior is
  unchanged for every existing deployment. New `app_process_patterns()`
  reads catalog.conf and falls back to the old hardcoded defaults for any
  app that doesn't set the field, so a customer whose build of an app uses
  a different process name now only needs a one-line catalog.conf edit
  (already reachable from Settings) instead of a code change -- the goal
  being: define an app's behavior once, reuse the same definition across
  every customer's deployment, only overriding what genuinely differs.
  `parse_catalog()` updated to parse the new field (rejoining anything
  after field 7, since the pattern itself may contain the same `|`
  character used as the file's field separator).
  Also documents (design only, not built) the planned per-customer config
  layer and jump-host/direct connectivity split needed for the longer-term
  goal of one centralized GUI instance reaching multiple customer
  environments.

## 2.7.72 — 2026-07-14
- **Renamed the product: "GTAC OmniLog (Collector)" -> "OmniLog Analyzer".**
  Updated everywhere it's user-visible or referenced: the GUI (`APP_NAME`,
  page `<title>`, login-page and main-header `<h1>`/`<h2>`, How-to-use
  text), `collect.sh`'s banner/help text, `README.md`, the systemd unit
  descriptions (both the manual and `install-service.sh`-generated ones)
  and the TLS certificate subject, and the header comments in
  `config/catalog.conf`, `lib/json2inv.awk`, and `slice_logs.py`. Also
  updated `tests/run_tests.sh`'s brand-banner assertions to match the new
  name so the test suite doesn't start failing against the rename.

## 2.7.71 — 2026-07-14
- **Fix: CPU composition pie chart could silently vanish** (reported via a
  live screenshot: pcrf1 showed Cores/Load/Proc/Mem correctly but no CPU
  pie, only the MEM pie). Root cause was a bug introduced in 2.7.69: the
  new `echo @@CPUINFO` marker was inserted *in the middle* of the `@@CPU`
  section's three output lines (core count, load average, CPU%
  stat-delta) instead of after them, which silently redirected the CPU%
  line into the `@@CPUINFO` bucket instead -- `cpu.idle` was never
  populated, so the pie's render condition failed with no visible error.
  Moved the `@@CPUINFO` marker to after the `@@CPU` section fully
  completes. Also hardened the underlying `/proc/stat` delta script to
  always emit a line (guarding the div-by-zero edge case that previously
  suppressed output silently), and added a visible "CPU breakdown
  unavailable this scan" fallback in the GUI instead of an empty gap, so
  any future data gap is noticed immediately rather than looking like a
  missing chart.

## 2.7.70 — 2026-07-14
- **GTAC team feedback batch: terminology, math phrasing, and color coding
  on the System Health dashboard.**
  - Disk device names are now shown uppercase (SDA, SDB, ...) everywhere
    they appear (summary row, disk %util chart legend), matching the
    dashboard's display convention; parsing itself is unaffected.
  - Row labels reworded to plain operational language instead of raw sar/
    kernel column names: "CPU iowait" -> **CPU I/O Wait**, "CPU idle low"
    -> **CPU Idle (lowest)**, "Memory used" -> **Memory Used**, "Swap used
    peak" -> **Swap Used (peak)**, "Load (5m)" -> **Load Average (5 min)**,
    "Disk %util" -> **Disk Utilization**, "Network errors/collisions" ->
    **Network Errors/Collisions**. The inline kernel term "await" is now
    "avg response time"; the CPU pie's "iowait" slice is now "I/O wait".
  - Fixed confusing math phrasing: "saturated in 0/102 samples" (and the
    same pattern on the CPU I/O Wait row) is replaced with a proper
    sentence for the zero-occurrence case ("stayed at or below 80%
    throughout (102 samples)") vs. the real-occurrence case ("above 80% in
    14 of 102 samples") -- applies to both the on-screen rows and the
    one-line verdict/correlation text.
  - Standardized color coding: red/amber/green are now used ONLY for real
    health-status signaling (filesystem usage bars, sar row warn/ok text,
    the verdict banner). The CPU/MEM composition pies and the multi-disk
    line-chart legend, which were mixing in red/orange/green as plain
    category colors, now use a shared neutral palette (`NEUTRAL_COLORS`)
    so a chart color never implies a health state it doesn't actually
    have.
  - Confirmed the 85% partition-utilization warning threshold was already
    implemented (both the usage-bar color and the host health-flag count)
    -- no change needed there.

## 2.7.69 — 2026-07-13
- **New: CPU make, model, and speed on the System Health summary card.**
  Read once from `/proc/cpuinfo` in the same SSH round-trip as everything
  else (first core's block only -- all cores match on real/virtual
  hardware). Shows vendor (Intel/AMD), full model string (which already
  carries the rated clock speed for most CPUs, e.g. "@ 2.30GHz"), and the
  live current MHz alongside it, so throttling/frequency-scaling is
  visible without a manual SSH.

## 2.7.68 — 2026-07-13
- **Fix: disk %util hover tooltips didn't actually work.** v2.7.67's
  approach (invisible `r=5` hit-target circles with a native SVG
  `<title>`) was too small to land on once the chart is scaled down to
  card width, and native SVG tooltips are unreliable across browsers.
  Replaced with the same mousemove-driven floating tooltip the other
  System Health/Analytics charts already use — hover anywhere over the
  chart width and every device's value at that point is shown.
- **Application processes: removed the Status column.** Kept App / PID /
  Up / CPU% / MEM% — status (R/S/D/Z/T) wasn't adding troubleshooting
  value here and cluttered the table.
- **Fix: CPU% in Top consumers (and Application processes) could read
  over 100% (e.g. 150, 136).** This wasn't a bug in the data — `ps`
  reports %CPU per core, so a process using 1.5 cores legitimately shows
  150 on any multi-core host. Both tables now normalize by the host's
  core count so the figure reads as a share of total system capacity;
  the raw per-core figure is kept in a hover tooltip for anyone who wants
  the original number.

## 2.7.67 — 2026-07-13
- **Calendar date picker for the sar "day" field**, replacing the bare
  1-31 number box. Only the day-of-month is actually sent to the host —
  classic sysstat names its rotated files sa01..sa31 with no month/year,
  so this is a real limitation, not a display choice, and the field's
  tooltip now says so explicitly. Capped at today so it can't be pushed
  into the future.
- **Hover tooltips on the disk %util chart.** Every plotted point on every
  device's line now shows "device at time: value% util" on hover (native
  SVG title, invisible hit-target dots — no mouse-tracking JS needed, and
  nothing extra to clutter the line visually).

## 2.7.66 — 2026-07-13
- **New: disk %util line chart, all disks, per host.** Each host's sar
  card in Performance history now has a "disk %util over time (all
  disks)" toggle — a line per disk device across the whole day, not just
  the single busiest device the summary row already shows. Hand-rolled
  inline SVG (no chart library / CDN — this GUI has to keep working fully
  offline on an air-gapped node), downsampled to ~150 points per device so
  a day with thousands of sar samples still renders fast.

## 2.7.65 — 2026-07-13
- **Fix: sar %iowait/%swpused could show impossible values (>100%, e.g.
  7121%, 66495%), and swap usage appeared even on a host with no swap
  configured.** Root cause: `sar -A` runs many sub-reports back to back
  (cpu, mem, swap, load, disk, net, plus ones this tool never parses --
  paging, context-switches/s, TTY, run-queue, inode/file-handle counts,
  ...). The parser only reset its "current section" when it recognised a
  header's keywords; an unrecognised section's header was silently treated
  as a data row of whatever section came *before* it, and every row after
  it (until the next recognised header) got miscounted into that stale
  section too -- explaining both the impossible percentages (real numbers
  from an unrelated report, e.g. context-switches/s, landing in the
  %iowait/%swpused slot) and the wildly inflated sample counts (a real
  day has ~144-1440 sar intervals, not thousands). Fixed by detecting a
  section boundary independent of whether we recognise it (a header row's
  columns are almost all non-numeric; a data row has at most one) and
  resetting to "unknown, skip" on an unrecognised one. Also added a
  belt-and-suspenders bounds check: any %-field outside 0-100 is now
  treated as unparseable rather than displayed.
- **Host cards now show the IP alongside the hostname** (e.g. "pcrf4
  (10.0.0.14)") everywhere System Health identifies a host -- Application
  processes, Top consumers, Filesystems, Performance history (sar), and
  System errors all share the one function that was updated.

## 2.7.64 — 2026-07-13
- **System health moved off the Overview page onto its own screen.** The
  Overview dashboard's summary cards (Customer / Hosts / Apps / …) now
  include a clickable "System health" card right after Apps — click it to
  open a dedicated System health page (scan, sar/performance history,
  saved snapshots, Save, Download PDF). Same hidden-page pattern already
  used for Search and Live Logs: no permanent tab-bar button, reached via
  the card, with a "&larr; Back to Overview" link back. The Overview page
  itself is lighter now — just the summary cards, Saved searches and Saved
  analytics.

## 2.7.63 — 2026-07-13
- **Moved the sar "day" control into the Performance history panel
  itself**, off the top System health toolbar. A "day" field + "Check"
  button now sit right on the "Performance history (sar)" heading — pick a
  day and hit Check to re-analyse just that panel, without re-running the
  whole scan. Only the sar data is replaced per host; processes, disks,
  dmesg etc. stay exactly as they were from the original scan/snapshot, so
  switching days can't accidentally overwrite live data with stale numbers
  from a different point in time.

## 2.7.62 — 2026-07-13
- **Human-readable disk names in sar.** Added `-p` to the `sar` call so the
  disk report shows real device names (`sda`, `sdb`) instead of major:minor
  device-number pairs (`dev8-0`); falls back to the old form automatically
  on a sysstat build without `-p`.
- **Analyse any day, not just today.** A "sar day" field next to Scan all
  servers lets you pick a day-of-month (1-31) for the Performance history
  panel — sysstat names its rotated files by day-of-month only, so this
  reaches however far back the host's own retention window (usually
  7-28 days) still has on disk; blank = the host's today. Each card now
  shows which day/file was actually analysed, and a missing file says so
  explicitly (outside the retention window, or that day hasn't happened).
- **Save System health + Download PDF.** "Save" persists the current scan
  (same save/list/open/delete pattern as Saved searches & Saved analytics)
  to a new "Saved system health" panel on the Dashboard — click a row to
  view that snapshot again (clearly marked as not live, with a one-click
  way back to a fresh scan). "Download PDF" uses the browser's own
  print-to-PDF (no server-side PDF library — this tool stays stdlib-only
  for the air-gapped node) with a print stylesheet that isolates just the
  System health panel.

## 2.7.61 — 2026-07-13
- **Fix: sar values were nonsensical** (`%memused` showing millions of
  percent, `%util`/`CPU idle` always blank, `%iowait` sometimes >100%).
  Root cause: the header-row parser kept the leading `HH:MM:SS`/`AM` tokens
  while the data-row parser stripped them, so every column name ended up
  one slot off from its real value (worse for memory/swap/load sections,
  which have no per-device label column to absorb the shift — everything
  after it read from the wrong field). Both rows now strip the identical
  number of leading time tokens before column names are matched up.
- **Performance history now gives troubleshooting context, not just a
  single peak number.** Each metric shows peak *and* average; iowait and
  disk %util additionally show how many of today's samples crossed the
  warning threshold (a single 30s blip reads very differently from
  "elevated all day"). Each host card now opens with a plain-language
  verdict line (✓ nominal, or the specific findings), the actual time
  window the sar data covers, and — when CPU iowait and a disk's %util
  peak at the same sample — an explicit "likely disk-bound, not
  CPU-bound" correlation note.

## 2.7.60 — 2026-07-13
- **Fix: crash on PCRF7 (Python 2.6) — `sar` feature used 2.7+-only syntax.**
  `_SARKEYS = {...}` (bare set-literal) and `min(..., default=None)` both
  fail on Python 2.6, which this tool must support (RHEL 6 boxes). Set
  literal replaced with `set([...])` (matches the existing `SKIP_HOME_VARS`
  convention elsewhere in this file); the `default=` min() call replaced
  with a manual filter + guarded `min()`.
- **sar parsing is now version-aware.** Captures `sar -V` once per host and
  buckets it (legacy / mid / new sysstat generations). Used specifically to
  resolve the disk-report "await" column, which sysstat >=12 (RHEL9-class)
  splits into `r_await`/`w_await` instead of one combined field — the
  bucket picks the right resolution strategy, with a same-line fallback if
  a host's reported version doesn't match its actual column set. Detected
  version now shown next to each host's sar card.

## 2.7.59 — 2026-07-13
- **New: sar-based performance history in System Health.** One extra
  read-only round-trip (`sar -A -f /var/log/sa/sa<DD>`, today's data only)
  per host, parsed locally into a "Performance history (sar, today)" panel
  next to System errors. Instead of a raw table, each host card shows the
  day's *worst* value per metric — CPU %iowait peak / %idle low, memory
  %memused peak, swap %used peak, load average (5m) peak vs core count,
  the single busiest disk (%util / await), and total network
  errors+collisions — colour-coded (warn if a rough threshold is crossed:
  iowait>20%, idle<5%, memused>90%, swpused>5%, load>1.5x ncpu, disk
  util>80% or await>50ms, any net errors). Parses by column NAME, not
  position, so it tolerates the RHEL 6 vs RHEL 7+ sysstat column
  differences (e.g. %steal/kbavail only on the newer one). If `sar` isn't
  installed or today's `/var/log/sa` file is missing/unreadable, the card
  says so instead of erroring.

## 2.7.58 — 2026-07-13
- **Fix: dmesg errors with no timestamp at all** (seen on hosts where the
  kernel doesn't tag ring-buffer messages with an uptime offset —
  `printk_time` off, a common RHEL 6 default — e.g. pcrf2, PCRF8). The
  existing `dmesg -T` / btime+offset conversion only had something to
  convert *if* the raw line carried a `[uptime]` bracket; these hosts'
  lines had none, so they printed with zero date/time. Now, when a dmesg
  line has no bracket, the same line is matched against `/var/log/messages`
  (which rsyslog stamps with its own receipt time independent of the
  kernel) and that real timestamp is borrowed — shown as
  `[YYYY-MM-DD HH:MM:SS] (via syslog)`. If no match is found (or messages
  isn't readable), the line is now explicitly labelled
  `[timestamp unavailable]` instead of showing no date at all, so it reads
  as a known data-source limitation rather than a bug.

## 2.7.57 — 2026-07-07
- **Fix: AAA / AAA_EMS never matched.** Real processes are
  `/home/alepo/alepoaaa//alepoaaaserver` and a Liferay/Tomcat EMS at
  `.../alepoaaaems/...` — "aaa" is glued directly to neighbouring letters in
  both, so `\baaa\b` never finds a boundary. Now matches `aaaserver` /
  `aaaems` directly. ASE and PCRF absence on this box not yet explained —
  no confirmed process name for ASE, and PCRF may legitimately not run here.

## 2.7.56 — 2026-07-07
- **Fix: false-positive duplicate process rows.** `tcpdump`/`timeout` packet
  captures (pcap filenames embed the app name, e.g. `facade_...pcap`,
  `PCRF04_...pcap`) and the `diameter.log` `logrotate` child script (path
  contains `pcrf`, script body contains `diameter` and `rm -f`) were matching
  PCRF/FACADE/RM patterns as if they were the real app. Added to the
  exclusion filter.
- **Fix: PCRF_EMS never matched.** It's a Liferay/Tomcat process
  (`-Dcatalina.base=.../liferay-portal.../tomcat-...`), not anything
  containing "ems" — pattern now matches `liferay` too. Confirmed against
  real `ps -ef` output.

## 2.7.55 — 2026-07-07
- **Application processes redesigned: compact, one table per host.** Dropped
  the raw Command column and the separate table-per-app layout entirely.
  Each host is now a single table (App / PID / Status / Up / CPU% / MEM%),
  same card size as Top consumers (~430px) so three hosts fit per row instead
  of one giant wide card. The app name is its own column now instead of a
  section header; full command line is still available as a row tooltip.

## 2.7.54 — 2026-07-07
- **Fix: Application processes table layout jumbled.** The Command column had
  no width limit, so long full command lines wrapped across multiple ragged
  lines and threw every row out of alignment. Table now uses fixed column
  widths (`table-layout:fixed`) with Command as one single-line,
  ellipsis-truncated column (full text still on hover); host cards widened
  (520-620px) to fit it comfortably.

## 2.7.53 — 2026-07-07
- **Fix: Application processes matched nothing on any host.** The primary `ps`
  call used empty custom column headers (`pid=,stat=,...`), which on some `ps`
  builds (RHEL 6.9 procps included) don't guarantee a separating space between
  adjacent zero-width columns -- pid+stat could run together (`419Ssl`),
  silently failing the numeric-PID check for every process on every host.
  Rebuilt via the same awk-reconstruction technique the `ps auxww` fallback
  already used safely (real headers -> real spacing). Confirmed against real
  `ps -ef` output from a live host (diameterd, activemq.jar, node app.js
  processes all contain their category's match text; the bug was in field
  parsing, not the app-name patterns).
- Added a **Billing** process pattern (`rbsbill` / `rbsisp` -> matches
  category "RBS" or "BILLING").

## 2.7.52 — 2026-07-07
- **System health: collapsible panel.** A Collapse/Expand button next to "Scan
  all servers" folds the whole panel; state persists across reloads
  (`localStorage`, same pattern as the saved theme).
- **Application processes: self-diagnosing zero-match case.** If `ps` returns
  real data but not one app's pattern matches on a host, the panel now shows a
  raw sample of what `ps` actually returned instead of just "no matching
  process found" for every app — surfaces shared-JVM / unexpected-naming
  cases directly in the GUI, no manual SSH needed.

## 2.4.7 — 2026-07-01
- **In-GUI changelog.** Added this "What's new" view (Settings → What's new, or
  click the version in the header). Served from `CHANGELOG.md` so it stays in one
  place.

## 2.4.6 — 2026-07-01
- **Auto-shutdown (security).** The GUI self-terminates after a max runtime so the
  key-bearing service is not left running/exposed. Installer flag
  `--max-runtime MIN` (default **60**, `0` = never) → `omnilog_gui.py
  --shutdown-after SEC`. Exits cleanly (code 0) so `Restart=on-failure` does NOT
  restart it after the planned stop; a real crash within the window still
  restarts. Tunable later via `MAX_RUNTIME_MIN` in `/etc/omnilog-gui.conf`.

## 2.4.5 — 2026-07-01
- Packaged/verified distributable; groundwork for on-NE processing
  (`fetch_logs.sh -Q`: stream a host-side grep back instead of copying whole
  files, opt-in, raw find+scp stays the default).

## 2.4.4 — 2026-07-01
- **Fix: service failed to start (exit 1).** The worker-budget object was created
  at import time and read `local_env.conf` before `CONFIG_DIR` was resolved
  (`os.path.join(None, …)` → `TypeError`). Now created with a safe placeholder and
  loaded in `main()` once `CONFIG_DIR` is known.

## 2.4.3 — 2026-07-01
- Header ribbon: bold labels with a consistent `:` separator across every item
  (Customer / Free space / Local Time / CPU / Parallel jobs); values at normal
  weight; `Mem` and `Load` capitalized.

## 2.4.2 — 2026-07-01
- Removed the redundant "Set up new hosts" description (it lives in How-to-use).

## 2.4.1 — 2026-07-01
- Natural (numeric) sort for the per-app instance dropdown (PCRF1, PCRF2, … not
  discovery order).

## 2.4.0 — 2026-07-01
- **Global worker budget.** Caps the TOTAL parallel workers across all users for
  slice/search/trace (excess queues) — no oversubscription no matter how many
  sessions. Separate per-host `scp` cap protects the NEs. Tunable in Settings →
  Concurrency limits, `config/local_env.conf` (`WORKER_BUDGET`, `FETCH_PER_HOST`),
  or env (`OMNILOG_WORKER_BUDGET`, `OMNILOG_FETCH_PER_HOST`).

## 2.3.5 — 2026-06
- Live Logs moved off the top bar into Settings → Disabled pages (alongside
  Search); both still fully functional.

## 2.3.4 — 2026-06
- Search-tab fields renamed to plain English: Use regex, Case-sensitive, Path
  contains, Filename pattern, Sliced output only, Max results.

## 2.3.3 — 2026-06
- Free-space header shows the real storage partition (free / total) with the path
  in the tooltip; CPU meter color made uniform with the rest of the ribbon.

## 2.3.2 — 2026-06
- Apply the saved theme before the page renders (no flash / wrong-theme on
  refresh); uniform ribbon font and weight.

## Earlier (≤ 2.3.1)
Core engine and GUI history (PCRF transaction ordering, FACADE whole-transaction
capture + foreign-MSISDN scrub, content-timestamp fetch selection, whole-pipeline
parallelism, live-tail continuity, per-app output blocks, first-time host setup,
multi-user run naming, …) is captured in the work log and git history.
