# OmniLog — BSS Integration Requirements (draft)

> **Requirements draft, not a build plan.** Raised by GTAC team feedback
> (2026-07-14): "prepare a template-wise framework for integrating BSS into
> the analytics tool" / "extend analytics and trace capabilities to support
> BSS models at parity with current PCRF functionality." This document
> captures what's known, what's assumed, and what needs BSS-team input
> before any implementation work is scoped.

## 1. Goal

Bring BSS (Business Support System) log sources into the same three
subsystems PCRF and its peer apps already use, at functional parity:

1. **Trace/Filter engine** (`filter_logs.py` + `filters.conf`) — per-app
   family rules, grouping mode, correlation keys.
2. **Analytics** (`analytics_agent.py`) — structured stat extraction
   ([EXT STATS]-style aggregation, charted in the GUI).
3. **System Health** (`omnilog_gui.py` process/health checks) — the
   per-app process-pattern matching already covering PCRF, FACADE, PPC, RM,
   RPM, PCRF_EMS, AAA, AAA_EMS, ACTIVEMQ, ASE, KEYCLOAK, BILLING.

Note that **BILLING already has a process-pattern entry** in System Health
(`rbsbill`/`rbsisp`, added 2026-07-07) — so "BSS" here likely means the
broader BSS estate beyond the existing rating/billing engine already
tracked, e.g. order management, customer/product catalog, mediation, or a
CRM-facing component. **This needs to be confirmed with the BSS team** —
see open question in section 5.

## 2. Why a "template-wise framework" (not more hardcoded per-app branches)

Every app added so far (PCRF, FACADE, PPC/RM/RPM, AAA, ACTIVEMQ, ...) was
wired in as its own hardcoded case: a family entry in `filters.conf`, a
`_pmap` regex pair in `omnilog_gui.py`'s System Health handler, and (where
applicable) a bespoke parser branch in `analytics_agent.py` for that app's
stat-line format. That was fine at 8-10 apps; it does not scale cleanly to
"add an entire second business domain (BSS)" without either duplicating
that three-places-per-app pattern many times over, or — the better path —
extracting a **declarative app profile** that each of the three subsystems
reads from, so adding BSS (or anything after it) is authoring one profile,
not touching logic in three files.

Proposed shape of one app profile (illustrative, exact fields TBD against
real BSS log samples):

```
app: bss_order_mgmt
family:
  log_glob: "*.log*"                 # which files belong to this app
  grouping: transaction              # per-line | transaction | request-response
  correlation_keys: [order_id, msisdn]  # what ties lines together
health_check:
  process_pattern: "ordermgmt|\\bOMS\\b"
  # same shape _pmap already uses today
analytics:
  stat_markers: ["ORDER STATS"]      # what analytics_agent.py looks for
  fields: [ProcessTime, QueueTime, ...]
```

This is a **restructuring of how app-specific knowledge is expressed**, not
a rewrite of the engines themselves — `filter_logs.py`, `analytics_agent.py`,
and the System Health handler would load these profiles instead of
consulting inline dicts, but the underlying correlation/grouping/parsing
logic they already have (transaction brackets, request-response brackets,
time-correlation, %util-style aggregation) is reused as-is.

## 3. What's already known (from existing PCRF-family patterns)

| Subsystem | Current mechanism | What a BSS profile needs to supply |
|---|---|---|
| Trace/Filter | `filters.conf` family_for(basename) + grouping rule | log file naming pattern, grouping mode, correlation key(s) |
| Analytics | `analytics_agent.py` per-format parser (protei RC AVP, EMS, FACADE API) | BSS's own stat-line marker + field names |
| System Health | `_pmap` regex per app, matched against `ps -ef` | BSS process name pattern(s), confirmed against real `ps -ef` output (every existing pattern was corrected at least once after checking real output — see 2.7.57 AAA/EMS fix) |

## 4. What is NOT yet known (needs BSS-team input before scoping)

- **Where do BSS logs live and what do they look like?** Sample log lines
  (redacted of live subscriber data) are the actual prerequisite for
  writing correct family/grouping rules — every correlation rule in this
  tool so far was derived from real log samples, not guessed.
- **What ties a BSS transaction together?** An order ID? A customer/account
  ID? Does it share any identifier with PCRF/FACADE (e.g. does an order
  reference the same MSISDN the recharge flow uses), which would let BSS
  join the existing Subscriber Search correlation instead of being a
  fully separate search?
- **Which BSS component(s) specifically** — the feedback says "BSS" broadly;
  is this one application or several (order management, mediation, CRM,
  a BSS-side API gateway)? Each would likely need its own profile.
- **Process/service names** for System Health — needs real `ps -ef` output
  from a BSS node (the same verification step every existing app pattern
  went through).
- **Volume/retention expectations** — does BSS log volume resemble PCRF's
  (drives whether existing worker-budget/content-timestamp-selection
  tuning is sufficient as-is)?

## 5. Proposed next step

Not a build task yet. Recommend a short working session with someone from
the BSS/GTAC side who can supply: (a) 2-3 real (redacted) BSS log samples
covering a normal transaction, (b) the correlation identifier(s) used
across BSS log lines, and (c) `ps -ef` output from a representative BSS
node. With that in hand, the first BSS app profile can be drafted and
validated the same way every PCRF-family pattern was — against real output,
not assumption — before any framework code is written.

## 6. Status

Requirements draft only. No code changed. Blocked on BSS-team input (section 4)
before the profile schema in section 2 can be finalized or implemented.
