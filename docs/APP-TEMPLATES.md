# OmniLog Analyzer — Application Templates & Multi-Customer Model

> **Living design document.** Started 2026-07-14. Part 1 (catalog.conf
> PROCESS_PATTERN field) is implemented in v2.7.73. Parts 2-3 (customer
> layer, connectivity) are design only -- not built yet.

## 1. Goal

Today, OmniLog Analyzer is installed once per customer, and everything
that's specific to "what apps exist and how to recognize them" is a mix of:
config file (`catalog.conf` — log paths/patterns) and hardcoded Python
(`_pmap` in System Health, per-format parsers in `analytics_agent.py`).
Across ~100 customers, the same application (PCRF, FACADE, ...) is *mostly*
identical but not always — a different install path, a renamed process, a
slightly different log line format. The goal is to make each app's
knowledge **one reusable template**, so onboarding a new customer means
copying the template and editing only what's actually different for them —
not touching code.

A second, related goal (the motivating scenario): run **one centralized
GUI instance** (e.g. an engineer's laptop) that can be pointed at any one
of ~100 customer environments in turn, instead of installing a separate
instance at every customer site.

These are two different projects that share one dependency: the
per-customer config split (section 3) has to exist before "one GUI, many
customers" (section 4) is possible; templates (section 2) are useful with or
without it.

## 2. Application templates — implemented (v2.7.73)

`catalog.conf` was **already** the right mechanism for this — it's
documented as "stores DEFAULTS... edits here affect FUTURE onboardings"
and is already in the Settings config editor. It just didn't cover System
Health's process-detection regex. Fixed by adding an 8th field:

```
APP_ID | LOG_DIR | PATTERNS | OWNER | SUDO | ALIASES | NOTES | PROCESS_PATTERN
```

`PROCESS_PATTERN` is optional and a plain `grep -iE` regex (may contain its
own `|`, e.g. `pcrf|diameter` — the parser rejoins everything after field 7
rather than treating `|` as strictly one-token-per-field). System Health's
`_pmap` (the dict used to recognize each app's running process) is now
built by `app_process_patterns()`, which reads this field and falls back
to the pre-existing hardcoded defaults for any app that doesn't set one —
so this is a zero-behavior-change migration for every deployment that
hasn't touched the new field yet.

**What this gets you today, without any further work:** a customer whose
PCRF build runs under a different process name only needs one edited line
in their `catalog.conf` (already editable from Settings), not a code
change or a new OmniLog build.

**Update (v2.7.75):** investigated `filters.conf` and `analytics_agent.py`
for the same "one template, several similar apps" gap. Found both were
*already* mostly there:
- `analytics_agent.py`'s EMS performance-stat parser matches log CONTENT
  (`[Class=...] ... Total Processing Time: N ms`), not an app id -- it
  already serves PCRF_EMS / AAA_EMS / ASE("CRM") identically, no
  duplication. Nothing to change.
- `filters.conf`'s `[family ems]` was already shared by PCRF_EMS and
  ASE/CRM via overlapping file-name globs, but explicitly could NOT cover
  AAA_EMS because the engine only supported one timestamp format per
  family. Fixed by making `time`/`time_fmt` repeatable (same pattern
  `session`/`msisdn`/`thread` already used) -- `record_time()` now tries
  each variant in order. `[family ems]` has two variants now; the AAA_EMS
  one is a best-effort guess flagged in the file as unverified against a
  real log sample.

See `docs/BSS-Integration-Requirements.md` for the original sketch of
extending this same idea to a new app domain (BSS) entirely.

## 3. Per-customer config layer — design, not built

For "template reused across customers" to mean anything, each customer
needs their OWN copy of the config that can diverge (inventory, SSH
key/credentials, and now catalog.conf overrides), while the *template*
itself (catalog.conf's PROCESS_PATTERN, filters.conf rules, analytics
markers, once migrated) stays a single shared source engineers maintain
once.

Proposed layout (not implemented):

```
config/
  catalog.conf          <- shared template (today's file, as-is)
  filters.conf           <- shared template (once migrated, section 2)
  customers/
    <customer-name>/
      inventory.txt      <- that customer's hosts (today's format, unchanged)
      catalog_overrides.conf   <- optional: only the APP_ID lines that differ
      .ssh/id_logcollect       <- that customer's SSH key (isolated, not shared)
      local_env.conf            <- per-customer local settings
```

A customer with no `catalog_overrides.conf` simply uses the shared
template as-is (identical to today's single-customer behavior). A
customer needing a different PCRF process name only needs one line in
their own override file — the shared `catalog.conf` stays untouched and
correct for the other 99 customers.

**Open questions (need a decision before building this):**
- Does the GUI need a customer *picker* (switch the active customer without
  restarting), or is "one running instance = one customer, restart to
  switch" acceptable for how this will actually be used?
- SSH key isolation: today there's one `.ssh/id_logcollect` for the whole
  install. Per-customer keys are the safer default (a compromised key only
  reaches one customer's estate) but mean 100 keys to provision/rotate
  instead of one.
- Migration: existing single-customer installs have `config/` at the top
  level, not under `customers/<name>/`. Needs a compatibility path (treat
  a customer-less `config/` as an implicit "default" customer) so existing
  deployments don't break on upgrade.

## 4. Centralized connectivity — design, not built

Per the team's own input: connectivity to a customer's environment will
differ per customer — some via one jump/bastion host (SSH ProxyJump from
the central GUI, then the existing find/scp/tail flow from there), some
via direct reachability (VPN or routed network, no extra hop needed). This
means the per-customer config (section 3) needs an explicit connectivity mode,
e.g.:

```
customers/<name>/connection.conf:
  MODE=jumphost | direct
  JUMPHOST=<host>            # only if MODE=jumphost
  JUMPHOST_USER=<user>
```

When `MODE=jumphost`, every SSH call this tool already makes to a target
host gets a `-J <jumphost>` (or equivalent `ProxyCommand`) added — the
existing find+scp+tail mechanics don't change, only how the SSH connection
gets there. This needs real verification against one real jump-host
customer environment before being treated as done.

## 6. Template editor UI — implemented (v2.7.74), drag-and-drop still pending

The user's actual ask was drag-and-drop ("drag a template card onto a
customer"), but there's no "customer" to drop onto yet (section 3 isn't built).
Scoped down to what's useful today: a card-based editor for catalog.conf
(Settings → Configs) replacing hand-edited pipe-delimited text as the
primary way to manage templates — one card per app, Save/Add/Delete,
same automatic backup-on-write as everything else in Settings. This is
the UI foundation that section 7's drag-and-drop will reuse (the cards
already exist; what's missing is a customer to drag them onto).

## 7. Planned: drag-and-drop onto a customer — blocked on section 3

Once section 3's per-customer layer exists, the natural extension is literally
dragging one of section 6's template cards onto a customer entry (in a customer
list/picker) to apply that app's template to that customer's config
(writing to `customers/<name>/catalog_overrides.conf` rather than the
shared `catalog.conf`). Not started -- needs section 3 built first.

## 8. Status / next steps

- [x] Section 2: catalog.conf PROCESS_PATTERN field + `app_process_patterns()` —
      v2.7.73.
- [x] Section 6: template card editor UI (Settings → Configs) — v2.7.74.
- [x] `filters.conf`/`filter_logs.py`: multi-variant time/time_fmt so one
      family serves apps with different timestamp conventions ([family
      ems] now covers PCRF_EMS/ASE/AAA_EMS) — v2.7.75. AAA_EMS's exact
      timestamp format is still UNVERIFIED (best-effort guess) -- confirm
      against a real AAA_EMS log sample and correct if needed.
- [x] `analytics_agent.py` per-format parsers — investigated, found
      already app-agnostic (content-pattern matched), no change needed
      — v2.7.75.
- [ ] Section 3: per-customer config layer — needs the open questions above
      answered first.
- [ ] Section 4: jump-host vs. direct connectivity per customer — needs real
      verification against a jump-host customer environment.
- [ ] Section 7: drag-and-drop template-onto-customer UI — blocked on section 3.
