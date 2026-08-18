# OmniLog — Distributed Subscriber Search Architecture

> **Living design document.** Last updated 2026-07-01. This is the spec the
> "Subscriber Search" feature is built against; update it as the design evolves.

## 1. Goal

Let an operator type a single value (an MSISDN, Session-Id, or thread id),
optionally pick which NEs to check (default: all), and get **one correlated,
time-sorted timeline of that subscriber's transaction across the whole network** —
fast. Exposed as a **new "Subscriber Search" tab**; the existing
collect / slice / trace flow is unchanged.

Default search window: **last 10 minutes** (editable; presets 10 m / 1 h / 6 h /
custom). The window bounds how much each live NE reads.

## 2. Two tiers

- **NEs (production nodes)** — reduce and pre-filter: select the window's files,
  apply each app's **own** family rules, and report back a reduced result plus the
  correlation *seeds* they discovered. Read-only against the logs.
- **Collector** — owns the **authoritative cross-NE correlation**: unions the
  seeds, drives a targeted second pull, and runs the final time-correlate/merge.

The split exists because the linking keys cross machines (see section 4).

## 3. End-to-end flow (four phases)

```
  You: MSISDN + NE selection + last 10 min
                 |
   [0] Collector — plan: inventory -> which apps on which NE
                 |
     ---------------------------------  (parallel, per NE)
     |               |               |
   NE-A            NE-B            NE-C
  FACADE        PCRF/diameter    RM/PPC/RPM
   [1] select window files -> push engine (symlink, read-only)
       -> run filter_logs.py (per-app rules) -> return REDUCED output + SEEDS
     |               |               |
     ---------------------------------
                 |
   [2] Collector — union seeds:
       MSISDN + all Session/Thread ids + FACADE anchor time-windows
                 |
   [3] Each NE — targeted pull (parallel):
       id-apps: match Session/Thread ids
       id-less apps (RM/PPC/RPM): pull lines within +/- N s of the anchor
                 |
   [4] Collector — filter_logs.py --time-correlate over the combined per-app tree
       -> stitched FACADE -> RM -> PPC -> RPM -> EMS -> RM -> FACADE
                 |
       One per-app, time-sorted timeline  ->  GUI + download
```

### Phase 1 detail (on each NE)
1. **Select** — remote `find` + content-timestamp overlap (`select_overlap.py`)
   picks only the files that touch the window; it reads one timestamp line per
   file, nothing more.
2. **Push engine** — `mktemp -d` on the NE; `scp` `filter_logs.py` +
   `filters.conf` in; **symlink** the selected files into a per-app tree
   (`src/PCRF/…`, `src/FACADE/…`). Symlinks = no log copy; prod logs read-only.
3. **Run (seed mode)** — `nice`/`ionice` `filter_logs.py … --out <temp>
   --emit-seeds`. Applies per-app family rules, does intra-NE correlation, prints
   the discovered Session-Ids / Thread-Ids / FACADE anchor times.
4. **Return** the reduced output + seeds.
5. **Clean up** — `rm -rf` the temp dir (via a `trap`, so a killed run still
   cleans; only `/tmp` scratch is ever written on the NE).

## 4. Why correlation must finish on the collector

The recharge chain is stitched by **three different mechanisms**:

- **FACADE** — the anchor; the only app carrying the MSISDN (in the REST URL).
- **PCRF / PCRF_EMS / diameter** — linked by **Session-Id** (MSISDN-in-hex for
  diameter).
- **PPC / RM / RPM** — carry **no MSISDN and no shared id**; correlated purely by
  **time** relative to the FACADE/PCRF_EMS anchor (±N s).

That last case is the reason: an RM/PPC/RPM NE cannot find "this subscriber" on
its own — it can only be told "pull everything around 10:00:03 ±N", and that
anchor is produced by FACADE on a *different* NE. Only the collector holds all the
anchors and ids at once, so only the collector can join across NEs. A per-NE pass
plus a naive merge would miss every cross-NE line that never carried the MSISDN.

## 5. Per-application handling (from `filters.conf`)

`family_for(basename)` maps each file to its app family; each family has its own
rules, so the filtering genuinely differs per app:

| App / family | Grouping | Correlation key |
|---|---|---|
| diameter | per-line | Session-Id, **MSISDN in hex**, thread `Dispatch#N` |
| PCRF / PCRF_* | **transaction** (`txn_start`/`txn_end`) | Session-Id, MSISDN, thread `0x…` |
| FACADE | request→response bracket, **scrub other MSISDNs** | MSISDN (URL path) — the anchor |
| PPC / RM / RPM | per-line | **none** — time-correlated to the anchor |
| EDR | per-line | session |

Per-app subfolders are preserved on the NE so `--app` scope and the per-app
output grouping stay correct, while one engine pass still correlates across apps.

## 6. Components & responsibilities

| Piece | Role | Change |
|---|---|---|
| `filter_logs.py` | the correlation engine | add `--emit-seeds` (+ optional `--files-from`); already has `--out`, `--from/--to`, `--correlate`, `--time-correlate` |
| `subsearch` (new) | orchestrator: per-NE push/run/pull/cleanup, parallel, seed union, final merge | new, self-contained (testable outside the GUI) |
| `omnilog_gui.py` | new **Subscriber Search** tab + `/api/subsearch` + job + results | additive |
| `collect.sh` | CLI entry for the same flow | additive |
| `select_overlap.py`, inventory, SSH key, worker budget | reused as-is | — |

## 7. Load, failure, cleanup

- **Prod load bounded:** 10-min default window, `nice`/`ionice`, single-thread
  engine per NE, symlinks (no copy), NE fan-out capped by the worker budget.
- **Failure isolation:** one NE down → others still return; result flagged
  *partial*. An NE with no Python falls back to a two-pass grep reduction
  (degraded but functional). Per-NE timeouts.
- **Cleanup guaranteed:** engine writes only to its `/tmp` scratch; `trap`-based
  `rm -rf` on exit/kill.

## 8. Security & access

- Runs over the isolated SSH key (`<collector-dir>/.ssh/id_logcollect`), dropped
  to the unprivileged run-as user.
- **GUI access controls:** optional built-in **TLS** (`--tls-cert/--tls-key`,
  self-signed auto-gen or bring-your-own); **tunnel-only** (`--access tunnel` →
  bind `127.0.0.1`) vs **direct** (`--access direct` → bind `0.0.0.0`); shared
  token. `--no-auth` only allowed with tunnel mode.
- **Blast-radius trade-off (open item):** running the engine on the NE means the
  collector→NE key **cannot** be reduced to a narrow read-only forced command, so
  a compromised collector reaches further than in the find+scp-only model. Accept
  this for the speed gain, or keep heavy correlation on the collector for a
  smaller blast radius. Hardening (source-IP-pinned `from=`, `no-pty`,
  least-privilege NE account, firewall, rotation/revocation) applies either way.

## 9. Build order / status

1. [ ] `filter_logs.py`: `--emit-seeds` (+ `--files-from`) — verify.
2. [ ] `subsearch` orchestrator (push/run/pull/cleanup, parallel) — test with
   localhost-as-NE.
3. [ ] Collector: seed union + Phase-3 targeted pull + final `--time-correlate`
   merge.
4. [ ] GUI: Subscriber Search tab + `/api/subsearch` + results pane.
5. [ ] `collect.sh` CLI + README/banner + access hardening (TLS, tunnel/direct).
6. [ ] Full verification (compile, lint, end-to-end sim).

## 10. Open decisions

- Accept the on-NE-engine blast-radius trade-off (section 8)? If not, fall
  back to process-on-collector.
- Single-pass (rare cross-NE gap) vs two-pass seed-union (correct, default).
- Default `±N s` time-correlate tolerance (must span a full recharge round-trip).
