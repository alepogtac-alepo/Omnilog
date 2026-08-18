# OmniLog — ADR: Agent-Server Model for Multi-Node Querying

> **Draft for review — not implemented.** Raised by GTAC team feedback
> (2026-07-14): "design an architecture where a persistent agent can query
> multiple nodes automatically, removing the need for manual service
> startups via SSH during critical incidents." This document lays out the
> options and trade-offs so the team can decide before any code is written,
> per the same "no changes without a plan" guidance that prompted this ADR.

## 1. Problem statement

Today, every OmniLog operation against a production NE — System Health scan,
sar pull, log collection/slice/trace, Subscriber Search — is an **ad-hoc SSH
round trip** initiated by an operator action in the GUI. There is no
standing connection, no background poller, and no code left running on the
NE between requests. This is a **deliberate** design choice (see
`ARCHITECTURE.md` sections 7-8 and the project's read-only ethos): NEs only
ever see `find` / `scp` / `tail -F` / one short script execution, nothing
persists.

The feedback identifies a real cost of that choice: **during an incident,
someone has to be at the GUI, manually triggering scans one host (or one
batch) at a time**, and if the GUI/collector process itself isn't running,
someone has to start it first. There's no "always-on, ask it anything"
posture. Two distinct problems are bundled in the feedback and worth
separating:

1. **The collector process itself must be manually started** before anyone
   can query anything (systemd unit exists per `deploy/`, but it's not
   necessarily running proactively on every shift).
2. **Querying N nodes is a manual, one-at-a-time (or one-batch) GUI action**
   — there's no standing "ask all nodes right now" or "keep watching and
   tell me if something changes" capability.

## 2. Options

### Option A — Scheduled collector-side poller (no NE-side change)

Add a background scheduler **inside the existing collector process**
(already single-process, already holds the SSH key) that periodically runs
the *exact same* ad-hoc find+scp+ssh-script flow already used for System
Health / sar, on a timer, against a configured host list — and caches the
last N results so the GUI (and a future alert/notify hook) can show "as of
2 minutes ago" data without the operator clicking anything.

- **NE footprint: unchanged (zero).** Still no code, no daemon, no open
  port added on any NE. Every NE-facing action is still the same
  short-lived `ssh <script>` this tool already does today.
- **Solves problem 2** (no more manual per-host clicking) but **not problem
  1** (the collector process still has to be running for the schedule to
  fire — systemd + `--auto-restart`-style supervision already covers this
  if the existing `deploy/install-service.sh` unit is enabled).
- Implementation is additive: a thread + interval config, reusing every
  existing script/parsing function as-is. No new attack surface on NEs.

### Option B — Lightweight persistent agent on each NE

Deploy a small resident process (or systemd timer) on every NE that keeps
metrics warm locally (last sar sample, process table, dmesg tail) and
either (b1) waits for the collector to pull, or (b2) pushes to the
collector on an interval or threshold breach.

- **NE footprint: non-zero, permanently.** This is the change the project
  has explicitly avoided so far — every prior design doc and this
  conversation's own history treats "nothing runs on the NE between
  requests" as a hard production-safety property, not an accident.
- Removes SSH-handshake latency per query and enables true push-based
  alerting, which Option A cannot do (Option A is still pull-only, just
  automated).
- **Real costs:** a process to package/deploy/patch/monitor on every PCRF/
  FACADE/PPC/RM/RPM/AAA/etc. node; a new always-listening surface (even a
  Unix-socket-only agent needs process supervision, log rotation, and a
  patching story); and it changes the SSH key's blast radius story that
  `ARCHITECTURE.md` section 8 already flags as an open trade-off for Subscriber
  Search — a resident agent is a strictly bigger version of that same
  trade-off, applied to every NE instead of only during a search.

### Option C — Hybrid: collector-side poller now, agent evaluated later

Ship Option A first (pure software change, zero NE footprint, immediately
solves the "someone has to manually click through hosts during an
incident" pain point). Treat Option B as a separate, larger decision that
needs explicit sign-off given the production-safety posture change — revisit
only if Option A's pull latency (one SSH round trip per poll cycle) proves
to genuinely be the bottleneck in a real incident, not a theoretical one.

## 3. Recommendation

**Option C.** Option A is a same-week, low-risk change that directly
addresses "manual startup during an incident" without touching the
project's core safety guarantee. Option B is a legitimate idea but is a
different category of decision — it trades a hard-won "NEs never run our
code at rest" property for latency/push capability, and that trade should
be made deliberately, with the people who own NE change-control in the
room, not folded into a routine feature ticket.

## 4. Open questions (need answers before Option A is built, and before
   Option B is even scoped)

- What "automatically query multiple nodes" actually means operationally:
  a fixed interval (e.g. every 5 min) for a fixed host list? Or an
  on-demand "poll all now" that's just parallelized (already close to what
  "Scan all servers" does today)?
- Where do poll results live between polls — in-memory only (lost on
  restart), or written to disk (new retention/cleanup question, same shape
  as the existing Saved System Health feature)?
- Alerting: is a background poller expected to *notify* someone (email/
  Slack/webhook) on a threshold breach, or just make the dashboard always
  "warm"? This changes the scope substantially (Option A as described is
  pull-only/no outbound notification).
- For Option B (if ever greenlit): who owns NE change-control approval for
  installing a new resident process on production PCRF/FACADE/etc. nodes,
  and what's the patching/rollback story for the agent itself?

## 5. Status

Proposal only. No code changed as part of this ADR. Next step: team
decision on scope (which of the open questions in section 4 apply) before
Option A is scheduled as an implementation task.
