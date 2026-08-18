# What OmniLog Analyzer does on a network element

Written after a PCRF restart was observed around the time an Analytics scan
was run (2026-08-12). This documents exactly what touches an NE, what the
limits are, and how to investigate an incident like that.

## 1. Everything that runs on an NE

| Feature | What it runs on the NE | Writes anything? |
|---|---|---|
| Inventory discovery | `bash -lc env`, `hostname -s`, `find`, `ls` | no |
| System Health | one `sh` script: `ps`, `cat /proc/*`, `df`, `ss`/`netstat`, `dmesg`, `sar` | no |
| Remote Log Trace | `find`, `grep`, `cp` into `mktemp -d`, `filter_logs.py`, `scp` out | only inside its own `/tmp` dir |
| Analytics | `find`, `analytics_agent.py` reading logs in place | no |
| Raw log retrieval | `raw_slice.py` + `tar` inside the temp dir | only inside its own `/tmp` dir |
| Live Logs | `tail -F` | no |

**Invariants:**

- Nothing is installed. Nothing is left running. Every temp dir is removed in
  a `finally:` block.
- Customer log files are opened **read-only**. They are never truncated,
  rotated, moved or written to.
- No process on the NE is ever signalled. There is **no `kill`, `pkill` or
  `killall`** anywhere in the remote path — "Stop" kills the *collector's*
  process group, which closes the SSH session, and the remote command exits
  with it.
- Every engine invocation is `nice -n 10 ionice -c3`, so it loses to the
  production application for both CPU and disk.

## 2. Hard limits on the Analytics agent (v2.9.4)

The agent now runs inside a subshell with:

| Limit | Value | Why |
|---|---|---|
| `ulimit -v` | 1 GB address space | The agent dies rather than pressuring the box. This matters most: if an NE runs out of memory, the kernel OOM killer targets the **largest RSS process** — on a PCRF that is `diameterd`, often 10–40 GB. A memory-hungry helper would therefore take down the service rather than itself. |
| `ulimit -t` | 300 s CPU time | A pathological scan self-terminates. |
| `ulimit -f` | 128 MB file size | It can never fill a filesystem. |

Measured usage on a real scan is around **45 MB** and a few seconds of CPU, so
a healthy run is nowhere near any of these. They exist so that a bug cannot
become a customer incident.

Other bounds already in place: the Analytics window is capped at **30 minutes**,
searches are watchdog-limited (20 min) and analytics (15 min), and the total
number of parallel workers across all users is capped by the worker budget.

## 3. Investigating an NE restart seen near a scan

Work through these in order. The aim is to establish whether the service
restarted, whether the box rebooted, and what the kernel and the application
thought at that moment.

**Did the machine reboot, or only the application?**

```bash
uptime                 # if this is large, the box did not reboot
last reboot | head -3
systemctl status <pcrf-service>     # or the init script
ps -o lstart= -p $(pgrep -f diameterd | head -1)   # when did it actually start
```

**Was it the OOM killer?** (the most plausible way any helper could hurt a PCRF)

```bash
dmesg -T | grep -iE "out of memory|killed process|oom"
grep -iE "out of memory|killed process" /var/log/messages
```

If you see `Killed process <pid> (diameterd)`, that is an OOM event — check
what else was consuming memory at that moment, and note that the agent's 1 GB
cap now makes it an implausible contributor.

**What did the application itself say?**

```bash
# last lines before the restart, in the PCRF's own logs
ls -lt /home/alepo/pcrf/Logs | head
grep -iE "shutdown|restart|fatal|signal|terminat" /home/alepo/pcrf/Logs/*.log | tail -40
```

**Is something watching and restarting it?** Alepo estates commonly run
monitor/watchdog scripts alongside the app:

```bash
ls -l /home/alepo/alp-scripts/*/          # the logrotate scripts live here too
crontab -l; sudo crontab -l
grep -rl "diameterd" /etc/cron* /home/alepo/alp-scripts 2>/dev/null
```

A watchdog that restarts the service when a health probe times out is the
mechanism most likely to turn *load* into a *restart* — especially on a node
whose `diameterd` already sits near 99% CPU, where there is little headroom
for any additional latency.

**Correlate the timestamps.** The GUI records every scan in
**Settings → Activity log** with start time, host and duration. Compare that
against the restart time established above. If the restart precedes the scan,
or sits well outside it, the scan is not implicated.

## 4. If you want maximum caution

Analytics is **off by default** from v2.9.2. On a node that is already running
hot, prefer:

- **System Health** instead — it is a ~2 s read-only snapshot, far lighter
  than a log scan.
- A **narrow window** (5 minutes rather than 30) and **one instance at a
  time** rather than "All".
- Running scans during a maintenance window on any node whose CPU headroom is
  small.
