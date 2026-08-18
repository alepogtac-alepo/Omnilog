# OmniLog Analyzer — User Guide

> **Find out what happened to a subscriber, across every server, in one place.**
> Safe to use on live production systems. Internal GTAC / Alepo tool.

This guide is written for someone who has never used the tool before. You do
not need to know how the logs are structured or where anything is installed —
the tool works that out for itself. Read §1 and §2 (five minutes), then follow
the rest in order.

| I want to… | Section |
|---|---|
| Understand what this thing is for | §1 |
| Learn the handful of words used throughout | §2 |
| Install it | §3 |
| Connect it to a customer's servers | §4 |
| Do my first subscriber trace | §5 |
| Look up how to do something specific | §6 |
| Understand what it does to production servers | §7 |
| Fix a problem | §9 |

---

## 1. What this tool is for

Imagine a customer complains: *"my recharge failed at 14:12."*

To investigate that today, you would SSH into the PCRF, then the FACADE box,
then the recharge server, run `grep` on each one, and try to line up the
results by hand — three different log formats, three different timestamp
styles, and thousands of unrelated lines in between. It takes an hour and it
is easy to miss something.

**OmniLog Analyzer does that for you.** You type the subscriber's number and a
time range, and it searches every relevant server at once and gives you back
**one story in time order**: the request arriving, the decision the system
made, the answer that went back, and the billing record — stitched together
even though they came from different machines.

It answers three different questions:

| Question | Where to look |
|---|---|
| *"What happened to this subscriber?"* | **Trace** — the main feature |
| *"Was the application healthy at that moment?"* | **Analytics** — error rates, response times, throughput |
| *"Was the machine healthy at that moment?"* | **System Health** — CPU, memory, disk |

### Is it safe to run against production?

Yes, and this is taken seriously — these are live telecom systems.

- It only ever **reads**. It never edits, moves, deletes or rotates a log file.
- Nothing is installed on the customer's servers, and nothing is left running
  when it finishes.
- Everything it runs there is set to **low priority**, so the real application
  always gets the CPU and disk first.
- It has hard limits so a fault in the tool cannot consume a server's memory.

Full detail, and how to investigate if you ever suspect the tool affected a
server, is in `docs/NE-SAFETY.md`.

### What it needs

Nothing but Python, which every Linux server already has. No internet, no
downloads, no database. It runs on very old servers and on networks with no
internet access at all.

---

## 2. Words used in this guide

Just five:

| Word | Plain meaning |
|---|---|
| **Collector** | The machine you install this on — your laptop, a jump server, anything. It does the work and stores the results. |
| **NE** *(Network Element)* | A customer's production server that you are investigating — a PCRF, a FACADE box, and so on. Just "a server". |
| **Application** | A product running on those servers: PCRF, FACADE, PPC, Billing, EMS… |
| **Instance** | One copy of an application. PCRF might run on five servers — those are PCRF1 to PCRF5. |
| **Window** | The From/To time range you are asking about. |

Two ideas worth understanding:

**Start with a narrow window.** Ten minutes around the problem is usually
right. A wide window is slow and puts more load on the customer's servers. You
can always widen it.

**Correlation** is the clever part. The tool finds the subscriber's number in
one log, learns the internal session IDs attached to it, then goes and fetches
the *other* files — on *other* machines — that mention those session IDs. That
is the part that would take you an hour by hand.

---

## 3. Installing it

### 3.1 What you need first

- A Linux machine that can reach the customer's servers over SSH.
- Python (already present on every Linux server).
- `sudo` for the install step only. Afterwards it runs as a normal user.

### 3.2 Copy the files

Copy the whole folder to the machine — `scp`, `rsync`, a USB stick, whatever
your environment allows. Keep all the files together.

Make sure the user account that will run it **owns the folder and can write to
it**, because it stores its settings and results inside.

> The folder can be called anything and live anywhere. The tool finds itself.
> The one rule: **never hand-edit file paths inside the scripts.**

### 3.3 Run the installer

From inside the folder:

```bash
sudo ./deploy/install-service.sh --user alepo
```

That is it. It works out which Linux you are on, finds Python, sets it up to
start automatically, and prints **a web address and a login token**.

**Write the token down** — you need it to log in.

Useful variations:

```bash
# choose the port
sudo ./deploy/install-service.sh --user alepo --port 8088

# lock it to this machine only (reach it through an SSH tunnel)
sudo ./deploy/install-service.sh --bind 127.0.0.1
```

<details>
<summary>All installer options</summary>

| Option | Default | What it does |
|---|---|---|
| `--port N` | 8088 | Which port to listen on |
| `--bind ADDR` | 0.0.0.0 | `0.0.0.0` = reachable over the network/VPN; `127.0.0.1` = this machine only |
| `--token TOK` | random | The login token |
| `--user USER` | the sudo user | Which account runs it |
| `--python PATH` | auto | Which Python to use |
| `--dir PATH` | auto | Where the tool lives |
| `--run-as USER` | auto | Which account runs the background jobs |
| `--max-runtime N` | 60 | Shuts itself down after N minutes (0 = never) |
| `--no-auth` | off | No login token — **only** with `--bind 127.0.0.1` |
| `--no-tls` | HTTPS on | Use plain HTTP instead |
| `--cert` / `--key` | self-signed | Use your own certificate |
| `--status` / `--uninstall` | — | Check status / remove |

</details>

Check it started:

```bash
sudo systemctl status omnilog-gui        # should say: active (running)
```

If it did not, see §9.

### 3.4 Open it

1. Go to `https://<machine-ip>:8088/` in your browser.
2. Your browser will warn about the certificate — that is expected. Accept it
   once. (The certificate is generated locally; there is nothing to buy.)
3. Enter the **login token** from the install step.
4. Look at the **version number** in the header. Any time you update the tool,
   check this number changes — if it does not, the update did not take effect
   (see §8).

---

## 4. Connecting it to a customer's servers

Do this once per customer.

### 4.1 Name the customer

The first time you use it, it asks for a site or customer name. This keeps
each customer's results in their own folder.

### 4.2 Add the servers

Go to **Servers & Apps → Set up new hosts**, type in the server IP addresses,
and enter the SSH password once.

From there it does everything itself:

1. Creates its own dedicated SSH key.
2. Installs that key on each server, so it never needs the password again.
3. Logs in and **works out which applications are running** on each server.
4. Records what it found.
5. Names each instance after the real server (`alepopcrf1` → `PCRF1`).

Run it again any time you get more servers. Nothing is lost.

> If a server cannot be reached, it stops and tells you which one — rather
> than quietly recording nothing.

### 4.3 You do not have to configure applications

The tool identifies applications by **where they are installed**, not by
guessing names. This matters because these applications do not run under their
own name — they run as `java`, `node`, `python` — so their name usually does
not appear anywhere in the process list.

If it finds something it has never seen before, it **adds it to its catalogue
by itself**, marked *auto-discovered* with the date and server it came from,
so you can review it later under **Settings → Configs → App Templates**.

> A newly learned application starts with a *guessed* log folder. Check that
> before relying on it for tracing — see §6.5.

---

## 5. Your first trace

Go to **Trace → Trace Remotely**. This searches the live servers directly. You
do not need to collect anything first.

1. **Key** — the subscriber's MSISDN, or a Session ID, or any user ID.
2. **From / To** — start with about **10 minutes** around the problem. The
   times are the *customer server's* clock, shown next to the boxes.
3. **Applications** — tick the ones to search. Instances appear below; leave
   them all ticked or narrow to one.
4. Press **Search**.

Each server is searched at the same time, with its own progress line. When it
finishes you get the result below, in time order, grouped per transaction.

Then you can:

- **Show From/To** — narrow what is displayed, without searching again.
- **Download** — save the whole result to a file.
- **Past searches** — reopen anything you searched before. Every search is
  saved automatically.

### If you get no results

Click **search log** on the server's row. It tells you in plain terms what it
looked at: how many files it found, how many were in your time window, and
which ones it actually searched. That usually explains it immediately.

| The search log says | What it means |
|---|---|
| `PATH NOT FOUND on NE` | The log folder recorded for that server is wrong |
| `selected(filename-ts)=0` | No log files cover your time window — widen it |
| `files with the pattern: 0` | It searched properly; your text genuinely is not there |

### 5.1 Searching for text instead of a subscriber

Leave **Key** empty and use **Match / grep** to search for any text — an error
message, a status code, anything. You get the matching lines in time order.

**One thing to know:** this box is a *regular expression*, a pattern language.
Mostly you can type plain text and it works. But a few characters are special,
and `.` is the one that catches people out — **a dot means "any one
character"**, not a literal dot.

So `TotalTime=1..` does **not** mean "TotalTime starting with 1". It means "1
followed by any two characters" — and because there is nothing saying where
the number ends, it also matches inside `TotalTime=15168`.

| What you want | Type this |
|---|---|
| Plain text | `ResponseStatusCode : 5` |
| A 4-digit number starting with 1 (1000–1999) | `TotalTime=1[0-9]{3}\b` |
| A 1 to 3 digit number | `TotalTime=[0-9]{1,3}\b` |

`[0-9]` means "a digit", `{3}` means "exactly three of them", and `\b` marks
where the number must **end**. Without `\b` you will match longer numbers by
accident.

### 5.2 Getting the original log files

The normal result is *processed* — tidied up and stitched together. Sometimes
you want the **raw, untouched log lines**: to send to a vendor, attach to a
ticket, or open in your own tools.

Tick **retrieve raw logs** before searching. You get:

- Only the files that actually matched, not the whole log folder.
- Only the lines inside your time window — cut down **on the customer's
  server**, so a huge log file arrives as a small one.
- Every line exactly as written, nothing removed.
- One compressed file per server, with a list of what is inside.

Download them from **Raw supporting logs** under the search. Deleting a bundle
only removes your copy; the customer's server is untouched.

---

## 6. Everything else

### 6.1 Overview (the front page)

Everything you have ever run, in one place: saved searches, saved analytics,
saved health snapshots and collected logs.

- **Click a row** to reopen it.
- **download** on any row saves it as a file.
- Tick several rows and **Download selected** packages them into one archive —
  useful for attaching a whole investigation to a ticket or handing it to
  someone else.

### 6.2 Analytics — was the application healthy?

Where a trace answers *"what happened to this subscriber"*, Analytics answers
*"was the system healthy at that time"*: response times, throughput, error
rates and failure codes.

Choose a time window of up to **30 minutes** (a deliberate limit, to protect
the customer's servers) and press Run.

Each server gets a card with a **plain-English verdict at the top**, then
charts. The charts show the *worst* value in each period rather than the
average, so a brief spike is never smoothed away. You can hover for exact
figures and click a legend entry to isolate one line.

The **details** section shows exactly which files were read and for what
period, so you can confirm it looked where you expected.

> Analytics is **switched off** until you enable it — see §6.6.

### 6.3 System Health — was the machine healthy?

One click scans every server (about 2 seconds each) and shows: CPU and memory,
disk space, the biggest processes, network connections, recent system errors,
and performance history for the day.

It also lists **which applications are running** on each server, one line per
application, with worker processes folded into their parent so the list stays
readable.

### 6.4 Collecting logs to work on offline

**Trace → Collect Logs Locally** copies logs onto the collector for a time
window, so you can work on them without touching the customer's servers again.
**Trace → Trace in Local Logs** then runs the same subscriber trace against
what you collected.

> Both are **switched off** until you enable them — see §6.6.

### 6.5 Checking what the tool learned

**Settings → Configs → App Templates** lists every application it knows, with
its log folder and file patterns. Anything it discovered by itself is marked
*auto-discovered*.

Two things worth checking there:

- A newly discovered application has a **guessed** log folder. If tracing
  finds nothing for it, this is the first place to look.
- If an application shows *"no matching process found"* in System Health, open
  the list of unrecognised processes underneath — you can usually see the real
  process and correct the entry, with no code change.

### 6.6 Settings

Most things are off to begin with, so a new install stays simple. Turn on what
your team actually uses.

| Setting | Default | What it does |
|---|---|---|
| Collect Logs Locally | **off** | Shows the log-collection page |
| Trace in Local Logs | **off** | Shows the offline tracing page |
| Analytics | **off** | Shows Analytics everywhere |
| Symptom selection | **off** | Lets you pick a named group of applications instead of ticking them individually |
| Learn new applications | **on** | Adds newly discovered applications to the catalogue |

Also here:

- **Storage location** — which disk holds collected logs.
- **Retention** — automatically clear out collected logs older than N days.
- **Concurrency limits** — how much work runs at once across everybody using
  this instance. The defaults are sensible; raise them only if scans feel slow
  and the collector has spare capacity.
- **Activity log** — every action, who ran it and when. Useful for checking
  what happened and in what order.

These settings apply to **everyone** using that instance, not just you.

### 6.7 Where results are kept

```
<storage folder>/
  <customer>/
    RUN_<name>_<time>/     collected logs
  subsearches/             saved traces
  analytics/               saved analytics
  syshealth/               saved health snapshots
  rawlogs/                 retrieved raw log bundles
```

---

## 7. What it does to production servers

Worth knowing, because you will be asked.

| Feature | What runs on the customer's server |
|---|---|
| Finding servers/apps | Reads the environment and lists folders |
| System Health | One short read-only script (`ps`, disk, memory) |
| Trace | Copies matching files to a temporary folder, searches the **copy**, sends back the result, deletes the temporary folder |
| Analytics | Reads the logs in place, sends back a small summary |
| Live Logs | `tail` — the same as watching a log by hand |

And the guarantees:

- Log files are opened **read-only**. Never edited, moved or deleted.
- Nothing is installed; nothing is left behind.
- No **customer** process is ever stopped or signalled. (The tool does tear
  down its own helper when you press Stop — that is what Stop is for.)
- Before an Analytics scan it **checks how busy the server is** and refuses
  to start if the machine is already badly overloaded.
- Everything runs at **low priority**, so the real application wins.
- The Analytics helper has hard memory and CPU limits, so it cannot starve the
  server even if it malfunctions.

**If a customer's application restarts around the time you ran a scan**,
`docs/NE-SAFETY.md` has a step-by-step procedure to work out what actually
happened.

On a server that is already very busy, prefer **System Health** (a 2-second
snapshot) over Analytics, use a 5-minute window rather than 30, and scan one
instance at a time.

---

## 8. Updating

Copy the new files over the old ones, then:

```bash
sudo systemctl restart omnilog-gui
```

Then refresh your browser with **Ctrl+Shift+R** and **check the version number
in the header changed**. If it did not, either the service was not restarted or
you updated a different folder than the one running — Settings shows the folder
actually in use.

```bash
# day-to-day service control
sudo systemctl status|restart|stop omnilog-gui
sudo journalctl -u omnilog-gui -f          # live log

# remove it completely
sudo ./deploy/install-service.sh --uninstall
```

---

## 9. When something is wrong

### It will not start

```bash
sudo journalctl -u omnilog-gui -n 50 --no-pager
```

| Message | Cause | Fix |
|---|---|---|
| `Address already in use` | Something else is on that port | `ss -ltnp \| grep 8088`, stop it or use another port |
| Permission errors | The account does not own the folder | `chown -R <user> <folder>` |
| Works locally but not from another machine | Firewall | `sudo firewall-cmd --permanent --add-port=8088/tcp && sudo firewall-cmd --reload` |

### A yellow "Setup incomplete" banner

The settings file is missing some entries. Run **Servers & Apps → Set up new
hosts** and enter your customer name — it fills in what is missing without
disturbing anything you have already set.

### A search finds nothing

See §5 — the **search log** on each server row explains it.

### The version number did not change after an update

The service was not restarted, or you updated a different folder. Check the
folder shown in Settings.

### An application shows "no matching process found"

Expand the unrecognised processes underneath it in System Health. If one of
them is the missing application, correct its entry in **Settings → Configs →
App Templates**. No code change needed.

---

## 10. Using it from the command line

Everything also works without a browser:

```bash
./collect.sh help     # list of commands
./collect.sh tui      # interactive menu
```

| Command | What it does |
|---|---|
| `setup` | Set up servers and applications |
| `ssh-config` | Install the SSH key and check access |
| `start` | Collect logs for a time window |
| `slice` | Narrow an existing collection to a smaller window |
| `filter` | Trace a subscriber through collected logs |
| `learn` | Work out log patterns from a sample collection |
| `discover` | Find which applications are running |
| `gui` | Start the web interface |

> Started this way, the web interface does **not** shut itself down after an
> hour — that only applies to the installed service (§3.3). Stop it with
> `Ctrl+C` when you are done.

---

## 11. Security

- Traffic is **encrypted (HTTPS)** by default.
- Keep the **login token** private. It is stored so only root can read it.
- It runs as a **normal user**, not root.
- Its SSH key is **dedicated to this tool** and read-only in scope. It is never
  stored in version control.
- The installed service **shuts itself down after an hour** by default, so an
  instance is never left running unattended. (Started by hand from the
  command line, it runs until you stop it.)

---

## 12. For developers

Read **`CLAUDE.md`** before changing anything — it documents the rules that are
not obvious from the code, and the mistakes that have caused real bugs.

| Document | Contents |
|---|---|
| `docs/NE-SAFETY.md` | Exactly what runs on a customer server, and incident procedure |
| `docs/ARCHITECTURE.md` | How the system fits together |
| `docs/FILTER_DESIGN.md` | How the correlation engine works |
| `docs/APP-TEMPLATES.md` | The application catalogue model |
| `CHANGELOG.md` | Full version history |
