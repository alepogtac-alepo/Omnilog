# OmniLog Analyzer — User Guide

> **Find out what happened to a subscriber, on every server at once, in one place.**
> Safe to run against live production systems. Internal GTAC / Alepo tool.

**New here?** Read [section 1](#1-what-this-tool-is-for) and
[section 2](#2-the-words-used-in-this-guide) — five minutes — then work
through [installing it](#3-installing-it),
[connecting it to a customer](#4-connecting-it-to-a-customers-servers) and
[your first trace](#5-your-first-trace), in that order.
That takes about 30 minutes and by the end you will have done a real trace.

| I want to… | Go to |
|---|---|
| Understand what this thing is | [Section 1](#1-what-this-tool-is-for) |
| Learn the few words used everywhere | [Section 2](#2-the-words-used-in-this-guide) |
| Install it | [Section 3](#3-installing-it) |
| Connect it to a customer's servers | [Section 4](#4-connecting-it-to-a-customers-servers) |
| Do my first trace | [Section 5](#5-your-first-trace) |
| Understand the result I got back | [Section 6](#6-reading-what-you-got-back) |
| Use the other features | [Section 7](#7-the-other-features) |
| Get good at it (habits that save time) | [Section 8](#8-working-efficiently--the-habits-that-matter) |
| Change a setting | [Section 9](#9-settings) |
| Know what it does to production | [Section 10](#10-what-it-does-to-production-servers) |
| Update it | [Section 11](#11-updating) |
| Fix a problem | [Section 12](#12-when-something-is-wrong) |
| Use it without a browser | [Section 13](#13-using-it-without-a-browser) |
| Keep it secure | [Section 14](#14-security-notes) |
| Change the code | [Section 15](#15-for-developers) |

---

## 1. What this tool is for

A customer complains: *"my recharge failed at 14:12."*

Without this tool you would SSH into the PCRF, then the FACADE box, then the
recharge server. You would run `grep` on each one, and then try to line up
three different log formats, with three different timestamp styles, by hand.
It takes an hour, and it is easy to miss the one line that mattered.

**OmniLog Analyzer does that for you.** You type the subscriber's number and a
time range. It searches every relevant server at the same time and gives you
back **one story, in time order**: the request arriving, the decision the
system made, the answer that went back, and the billing record — stitched
together even though they came from different machines.

It answers three separate questions. Knowing which one you are asking is half
the skill:

| Your question | The feature | Roughly how long |
|---|---|---|
| *"What happened to this subscriber?"* | **Trace** — the main feature | seconds to a few minutes |
| *"Was the application healthy then?"* | **Analytics** — errors, response times, throughput | 1–3 minutes |
| *"Was the machine healthy then?"* | **System Health** — CPU, memory, disk | ~2 seconds per server |

### Is it safe to run against production?

Yes, and this is taken seriously — these are live telecom systems.

- It only ever **reads**. It never edits, moves, deletes or rotates a log file.
- **Nothing is installed** on the customer's servers, and **nothing is left
  running** when it finishes.
- Everything it runs there is set to **low priority**, so the real application
  always gets the CPU and disk first.
- It has hard memory and time limits, so a bug in the tool cannot starve a
  server.

Full detail is in [section 10](#10-what-it-does-to-production-servers) and in `docs/NE-SAFETY.md`.

### What it needs

Python — which every Linux server already has. No internet, no downloads, no
database, no extra packages. It runs on servers as old as RHEL 6.

---

## 2. The words used in this guide

Only six. Everything else is plain English.

| Word | Plain meaning |
|---|---|
| **Collector** | The machine you install this on — your laptop, a jump server, a VM. It does the work and stores the results. |
| **NE** *(Network Element)* | A customer's production server you are investigating — a PCRF, a FACADE box. Just read it as "a server". |
| **Application** | A product running on those servers: PCRF, FACADE, PPC, RM, AAA, Billing, EMS… |
| **Instance** | One copy of an application. If PCRF runs on five servers, those are its five instances — each named after the server it runs on. |
| **Window** | The **From / To** time range you are asking about. |
| **Key** | The thing you are tracing: usually an MSISDN, but a Session-Id or any user id works too. |

Two ideas worth understanding before you start:

**Start with a narrow window.** Ten minutes around the problem is almost always
right. A wide window is slow, brings back more noise, and puts more load on the
customer's servers. You can always widen it afterwards — that costs you one
minute. Starting wide costs you twenty.

**Correlation is the clever bit.** The tool finds the subscriber's number in
one log, learns the internal session IDs attached to it, and then goes and
fetches the *other* files — on *other* machines — that mention those session
IDs. Those other files never contain the phone number at all. That is the part
that would take you an hour by hand, and the reason the result reads as one
story instead of three piles of lines.

---

## 3. Installing it

Do this once, on the collector.

### 3.1 Before you start, check you have

- A **Linux machine** that can reach the customer's servers over SSH.
- **Python** on it. Already there on any Linux. (Python 3 preferred, 2.6 is the
  minimum.)
- **`sudo`** — for the install step only. After that it runs as a normal user.
- **`openssl`** — optional. If present you get HTTPS automatically. If not, you
  get plain HTTP and a warning.

You do **not** need: internet access, `pip`, `sshpass`, a database, or a
browser on the server itself. You browse to it from your own desktop.

### 3.2 Copy the files across

Copy the whole folder to the collector — `scp`, `rsync`, a USB stick, whatever
your environment allows. **Keep all the files together in one folder.**

Then make sure the account that will run it **owns the folder and can write to
it**, because the tool keeps its settings, its SSH key and your results inside:

```bash
sudo chown -R alepo /opt/omnilog        # use your own user and path
```

> The folder can be called anything and live anywhere — the tool works out
> where it is. The one rule: **never hand-edit file paths inside the scripts.**

### 3.3 Run the installer

From inside the folder:

```bash
sudo ./deploy/install-service.sh --user alepo
```

That is the whole install. It works out which Linux you are on (systemd or the
old SysV style), finds a suitable Python, installs itself as a service that
starts on boot, generates an HTTPS certificate, and prints a summary:

```
[INFO] init system : systemd
[INFO] source dir  : /opt/omnilog
[INFO] python      : /usr/bin/python3
[INFO] service user: alepo
[INFO] listen      : 0.0.0.0:8088
[INFO] TLS         : ENABLED (/opt/omnilog/config/.ssl/omnilog.crt)
[INFO] auto-shutdown: 60 min after start (security; restart to reuse)
[INFO] login token : 7Kd2mQx9Lp4Rt1Zc
```

**Write the login token down.** You need it to get in, and it is only printed
here.

Common variations:

```bash
# pick a different port
sudo ./deploy/install-service.sh --user alepo --port 9090

# lock it to this machine only — you then reach it through an SSH tunnel
sudo ./deploy/install-service.sh --user alepo --bind 127.0.0.1

# don't let it shut itself down after an hour
sudo ./deploy/install-service.sh --user alepo --max-runtime 0
```

<details>
<summary><b>All installer options</b> (click to open)</summary>

| Option | Default | What it does |
|---|---|---|
| `--port N` | 8088 | Which port to listen on |
| `--bind ADDR` | 0.0.0.0 | `0.0.0.0` = reachable over the network/VPN; `127.0.0.1` = this machine only |
| `--token TOK` | random | Set the login token yourself instead of getting a random one |
| `--user USER` | your sudo user | Which account the service runs as |
| `--run-as USER` | auto | Which account the background jobs run as, so results stay owned by it |
| `--python PATH` | autodetect | Which Python to use |
| `--dir PATH` | the folder above `deploy/` | Where the tool lives |
| `--max-runtime N` | 60 | Shut down N minutes after starting (0 = never) |
| `--no-auth` | off | No login token — **only** ever use this with `--bind 127.0.0.1` |
| `--no-tls` | HTTPS on | Serve plain HTTP instead |
| `--cert` / `--key` | self-signed | Use a certificate you already have |
| `--status` | — | Show whether it is running |
| `--uninstall` | — | Stop it, disable it, remove it |

</details>

Check it came up:

```bash
sudo systemctl status omnilog-gui        # should say: active (running)
```

If it did not, see [section 12](#12-when-something-is-wrong).

### 3.4 Open it in your browser

1. Go to `https://<collector-ip>:8088/`.
2. Your browser warns about the certificate. **That is expected** — the
   certificate was generated locally on your own machine, there is nothing to
   buy and nothing is wrong. Accept it once.
3. Enter the **login token** from the install.
4. Look at the **version number in the header**. Remember where it is: after
   any future update, if that number did not change, the update did not take
   effect ([section 11](#11-updating)).
5. In the header, type your name into the **Operator** box. Do this now — it
   stamps your name on everything you run, so later you can tell your work from
   a colleague's.

### 3.5 About the one-hour shutdown

By default the installed service **stops itself 60 minutes after it starts**.
This is deliberate: the tool holds an SSH key to a customer's production
estate, so it should not sit running unattended forever.

Ten minutes before it goes, a popup offers **+15 / +30 / +60 minutes**. If it
does shut down, just start it again:

```bash
sudo systemctl start omnilog-gui
```

If your team would rather it stayed up, reinstall with `--max-runtime 0`.

### 3.6 Running it without installing (quick test)

You can also just start it by hand, without `sudo` and without installing
anything:

```bash
./omnilog_gui.py --port 8088
```

It prints its own address and a random token. Note the differences: this is
**plain HTTP** (no certificate), and it **does not shut itself down** — it runs
until you press `Ctrl+C`. Good for a quick look; use the installed service for
real work.

---

## 4. Connecting it to a customer's servers

Do this once per customer. It takes about two minutes.

### 4.1 Fill in one small form

Go to **Servers & Apps → Set up new hosts** and fill in:

| Field | What to put | Example |
|---|---|---|
| **Host IPs** | The server IPs, separated by commas | `172.200.200.60, 172.200.200.61` |
| **user** | The SSH username | `alepo` |
| **port** | The SSH port | `22` |
| **Customer** | A short name for this site — it keeps each customer's results in their own folder | `drc-prod` |
| **Host password** | The SSH password. **Used once and never stored** | |

Press **Set up these hosts** and watch the log appear underneath.

### 4.2 What it is doing while you watch

1. Creates a **dedicated SSH key** for this tool alone (not your personal key).
2. Pushes that key onto each server, using the password you typed. From now on
   it never needs the password again.
3. Logs in and **works out which applications are running** on each server, and
   where their logs live.
4. Writes all that into its inventory.
5. Names each instance after the server it runs on, so the PCRF on
   `alepopcrf1` is listed as **PCRF → alepopcrf1**. With several instances of
   one application you pick the machine by name rather than guessing which
   box "PCRF2" was.

Run it again any time the customer gives you more servers. Nothing you already
have is lost.

> If a server cannot be reached, it **stops and tells you which one** rather
> than quietly recording nothing. Fix that server and run it again.

### 4.3 You do not have to tell it about applications

This is worth understanding, because it is the question everyone asks.

The tool identifies applications by **where they are installed**, not by their
name. That is necessary, because these applications do not run under their own
name — they run as `java`, `node`, `python`, `diameterd`. Searching for "RPM"
in the process list finds nothing, because RPM is actually
`node /home/alepo/recharge-promotion-manager/app.js`. But that install path is
the same at every customer, so the path is the reliable fingerprint.

If it meets an application it has never seen before, it **adds it to its
catalogue by itself**, tagged *auto-discovered* with the date and the server it
came from, so you can review it later under **Settings → Edit config files →
App Templates**.

> A newly learned application starts with a **guessed** log folder. If tracing
> later finds nothing for that one application, that guess is the first place
> to look ([section 7.5](#75-checking-what-the-tool-learned-about-an-application)).

### 4.4 Check the inventory looks sane

Scroll down to **Logs inventory** on the same page. One row per
application-on-a-server, showing the remote log path and the file pattern. Have
a quick look — if a path is obviously wrong you can fix it right here and press
**Save inventory** (a timestamped backup is written every time you save).

---

## 5. Your first trace

Go to **Trace → Trace Remotely**. This searches the live servers directly —
you do **not** need to collect or download anything first.

**Step by step:**

1. **Key** — type the subscriber's MSISDN (or a Session-Id, or any user id).
2. **From** and **To** — set a window of about **10 minutes** around the
   problem. Look at the small grey label next to the boxes: it tells you which
   clock these times are in (the customer's server clock, not yours).
3. **Applications** — tick the applications to search. The individual instances
   appear underneath, listed by **hostname** (`alepopcrf1`, `alepopcrf2`), so
   you can see exactly which machines you are about to hit. Leave them all
   ticked, or untick down to one if you already know where to look. Hover an
   instance to see its IP and log path.
4. Press **Search**.

Each server is searched at the same time and gets its own progress line under
**Search status**. A search cannot run forever — there is a 20-minute cut-off —
and you can press **Stop** at any point, which also tears down the helper
running on the customer's server.

When it finishes, the result appears under **Comprehensive logs**, in time
order, grouped per transaction.

Then you can:

- **Show From / To** — narrow what is displayed on screen, *without searching
  again*. Instant. Use this constantly.
- **Download** — save the whole result as a file (the full thing, not just
  what is on screen).
- **Past searches** — every search is saved automatically. Pick one and press
  **Open** to bring it back, days later.

### 5.1 Searching for text instead of a subscriber

Leave **Key** empty and use the **Match / grep** box instead. Now you are
searching for any text — an error message, a status code, a Result-Code — and
you get the matching lines back in time order. Use **in file** next to it if
you want to restrict the search to one file family, like `diameter.log`.

**One thing you must know about this box:** it is a *regular expression*, a
pattern language. Most of the time you can type plain text and it just works.
But a few characters are special, and **`.` is the one that catches everyone
out — a dot means "any single character"**, not a literal dot.

So `TotalTime=1..` does **not** mean "TotalTime starting with 1". It means "1
followed by any two characters", and because nothing says where the number
ends, it also matches inside `TotalTime=15168`.

| What you want | Type this |
|---|---|
| Plain text | `ResponseStatusCode : 5` |
| Either of two words | `TIMEOUT|REFUSED` |
| A 4-digit number starting with 1 (1000–1999) | `TotalTime=1[0-9]{3}\b` |
| A 1- to 3-digit number | `TotalTime=[0-9]{1,3}\b` |

`[0-9]` means "a digit", `{3}` means "exactly three of them", and `\b` marks
where the number must **end**. Leave `\b` out and you will match longer numbers
by accident and not realise.

### 5.2 Getting the original, untouched log lines

The normal result is *processed* — tidied up, correlated and stitched together.
Sometimes you need the **raw lines exactly as the application wrote them**: to
send to a vendor, attach to a ticket, or load into your own tools.

Tick **retrieve raw logs** before you press Search. You get:

- Only the files that actually matched — not the whole log folder.
- Only the lines inside your window — and the cut is made **on the customer's
  server**, so a 2 GB log arrives as a few MB.
- Every line exactly as written. Nothing removed, nothing reformatted.
- One compressed bundle per server, with a list of what is inside.

They appear under **Raw supporting logs** on the same page. Deleting a bundle
there only deletes your copy — the customer's server is untouched.

Leave this unticked when you do not need it: it is extra work on the NE and
extra time on your search.

---

## 6. Reading what you got back

### 6.1 If you got results

They are in time order, and each block is one transaction. Read down the page
and you are reading the sequence of events. Use **Show From / To** to zoom in
on the exact second once you have found roughly where the problem is.

### 6.2 If you got nothing

**Do not immediately widen the window and try again.** First click the
**search log** link on the server's row. It tells you in plain terms exactly
what happened: how many log files it found, how many covered your time window,
and how many it actually searched. That normally explains it in one line.

| The search log says | What it means | What to do |
|---|---|---|
| `PATH NOT FOUND on NE` | The log folder recorded for that server is wrong | Fix the path in **Servers & Apps → Logs inventory** |
| `selected(filename-ts)=0` | No log file covers your time window | Widen the window, or check you used the *server's* clock |
| `files with the pattern: 0` | It searched properly — your text genuinely is not in those logs | Try a different key, a different app, or a wider window |
| It searched files, but no output | The key is not in those logs | Check the MSISDN format the customer's system actually uses |

This one habit — read the search log before changing anything — will save you
more time than everything else in this guide.

---

## 7. The other features

### 7.1 Overview — the front page

Everything you have ever run, in one place: saved searches, saved analytics,
saved health snapshots, and collected logs. Each row shows the date, the key,
and **who ran it**.

- **Click a row** to reopen it exactly as it was.
- **download** on any row saves that one result.
- **Tick several rows → Download selected** packages them into a single
  archive. This is how you attach a whole investigation to a ticket or hand it
  to a colleague.

The cards at the top are also buttons — the **System health** card opens
System Health.

### 7.2 System Health — was the machine healthy?

Open it from the **System health** card on Overview, then press **Scan all
servers**. About two seconds per server. You get:

- CPU and memory, with charts
- Disk space
- The biggest processes
- Network connections
- Recent system errors (`dmesg`, `messages`)
- Performance history for the day (`sar`)
- **Which applications are actually running**, one line each, with worker
  processes folded into their parent so the list stays short and honest

You can **Save** the snapshot (it then appears on Overview) or **Download PDF**
for a report.

This is the lightest thing the tool does. On a busy customer node, reach for
this first.

### 7.3 Analytics — was the application healthy?

The **Analytics** button at the top of *Trace Remotely* switches to it.

Where a trace answers "what happened to this subscriber", Analytics answers
"was the system healthy at that moment": response times, throughput, error
rates, and Result-Code counts.

- Pick a window of up to **30 minutes** — a deliberate cap, to keep the load on
  the customer's servers low. There are **Last 5 / 15 / 30 min** shortcut
  buttons.
- Each server gets a card with a **plain-English verdict at the top**, then the
  charts. Hover for exact figures, click a legend entry to isolate one line.
- The charts show the **worst** value in each period, not the average, so a
  brief spike is never smoothed away.
- **details** shows exactly which files were read and for what period — worth a
  glance to confirm it looked where you expected.

Before it starts, it **checks how busy the server already is**. It refuses to
run on a badly overloaded node and tells you the numbers, and warns you (but
proceeds) on a busy one.

> Analytics is **switched off** on a new install. Turn it on in [section 9](#9-settings).

### 7.4 Working offline from collected logs

Two optional pages, both **off by default** ([section 9](#9-settings)):

- **Trace → Collect Logs Locally** copies logs onto the collector for a time
  window, so you can keep working without touching the customer's servers
  again.
- **Trace → Trace in Local Logs** runs the same subscriber trace against what
  you collected.

Useful when you expect to make many passes over the same incident, or when
your access window to the customer is short.

### 7.5 Checking what the tool learned about an application

**Settings → Edit config files → App Templates** lists every application it
knows about, with its log folder and file patterns. Anything it worked out by
itself is marked *auto-discovered*.

Two things to check there when something is not working:

- A newly discovered application has a **guessed** log folder. If tracing finds
  nothing for that one application, correct it here.
- If an application shows **"no matching process found"** in System Health,
  expand the list of unrecognised processes underneath it. You can usually spot
  the real process and fix the entry — no code change needed.

### 7.6 Hidden extras

Under **Settings → Disabled pages**:

- **Live Logs** — a live `tail` of a chosen log file, with a filter box. The
  same as watching a log over SSH, but in the browser.
- **Search** — plain text search inside logs you already collected.

---

## 8. Working efficiently — the habits that matter

These are the differences between a five-minute investigation and a
forty-minute one.

1. **Ten minutes, then widen.** Never open with a two-hour window. Narrow is
   faster, lighter on the customer, and easier to read.
2. **Read the search log before you change anything.** Empty result ≠ "not in
   the logs". Nine times out of ten the search log names the actual reason
   ([section 6.2](#62-if-you-got-nothing)).
3. **Ask the right question first.** Machine slow → System Health. Application
   misbehaving → Analytics. One subscriber affected → Trace. Running a trace to
   answer a capacity question wastes both your time and the customer's CPU.
4. **Use Show From/To instead of searching again.** Re-narrowing the display is
   instant and costs the customer nothing. Re-running the search costs minutes.
5. **Type your name into Operator once.** Then every result is attributable,
   and Overview stays useful when three people share the instance.
6. **Reuse Past searches.** Every search is already saved. Reopening yesterday's
   trace is free; re-running it is not.
7. **Start with plain text in Match/grep**, and only reach for regex when plain
   text brings back too much. Remember the dot ([section 5.1](#51-searching-for-text-instead-of-a-subscriber)).
8. **Only tick "retrieve raw logs" when you actually need the raw files** — for
   a vendor or a ticket. It adds work on the production server.
9. **On a node you know is struggling**: System Health rather than Analytics, a
   5-minute window rather than 30, and one instance at a time rather than
   "All".
10. **Tick and Download selected** to hand over a complete investigation as one
    file, instead of pasting fragments into an email.
11. **Check the version in the header after every update.** It is the only
    reliable proof the update took effect.

---

## 9. Settings

Open with the **⚙ Settings** button in the header. Most extras are off on a new
install so a fresher is not faced with everything at once. Turn on what your
team actually uses.

> These settings apply to **everyone** using that instance, not just you.

| Setting | Default | What it does |
|---|---|---|
| **Enable Analytics** | **off** | Shows Analytics everywhere |
| **Show Collect Logs Locally** | **off** | Shows the log-collection page |
| **Show Trace in Local Logs** | **off** | Shows the offline tracing page |
| **Enable Symptom selection** | **off** | Lets you pick a named bundle of applications (e.g. "Recharge failure" = FACADE + PCRF_EMS + PPC + RM) instead of ticking each one |
| **Learn new applications** | **on** | Adds newly discovered applications to the catalogue. Detection always happens; this only controls whether unknown ones are written down |

Also in there:

- **Theme** — fourteen dark and light themes, plus a custom background colour.
- **Storage location** — which disk holds collected logs. Defaults to a `logs/`
  folder next to the tool.
- **Retention** — automatically delete collected logs older than N days
  (default 7).
- **Concurrency limits** — *Worker budget* is how much work runs at once across
  everybody using this instance (defaults to one per CPU core); *scp / host*
  caps simultaneous file copies from a single production server. The defaults
  are sensible. Raise them only if scans feel slow and the collector is idle.
- **Activity log** — every action, who ran it, when, and whether it worked.
  Useful when you need to prove what ran and in what order.
- **Maintenance** and **Edit config files** — for when you know what you are
  doing.
- The **version** and the **collector directory actually in use** are shown at
  the bottom. That second one settles the "did I update the right folder?"
  question.

### Where your results are kept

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

## 10. What it does to production servers

Worth knowing, because a customer will eventually ask you.

| Feature | What actually runs on the customer's server |
|---|---|
| Finding servers and apps | Reads the login environment and lists folders (`find`, `ls`) |
| System Health | One short read-only script (`ps`, `df`, `/proc`, `dmesg`, `sar`) |
| Trace | Finds matching files, copies them into a temporary folder, searches the **copy**, sends back the result, deletes the temporary folder |
| Analytics | Reads the logs where they are and sends back a small summary |
| Raw log retrieval | Cuts the matching files down to your window inside its own temp folder, compresses, sends back |
| Live Logs | `tail` — the same as watching a log by hand |

The guarantees:

- Log files are opened **read-only**. Never edited, moved, truncated or
  rotated.
- Nothing is installed. Nothing is left behind — every temporary folder is
  removed even if the tool crashes.
- **No customer process is ever stopped or signalled.** (Pressing Stop tears
  down the tool's *own* helper — that is what Stop is for.)
- Everything runs at **low priority** for both CPU and disk, so the real
  application always wins.
- The Analytics helper is capped at 1 GB of memory, 300 seconds of CPU and
  128 MB of output, so a bug in it cannot become a customer incident. A real
  scan uses about 45 MB.
- Analytics checks the server's load first and refuses to start on a badly
  overloaded node.

**If a customer's application restarts near the time you ran a scan**,
`docs/NE-SAFETY.md` has a step-by-step procedure for establishing what actually
happened — including how to check for the OOM killer and for customer watchdog
scripts.

---

## 11. Updating

Copy the new files over the old ones, then:

```bash
sudo systemctl restart omnilog-gui
```

Then refresh your browser with **Ctrl+Shift+R** and **check the version number
in the header changed**. If it did not, either the service was not restarted,
or you updated a different folder than the one running — Settings shows the
folder actually in use.

```bash
# day-to-day service control
sudo systemctl status omnilog-gui
sudo systemctl restart omnilog-gui
sudo systemctl stop omnilog-gui
sudo journalctl -u omnilog-gui -f          # watch its log live

# remove it completely
sudo ./deploy/install-service.sh --uninstall
```

---

## 12. When something is wrong

### It will not start

```bash
sudo journalctl -u omnilog-gui -n 50 --no-pager
```

| Message | Cause | Fix |
|---|---|---|
| `Address already in use` | Something else is on that port | `ss -ltnp \| grep 8088` — stop it, or reinstall with `--port 9090` |
| Permission errors | The service account does not own the folder | `sudo chown -R <user> <folder>` |
| Works locally, not from another machine | Firewall | `sudo firewall-cmd --permanent --add-port=8088/tcp && sudo firewall-cmd --reload` |

### The page suddenly stopped responding

Most likely the one-hour auto-shutdown ([section 3.5](#35-about-the-one-hour-shutdown)). Start it again with
`sudo systemctl start omnilog-gui`.

### The browser says the connection is not private

Expected — the certificate is self-signed and generated on your own collector.
Accept it once. If you would rather not use HTTPS at all, reinstall with
`--no-tls`.

### A yellow "Setup incomplete" banner

The settings file is missing some entries. Go to **Servers & Apps → Set up new
hosts**, fill in the **Customer** field and run it. It fills in what is missing
without disturbing anything you already set.

### A search finds nothing

See [section 6.2](#62-if-you-got-nothing) — the **search log** on the server's row explains it.

### An application shows "no matching process found"

Expand the unrecognised processes underneath it in System Health. If one of
them is the missing application, correct its entry in **App Templates**
([section 7.5](#75-checking-what-the-tool-learned-about-an-application)). No code change needed.

### The version did not change after an update

The service was not restarted, or you updated a different folder than the one
running. Settings shows the folder actually in use.

---

## 13. Using it without a browser

Everything also works from the terminal — useful over a slow link or on a
locked-down jump box.

```bash
./collect.sh help     # list every command
./collect.sh tui      # interactive menu, no browser needed
```

| Command | What it does |
|---|---|
| `setup <file.json>` | Load a whole customer's servers and applications from a JSON file |
| `ssh-config` | Create the SSH key, push it to every host, verify each log path |
| `start` | Collect logs for a time window |
| `slice <run-dir>` | Narrow an existing collection down to a smaller window |
| `filter <run-dir>` | Trace a subscriber through collected logs |
| `learn` | Work out log patterns from a sample collection |
| `discover [--hosts A,B] [--apply]` | Find which applications are running, and optionally record them |
| `gui [--port N]` | Start the web interface |
| `tui` | Interactive terminal console |

> Started this way, the web interface does **not** shut itself down after an
> hour — that only applies to the installed service ([section 3.5](#35-about-the-one-hour-shutdown)). Stop it with
> `Ctrl+C`.

---

## 14. Security notes

- Traffic is **encrypted (HTTPS)** by default when installed as a service.
- Keep the **login token** private. It is stored so only root can read it.
- The service runs as a **normal user**, not root.
- Its SSH key is **dedicated to this tool**, created on your collector, and is
  never committed to version control. The customer's password is used once to
  push that key and is never stored.
- The installed service **shuts itself down after an hour** by default, so an
  instance holding that key is never left running unattended.

---

## 15. For developers

Read **`CLAUDE.md`** before changing anything. It documents the constraints
that are not obvious from the code — Python 2.6 compatibility, standard library
only, what may run on a production node — and the mistakes that have already
caused real bugs.

| Document | Contents |
|---|---|
| `CLAUDE.md` | The rules. Read first |
| `docs/NE-SAFETY.md` | Exactly what runs on a customer server, and the incident procedure |
| `docs/ARCHITECTURE.md` | How the system fits together |
| `docs/FILTER_DESIGN.md` | How the correlation engine works |
| `docs/APP-TEMPLATES.md` | The application catalogue model |
| `CHANGELOG.md` | Full version history |
