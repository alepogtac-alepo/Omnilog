# OmniLog Filter — log formats, fields & correlation

Derived from a real PCRF run (`africell-prod`, host 172.200.200.60,
`diameter.log*` and `PCRF_*.log`). This is the spec the `filter` feature
(`config/filters.conf` + `filter_logs.py`) is built against.

## 1. diameter.log

Every line is timestamped:

```
MM/DD/YY,HH:MM:SS.uuuuuu  [CONTEXT] LEVEL  text
06/14/26,08:08:02.246390  [Dispatch#5 (0x9c7108)] NOTI  [EXT STATS] ... Session-ID=dpi04new.protei.com;1781424482;85000730 ----
06/14/26,08:08:02.247436  [PSM/pcef05.sl.africell.com] NOTI  AVP: 'Session-Id'(263) l=55 f=-M val="pcef05.sl.africell.com;1718518230;3276800;77058"
```

- **CONTEXT** is either a **thread** `[Dispatch#N (0x…)]` or a peer/direction
  `[PSM/peer]` (received), `[OUT/peer]` (sent), `[IN/peer]`.
- **Record / block** = the maximal run of *consecutive lines sharing the same
  CONTEXT*. One decoded Diameter message (an `RCV from` or `SND to` block with
  all its AVP lines) is one record. `[EXT STATS]` Dispatch lines are 1-line
  records.
- **Session-Id** appears two ways:
  - AVP form: `'Session-Id'(263) … val="host;n;n;n"`
  - EXT STATS form: `Session-ID=host;n;n` (note the different `-ID` casing)
- **MSISDN** lives in a `Subscription-Id` group, type `END_USER_E164`, and the
  value is **hex-encoded ASCII**:
  `Subscription-Id-Data'(444) … val=<32 33 32 39 30 38 31 36 32 31 39>` → "23290816219".
  (IMSI is the same under `END_USER_IMSI`.) **To find an MSISDN here you must
  search the hex form**, e.g. `23277225537` → `32 33 32 37 37 32 32 35 35 33 37`.
- **Thread** = `Dispatch#N`.

## 2. PCRF_*.log

Only the **header** line is timestamped; the rest of a decode is bare
continuation lines. The file is heavily multi-threaded and interleaved.

```
[YYYY-Mon-DD HH:MM:SS.uuuuuu] [0xTHREADID] [level:N] text
[2026-Jun-14 07:57:54.341139] [0x00007f62d159f700] [level:20] Value Pair List :
Command-Code = 272
Session-Id = "SMF01.epc.mnc005.mcc619.3gppnetwork.org;2941434506;1015;2538238271"
    Subscription-Id-Data = "23277225537"
```

Two entry kinds:

- **Decode block**: header ends with `Value Pair List :` / `Printing … AVPs …`,
  followed by **bare lines** (no leading `[`) until the next `[ts]` header.
  Holds `Session-Id = "…"` and `Subscription-Id-Data = "MSISDN"` in **plain text**.
- **Single-line entries**: SQL (`… Where MSISDN = '23277225537'`), policy evals,
  etc. Tagged by the hex **thread id**, *not* by Session-Id.

- **Record / block** = a header line + its continuation lines.
- **Session-Id**: `Session-Id = "host;n;n;n"` (plain).
- **MSISDN**: `Subscription-Id-Data = "23277225537"` and SQL `MSISDN = '23277225537'` (plain).
- **Thread** = hex id `0x00007f62…`.

## 3. Correlation model

- **Session-Id is the backbone** — deterministic in both files. The chain is:
  value → records that contain it → (with `--correlate`) collect their
  Session-Id(s) → pull every record carrying those Session-Ids, across all files.
- **MSISDN → Session-Id** resolves through a PCRF_ decode block (it has both
  MSISDN and Session-Id on adjacent lines). In `diameter.log` the MSISDN is
  matched via its **hex form** automatically.
- **Thread** is a debugging lens ("what did this thread/dispatcher do"), not a
  subscriber tracer — threads are reused over time. The single-line PCRF
  SQL/policy entries can only be tied to a subscriber heuristically (thread +
  time proximity), so they are included only when they fall inside a correlated
  Session-Id's records or when filtered on directly.

## 4. What the filter does

`./collect.sh filter <run-dir> --msisdn 23277225537 [--session …] [--thread …] [--correlate]`

1. Classify each file by basename → family (`diameter`, `pcrf`, …) from
   `config/filters.conf`.
2. Pass 1: find **seed records** matching any requested value (MSISDN also
   matched in hex for diameter). Collect Session-Ids from the seeds.
3. Pass 2 (`--correlate`): emit every record that is a seed **or** contains a
   seed Session-Id.
4. Write `<file>.filter` companions under `FILTER_<stamp>/`, preserving record
   boundaries and continuation lines, plus a `FILTER_SUMMARY.txt`
   (criteria, correlated Session-Ids, per-file hit counts).
