# Recommendations from saved Zeek logs

`src/recommend_from_zeek.py` applies the CyberSTRIDE v2 rules, unchanged, to Zeek logs. It reads saved
files only: it does not watch live traffic, and it proposes actions but never carries them out.
Its recommendations are **not independently validated**.

## Use

Try the included example:

```powershell
.venv\Scripts\python.exe src\recommend_from_zeek.py examples\zeek_logs
```

For your own logs, give the folder that holds them. `--output-dir` changes where results go; the default is
`data/cyberstride/zeek/`. Earlier results there are copied to `archive` first.

| Log | Needed? | Used for |
|---|---|---|
| `conn` | Yes | Activity windows, tasks and complexity scores |
| `dns`, `http`, `ssl`, `weird` | Optional | Input Trust: text that a remote party can control |

Tab-separated and JSON logs work, including gzipped and rotated ones. With `conn` alone, no text is
checked for injection, and the program says so.

| Output | Contents |
|---|---|
| `decisions.csv` | One row per activity window: evidence, tasks, scores, modality, risk and controls |
| `audit_trail.json` | The full decision record for each window |
| `summary.json` | Records read, removed and used, and totals |

The results contain source IP addresses, so treat them like the logs themselves.

## How records are handled

- A window is one source address with at most 60 seconds between connection starts. Real logs have no
  attack label, so normal and hostile traffic from one host can share a window. The dataset windows were
  split by label, so real results are not directly comparable with the TON_IoT table.
- A repeated connection ID is counted once. Records without a time or address are removed. Both are counted.
- A missing payload size counts as 0 and a missing connection state as unclear.
- An unknown connection state or a damaged line stops the run instead of being guessed.

## Checks (23 December 2026)

- 54 of the 59 TON_IoT sample windows were converted to Zeek format and run through the program. All 22
  compared values matched the saved v2 results for every window. The five largest were left out for speed.
- The same 54 windows in one folder (594,710 connections) took 6 seconds and gave 52 windows, because
  dropping the label merges some traffic from the same host.
- 20,000 separate windows took 40 seconds.
- **Not tested on logs written by a real Zeek installation**, because none were available. The example is
  TON_IoT traffic converted to Zeek's layout.

## Main caution

"Wide" activity starts at 10 destinations, a cut-off chosen for TON_IoT devices. An ordinary computer can
contact that many while browsing, so many normal machines may be rated AGENTIC_AI with isolation proposed.
Human approval stops anything from happening, but check this cut-off on your own normal traffic before
relying on the results. Changing it changes the method, so record the reason.
