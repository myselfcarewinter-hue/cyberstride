# TON_IoT activity-window discovery

Script: `src/discover_toniot_activity_windows.py` (tests: `tests/`). Run 2026-12-22, gap = 60 s.
Outputs in `data/cyberstride/`: `toniot_activity_windows.csv`, `toniot_activity_distributions.csv`,
`toniot_activity_gap_sensitivity.csv`, `toniot_activity_windows_report.json`.

## Window definition
Consecutive flows with the same source IP and `type`, with start times at most 60 s apart.
`activity_duration` is last start minus first start; `last_flow_end_ts` adds flow durations.

## Preprocessing decisions
| Decision | Effect |
|---|---|
| Remove rows identical in all 46 columns | 6,428 removed (6,425 normal, 3 scanning) |
| Exclude rows with unusable timestamp, source IP or type | 0 removed |
| Keep rows with invalid duration, treat duration as missing | 0 affected |
| Window the five files as one timeline (each starts at the second the previous one ends) | 43 windows cross a file boundary |
| Do not count service `-` (not identified) as a service | `unidentified_service_events` holds the count |

Rows used: 4,993,572 of 5,000,000. No sampling, so no random seed.

## Correction to the 2026-09-22 version
The earlier script removed duplicates after loading only 9 columns. Flows differing only in, for
example, source port were deleted: 798,792 rows (16%) instead of 6,428. It also cut windows at file
boundaries. It gave 8,757 windows; the corrected result is 8,704. Old script and outputs:
`data/cyberstride/archive/2026-09-22_pre_stitching/`.

## Results
| | Normal | Scanning |
|---|---|---|
| Windows | 8,542 | 162 |
| Events | 220,704 | 4,772,868 |
| Single-event windows | 4,236 | 63 |
| Median events per window | 2 | 4 |
| Largest window (events) | 92,785 | 1,719,447 |

## Constraints on sample selection
1. **Two kinds of "scanning" window.** 192.168.1.30, .31 and .32 produce 97% of scanning events in
   9 windows. The other 153 windows (143,096 flows) come from other hosts, and every flow is
   addressed to one of those three. Most have state RSTOS0. This is consistent with replies from
   scanned hosts (an inference from direction and state, not a dataset label).
2. **Class and time are confounded.** 8,099 of 8,542 normal windows start before the first scan.
3. **The gap threshold matters.** Normal windows fall from 13,036 (10 s) to 450 (1,800 s) with no
   plateau. 60 s is a convention carried over from the preliminary work, not an optimum.
4. **The window key uses ground truth.** Without `type` in the key, 71 of 8,571 windows at 60 s mix
   both classes, and they hold 122,747 events. A deployed system would see those mixed windows.
5. **Few independent sources.** Windows from the same host are not independent observations.

## Known data defect (found 2026-12-22, after the run)
175 normal rows in Network_dataset_1.csv have source IP `0` and `0.0.0.0` in `src_bytes`, as if the
two values were swapped. They passed the "usable source IP" check and form 78 of the 8,542 normal
windows; their true source is unknown. None is in the sample.
They are kept for now; removing them would change the normal weights slightly.
