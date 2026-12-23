# TON_IoT activity-level sample

Script: `src/select_toniot_activity_sample.py`. Run 2026-12-22, seed 42, 5 windows per band.
Outputs in `data/cyberstride/`: `toniot_activity_sample.csv` (59 windows),
`toniot_activity_sample_report.json` (every stratum with its population and weight).
Input: `toniot_activity_windows.csv` (see `toniot_activity_windows.md`).

## Criteria, fixed before any complexity scoring
| Group | Definition | Population | Selected |
|---|---|---|---|
| scanner | Scanning windows from a scanner host | 9 | 9 (all) |
| reply | Scanning-labelled windows from other hosts | 153 | 25 |
| normal | Normal windows | 8,542 | 25 |

- **Scanner host:** sends scanning-labelled flows to at least 10 distinct destinations. The three
  that qualify reach 246 or more in a single window; no other host exceeds 3 in one.
- **Bands:** event count 1, 2-9, 10-99, 100-999, 1000+. Five windows are drawn at random from each
  band of the reply and normal groups, so rare large activities are represented.
- **Why 5 per band:** one equal rule for both groups, giving a total (59) that one person can
  annotate and close to the CIC-IDS2017 pilot (50). It is not a power calculation.
- Modality, complexity and expected scores were not used.

## How to use it
- Unweighted figures describe this sample, not the dataset. Use `sampling_weight` for estimates
  about all windows. The normal weights run from 4.2 to 847.2, so such estimates are imprecise.
- Report the three groups separately. "reply" is an inference from traffic direction, not a
  dataset label.
- `sample_id` is shuffled and neutral. For blind annotation, remove `activity_id`, `type`, `label`,
  `sample_group`, `stratum_size` and `sampling_weight`: each reveals or hints at the class.

## Limits
- The scanner group has 9 windows from 3 hosts: descriptive comparison only.
- The sample covers 25 distinct hosts, and several windows share a host, so they are not independent.
- 19 of the 25 normal windows fall outside the scanning period, so class and time stay confounded.
