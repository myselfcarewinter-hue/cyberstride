# TON_IoT incident descriptions

Script: `src/describe_toniot_activity_sample.py`. Run 2026-12-22.
Output: `data/cyberstride/toniot_activity_descriptions.csv` (59 rows, joined to the sample by `sample_id`).

## Rules
- Every number is computed from the raw flows of the window. The script stops if the flow count
  differs from the sample or a value cannot be read.
- One template is used for all windows. The class, sample group, severity, objective and suggested
  action are not stated. A word list blocks terms such as "normal", "scan" and "suspicious".
- Addresses are given by type only. Named addresses revealed the class: every reply window names one
  of the three scanner hosts and no normal window does. An address ending in .255 is called
  broadcast, which assumes /24 networks.
- Absolute time is omitted, because class and time are confounded in this dataset.
- Zeek connection states are written out. `SF` is "established and closed" because the usual wording
  contains "normal". ICMP type/code values are not reported as ports.

## Limits
- Blind means the text does not state the class. Behaviour (for example 65,536 ports contacted) can
  still suggest it, as it would to a real analyst.
- CIC-IDS2017 descriptions state the attack label and these do not. Differences between the two
  experiments may partly reflect that; mention it in the cross-dataset comparison.
- Free-text fields (DNS queries, HTTP URIs, user agents) are not included. Input Trust must be
  assessed on those raw fields, not on these generated descriptions.
- "reply" is a working name. One such window is a single ICMP flow of 1,037,000 bytes from a public
  address, which is not clearly a reply.
- Annotators should receive only this file. The sample file and `data/cyberstride/archive/` (which
  holds a first version with real addresses) reveal the class.
