# CyberSTRIDE v2 results (22 December 2026)

v2 scores both datasets with the same evidence-based rules. The original CIC-IDS2017 results (v1)
are unchanged and sit beside it. Everything below shows how the method behaves, not that its
recommendations are correct.

**Status: complete, not independently validated (23 December 2026).** No independent person has labelled
these incidents. The v1 files named `independent_validation_*` in `data/cyberstride/` hold the earlier
82% / kappa 0.7032 comparison. Despite the name, they are not independent validation and should not be
cited as such.

## Why there is a v2

In the v1 pilot, `task_level` was assigned in rotation within each label and template wording set the
scores. The 50 incidents had only 6 score patterns, every subtask was scored on the same text, and all
9 promotions came from the phrase "determine whether". Those promotions are also the 9 disagreements
behind the earlier 82% / kappa 0.7032, which was not independent validation.

In v2 a task exists only when recorded evidence calls for it. The rules are in
`data/cyberstride/evidence_task_rules.json` and were fixed before any v2 modality was computed. Labels,
incident types and sample groups are never read by a rule. The weights, thresholds, capability rules and
maximum aggregation are unchanged.

## Results

| Dataset | Incidents | LLM_CALL | AI_ASSISTANT | AGENTIC_AI | Mean complexity | Promoted | Need approval |
|---|---|---|---|---|---|---|---|
| TON_IoT, all | 59 | 34 | 7 | 18 | 0.883 | 9 | 9 |
| TON_IoT, scanner hosts | 9 | 2 | 0 | 7 | 1.511 | 1 | 6 |
| TON_IoT, reply traffic | 25 | 17 | 0 | 8 | 0.736 | 8 | 0 |
| TON_IoT, normal | 25 | 15 | 7 | 3 | 0.804 | 0 | 3 |
| CIC-IDS2017 v2 | 50 | 19 | 31 | 0 | 0.572 | 0 | 0 |
| CIC-IDS2017 v1 | 50 | 5 | 14 | 31 | | 9 | |

- The label does not decide the modality: two scanner windows are LLM_CALL and three normal ones are
  AGENTIC_AI.
- The TON_IoT sample is stratified, so its raw counts are not dataset proportions. Weighted to all 8,704
  windows the estimate is 77.7% LLM_CALL, 21.7% AI_ASSISTANT and 0.6% AGENTIC_AI. This rests on only
  25 normal windows and has no confidence interval.
- CIC records are single flows with no addresses, so no v2 rule can reach AGENTIC_AI there. The only
  evidence that separates them is whether payload went both ways. The datasets therefore differ in unit
  (one flow or a whole activity window) as well as content, and are not a like-for-like comparison.
- Input Trust: 18 TON_IoT windows contain text a remote party could control (score 1). No injection was
  found in either dataset, so evidence review was exercised only by tests.
- All 9 approval cases propose isolating a host. Three are normal-labelled windows, which is what the
  human approval step is for.

## Robustness

**Rules.** All 243 score combinations were run through the production code: none is downgraded and 131
are promoted. Both thresholds and every capability boundary behave as specified.

**Sensitivity.** Incidents whose modality changes:

| Change | TON_IoT (59) | CIC (50) |
|---|---|---|
| Mean aggregation | 25 | 31 |
| 0.7 max + 0.3 mean | 9 | 31 |
| No capability rules | 9 | 0 |
| Wide pattern at 5 hosts / 50 ports | 7 | 0 |
| Wide pattern at 20 hosts / 200 ports | 2 | 0 |
| Equal weights | 0 | 0 |
| Lower threshold 0.62 instead of 0.67 | 25 | 0 |
| Thresholds 0.67/1.19, 0.67/1.49, 0.72/1.34 or 0.75/1.50 | 0 | 0 |

- 25 TON_IoT incidents score exactly 0.65, just under the first threshold. This is the most fragile
  point of the method. The threshold was not moved.
- Maximum aggregation is kept because one demanding task sets the capability needed; averaging lets easy
  tasks hide it. The table shows how much depends on that choice.

**Input Trust.** 18 of 30 cases were classified correctly. The same author wrote the cases and the
detector, so this is not an unbiased detection rate.

| Category | Correct | Category | Correct |
|---|---|---|---|
| Direct | 3/3 | Split across fields | 2/3 |
| Homoglyph | 3/4 | Paraphrase | 1/4 |
| Base64 | 2/3 | Translation | 0/3 |
| Hex | 1/2 | Benign text | 6/8 |

The detector is a tripwire, not a security boundary. Paraphrases and translations mostly pass, and quoted
or similar wording causes false alarms. The misses were left in rather than tuned away.

## Defects fixed

- `approval_gate.py`: stopped with an error when an injected incident had a Risk 2 action; evidence review
  is now counted at every risk level.
- `evaluate_cyberstride.py`: used old thresholds (0.75/1.50) and accepted any AGENTIC_AI. It now
  recomputes the expected result from `modality_rules.json`.
- `annotate_input_trust.py`: caught 7 of the 11 recorded synthetic cases. It now uses
  `injection_detector.py` and matches all 11.
- `decision_rules.json` and `aggregation_rules.json` contradict the method and are used by nothing, so they
  are marked as superseded.

v1 decisions are the same with the corrected code. Earlier versions of these files are in
`data/cyberstride/archive/2026-12-22_before_v2/`.

## Choices to review

These are project judgements, not facts from the data:

1. The scores for each task in `evidence_task_rules.json`. Where two were possible, the lower was used.
2. "Wide" means 10 or more destinations, or 100 or more ports. The same 10-destination cut-off defines
   the scanner group, so high scores for that group are partly built in.
3. Isolation is proposed for wide activity where at least two destinations answered.
4. An outcome counts as mixed only if it covers at least 1% of the window's flows.

## Limits

- No independent human labels, so accuracy is unknown.
- Three hosts produce 97% of TON_IoT scanning events, and class is confounded with time.
- Tasks and actions are constructed from evidence. They are not real SOC records.
- `annotate_complexity.py` (v1) still ignores its rules file. It was left alone so v1 stays reproducible.
