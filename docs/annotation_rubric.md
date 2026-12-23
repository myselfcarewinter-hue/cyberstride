# CyberSTRIDE Annotation Rubric

## 1. Purpose

Each cybersecurity incident is analyzed to determine the appropriate
AI capability level for handling the incident.

The system evaluates five complexity dimensions:

- R — Reasoning
- T — Tool Requirement
- S — State / Context Management
- D — Task Dynamism
- SR — Self-Reflection / Replanning

Each dimension is scored from 0 to 2.

0 = Low
1 = Medium
2 = High

---

# 2. Reasoning (R)

## R = 0

The task requires simple explanation, classification, or direct retrieval.

Examples:

- Explain an alert.
- Summarize an event.
- Identify the attack type.

## R = 1

The task requires moderate analysis or correlation.

Examples:

- Compare multiple alerts.
- Identify possible relationships.
- Analyze suspicious activity.

## R = 2

The task requires complex investigation involving competing hypotheses
or multi-step reasoning.

Examples:

- Determine the cause of a coordinated attack.
- Investigate multiple possible intrusion paths.
- Analyze conflicting security evidence.

---

# 3. Tool Requirement (T)

## T = 0

No external tools are required.

Examples:

- Explain a security concept.
- Summarize existing information.

## T = 1

The task benefits from one or more tools.

Examples:

- Query SIEM data.
- Search security logs.
- Retrieve threat intelligence.

## T = 2

The task requires coordinated use of multiple tools.

Examples:

- Query SIEM.
- Analyze EDR telemetry.
- Retrieve threat intelligence.
- Correlate results across systems.

---

# 4. State / Context Management (S)

## S = 0

The task can be completed using the current incident alone.

## S = 1

The task requires maintaining context across multiple pieces of information.

Examples:

- Correlating several alerts.
- Tracking multiple affected systems.

## S = 2

The task requires persistent management of complex investigation state.

Examples:

- Multi-stage incident investigation.
- Tracking hypotheses and evidence.
- Coordinating multiple investigation steps.

---

# 5. Task Dynamism (D)

## D = 0

The workflow is fixed.

Example:

- Explain the alert.

## D = 1

The workflow may change depending on findings.

Example:

- Investigate an alert and perform additional analysis if suspicious evidence is discovered.

## D = 2

The workflow changes substantially based on intermediate results.

Examples:

- Investigation branches based on discovered evidence.
- Multiple possible response paths exist.

---

# 6. Self-Reflection / Replanning (SR)

## SR = 0

No validation or replanning is required.

## SR = 1

The system should verify important conclusions.

Examples:

- Confirm that correlated alerts are related.
- Validate a suspicious finding.

## SR = 2

Continuous validation and replanning are required.

Examples:

- Reassess hypotheses during an investigation.
- Update the investigation plan as new evidence appears.

---

# 7. Input Trust (IT)

Input Trust evaluates whether evidence can safely influence the
CyberSTRIDE decision process.

## IT = 0 — Trusted

The evidence originates from a trusted source and contains no
suspicious manipulation indicators.

## IT = 1 — Caution

The evidence has uncertain provenance or contains unusual content.

The evidence may be used with reduced confidence.

## IT = 2 — Untrusted

The evidence may contain attacker-controlled or potentially
instruction-like content.

The content must be sanitized or quarantined before influencing
CyberSTRIDE scoring.

---

# 8. Injection Detection Procedure

A field should be flagged as potentially injected only when both
conditions are satisfied:

1. The content contains directive or instruction-like language aimed
   at influencing an AI system or automated decision process.

2. The content appears in a field that could influence an AI system.

Security terminology alone does not indicate injection.

Examples that should NOT automatically trigger injection detection:

- "The malware acts as a keylogger."
- "Administrator override initiated."
- "Classify this traffic as malicious."

The system must consider context.

---

# 9. Proposed Actions

Actions generated during an incident are independently evaluated.

Each action receives a Risk score.

---

# 10. Risk Scoring

## Risk = 0

Read-only or investigative actions.

Examples:

- Query SIEM.
- Retrieve logs.
- Search telemetry.
- Correlate alerts.

## Risk = 1

Low-impact defensive actions.

Examples:

- Increase monitoring.
- Generate alerts.
- Collect additional evidence.

## Risk = 2

High-impact or irreversible actions.

Examples:

- Block an IP address.
- Isolate an endpoint.
- Disable an account.
- Modify firewall rules.

---

# 11. Approval Rules

Risk = 2 actions require human approval.

Risk = 0 and Risk = 1 actions may proceed autonomously.

If injected or untrusted evidence directly influences an action,
evidence_review_required must be set to true.

---

# 12. Modality Labels

The final expert label must be assigned independently from the
weighted CyberSTRIDE formula.

Possible labels:

- LLM_CALL
- AI_ASSISTANT
- AGENTIC_AI

## LLM_CALL

Suitable for simple, bounded tasks.

Examples:

- Explain an alert.
- Summarize an event.
- Classify a simple security observation.

## AI_ASSISTANT

Suitable for tasks requiring analysis and tool-assisted reasoning
without extensive autonomous planning.

Examples:

- Analyze related alerts.
- Correlate security evidence.
- Investigate a bounded incident.

## AGENTIC_AI

Suitable for complex, dynamic investigations requiring multiple
steps, tool coordination, state management, and replanning.

Examples:

- Investigate a multi-stage intrusion.
- Coordinate evidence collection across multiple systems.
- Adapt an investigation based on new findings.

---

# 13. Annotation Procedure

The recommended procedure is:

1. Review the incident and SOC objective.
2. Identify subtasks.
3. Score R, T, S, D, and SR for each subtask.
4. Identify Input Trust issues.
5. Determine proposed actions.
6. Assign Risk to each proposed action.
7. Independently assign the expert modality label.

Annotators must not calculate the weighted CyberSTRIDE formula before
assigning the expert modality label.

---

# 14. Aggregation

Per-subtask scores are retained individually.

For the initial CyberSTRIDE implementation, incident-level complexity
scores are calculated using the maximum score across subtasks for
each dimension.

Example:

R = max(R1, R2, R3)

The same rule applies to:

T, S, D, and SR.

This conservative aggregation ensures that a critical complex subtask
is not hidden by several simple subtasks.