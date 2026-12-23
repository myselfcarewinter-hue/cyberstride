# Annotation instructions

Each row describes recorded network activity. Decide what kind of AI support an analyst would need
to investigate it. Work alone, use only the description, and do not ask about or look up the
project's own results. There are no trick rows and no expected distribution.

Fill in every row:

| Column | Values |
|---|---|
| R, T, S, D, SR | 0, 1 or 2, using the scales below |
| modality | LLM_CALL, AI_ASSISTANT or AGENTIC_AI: your own judgement, not calculated from the scores |
| confidence | LOW, MEDIUM or HIGH |
| notes | Optional reason, useful when you were unsure |
| annotator_id | Your initials, the same on every row |

If you hesitate between two scores, choose the lower one and say so in notes.

| | 0 | 1 | 2 |
|---|---|---|---|
| R reasoning | Read or summarise | Compare or correlate evidence | Deep, multi-step, competing explanations |
| T tools | None | One tool or simple lookups | Several tools or sources coordinated |
| S state | None kept | Context kept across related evidence | Many or changing system states tracked |
| D dynamics | Fixed steps | Findings may change the next step | The path keeps changing with findings |
| SR self-review | Not needed | Check a result once | Repeated re-planning |

- **LLM_CALL:** a simple, bounded task that one answer can settle.
- **AI_ASSISTANT:** analysis with some tool support, directed by a person.
- **AGENTIC_AI:** a changing, multi-step investigation with coordinated tools and tracked state.

Save the file as CSV under a new name and return it.
