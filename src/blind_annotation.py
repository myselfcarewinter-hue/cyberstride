"""Prepare the blind annotation sheet, and measure agreement once a person has filled it in.

  python src/blind_annotation.py prepare
  python src/blind_annotation.py evaluate path/to/completed_sheet.csv

Give the annotator only annotation/for_annotator/. The key links items to incidents.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, cohen_kappa_score, confusion_matrix

from discover_toniot_activity_windows import BASE, OUTPUT_DIR, preserve_existing

SEED = 42
MODALITIES = ["LLM_CALL", "AI_ASSISTANT", "AGENTIC_AI"]
DIMENSIONS = ["R", "T", "S", "D", "SR"]
BLANKS = [*DIMENSIONS, "modality", "confidence", "notes", "annotator_id"]
ANNOTATION_DIR = BASE / "annotation"

INSTRUCTIONS = """# Annotation instructions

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
"""


def describe_cic(r):
    def count(n, noun):
        return f"{int(n):,} {noun}{'' if int(n) == 1 else 's'}"

    flags = ", ".join(f"{f} {int(r[f + ' Flag Count'])}" for f in ["SYN", "ACK", "RST", "PSH", "FIN"])
    return (
        f"One network flow was recorded to 1 destination port ({int(r['Destination Port'])}). "
        f"It lasted {int(r['Flow Duration']) / 1e6:,.6f} seconds. "
        f"Packets: {count(r['Total Fwd Packets'], 'packet')} sent and "
        f"{count(r['Total Backward Packets'], 'packet')} received. "
        f"Recorded payload: {count(r['Total Length of Fwd Packets'], 'byte')} sent and "
        f"{count(r['Total Length of Bwd Packets'], 'byte')} received. "
        f"TCP flag indicators: {flags}. Addresses and service were not recorded."
    )


def build_sheet(toniot, cic, seed=SEED):
    rows = pd.concat([
        pd.DataFrame({"dataset": "toniot", "incident_id": toniot["sample_id"],
                      "incident_description": toniot["incident_description"]}),
        pd.DataFrame({"dataset": "cicids2017", "incident_id": cic["incident_id"],
                      "incident_description": [describe_cic(r) for r in cic.to_dict("records")]}),
    ], ignore_index=True)
    rows = rows.iloc[np.random.default_rng(seed).permutation(len(rows))].reset_index(drop=True)
    rows.insert(0, "item_id", [f"A{i:03d}" for i in range(1, len(rows) + 1)])
    sheet = rows[["item_id", "incident_description"]].assign(**dict.fromkeys(BLANKS, ""))
    return sheet, rows[["item_id", "dataset", "incident_id"]]


def agreement(sheet, key, decisions):
    label = sheet["modality"].fillna("").astype(str).str.strip().str.upper()
    bad = sheet.loc[~label.isin(MODALITIES), "item_id"].tolist()
    if bad:
        raise ValueError(f"Missing or invalid modality for: {', '.join(bad)}")
    if set(sheet["item_id"]) != set(key["item_id"]) or sheet["item_id"].duplicated().any():
        raise ValueError("The completed sheet does not contain exactly the items in the key.")

    system = pd.concat([d[["incident_id", "recommended_modality"]].assign(dataset=n)
                        for n, d in decisions.items()])
    merged = (sheet.assign(human=label).merge(key, on="item_id", validate="one_to_one")
              .merge(system, on=["dataset", "incident_id"], validate="one_to_one"))
    if len(merged) != len(sheet):
        raise ValueError("Some annotated items have no CyberSTRIDE decision.")

    def measure(part):
        human, predicted = part["human"], part["recommended_modality"]
        return {
            "items": len(part),
            "agreement": round(float((human == predicted).mean()), 4),
            "cohen_kappa": round(float(cohen_kappa_score(human, predicted, labels=MODALITIES)), 4),
            "confusion_matrix": confusion_matrix(human, predicted, labels=MODALITIES).tolist(),
            "per_class": classification_report(human, predicted, labels=MODALITIES,
                                               output_dict=True, zero_division=0),
        }

    return {
        "confusion_matrix_axes": "rows = human, columns = CyberSTRIDE, order = " + ", ".join(MODALITIES),
        "annotators": sorted(merged["annotator_id"].dropna().astype(str).unique()),
        **measure(merged),
        "by_dataset": {n: measure(p) for n, p in merged.groupby("dataset")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    commands.add_parser("evaluate").add_argument("completed", type=Path)
    args = parser.parse_args()
    key_path = ANNOTATION_DIR / "key_do_not_share.csv"

    if args.command == "prepare":
        sheet, key = build_sheet(
            pd.read_csv(OUTPUT_DIR / "toniot_activity_descriptions.csv"),
            pd.read_csv(OUTPUT_DIR / "annotation_modality.csv"))
        shared = ANNOTATION_DIR / "for_annotator"
        shared.mkdir(parents=True, exist_ok=True)
        if (shared / "blind_annotation_sheet.csv").exists():
            raise SystemExit("The sheet already exists; move it first so that no answers are lost.")
        sheet.to_csv(shared / "blind_annotation_sheet.csv", index=False, encoding="utf-8-sig")
        (shared / "INSTRUCTIONS.md").write_text(INSTRUCTIONS, encoding="utf-8")
        key.to_csv(key_path, index=False)
        print(f"Prepared {len(sheet)} items in {shared}")
        return

    decisions = {n: pd.read_csv(OUTPUT_DIR / "v2" / f"{n}_decisions.csv") for n in ["toniot", "cicids2017"]}
    result = agreement(pd.read_csv(args.completed, encoding="utf-8-sig"), pd.read_csv(key_path), decisions)
    output = OUTPUT_DIR / "v2" / "human_agreement.json"
    preserve_existing(output)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Items {result['items']}, agreement {result['agreement']:.1%}, kappa {result['cohen_kappa']:.3f}")
    print(f"Saved: {output}")


if __name__ == "__main__":
    main()
