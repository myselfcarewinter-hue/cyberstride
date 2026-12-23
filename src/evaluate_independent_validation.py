import pandas as pd
from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    cohen_kappa_score,
    confusion_matrix,
    classification_report,
)


# ============================================================
# PATHS
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "data" / "cyberstride"

INDEPENDENT_FILE = DATA_DIR / "independent_validation_template.csv"
CYBERSTRIDE_FILE = DATA_DIR / "annotation_modality.csv"

OUTPUT_FILE = DATA_DIR / "independent_validation_results.csv"
SUMMARY_FILE = DATA_DIR / "independent_validation_summary.txt"


# ============================================================
# CONFIGURATION
# ============================================================

CLASSES = [
    "LLM_CALL",
    "AI_ASSISTANT",
    "AGENTIC_AI",
]


# ============================================================
# LOAD FILES
# ============================================================

print("=" * 70)
print("CYBERSTRIDE - INDEPENDENT VALIDATION EVALUATION")
print("=" * 70)

print(f"Independent file : {INDEPENDENT_FILE}")
print(f"CyberSTRIDE file : {CYBERSTRIDE_FILE}")

if not INDEPENDENT_FILE.exists():
    raise FileNotFoundError(
        f"Independent validation file not found:\n{INDEPENDENT_FILE}"
    )

if not CYBERSTRIDE_FILE.exists():
    raise FileNotFoundError(
        f"CyberSTRIDE modality file not found:\n{CYBERSTRIDE_FILE}"
    )

independent_df = pd.read_csv(INDEPENDENT_FILE)
cyberstride_df = pd.read_csv(CYBERSTRIDE_FILE)

print(f"\nIndependent shape : {independent_df.shape}")
print(f"CyberSTRIDE shape : {cyberstride_df.shape}")


# ============================================================
# FIND CYBERSTRIDE MODALITY COLUMN
# ============================================================

possible_modality_columns = [
    "recommended_modality",
    "final_modality",
    "modality",
]

cyberstride_modality_column = None

for col in possible_modality_columns:
    if col in cyberstride_df.columns:
        cyberstride_modality_column = col
        break

if cyberstride_modality_column is None:
    raise ValueError(
        "Could not find CyberSTRIDE modality column. "
        "Expected one of: "
        + ", ".join(possible_modality_columns)
    )

print(
    f"CyberSTRIDE modality column : "
    f"{cyberstride_modality_column}"
)


# ============================================================
# REQUIRED COLUMNS
# ============================================================

required_independent = [
    "incident_id",
    "independent_modality",
    "independent_reason",
    "annotator_id",
    "annotation_confidence",
]

required_cyberstride = [
    "incident_id",
    cyberstride_modality_column,
]

missing_independent = [
    c for c in required_independent
    if c not in independent_df.columns
]

missing_cyberstride = [
    c for c in required_cyberstride
    if c not in cyberstride_df.columns
]

if missing_independent:
    raise ValueError(
        "Missing independent-validation columns:\n"
        + "\n".join(f" - {c}" for c in missing_independent)
    )

if missing_cyberstride:
    raise ValueError(
        "Missing CyberSTRIDE columns:\n"
        + "\n".join(f" - {c}" for c in missing_cyberstride)
    )


# ============================================================
# CLEAN MODALITY VALUES
# ============================================================

independent_df["independent_modality"] = (
    independent_df["independent_modality"]
    .astype(str)
    .str.strip()
    .str.upper()
)

cyberstride_df[cyberstride_modality_column] = (
    cyberstride_df[cyberstride_modality_column]
    .astype(str)
    .str.strip()
    .str.upper()
)


# ============================================================
# CHECK INDEPENDENT ANNOTATION COMPLETENESS
# ============================================================

blank_modality = (
    independent_df["independent_modality"]
    .isin(["", "NAN", "NONE"])
)

if blank_modality.any():
    missing_count = int(blank_modality.sum())

    raise ValueError(
        f"{missing_count} independent modality annotations "
        "are still blank."
    )


# ============================================================
# VALIDATE MODALITY VALUES
# ============================================================

invalid_independent = sorted(
    set(independent_df["independent_modality"])
    - set(CLASSES)
)

invalid_cyberstride = sorted(
    set(cyberstride_df[cyberstride_modality_column])
    - set(CLASSES)
)

if invalid_independent:
    raise ValueError(
        "Invalid independent modality values:\n"
        + "\n".join(f" - {x}" for x in invalid_independent)
    )

if invalid_cyberstride:
    raise ValueError(
        "Invalid CyberSTRIDE modality values:\n"
        + "\n".join(f" - {x}" for x in invalid_cyberstride)
    )


# ============================================================
# MERGE
# ============================================================

merged = pd.merge(
    independent_df,
    cyberstride_df[
        [
            "incident_id",
            cyberstride_modality_column,
        ]
    ],
    on="incident_id",
    how="inner",
    validate="one_to_one",
)

if len(merged) != len(independent_df):
    raise ValueError(
        "Not all independent-validation incidents matched "
        "CyberSTRIDE incidents."
    )

merged = merged.rename(
    columns={
        cyberstride_modality_column:
            "cyberstride_modality"
    }
)


# ============================================================
# AGREEMENT
# ============================================================

merged["agreement"] = (
    merged["independent_modality"]
    == merged["cyberstride_modality"]
)

accuracy = accuracy_score(
    merged["independent_modality"],
    merged["cyberstride_modality"],
)

kappa = cohen_kappa_score(
    merged["independent_modality"],
    merged["cyberstride_modality"],
    labels=CLASSES,
)


# ============================================================
# CONFUSION MATRIX
# ============================================================

cm = confusion_matrix(
    merged["independent_modality"],
    merged["cyberstride_modality"],
    labels=CLASSES,
)

cm_df = pd.DataFrame(
    cm,
    index=[
        f"Independent: {c}"
        for c in CLASSES
    ],
    columns=[
        f"CyberSTRIDE: {c}"
        for c in CLASSES
    ],
)


# ============================================================
# CLASSIFICATION METRICS
# ============================================================

report = classification_report(
    merged["independent_modality"],
    merged["cyberstride_modality"],
    labels=CLASSES,
    target_names=CLASSES,
    zero_division=0,
)


# ============================================================
# PER-CLASS AGREEMENT
# ============================================================

per_class = {}

for modality in CLASSES:

    subset = merged[
        merged["independent_modality"] == modality
    ]

    if len(subset) == 0:
        per_class[modality] = {
            "independent_count": 0,
            "agreement_count": 0,
            "agreement_rate": None,
        }

    else:
        agreement_count = int(
            subset["agreement"].sum()
        )

        per_class[modality] = {
            "independent_count": len(subset),
            "agreement_count": agreement_count,
            "agreement_rate":
                agreement_count / len(subset),
        }


# ============================================================
# SAVE ROW-LEVEL RESULTS
# ============================================================

merged.to_csv(
    OUTPUT_FILE,
    index=False,
    encoding="utf-8-sig",
)


# ============================================================
# SUMMARY REPORT
# ============================================================

summary_lines = []

summary_lines.append(
    "CYBERSTRIDE INDEPENDENT VALIDATION RESULTS"
)

summary_lines.append("=" * 60)

summary_lines.append(
    f"Total incidents        : {len(merged)}"
)

summary_lines.append(
    f"Exact agreement        : "
    f"{int(merged['agreement'].sum())}/{len(merged)}"
)

summary_lines.append(
    f"Agreement percentage   : {accuracy * 100:.2f}%"
)

summary_lines.append(
    f"Cohen's kappa         : {kappa:.4f}"
)

summary_lines.append("")
summary_lines.append("Confusion Matrix")
summary_lines.append("-" * 60)
summary_lines.append(cm_df.to_string())

summary_lines.append("")
summary_lines.append("Classification Report")
summary_lines.append("-" * 60)
summary_lines.append(report)

summary_lines.append("")
summary_lines.append("Per-Class Agreement")
summary_lines.append("-" * 60)

for modality, values in per_class.items():

    if values["agreement_rate"] is None:
        summary_lines.append(
            f"{modality}: no independent annotations"
        )

    else:
        summary_lines.append(
            f"{modality}: "
            f"{values['agreement_count']}/"
            f"{values['independent_count']} "
            f"({values['agreement_rate'] * 100:.2f}%)"
        )


summary_text = "\n".join(summary_lines)

SUMMARY_FILE.write_text(
    summary_text,
    encoding="utf-8",
)


# ============================================================
# PRINT RESULTS
# ============================================================

print("\n" + summary_text)

print("\n" + "=" * 70)
print("INDEPENDENT VALIDATION COMPLETE")
print("=" * 70)

print(f"\nRow-level results:")
print(OUTPUT_FILE)

print(f"\nSummary report:")
print(SUMMARY_FILE)