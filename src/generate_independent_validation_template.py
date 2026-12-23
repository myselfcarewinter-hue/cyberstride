import pandas as pd
from pathlib import Path


# ============================================================
# PATHS
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "data" / "cyberstride"

SOURCE_FILE = DATA_DIR / "annotation_pilot.csv"
OUTPUT_FILE = DATA_DIR / "independent_validation_template.csv"


# ============================================================
# REQUIRED SOURCE COLUMNS
# ============================================================

REQUIRED_COLUMNS = [
    "incident_id",
    "incident_type",
    "incident_description",
    "task_level",
    "soc_objective",
    "soc_scenario",
]


# ============================================================
# INDEPENDENT ANNOTATION COLUMNS
# ============================================================

OUTPUT_COLUMNS = [
    "incident_id",
    "incident_type",
    "incident_description",
    "task_level",
    "soc_objective",
    "soc_scenario",
    "independent_modality",
    "independent_reason",
    "annotator_id",
    "annotation_confidence",
]


# ============================================================
# LOAD SOURCE
# ============================================================

print("=" * 70)
print("CYBERSTRIDE - INDEPENDENT VALIDATION TEMPLATE")
print("=" * 70)

print(f"Project directory : {PROJECT_DIR}")
print(f"Data directory    : {DATA_DIR}")
print(f"Source file       : {SOURCE_FILE}")

if not SOURCE_FILE.exists():
    raise FileNotFoundError(
        f"Source file not found: {SOURCE_FILE}"
    )

df = pd.read_csv(SOURCE_FILE)

print(f"Source shape      : {df.shape}")


# ============================================================
# VALIDATE SOURCE COLUMNS
# ============================================================

missing_columns = [
    col for col in REQUIRED_COLUMNS
    if col not in df.columns
]

if missing_columns:
    raise ValueError(
        "Missing required columns:\n"
        + "\n".join(f" - {c}" for c in missing_columns)
    )

print("\nRequired source columns found:")
for col in REQUIRED_COLUMNS:
    print(f"  [OK] {col}")


# ============================================================
# CREATE BLIND VALIDATION TEMPLATE
# ============================================================

validation_df = df[REQUIRED_COLUMNS].copy()


# Blank fields for the independent evaluator
validation_df["independent_modality"] = ""
validation_df["independent_reason"] = ""
validation_df["annotator_id"] = ""
validation_df["annotation_confidence"] = ""


# Keep exact column order
validation_df = validation_df[OUTPUT_COLUMNS]


# ============================================================
# VALIDATION
# ============================================================

print("\nValidating generated template...")

# Unique incident IDs
if validation_df["incident_id"].duplicated().any():
    duplicates = validation_df[
        validation_df["incident_id"].duplicated(keep=False)
    ]["incident_id"].tolist()

    raise ValueError(
        f"Duplicate incident IDs found: {duplicates}"
    )

# Check number of incidents
if len(validation_df) == 0:
    raise ValueError("Generated validation template is empty.")

# Check that CyberSTRIDE decision variables are NOT exposed
forbidden_terms = [
    "reasoning",
    "tool",
    "state",
    "dynamic",
    "self_reflection",
    "complexity",
    "base_modality",
    "recommended_modality",
    "capability",
    "risk",
    "approval",
    "injection",
    "input_trust",
]

forbidden_columns = []

for col in validation_df.columns:
    col_lower = col.lower()

    if any(term in col_lower for term in forbidden_terms):
        forbidden_columns.append(col)

if forbidden_columns:
    raise ValueError(
        "Potential CyberSTRIDE-derived columns detected:\n"
        + "\n".join(f" - {c}" for c in forbidden_columns)
    )


# ============================================================
# SAVE
# ============================================================

validation_df.to_csv(
    OUTPUT_FILE,
    index=False,
    encoding="utf-8-sig"
)

print("\nTemplate validation passed.")
print(f"Number of incidents : {len(validation_df)}")
print(f"Output shape        : {validation_df.shape}")
print(f"Output file         : {OUTPUT_FILE}")


# ============================================================
# PREVIEW
# ============================================================

print("\nPreview:")
print(
    validation_df[
        [
            "incident_id",
            "incident_type",
            "task_level",
            "soc_objective",
            "independent_modality",
            "independent_reason",
            "annotator_id",
            "annotation_confidence",
        ]
    ].head(10).to_string(index=False)
)

print("\n" + "=" * 70)
print("INDEPENDENT VALIDATION TEMPLATE READY")
print("=" * 70)