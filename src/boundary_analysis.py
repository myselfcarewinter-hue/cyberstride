"""
CyberSTRIDE - Boundary Analysis

Purpose:
1. Load the existing complexity/modality results.
2. Identify cases close to modality thresholds.
3. Identify capability-rule boundary cases.
4. Produce a CSV for manual inspection.

Current CyberSTRIDE thresholds:
    LLM_CALL       <= 0.66
    AI_ASSISTANT   0.67 - 1.33
    AGENTIC_AI     >= 1.34

Current capability rules:
    CR1: R >= 2
    CR2: T >= 2
    CR3: S >= 2
    CR4: D >= 2 AND SR >= 2
"""

from pathlib import Path
import pandas as pd


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

COMPLEXITY_FILE = DATA_DIR / "annotation_complexity.csv"
MODALITY_FILE = DATA_DIR / "annotation_modality.csv"

OUTPUT_FILE = DATA_DIR / "boundary_analysis.csv"


# ============================================================
# SETTINGS
# ============================================================

LOW_THRESHOLD = 0.66
HIGH_THRESHOLD = 1.34

# How close a score must be to a modality boundary
BOUNDARY_MARGIN = 0.10


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def find_column(df, possible_names):
    """
    Find the first matching column from a list of possible names.
    """
    for name in possible_names:
        if name in df.columns:
            return name

    return None


def normalize_numeric(df, columns):
    """
    Convert selected columns to numeric values.
    """
    for col in columns:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")

    return df


def capability_rules(row):
    """
    Determine which CyberSTRIDE capability rules are triggered.
    """

    rules = []

    if row["R"] >= 2:
        rules.append("CR1")

    if row["T"] >= 2:
        rules.append("CR2")

    if row["S"] >= 2:
        rules.append("CR3")

    if row["D"] >= 2 and row["SR"] >= 2:
        rules.append("CR4")

    return ",".join(rules) if rules else "NONE"


def base_modality(score):
    """
    Determine modality using the current complexity thresholds.
    """

    if score <= 0.66:
        return "LLM_CALL"

    elif score < 1.34:
        return "AI_ASSISTANT"

    else:
        return "AGENTIC_AI"


def classify_boundary(row):
    """
    Explain why a record was selected for boundary analysis.
    """

    reasons = []

    score = row["complexity_score"]

    # --------------------------------------------------------
    # Modality threshold boundaries
    # --------------------------------------------------------

    if abs(score - 0.66) <= BOUNDARY_MARGIN:
        reasons.append("LLM_CALL_AI_ASSISTANT")

    if abs(score - 0.67) <= BOUNDARY_MARGIN:
        reasons.append("LLM_CALL_AI_ASSISTANT")

    if abs(score - 1.33) <= BOUNDARY_MARGIN:
        reasons.append("AI_ASSISTANT_AGENTIC_AI")

    if abs(score - 1.34) <= BOUNDARY_MARGIN:
        reasons.append("AI_ASSISTANT_AGENTIC_AI")

    # --------------------------------------------------------
    # Capability-rule boundaries
    # --------------------------------------------------------

    if row["R"] in [1, 2]:
        reasons.append("R_BOUNDARY")

    if row["T"] in [1, 2]:
        reasons.append("T_BOUNDARY")

    if row["S"] in [1, 2]:
        reasons.append("S_BOUNDARY")

    if row["D"] in [1, 2]:
        reasons.append("D_BOUNDARY")

    if row["SR"] in [1, 2]:
        reasons.append("SR_BOUNDARY")

    return ",".join(sorted(set(reasons)))


# ============================================================
# LOAD DATA
# ============================================================

print("=" * 70)
print("CYBERSTRIDE BOUNDARY ANALYSIS")
print("=" * 70)

print("\nProject directory:")
print(BASE_DIR)

print("\nLoading complexity file:")
print(COMPLEXITY_FILE)

if not COMPLEXITY_FILE.exists():
    raise FileNotFoundError(
        f"\nCould not find:\n{COMPLEXITY_FILE}\n"
        "\nCheck that annotation_complexity.csv exists."
    )

complexity = pd.read_csv(COMPLEXITY_FILE)

print(f"Loaded complexity data: {complexity.shape}")


# ============================================================
# LOAD MODALITY DATA IF AVAILABLE
# ============================================================

modality = None

if MODALITY_FILE.exists():

    print("\nLoading modality file:")
    print(MODALITY_FILE)

    modality = pd.read_csv(MODALITY_FILE)

    print(f"Loaded modality data: {modality.shape}")

else:
    print("\nWARNING: annotation_modality.csv not found.")
    print("Base modality will be calculated from complexity score.")


# ============================================================
# IDENTIFY IMPORTANT COLUMNS
# ============================================================

incident_col = find_column(
    complexity,
    [
        "incident_id",
        "Incident_ID",
        "id",
        "ID"
    ]
)

score_col = find_column(
    complexity,
    [
        "complexity_score",
        "Complexity",
        "complexity",
        "C"
    ]
)

if incident_col is None:
    raise ValueError(
        "\nCould not find incident ID column.\n"
        f"Available columns:\n{list(complexity.columns)}"
    )

if score_col is None:
    raise ValueError(
        "\nCould not find complexity score column.\n"
        f"Available columns:\n{list(complexity.columns)}"
    )


# ============================================================
# FIND DIMENSION COLUMNS
# ============================================================

dimension_mapping = {
    "R": ["R", "r_score", "R_score", "reasoning_score"],
    "T": ["T", "t_score", "T_score", "tool_score"],
    "S": ["S", "s_score", "S_score", "state_score"],
    "D": ["D", "d_score", "D_score", "dynamicity_score"],
    "SR": ["SR", "sr_score", "SR_score", "self_reflection_score"],
}

resolved_dimensions = {}

for dimension, candidates in dimension_mapping.items():

    column = find_column(complexity, candidates)

    if column is None:
        raise ValueError(
            f"\nCould not find column for dimension {dimension}.\n"
            f"Available columns:\n{list(complexity.columns)}"
        )

    resolved_dimensions[dimension] = column


# ============================================================
# CREATE STANDARDIZED DATAFRAME
# ============================================================

df = pd.DataFrame()

df["incident_id"] = complexity[incident_col]

df["R"] = complexity[resolved_dimensions["R"]]
df["T"] = complexity[resolved_dimensions["T"]]
df["S"] = complexity[resolved_dimensions["S"]]
df["D"] = complexity[resolved_dimensions["D"]]
df["SR"] = complexity[resolved_dimensions["SR"]]

df["complexity_score"] = complexity[score_col]


# Convert numeric fields

numeric_columns = [
    "R",
    "T",
    "S",
    "D",
    "SR",
    "complexity_score"
]

df = normalize_numeric(df, numeric_columns)


# ============================================================
# BASE MODALITY
# ============================================================

df["base_modality"] = df["complexity_score"].apply(base_modality)


# ============================================================
# CAPABILITY RULES
# ============================================================

df["triggered_capability_rules"] = df.apply(
    capability_rules,
    axis=1
)


# ============================================================
# FINAL MODALITY FROM EXISTING FILE
# ============================================================

df["recommended_modality"] = df["base_modality"]

if modality is not None:

    modality_incident_col = find_column(
        modality,
        [
            "incident_id",
            "Incident_ID",
            "id",
            "ID"
        ]
    )

    final_modality_col = find_column(
        modality,
        [
            "recommended_modality",
            "final_modality",
            "modality"
        ]
    )

    if modality_incident_col and final_modality_col:

        modality_subset = modality[
            [modality_incident_col, final_modality_col]
        ].copy()

        modality_subset.columns = [
            "incident_id",
            "recommended_modality"
        ]

        df = df.drop(columns=["recommended_modality"])

        df = df.merge(
            modality_subset,
            on="incident_id",
            how="left"
        )


# ============================================================
# BOUNDARY FLAGS
# ============================================================

df["boundary_reason"] = df.apply(
    classify_boundary,
    axis=1
)

df["is_boundary_case"] = (
    df["boundary_reason"] != ""
)


# ============================================================
# DISTANCE FROM MODALITY BOUNDARIES
# ============================================================

df["distance_to_0_66"] = (
    df["complexity_score"] - 0.66
).abs()

df["distance_to_0_67"] = (
    df["complexity_score"] - 0.67
).abs()

df["distance_to_1_33"] = (
    df["complexity_score"] - 1.33
).abs()

df["distance_to_1_34"] = (
    df["complexity_score"] - 1.34
).abs()


df["nearest_modality_boundary"] = df[
    [
        "distance_to_0_66",
        "distance_to_0_67",
        "distance_to_1_33",
        "distance_to_1_34"
    ]
].min(axis=1)


# ============================================================
# SORT
# ============================================================

df = df.sort_values(
    by="nearest_modality_boundary"
).reset_index(drop=True)


# ============================================================
# SAVE ALL RESULTS
# ============================================================

df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# PRINT SUMMARY
# ============================================================

boundary_df = df[df["is_boundary_case"]].copy()

print("\n" + "=" * 70)
print("BOUNDARY ANALYSIS SUMMARY")
print("=" * 70)

print(f"\nTotal incidents: {len(df)}")

print(
    f"Boundary cases: "
    f"{len(boundary_df)}"
)

print(
    f"Boundary percentage: "
    f"{len(boundary_df) / len(df) * 100:.2f}%"
)


print("\nBase modality distribution:")

print(
    df["base_modality"]
    .value_counts()
    .to_string()
)


print("\nFinal modality distribution:")

print(
    df["recommended_modality"]
    .value_counts()
    .to_string()
)


print("\nCapability-rule activation:")

rule_counts = {}

for rules in df["triggered_capability_rules"]:

    if rules == "NONE":
        continue

    for rule in rules.split(","):

        rule_counts[rule] = (
            rule_counts.get(rule, 0) + 1
        )

if rule_counts:
    for rule, count in sorted(rule_counts.items()):
        print(f"{rule}: {count}")

else:
    print("No capability rules activated.")


# ============================================================
# SHOW BOUNDARY CASES
# ============================================================

print("\n" + "=" * 70)
print("BOUNDARY CASES")
print("=" * 70)

if len(boundary_df) > 0:

    display_columns = [
        "incident_id",
        "R",
        "T",
        "S",
        "D",
        "SR",
        "complexity_score",
        "base_modality",
        "triggered_capability_rules",
        "recommended_modality",
        "nearest_modality_boundary",
        "boundary_reason"
    ]

    print(
        boundary_df[display_columns]
        .to_string(index=False)
    )

else:

    print("No boundary cases found.")


# ============================================================
# FINAL MESSAGE
# ============================================================

print("\n" + "=" * 70)
print("OUTPUT")
print("=" * 70)

print(f"\nSaved boundary analysis to:")

print(OUTPUT_FILE)

print("\nNext step:")
print(
    "Manually inspect the boundary cases before changing "
    "any CyberSTRIDE thresholds or rules."
)

print("\nDONE.")