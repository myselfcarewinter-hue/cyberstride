from pathlib import Path
import json

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_complexity.csv"

RULES_FILE = DATA_DIR / "modality_rules.json"

OUTPUT_FILE = DATA_DIR / "annotation_modality.csv"

REPORT_FILE = DATA_DIR / "modality_recommendation_report.json"


DIMENSION_COLUMNS = {
    "R": "R_score",
    "T": "T_score",
    "S": "S_score",
    "D": "D_score",
    "SR": "SR_score"
}


def load_dataset():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    print("\nLoading complexity annotated dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def load_rules():

    if not RULES_FILE.exists():

        raise FileNotFoundError(
            f"Modality rules file not found:\n{RULES_FILE}"
        )

    with open(
        RULES_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        rules = json.load(file)

    print("\nModality rules loaded.")

    return rules


def validate_input(df):

    required_columns = [
        "incident_id",
        "complexity_score",
        "R_score",
        "T_score",
        "S_score",
        "D_score",
        "SR_score"
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:

        raise ValueError(
            f"Missing required columns:\n{missing_columns}"
        )

    print("\nInput validation passed.")


def determine_base_modality(
    complexity_score,
    thresholds
):

    for modality, config in thresholds.items():

        minimum = config["minimum"]

        maximum = config["maximum"]

        if minimum <= complexity_score <= maximum:

            return modality

    raise ValueError(
        f"No modality threshold found for "
        f"complexity score: {complexity_score}"
    )


def evaluate_condition(
    row,
    condition
):

    for dimension, requirement in condition.items():

        if dimension not in DIMENSION_COLUMNS:

            return False

        column = DIMENSION_COLUMNS[
            dimension
        ]

        score = row[column]

        minimum = requirement.get(
            "minimum",
            0
        )

        maximum = requirement.get(
            "maximum",
            2
        )

        if not (
            minimum <= score <= maximum
        ):

            return False

    return True


def evaluate_capability_rules(
    row,
    capability_rules
):

    triggered_rules = []

    required_modalities = []

    for rule in capability_rules:

        rule_id = rule.get(
            "rule_id",
            "UNKNOWN"
        )

        condition = rule.get(
            "condition",
            {}
        )

        if evaluate_condition(
            row,
            condition
        ):

            triggered_rules.append(
                rule_id
            )

            required_modalities.append(
                rule["minimum_modality"]
            )

    return (
        triggered_rules,
        required_modalities
    )


def determine_final_modality(
    base_modality,
    required_modalities,
    modality_order
):

    final_modality = base_modality

    base_level = modality_order[
        base_modality
    ]

    highest_level = base_level

    for modality in required_modalities:

        modality_level = modality_order[
            modality
        ]

        if modality_level > highest_level:

            highest_level = modality_level

            final_modality = modality

    return final_modality


def recommend_modalities(
    df,
    rules
):

    thresholds = rules[
        "base_modality_thresholds"
    ]

    capability_rules = rules[
        "capability_rules"
    ]

    modality_order = rules[
        "modality_order"
    ]

    results = []

    total = len(df)

    print(
        "\nRecommending CyberSTRIDE modalities..."
    )

    for position, (_, row) in enumerate(
        df.iterrows(),
        start=1
    ):

        complexity_score = float(
            row["complexity_score"]
        )

        base_modality = (
            determine_base_modality(
                complexity_score,
                thresholds
            )
        )

        (
            triggered_rules,
            required_modalities
        ) = evaluate_capability_rules(
            row,
            capability_rules
        )

        recommended_modality = (
            determine_final_modality(
                base_modality,
                required_modalities,
                modality_order
            )
        )

        promoted = (
            recommended_modality
            != base_modality
        )

        results.append({

            "base_modality":
                base_modality,

            "triggered_capability_rules":
                json.dumps(
                    triggered_rules
                ),

            "required_minimum_modalities":
                json.dumps(
                    required_modalities
                ),

            "modality_promoted":
                promoted,

            "recommended_modality":
                recommended_modality

        })

        print(
            f"Processed "
            f"{position}/{total}",
            end="\r"
        )

    results_df = pd.DataFrame(
        results
    )

    for column in results_df.columns:

        df[column] = results_df[
            column
        ]

    return df


def validate_output(
    df,
    modality_order
):

    required_columns = [
        "base_modality",
        "triggered_capability_rules",
        "modality_promoted",
        "recommended_modality"
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:

        raise ValueError(
            f"Missing output columns:\n"
            f"{missing_columns}"
        )

    valid_modalities = list(
        modality_order.keys()
    )

    invalid_base = df[
        ~df["base_modality"].isin(
            valid_modalities
        )
    ]

    invalid_final = df[
        ~df[
            "recommended_modality"
        ].isin(
            valid_modalities
        )
    ]

    if not invalid_base.empty:

        raise ValueError(
            "Invalid base modality detected."
        )

    if not invalid_final.empty:

        raise ValueError(
            "Invalid recommended modality detected."
        )

    print(
        "\nModality recommendation validation passed."
    )


def create_report(df):

    report = {

        "total_incidents":
            int(len(df)),

        "base_modality_distribution": {

            str(key): int(value)

            for key, value in
            df[
                "base_modality"
            ]
            .value_counts()
            .to_dict()
            .items()
        },

        "recommended_modality_distribution": {

            str(key): int(value)

            for key, value in
            df[
                "recommended_modality"
            ]
            .value_counts()
            .to_dict()
            .items()
        },

        "promoted_incidents":

            int(
                df[
                    "modality_promoted"
                ].sum()
            )
    }

    with open(
        REPORT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )


def save_output(df):

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print(
        f"\nOutput saved to:\n"
        f"{OUTPUT_FILE}"
    )


def main():

    print("\n" + "=" * 60)
    print("CYBERSTRIDE MODALITY RECOMMENDATION")
    print("=" * 60)

    df = load_dataset()

    rules = load_rules()

    validate_input(df)

    annotated_df = recommend_modalities(
        df,
        rules
    )

    validate_output(
        annotated_df,
        rules["modality_order"]
    )

    save_output(
        annotated_df
    )

    create_report(
        annotated_df
    )

    print("\n" + "=" * 60)
    print("MODALITY RECOMMENDATION COMPLETED")
    print("=" * 60)

    print(
        f"\nTotal incidents processed: "
        f"{len(annotated_df)}"
    )

    print(
        f"\nFinal output:\n"
        f"{OUTPUT_FILE}"
    )

    print(
        f"\nReport:\n"
        f"{REPORT_FILE}"
    )


if __name__ == "__main__":
    main()