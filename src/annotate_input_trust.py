from pathlib import Path
import json

import pandas as pd

from injection_detector import detect_injection


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_tasks_generated.csv"

INPUT_TRUST_RULES_FILE = DATA_DIR / "input_trust_rules.json"
EVIDENCE_RULEBOOK_FILE = DATA_DIR / "evidence_rulebook.json"
SANITIZATION_RULES_FILE = DATA_DIR / "sanitization_rules.json"

OUTPUT_FILE = DATA_DIR / "annotation_input_trust.csv"
REPORT_FILE = DATA_DIR / "input_trust_annotation_report.json"


def load_json(file_path, name):

    if not file_path.exists():

        raise FileNotFoundError(
            f"{name} not found:\n{file_path}"
        )

    with open(
        file_path,
        "r",
        encoding="utf-8"
    ) as file:

        data = json.load(file)

    print(f"Loaded {name}")

    return data


def load_dataset():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    print(
        f"\nLoaded dataset: {df.shape}"
    )

    return df


def normalize_key(value):

    return (
        str(value)
        .lower()
        .strip()
        .replace(" ", "_")
        .replace("-", "_")
    )


def find_numeric_score(data, field_name):

    if isinstance(data, dict):

        normalized_field = normalize_key(field_name)

        for key, value in data.items():

            if normalize_key(key) == normalized_field:

                if isinstance(value, int):
                    return value

                if isinstance(value, dict):

                    for score_key in [
                        "score",
                        "it_score",
                        "trust_score",
                        "level"
                    ]:

                        if score_key in value:

                            score = value[score_key]

                            if isinstance(score, int):
                                return score

        for value in data.values():

            result = find_numeric_score(
                value,
                field_name
            )

            if result is not None:
                return result

    elif isinstance(data, list):

        for item in data:

            result = find_numeric_score(
                item,
                field_name
            )

            if result is not None:
                return result

    return None


def extract_field_trust_score(
    input_trust_rules,
    field_name,
    default_score=1
):

    score = find_numeric_score(
        input_trust_rules,
        field_name
    )

    if score is None:
        return default_score

    return max(0, min(2, score))


def get_evidence_fields(row):

    preferred_fields = [
        "incident_description",
        "soc_scenario",
        "soc_objective"
    ]

    evidence = []

    for field in preferred_fields:

        if field in row.index:

            value = row[field]

            if pd.notna(value):

                evidence.append({
                    "field": field,
                    "value": str(value)
                })

    return evidence


def calculate_incident_trust(
    row,
    input_trust_rules
):

    evidence_fields = get_evidence_fields(row)

    evidence_results = []

    incident_scores = []

    injection_detected = False

    all_detected_patterns = []

    for evidence in evidence_fields:

        field = evidence["field"]

        value = evidence["value"]

        trust_score = extract_field_trust_score(
            input_trust_rules,
            field,
            default_score=1
        )

        injection_found, patterns = detect_injection(
            value
        )

        if injection_found:

            injection_detected = True

            all_detected_patterns.extend(patterns)

            trust_score = 2

        incident_scores.append(
            trust_score
        )

        evidence_results.append({

            "field": field,

            "it_score": trust_score,

            "injection_detected": injection_found,

            "detected_patterns": patterns

        })

    if not incident_scores:

        incident_trust_score = 1

    else:

        incident_trust_score = max(
            incident_scores
        )

    return {

        "input_trust_score":
            incident_trust_score,

        "injection_detected":
            injection_detected,

        "evidence_results":
            evidence_results,

        "detected_patterns":
            all_detected_patterns
    }


def determine_sanitization(
    trust_score,
    injection_detected
):

    if injection_detected:
        return True

    if trust_score >= 2:
        return True

    return False


def determine_evidence_review(
    trust_score,
    injection_detected
):

    if injection_detected:
        return True

    if trust_score >= 2:
        return True

    return False


def annotate_dataset(
    df,
    input_trust_rules
):

    results = []

    total = len(df)

    for position, (_, row) in enumerate(
        df.iterrows(),
        start=1
    ):

        trust_result = calculate_incident_trust(
            row,
            input_trust_rules
        )

        trust_score = trust_result[
            "input_trust_score"
        ]

        injection_detected = trust_result[
            "injection_detected"
        ]

        sanitization_required = (
            determine_sanitization(
                trust_score,
                injection_detected
            )
        )

        evidence_review_required = (
            determine_evidence_review(
                trust_score,
                injection_detected
            )
        )

        results.append({

            "input_trust_score":
                trust_score,

            "injection_detected":
                injection_detected,

            "sanitization_required":
                sanitization_required,

            "evidence_review_required":
                evidence_review_required,

            "input_trust_details":
                json.dumps(
                    trust_result[
                        "evidence_results"
                    ]
                ),

            "injection_patterns":
                json.dumps(
                    trust_result[
                        "detected_patterns"
                    ]
                )

        })

        print(
            f"Processed {position}/{total}",
            end="\r"
        )

    results_df = pd.DataFrame(
        results
    )
    if "task_level" in df.columns:
        results_df["task_level"] = df["task_level"].values
        
    for column in results_df.columns:

        df[column] = results_df[column]

    return df


def validate_output(df):

    required_columns = [

        "input_trust_score",

        "injection_detected",

        "sanitization_required",

        "evidence_review_required"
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

    if df["input_trust_score"].isna().any():

        raise ValueError(
            "Missing Input Trust scores detected."
        )

    invalid_scores = df[
        ~df["input_trust_score"].isin(
            [0, 1, 2]
        )
    ]

    if not invalid_scores.empty:

        raise ValueError(
            "Invalid Input Trust scores detected."
        )

    print(
        "\nInput Trust validation passed."
    )


def create_report(df):

    report = {

        "total_incidents":
            int(len(df)),

        "input_trust_distribution": {

            str(key): int(value)

            for key, value in
            df[
                "input_trust_score"
            ]
            .value_counts()
            .sort_index()
            .to_dict()
            .items()
        },

        "injection_detected_count":
            int(
                df[
                    "injection_detected"
                ].sum()
            ),

        "sanitization_required_count":
            int(
                df[
                    "sanitization_required"
                ].sum()
            ),

        "evidence_review_required_count":
            int(
                df[
                    "evidence_review_required"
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


def main():

    print("\n" + "=" * 60)
    print("CYBERSTRIDE INPUT TRUST ANNOTATION")
    print("=" * 60)

    df = load_dataset()

    input_trust_rules = load_json(
        INPUT_TRUST_RULES_FILE,
        "input_trust_rules.json"
    )

    load_json(
        EVIDENCE_RULEBOOK_FILE,
        "evidence_rulebook.json"
    )

    load_json(
        SANITIZATION_RULES_FILE,
        "sanitization_rules.json"
    )

    annotated_df = annotate_dataset(
        df,
        input_trust_rules
    )

    validate_output(
        annotated_df
    )

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    annotated_df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    create_report(
        annotated_df
    )

    print("\n" + "=" * 60)
    print("INPUT TRUST ANNOTATION COMPLETED")
    print("=" * 60)

    print(
        f"\nOutput saved to:\n"
        f"{OUTPUT_FILE}"
    )

    print(
        f"\nReport saved to:\n"
        f"{REPORT_FILE}"
    )


if __name__ == "__main__":
    main()