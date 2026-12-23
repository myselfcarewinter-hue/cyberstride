from pathlib import Path
import json

import pandas as pd

import recommend_modality


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_approval.csv"

AUDIT_FILE = DATA_DIR / "cyberstride_audit_trail.json"

REPORT_FILE = DATA_DIR / "evaluation_report.json"

SUMMARY_FILE = DATA_DIR / "evaluation_summary.csv"

BOUNDARY_FILE = DATA_DIR / "boundary_cases.csv"


MODALITY_RULES = json.loads(
    (DATA_DIR / "modality_rules.json").read_text(encoding="utf-8")
)

LLM_ASSISTANT_THRESHOLD = MODALITY_RULES["base_modality_thresholds"]["AI_ASSISTANT"]["minimum"]

ASSISTANT_AGENTIC_THRESHOLD = MODALITY_RULES["base_modality_thresholds"]["AGENTIC_AI"]["minimum"]

BOUNDARY_MARGIN = 0.10


def load_dataset():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    print("\nLoading CyberSTRIDE dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def load_audit_trail():

    if not AUDIT_FILE.exists():

        print(
            "\nWarning: Audit trail file not found."
        )

        return []

    with open(
        AUDIT_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        records = json.load(file)

    print(
        f"\nAudit records loaded: {len(records)}"
    )

    return records


def validate_input(df):

    required_columns = [

        "incident_id",

        "complexity_score",

        "base_modality",

        "recommended_modality",

        "triggered_capability_rules",

        "proposed_actions",

        "approved_actions",

        "incident_approval_required",

        "incident_evidence_review_required"

    ]

    missing_columns = [

        column

        for column in required_columns

        if column not in df.columns

    ]

    if missing_columns:

        raise ValueError(
            f"Missing required columns:\n"
            f"{missing_columns}"
        )

    print(
        "\nInput validation passed."
    )


def parse_json(value):

    if pd.isna(value):

        return []

    if isinstance(
        value,
        list
    ):

        return value

    try:

        return json.loads(value)

    except (

        json.JSONDecodeError,

        TypeError

    ):

        return []


def to_boolean(value):

    if isinstance(
        value,
        bool
    ):

        return value

    if pd.isna(value):

        return False

    value = str(
        value
    ).strip().lower()

    return value in [

        "true",

        "1",

        "yes"

    ]


def analyze_modality_distribution(df):

    distribution = (

        df[
            "recommended_modality"
        ]

        .value_counts()

        .to_dict()

    )

    return {

        str(key): int(value)

        for key, value

        in distribution.items()

    }


def analyze_complexity_statistics(df):

    statistics = (

        df[
            "complexity_score"
        ]

        .describe()

        .to_dict()

    )

    return {

        str(key): float(value)

        for key, value

        in statistics.items()

    }


def analyze_modality_consistency(df):

    consistency_results = []

    consistent_count = 0

    inconsistent_count = 0

    for _, row in df.iterrows():

        complexity = float(

            row[
                "complexity_score"
            ]

        )

        modality = str(

            row[
                "recommended_modality"
            ]

        )

        triggered_rules = parse_json(

            row[
                "triggered_capability_rules"
            ]

        )

        _, required = recommend_modality.evaluate_capability_rules(
            row,
            MODALITY_RULES["capability_rules"]
        )

        expected = recommend_modality.determine_final_modality(
            recommend_modality.determine_base_modality(
                complexity,
                MODALITY_RULES["base_modality_thresholds"]
            ),
            required,
            MODALITY_RULES["modality_order"]
        )

        if modality == expected:

            consistency = True

            consistent_count += 1

        else:

            consistency = False

            inconsistent_count += 1

        consistency_results.append({

            "incident_id":

                row[
                    "incident_id"
                ],

            "complexity_score":

                complexity,

            "expected_modality":

                expected,

            "recommended_modality":

                modality,

            "capability_rules_triggered":

                triggered_rules,

            "consistent":

                consistency

        })

    return (

        consistency_results,

        consistent_count,

        inconsistent_count

    )


def find_boundary_cases(df):

    boundary_cases = []

    for _, row in df.iterrows():

        score = float(

            row[
                "complexity_score"
            ]

        )

        distance_to_first = abs(

            score

            - LLM_ASSISTANT_THRESHOLD

        )

        distance_to_second = abs(

            score

            - ASSISTANT_AGENTIC_THRESHOLD

        )

        near_first = (

            distance_to_first

            <= BOUNDARY_MARGIN

        )

        near_second = (

            distance_to_second

            <= BOUNDARY_MARGIN

        )

        if near_first or near_second:

            if near_first:

                boundary = (

                    "LLM_CALL_TO_AI_ASSISTANT"
                )

                distance = (

                    distance_to_first
                )

            else:

                boundary = (

                    "AI_ASSISTANT_TO_AGENTIC_AI"
                )

                distance = (

                    distance_to_second
                )

            boundary_cases.append({

                "incident_id":

                    row[
                        "incident_id"
                    ],

                "Label":

                    row.get(
                        "Label",
                        ""
                    ),

                "incident_type":

                    row.get(
                        "incident_type",
                        ""
                    ),

                "complexity_score":

                    score,

                "recommended_modality":

                    row[
                        "recommended_modality"
                    ],

                "boundary":

                    boundary,

                "distance_to_boundary":

                    distance

            })

    return pd.DataFrame(

        boundary_cases

    )


def analyze_capability_rules(df):

    triggered_count = 0

    promoted_count = 0

    rule_usage = {}

    for _, row in df.iterrows():

        rules = parse_json(

            row[
                "triggered_capability_rules"
            ]

        )

        if rules:

            triggered_count += 1

        for rule in rules:

            rule_name = str(rule)

            rule_usage[
                rule_name
            ] = (

                rule_usage.get(
                    rule_name,
                    0
                )

                + 1

            )

        base_modality = str(

            row[
                "base_modality"
            ]

        )

        final_modality = str(

            row[
                "recommended_modality"
            ]

        )

        if (

            base_modality

            != "AGENTIC_AI"

            and

            final_modality

            == "AGENTIC_AI"

        ):

            promoted_count += 1

    return {

        "incidents_with_triggered_rules":

            triggered_count,

        "incidents_promoted_to_agentic_ai":

            promoted_count,

        "rule_usage":

            rule_usage

    }


def validate_governance(df):

    total_actions = 0

    high_risk_actions = 0

    approval_violations = 0

    evidence_review_violations = 0

    for _, row in df.iterrows():

        actions = parse_json(

            row[
                "approved_actions"
            ]

        )

        evidence_review_required = to_boolean(

            row[
                "incident_evidence_review_required"
            ]

        )

        for action in actions:

            total_actions += 1

            risk = int(

                action.get(
                    "risk",
                    -1
                )

            )

            approval_required = (

                action.get(
                    "approval_required",
                    False
                )

            )

            action_evidence_review = (

                action.get(
                    "evidence_review_required",
                    False
                )

            )

            if risk == 2:

                high_risk_actions += 1

                if not approval_required:

                    approval_violations += 1

            if (

                evidence_review_required

                and

                not action_evidence_review

            ):

                evidence_review_violations += 1

    return {

        "total_actions":

            total_actions,

        "high_risk_actions":

            high_risk_actions,

        "approval_violations":

            approval_violations,

        "evidence_review_violations":

            evidence_review_violations,

        "approval_gate_passed":

            approval_violations == 0,

        "evidence_review_gate_passed":

            evidence_review_violations == 0

    }


def analyze_input_trust(df):

    injection_count = 0

    evidence_review_count = 0

    possible_columns = [

        "injection_detected",

        "input_injection_detected"

    ]

    injection_column = None

    for column in possible_columns:

        if column in df.columns:

            injection_column = column

            break

    if injection_column:

        injection_count = int(

            df[
                injection_column
            ].apply(
                to_boolean
            ).sum()

        )

    evidence_review_count = int(

        df[
            "incident_evidence_review_required"
        ].apply(
            to_boolean
        ).sum()

    )

    return {

        "injection_detected_incidents":

            injection_count,

        "evidence_review_required_incidents":

            evidence_review_count

    }


def create_summary_dataframe(

    df,

    boundary_cases

):

    summary_rows = []

    modality_distribution = (

        df[
            "recommended_modality"
        ]

        .value_counts()

    )

    for modality, count in modality_distribution.items():

        percentage = (

            count

            / len(df)

        ) * 100

        summary_rows.append({

            "metric_type":

                "modality_distribution",

            "metric":

                modality,

            "value":

                int(count),

            "percentage":

                round(
                    percentage,
                    2
                )

        })

    summary_rows.append({

        "metric_type":

            "boundary_analysis",

        "metric":

            "boundary_cases",

        "value":

            int(
                len(boundary_cases)
            ),

        "percentage":

            round(

                (
                    len(boundary_cases)

                    / len(df)

                )

                * 100,

                2

            )

    })

    return pd.DataFrame(

        summary_rows

    )


def save_boundary_cases(boundary_cases):

    boundary_cases.to_csv(

        BOUNDARY_FILE,

        index=False

    )

    print(

        f"\nBoundary cases saved to:\n"
        f"{BOUNDARY_FILE}"

    )


def save_summary(summary):

    summary.to_csv(

        SUMMARY_FILE,

        index=False

    )

    print(

        f"\nEvaluation summary saved to:\n"
        f"{SUMMARY_FILE}"

    )


def save_report(report):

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

    print(

        f"\nEvaluation report saved to:\n"
        f"{REPORT_FILE}"

    )


def main():

    print("\n" + "=" * 60)

    print(
        "CYBERSTRIDE EVALUATION AND VALIDATION"
    )

    print("=" * 60)

    df = load_dataset()

    validate_input(df)

    audit_records = load_audit_trail()

    print(
        "\nAnalyzing modality distribution..."
    )

    modality_distribution = (

        analyze_modality_distribution(
            df
        )

    )

    print(
        modality_distribution
    )

    print(
        "\nAnalyzing complexity statistics..."
    )

    complexity_statistics = (

        analyze_complexity_statistics(
            df
        )

    )

    print(
        "\nChecking modality consistency..."
    )

    (

        consistency_results,

        consistent_count,

        inconsistent_count

    ) = analyze_modality_consistency(

        df

    )

    print(
        f"Consistent decisions: "
        f"{consistent_count}"
    )

    print(
        f"Inconsistent decisions: "
        f"{inconsistent_count}"
    )

    print(
        "\nAnalyzing capability rules..."
    )

    capability_analysis = (

        analyze_capability_rules(
            df
        )

    )

    print(
        "\nAnalyzing boundary cases..."
    )

    boundary_cases = find_boundary_cases(
        df
    )

    print(
        f"Boundary cases found: "
        f"{len(boundary_cases)}"
    )

    print(
        "\nValidating governance..."
    )

    governance_analysis = (

        validate_governance(
            df
        )

    )

    print(
        governance_analysis
    )

    print(
        "\nAnalyzing input trust..."
    )

    input_trust_analysis = (

        analyze_input_trust(
            df
        )

    )

    summary = create_summary_dataframe(

        df,

        boundary_cases

    )

    report = {

        "evaluation_metadata": {

            "total_incidents":

                int(len(df)),

            "audit_records_available":

                int(
                    len(audit_records)
                ),

            "llm_assistant_threshold":

                LLM_ASSISTANT_THRESHOLD,

            "assistant_agentic_threshold":

                ASSISTANT_AGENTIC_THRESHOLD,

            "boundary_margin":

                BOUNDARY_MARGIN

        },

        "modality_distribution":

            modality_distribution,

        "complexity_statistics":

            complexity_statistics,

        "modality_consistency": {

            "consistent_decisions":

                consistent_count,

            "inconsistent_decisions":

                inconsistent_count,

            "consistency_rate":

                round(

                    (

                        consistent_count

                        / len(df)

                    )

                    * 100,

                    2

                )

        },

        "capability_rule_analysis":

            capability_analysis,

        "boundary_analysis": {

            "boundary_cases":

                int(
                    len(boundary_cases)
                ),

            "boundary_case_percentage":

                round(

                    (

                        len(boundary_cases)

                        / len(df)

                    )

                    * 100,

                    2

                )

        },

        "governance_validation":

            governance_analysis,

        "input_trust_analysis":

            input_trust_analysis

    }

    save_boundary_cases(
        boundary_cases
    )

    save_summary(
        summary
    )

    save_report(
        report
    )

    print("\n" + "=" * 60)

    print(
        "EVALUATION COMPLETED"
    )

    print("=" * 60)

    print(
        f"\nTotal incidents: "
        f"{len(df)}"
    )

    print(
        f"\nModality distribution:"
    )

    for modality, count in modality_distribution.items():

        print(
            f"{modality}: "
            f"{count}"
        )

    print(
        f"\nBoundary cases: "
        f"{len(boundary_cases)}"
    )

    print(

        f"\nConsistency rate: "

        f"{report['modality_consistency']['consistency_rate']}%"

    )

    print(

        f"\nApproval gate passed: "

        f"{governance_analysis['approval_gate_passed']}"

    )

    print(

        f"Evidence review gate passed: "

        f"{governance_analysis['evidence_review_gate_passed']}"

    )


if __name__ == "__main__":

    main()