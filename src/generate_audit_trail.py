from pathlib import Path
import json
from datetime import datetime

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_approval.csv"

OUTPUT_FILE = DATA_DIR / "cyberstride_audit_trail.json"

REPORT_FILE = DATA_DIR / "audit_trail_report.json"


def load_dataset():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    print("\nLoading approval annotated dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def validate_input(df):

    required_columns = [

        "incident_id",

        "R_score",

        "T_score",

        "S_score",

        "D_score",

        "SR_score",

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

    print("\nInput validation passed.")


def parse_json_value(value):

    if pd.isna(value):

        return []

    if isinstance(
        value,
        list
    ):

        return value

    try:

        return json.loads(
            value
        )

    except (
        json.JSONDecodeError,
        TypeError
    ):

        return value


def get_input_trust(row):

    trust_columns = [

        "input_trust",

        "input_trust_details"

    ]

    for column in trust_columns:

        if column in row.index:

            return parse_json_value(
                row[column]
            )

    return []


def get_injection_status(row):

    possible_columns = [

        "injection_detected",

        "input_injection_detected"

    ]

    for column in possible_columns:

        if column in row.index:

            value = row[column]

            if pd.isna(value):

                continue

            if isinstance(
                value,
                bool
            ):

                return value

            value = str(
                value
            ).strip().lower()

            if value in [

                "true",

                "1",

                "yes"

            ]:

                return True

    return False


def create_audit_record(row):

    proposed_actions = parse_json_value(

        row[
            "proposed_actions"
        ]

    )

    approved_actions = parse_json_value(

        row[
            "approved_actions"
        ]

    )

    triggered_rules = parse_json_value(

        row[
            "triggered_capability_rules"
        ]

    )

    input_trust = get_input_trust(
        row
    )

    injection_detected = get_injection_status(
        row
    )

    record = {

        "audit_timestamp":

            datetime.now().isoformat(),

        "incident_id":

            row[
                "incident_id"
            ],

        "source_incident": {

            "label":

                str(
                    row.get(
                        "Label",
                        ""
                    )
                ),

            "incident_type":

                str(
                    row.get(
                        "incident_type",
                        ""
                    )
                )

        },

        "input_trust": {

            "evidence":

                input_trust,

            "injection_detected":

                injection_detected,

            "evidence_review_required":

                bool(
                    row[
                        "incident_evidence_review_required"
                    ]
                )

        },

        "complexity": {

            "R":

                int(
                    row[
                        "R_score"
                    ]
                ),

            "T":

                int(
                    row[
                        "T_score"
                    ]
                ),

            "S":

                int(
                    row[
                        "S_score"
                    ]
                ),

            "D":

                int(
                    row[
                        "D_score"
                    ]
                ),

            "SR":

                int(
                    row[
                        "SR_score"
                    ]
                ),

            "complexity_score":

                float(
                    row[
                        "complexity_score"
                    ]
                )

        },

        "modality_decision": {

            "base_modality":

                row[
                    "base_modality"
                ],

            "triggered_capability_rules":

                triggered_rules,

            "recommended_modality":

                row[
                    "recommended_modality"
                ]

        },

        "proposed_actions":

            proposed_actions,

        "governance_actions":

            approved_actions,

        "approval": {

            "incident_approval_required":

                bool(
                    row[
                        "incident_approval_required"
                    ]
                ),

            "high_risk_action_count":

                int(
                    row.get(
                        "high_risk_action_count",
                        0
                    )
                )

        }

    }

    return record


def generate_audit_trail(df):

    audit_records = []

    total = len(df)

    print(
        "\nGenerating CyberSTRIDE audit trail..."
    )

    for position, (_, row) in enumerate(

        df.iterrows(),

        start=1

    ):

        record = create_audit_record(
            row
        )

        audit_records.append(
            record
        )

        print(

            f"Processed "
            f"{position}/{total}",

            end="\r"

        )

    return audit_records


def validate_audit_trail(records):

    required_fields = [

        "audit_timestamp",

        "incident_id",

        "input_trust",

        "complexity",

        "modality_decision",

        "proposed_actions",

        "governance_actions",

        "approval"

    ]

    for record in records:

        for field in required_fields:

            if field not in record:

                raise ValueError(
                    f"Missing audit field: {field}"
                )

        complexity = record[
            "complexity"
        ]

        for dimension in [

            "R",

            "T",

            "S",

            "D",

            "SR"

        ]:

            score = complexity[
                dimension
            ]

            if score not in [

                0,

                1,

                2

            ]:

                raise ValueError(
                    f"Invalid complexity score: "
                    f"{dimension}={score}"
                )

    print(
        "\nAudit trail validation passed."
    )


def save_audit_trail(records):

    with open(

        OUTPUT_FILE,

        "w",

        encoding="utf-8"

    ) as file:

        json.dump(

            records,

            file,

            indent=4

        )

    print(
        f"\nAudit trail saved to:\n"
        f"{OUTPUT_FILE}"
    )


def create_report(records):

    modality_distribution = {}

    approval_incidents = 0

    evidence_review_incidents = 0

    injection_detected_incidents = 0

    total_actions = 0

    for record in records:

        modality = (

            record[
                "modality_decision"
            ][
                "recommended_modality"
            ]

        )

        modality_distribution[
            modality
        ] = (

            modality_distribution.get(
                modality,
                0
            )

            + 1

        )

        if record[
            "approval"
        ][
            "incident_approval_required"
        ]:

            approval_incidents += 1

        if record[
            "input_trust"
        ][
            "evidence_review_required"
        ]:

            evidence_review_incidents += 1

        if record[
            "input_trust"
        ][
            "injection_detected"
        ]:

            injection_detected_incidents += 1

        total_actions += len(

            record[
                "governance_actions"
            ]

        )

    report = {

        "total_incidents":

            len(records),

        "modality_distribution":

            modality_distribution,

        "incidents_requiring_human_approval":

            approval_incidents,

        "incidents_requiring_evidence_review":

            evidence_review_incidents,

        "incidents_with_injection_detected":

            injection_detected_incidents,

        "total_governed_actions":

            total_actions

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

    print(
        f"\nAudit report saved to:\n"
        f"{REPORT_FILE}"
    )


def main():

    print("\n" + "=" * 60)

    print(
        "CYBERSTRIDE AUDIT TRAIL GENERATION"
    )

    print("=" * 60)

    df = load_dataset()

    validate_input(
        df
    )

    records = generate_audit_trail(
        df
    )

    validate_audit_trail(
        records
    )

    save_audit_trail(
        records
    )

    create_report(
        records
    )

    print("\n" + "=" * 60)

    print(
        "AUDIT TRAIL GENERATION COMPLETED"
    )

    print("=" * 60)

    print(
        f"\nTotal incidents processed: "
        f"{len(records)}"
    )

    print(
        f"\nAudit trail:\n"
        f"{OUTPUT_FILE}"
    )

    print(
        f"\nReport:\n"
        f"{REPORT_FILE}"
    )


if __name__ == "__main__":

    main()