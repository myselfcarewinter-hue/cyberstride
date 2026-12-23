from pathlib import Path
import json

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_actions.csv"
OUTPUT_FILE = DATA_DIR / "annotation_approval.csv"
REPORT_FILE = DATA_DIR / "approval_gate_report.json"


def load_dataset():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    print("\nLoading action annotated dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def validate_input(df):
    required_columns = [
        "incident_id",
        "proposed_actions"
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


def detect_injection_status(row):
    possible_columns = [
        "injection_detected",
        "input_injection_detected"
    ]

    for column in possible_columns:
        if column in row.index:
            value = row[column]

            if pd.isna(value):
                continue

            if isinstance(value, bool):
                return value

            value = str(value).strip().lower()

            if value in [
                "true",
                "1",
                "yes"
            ]:
                return True

    return False


def process_actions(
    proposed_actions,
    injection_detected
):
    actions = json.loads(
        proposed_actions
    )

    if not isinstance(actions, list):
        raise ValueError(
            "proposed_actions must contain a list."
        )

    processed_actions = []

    approval_count = 0
    evidence_review_count = 0

    for action in actions:
        risk = int(
            action["risk"]
        )

        approval_required = (
            risk == 2
        )

        evidence_review_required = (
            injection_detected
        )

        # Counted for every risk level: approval and evidence review are separate controls.
        if evidence_review_required:

            evidence_review_count += 1

        if risk == 2:
            status = "pending_approval"
            approval_count += 1

        elif evidence_review_required:
            status = "pending_evidence_review"

        elif risk == 1:
            status = "monitored"

        elif risk == 0:
            status = "allowed"

        else:
            status = "unknown"

        processed_action = {
            **action,
            "approval_required": approval_required,
            "evidence_review_required": evidence_review_required,
            "status": status
        }

        processed_actions.append(
            processed_action
        )

    return (
        processed_actions,
        approval_count,
        evidence_review_count
    )


def apply_approval_gate(df):
    processed_action_lists = []

    incident_approval_required = []
    incident_evidence_review_required = []

    approval_action_counts = []
    evidence_review_counts = []

    total = len(df)

    print(
        "\nApplying approval and evidence review gates..."
    )

    for position, (_, row) in enumerate(
        df.iterrows(),
        start=1
    ):
        injection_detected = (
            detect_injection_status(row)
        )

        (
            processed_actions,
            approval_count,
            evidence_review_count
        ) = process_actions(
            row["proposed_actions"],
            injection_detected
        )

        processed_action_lists.append(
            json.dumps(
                processed_actions
            )
        )

        incident_approval_required.append(
            approval_count > 0
        )

        incident_evidence_review_required.append(
            evidence_review_count > 0
        )

        approval_action_counts.append(
            approval_count
        )

        evidence_review_counts.append(
            evidence_review_count
        )

        print(
            f"Processed "
            f"{position}/{total}",
            end="\r"
        )

    df["approved_actions"] = (
        processed_action_lists
    )

    df["incident_approval_required"] = (
        incident_approval_required
    )

    df["incident_evidence_review_required"] = (
        incident_evidence_review_required
    )

    df["high_risk_action_count"] = (
        approval_action_counts
    )

    df["evidence_review_action_count"] = (
        evidence_review_counts
    )

    return df


def validate_output(df):
    required_columns = [
        "approved_actions",
        "incident_approval_required",
        "incident_evidence_review_required",
        "high_risk_action_count",
        "evidence_review_action_count"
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

    for _, row in df.iterrows():
        actions = json.loads(
            row["approved_actions"]
        )

        calculated_high_risk = 0
        calculated_evidence_review = 0

        for action in actions:
            risk = int(
                action["risk"]
            )

            if risk == 2:
                if not action["approval_required"]:
                    raise ValueError(
                        "High-risk action without approval requirement."
                    )

                if action["status"] != "pending_approval":
                    raise ValueError(
                        "High-risk action has invalid approval status."
                    )

            if risk == 1:
                if action["status"] not in [
                    "monitored",
                    "pending_evidence_review"
                ]:
                    raise ValueError(
                        "Risk-1 action has invalid status."
                    )

            if risk == 0:
                if action["status"] not in [
                    "allowed",
                    "pending_evidence_review"
                ]:
                    raise ValueError(
                        "Risk-0 action has invalid status."
                    )

            if action["evidence_review_required"]:
                calculated_evidence_review += 1

            if risk == 2:
                calculated_high_risk += 1

            if action["risk"] == 2 and action["status"] == "allowed":
                raise ValueError(
                    "Risk-2 action cannot be allowed."
                )

        expected_incident_approval = (
            calculated_high_risk > 0
        )

        expected_incident_evidence_review = (
            calculated_evidence_review > 0
        )

        if (
            bool(row["incident_approval_required"])
            != expected_incident_approval
        ):
            raise ValueError(
                f"Incident approval mismatch for "
                f"{row['incident_id']}"
            )

        if (
            bool(row["incident_evidence_review_required"])
            != expected_incident_evidence_review
        ):
            raise ValueError(
                f"Evidence review mismatch for "
                f"{row['incident_id']}"
            )

        if int(row["high_risk_action_count"]) != calculated_high_risk:
            raise ValueError(
                f"High-risk action count mismatch for "
                f"{row['incident_id']}"
            )

        if (
            int(row["evidence_review_action_count"])
            != calculated_evidence_review
        ):
            raise ValueError(
                f"Evidence review count mismatch for "
                f"{row['incident_id']}"
            )

    print(
        "\nApproval gate validation passed."
    )


def create_report(df):
    total_actions = 0
    allowed_actions = 0
    monitored_actions = 0
    pending_approval_actions = 0
    pending_evidence_review_actions = 0

    for _, row in df.iterrows():
        actions = json.loads(
            row["approved_actions"]
        )

        total_actions += len(actions)

        for action in actions:
            status = action["status"]

            if status == "allowed":
                allowed_actions += 1

            elif status == "monitored":
                monitored_actions += 1

            elif status == "pending_approval":
                pending_approval_actions += 1

            elif status == "pending_evidence_review":
                pending_evidence_review_actions += 1

    report = {
        "total_incidents": int(
            len(df)
        ),
        "total_actions": int(
            total_actions
        ),
        "incidents_requiring_approval": int(
            df[
                "incident_approval_required"
            ].sum()
        ),
        "incidents_requiring_evidence_review": int(
            df[
                "incident_evidence_review_required"
            ].sum()
        ),
        "total_high_risk_actions": int(
            df[
                "high_risk_action_count"
            ].sum()
        ),
        "total_actions_requiring_evidence_review": int(
            df[
                "evidence_review_action_count"
            ].sum()
        ),
        "action_status_distribution": {
            "allowed": int(
                allowed_actions
            ),
            "monitored": int(
                monitored_actions
            ),
            "pending_approval": int(
                pending_approval_actions
            ),
            "pending_evidence_review": int(
                pending_evidence_review_actions
            )
        }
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
    print(
        "CYBERSTRIDE APPROVAL GATE"
    )
    print("=" * 60)

    df = load_dataset()

    validate_input(
        df
    )

    output_df = apply_approval_gate(
        df
    )

    validate_output(
        output_df
    )

    save_output(
        output_df
    )

    create_report(
        output_df
    )

    print("\n" + "=" * 60)
    print(
        "APPROVAL GATE COMPLETED"
    )
    print("=" * 60)

    print(
        f"\nTotal incidents processed: "
        f"{len(output_df)}"
    )

    print(
        f"\nOutput:\n"
        f"{OUTPUT_FILE}"
    )

    print(
        f"\nReport:\n"
        f"{REPORT_FILE}"
    )


if __name__ == "__main__":
    main()