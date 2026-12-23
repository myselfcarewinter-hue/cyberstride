from pathlib import Path
import json
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_pilot.csv"
OUTPUT_FILE = DATA_DIR / "annotation_workspace.csv"
REPORT_FILE = DATA_DIR / "annotation_workspace_report.json"


def load_dataset():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input file not found:\n{INPUT_FILE}"
        )

    print("\nLoading annotation pilot dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def validate_required_columns(df):

    required_columns = [
        "incident_id",
        "Label",
        "incident_description",
        "soc_objective",
        "soc_scenario"
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:

        raise ValueError(
            f"\nMissing required columns:\n{missing_columns}"
        )

    print("\nRequired columns validation passed.")


def create_annotation_fields(df):

    df = df.copy()

    annotation_columns = {

        "annotation_status": "",

        "input_trust_score": "",

        "injection_detected": "",

        "sanitization_required": "",

        "evidence_review_required": "",

        "cyberstride_task": "",

        "subtasks": "",

        "subtask_scores": "",

        "R_score": "",

        "T_score": "",

        "S_score": "",

        "D_score": "",

        "SR_score": "",

        "complexity_score": "",

        "recommended_modality": "",

        "expert_modality": "",

        "proposed_actions": "",

        "action_risk": "",

        "approval_required": "",

        "approval_status": "",

        "annotation_notes": ""
    }

    for column, default_value in annotation_columns.items():

        if column not in df.columns:

            df[column] = default_value

    return df


def save_workspace(df):

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print(
        f"\nAnnotation workspace saved to:\n"
        f"{OUTPUT_FILE}"
    )


def create_report(df):

    report = {

        "total_incidents": int(len(df)),

        "unique_incident_ids": int(
            df["incident_id"].nunique()
        ),

        "total_columns": int(
            len(df.columns)
        ),

        "annotation_fields_added": [

            "annotation_status",

            "input_trust_score",

            "injection_detected",

            "sanitization_required",

            "evidence_review_required",

            "cyberstride_task",

            "subtasks",

            "subtask_scores",

            "R_score",

            "T_score",

            "S_score",

            "D_score",

            "SR_score",

            "complexity_score",

            "recommended_modality",

            "expert_modality",

            "proposed_actions",

            "action_risk",

            "approval_required",

            "approval_status",

            "annotation_notes"
        ]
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
        f"\nWorkspace report saved to:\n"
        f"{REPORT_FILE}"
    )


def main():

    print("\n" + "=" * 60)
    print("CYBERSTRIDE ANNOTATION WORKSPACE PREPARATION")
    print("=" * 60)

    df = load_dataset()

    validate_required_columns(df)

    workspace_df = create_annotation_fields(df)

    save_workspace(workspace_df)

    create_report(workspace_df)

    print("\n" + "=" * 60)
    print("ANNOTATION WORKSPACE CREATED SUCCESSFULLY")
    print("=" * 60)

    print(f"\nTotal incidents: {len(workspace_df)}")

    print(
        "\nThe dataset is now ready for "
        "CyberSTRIDE annotation."
    )


if __name__ == "__main__":
    main()