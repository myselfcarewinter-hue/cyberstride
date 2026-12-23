from pathlib import Path
import json

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_modality.csv"
RULES_FILE = DATA_DIR / "action_risk_rules.json"
OUTPUT_FILE = DATA_DIR / "annotation_actions.csv"
REPORT_FILE = DATA_DIR / "proposed_actions_report.json"


REMEDIATION_MAP = {
    "portscan": "block_ip",
    "dos hulk": "block_ip",
    "ddos": "block_ip",
    "dos slowhttptest": "block_ip",
    "dos goldeneye": "block_ip",
    "dos slowloris": "block_ip",
    "ftp-patator": "disable_account",
    "ssh-patator": "disable_account",
    "web attack - brute force": "disable_account",
    "bot": "isolate_endpoint",
    "infiltration": "isolate_endpoint",
    "web attack - xss": "block_ip",
    "web attack - sql injection": "block_ip",
    "heartbleed": "isolate_endpoint"
}


def load_dataset():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    print("\nLoading modality annotated dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def load_rules():
    if not RULES_FILE.exists():
        raise FileNotFoundError(
            f"Action risk rules file not found:\n{RULES_FILE}"
        )

    with open(
        RULES_FILE,
        "r",
        encoding="utf-8"
    ) as file:
        rules = json.load(file)

    print("\nAction risk rules loaded.")

    return rules


def validate_input(df):
    required_columns = [
        "incident_id",
        "Label",
        "incident_type",
        "recommended_modality"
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


def create_action_lookup(rules):
    action_lookup = {}

    for rule in rules["action_rules"]:
        action_name = rule["action"]
        action_lookup[action_name] = rule

    return action_lookup


def determine_status(action):
    risk = action["risk"]

    if risk == 0:
        return "allowed"

    if risk == 1:
        return "monitored"

    if risk == 2:
        return "pending_approval"

    return "unknown"


def get_action(action_name, action_lookup):
    if action_name not in action_lookup:
        raise ValueError(
            f"Unknown action:\n{action_name}"
        )

    action = action_lookup[action_name]

    return {
        "action_id": action["action_id"],
        "action": action["action"],
        "category": action["category"],
        "risk": action["risk"],
        "approval_required": action["approval_required"],
        "enhanced_monitoring": action["enhanced_monitoring"],
        "status": determine_status(action)
    }


def determine_remediation_action(
    incident_type,
    action_lookup
):
    normalized_type = str(
        incident_type
    ).strip().lower()

    action_name = REMEDIATION_MAP.get(
        normalized_type
    )

    if not action_name:
        return None

    return get_action(
        action_name,
        action_lookup
    )


def determine_incident_actions(
    row,
    action_lookup
):
    incident_type = str(
        row.get(
            "incident_type",
            ""
        )
    ).strip().lower()

    label = str(
        row.get(
            "Label",
            ""
        )
    ).strip().lower()

    modality = str(
        row.get(
            "recommended_modality",
            ""
        )
    ).strip()

    actions = []

    actions.append(
        get_action(
            "analyze_network_flow",
            action_lookup
        )
    )

    if modality in [
        "AI_ASSISTANT",
        "AGENTIC_AI"
    ]:
        actions.append(
            get_action(
                "search_logs",
                action_lookup
            )
        )

        actions.append(
            get_action(
                "correlate_alerts",
                action_lookup
            )
        )

    if modality == "AGENTIC_AI":
        actions.append(
            get_action(
                "query_siem",
                action_lookup
            )
        )

        actions.append(
            get_action(
                "lookup_threat_intelligence",
                action_lookup
            )
        )

    if any(
        keyword in label
        for keyword in [
            "ddos",
            "dos",
            "portscan",
            "bot",
            "infiltration"
        ]
    ):
        actions.append(
            get_action(
                "increase_monitoring",
                action_lookup
            )
        )

    if any(
        keyword in label
        for keyword in [
            "patator",
            "brute force"
        ]
    ):
        actions.append(
            get_action(
                "check_ip_reputation",
                action_lookup
            )
        )

    if "infiltration" in label:
        actions.append(
            get_action(
                "inspect_endpoint",
                action_lookup
            )
        )

        actions.append(
            get_action(
                "collect_additional_telemetry",
                action_lookup
            )
        )

    remediation_action = determine_remediation_action(
        incident_type,
        action_lookup
    )

    if remediation_action is not None:
        actions.append(
            remediation_action
        )

    unique_actions = []
    seen_actions = set()

    for action in actions:
        action_name = action["action"]

        if action_name not in seen_actions:
            unique_actions.append(action)
            seen_actions.add(action_name)

    return unique_actions


def generate_actions(df, rules):
    action_lookup = create_action_lookup(
        rules
    )

    proposed_actions_list = []
    action_risk_list = []
    approval_required_list = []
    approval_status_list = []

    total = len(df)

    print(
        "\nGenerating proposed SOC actions..."
    )

    for position, (_, row) in enumerate(
        df.iterrows(),
        start=1
    ):
        actions = determine_incident_actions(
            row,
            action_lookup
        )

        risks = [
            int(action["risk"])
            for action in actions
        ]

        maximum_risk = max(risks) if risks else 0

        approval_required = any(
            action["approval_required"]
            for action in actions
        )

        if maximum_risk == 2:
            approval_status = "pending_approval"
        else:
            approval_status = "not_required"

        proposed_actions_list.append(
            json.dumps(
                actions
            )
        )

        action_risk_list.append(
            maximum_risk
        )

        approval_required_list.append(
            approval_required
        )

        approval_status_list.append(
            approval_status
        )

        print(
            f"Processed "
            f"{position}/{total}",
            end="\r"
        )

    df["proposed_actions"] = (
        proposed_actions_list
    )

    df["action_risk"] = (
        action_risk_list
    )

    df["approval_required"] = (
        approval_required_list
    )

    df["approval_status"] = (
        approval_status_list
    )

    return df


def validate_output(
    df,
    action_lookup
):
    if "proposed_actions" not in df.columns:
        raise ValueError(
            "proposed_actions column missing."
        )

    if "action_risk" not in df.columns:
        raise ValueError(
            "action_risk column missing."
        )

    if "approval_required" not in df.columns:
        raise ValueError(
            "approval_required column missing."
        )

    if "approval_status" not in df.columns:
        raise ValueError(
            "approval_status column missing."
        )

    for _, row in df.iterrows():
        actions = json.loads(
            row["proposed_actions"]
        )

        if not isinstance(
            actions,
            list
        ):
            raise ValueError(
                "Invalid proposed_actions structure."
            )

        calculated_risk = 0

        calculated_approval = False

        for action in actions:
            required_fields = [
                "action_id",
                "action",
                "category",
                "risk",
                "approval_required",
                "enhanced_monitoring",
                "status"
            ]

            for field in required_fields:
                if field not in action:
                    raise ValueError(
                        f"Missing action field: "
                        f"{field}"
                    )

            action_name = action["action"]

            if action_name not in action_lookup:
                raise ValueError(
                    f"Unknown action found: "
                    f"{action_name}"
                )

            if action["risk"] not in [
                0,
                1,
                2
            ]:
                raise ValueError(
                    f"Invalid risk score: "
                    f"{action['risk']}"
                )

            calculated_risk = max(
                calculated_risk,
                int(action["risk"])
            )

            if action["approval_required"]:
                calculated_approval = True

            expected_status = determine_status(
                action
            )

            if action["status"] != expected_status:
                raise ValueError(
                    f"Invalid action status for "
                    f"{action_name}"
                )

        if int(row["action_risk"]) != calculated_risk:
            raise ValueError(
                f"Action risk mismatch for "
                f"{row['incident_id']}"
            )

        if bool(row["approval_required"]) != calculated_approval:
            raise ValueError(
                f"Approval requirement mismatch for "
                f"{row['incident_id']}"
            )

        expected_approval_status = (
            "pending_approval"
            if calculated_risk == 2
            else "not_required"
        )

        if (
            row["approval_status"]
            != expected_approval_status
        ):
            raise ValueError(
                f"Approval status mismatch for "
                f"{row['incident_id']}"
            )

    print(
        "\nAction generation validation passed."
    )


def create_report(df):
    total_actions = 0

    risk_distribution = {
        "0": 0,
        "1": 0,
        "2": 0
    }

    incident_risk_distribution = {
        "0": 0,
        "1": 0,
        "2": 0
    }

    action_distribution = {}

    approval_required_incidents = 0

    for _, row in df.iterrows():
        actions = json.loads(
            row["proposed_actions"]
        )

        total_actions += len(
            actions
        )

        incident_risk = int(
            row["action_risk"]
        )

        incident_risk_distribution[
            str(incident_risk)
        ] += 1

        if row["approval_required"]:
            approval_required_incidents += 1

        for action in actions:
            risk = str(
                action["risk"]
            )

            action_name = action[
                "action"
            ]

            risk_distribution[
                risk
            ] += 1

            action_distribution[
                action_name
            ] = (
                action_distribution.get(
                    action_name,
                    0
                ) + 1
            )

    report = {
        "total_incidents": int(
            len(df)
        ),
        "total_proposed_actions": int(
            total_actions
        ),
        "average_actions_per_incident": round(
            total_actions / len(df),
            2
        ),
        "action_risk_distribution": (
            incident_risk_distribution
        ),
        "action_level_risk_distribution": (
            risk_distribution
        ),
        "approval_required_incidents": int(
            approval_required_incidents
        ),
        "action_distribution": (
            action_distribution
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
    print(
        "CYBERSTRIDE PROPOSED ACTION GENERATION"
    )
    print("=" * 60)

    df = load_dataset()

    rules = load_rules()

    validate_input(
        df
    )

    action_lookup = create_action_lookup(
        rules
    )

    annotated_df = generate_actions(
        df,
        rules
    )

    validate_output(
        annotated_df,
        action_lookup
    )

    save_output(
        annotated_df
    )

    create_report(
        annotated_df
    )

    print("\n" + "=" * 60)
    print(
        "PROPOSED ACTION GENERATION COMPLETED"
    )
    print("=" * 60)

    print(
        f"\nTotal incidents processed: "
        f"{len(annotated_df)}"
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