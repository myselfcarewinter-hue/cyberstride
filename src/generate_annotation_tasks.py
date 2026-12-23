from pathlib import Path
import json
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

WORKSPACE_FILE = DATA_DIR / "annotation_workspace.csv"
TASK_MATRIX_FILE = DATA_DIR / "task_generation_matrix.json"

OUTPUT_FILE = DATA_DIR / "annotation_tasks_generated.csv"


def load_workspace():

    if not WORKSPACE_FILE.exists():
        raise FileNotFoundError(
            f"Workspace file not found:\n{WORKSPACE_FILE}"
        )

    df = pd.read_csv(WORKSPACE_FILE)

    print("\nLoading annotation workspace...")
    print(f"Shape: {df.shape}")

    return df


def load_task_matrix():

    if not TASK_MATRIX_FILE.exists():
        raise FileNotFoundError(
            f"Task generation matrix not found:\n{TASK_MATRIX_FILE}"
        )

    with open(
        TASK_MATRIX_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        matrix = json.load(file)

    print("\nTask generation matrix loaded.")

    return matrix


def find_task_rule(matrix, incident_type, label):

    if isinstance(matrix, dict):

        if incident_type in matrix:
            return matrix[incident_type]

        if label in matrix:
            return matrix[label]

        incident_types = matrix.get(
            "incident_types",
            {}
        )

        if isinstance(incident_types, dict):

            if incident_type in incident_types:
                return incident_types[incident_type]

            if label in incident_types:
                return incident_types[label]

        labels = matrix.get(
            "labels",
            {}
        )

        if isinstance(labels, dict):

            if label in labels:
                return labels[label]

    return None


def extract_task(rule, incident_type, label):

    if isinstance(rule, str):
        return rule

    if isinstance(rule, dict):

        task_keys = [
            "task",
            "cyberstride_task",
            "investigation_task",
            "objective",
            "primary_task"
        ]

        for key in task_keys:

            if key in rule:
                return rule[key]

    return (
        f"Investigate the {incident_type} incident, "
        f"analyze the available evidence, determine "
        f"the nature and severity of the activity, "
        f"and identify appropriate SOC response actions."
    )


def extract_subtasks(rule, incident_type):

    if isinstance(rule, dict):

        subtask_keys = [
            "subtasks",
            "task_steps",
            "investigation_steps",
            "workflow"
        ]

        for key in subtask_keys:

            if key in rule:

                subtasks = rule[key]

                if isinstance(subtasks, list):
                    return subtasks

    return [

        f"Review the available evidence related to {incident_type}",

        "Analyze the observed network and security patterns",

        "Correlate relevant evidence and determine the likely nature of the incident",

        "Identify appropriate investigation or response actions"
    ]


def generate_tasks(df, matrix):

    df = df.copy()

    generated_tasks = []

    generated_subtasks = []

    total_rows = len(df)

    print("\nGenerating CyberSTRIDE tasks...")

    for index, row in df.iterrows():

        incident_type = str(
            row.get(
                "incident_type",
                row.get("Label", "Unknown")
            )
        )

        label = str(
            row.get("Label", incident_type)
        )

        rule = find_task_rule(
            matrix,
            incident_type,
            label
        )

        task = extract_task(
            rule,
            incident_type,
            label
        )

        subtasks = extract_subtasks(
            rule,
            incident_type
        )

        generated_tasks.append(task)

        generated_subtasks.append(
            json.dumps(subtasks)
        )

        print(
            f"Processed "
            f"{index + 1}/{total_rows}",
            end="\r"
        )

    df["cyberstride_task"] = generated_tasks

    df["subtasks"] = generated_subtasks

    return df


def validate_output(df):

    print("\n")
    print("=" * 60)
    print("VALIDATING GENERATED TASKS")
    print("=" * 60)

    missing_tasks = (
        df["cyberstride_task"]
        .isna()
        .sum()
    )

    missing_subtasks = (
        df["subtasks"]
        .isna()
        .sum()
    )

    empty_tasks = (
        df["cyberstride_task"]
        .astype(str)
        .str.strip()
        .eq("")
        .sum()
    )

    empty_subtasks = (
        df["subtasks"]
        .astype(str)
        .str.strip()
        .eq("")
        .sum()
    )

    print(
        f"Missing tasks: {missing_tasks}"
    )

    print(
        f"Empty tasks: {empty_tasks}"
    )

    print(
        f"Missing subtasks: {missing_subtasks}"
    )

    print(
        f"Empty subtasks: {empty_subtasks}"
    )

    if (
        missing_tasks > 0
        or empty_tasks > 0
        or missing_subtasks > 0
        or empty_subtasks > 0
    ):

        raise ValueError(
            "\nTask generation validation failed."
        )

    print(
        "\nTask generation validation passed."
    )


def save_output(df):

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print(
        f"\nGenerated dataset saved to:\n"
        f"{OUTPUT_FILE}"
    )


def main():

    print("\n" + "=" * 60)
    print("CYBERSTRIDE TASK GENERATION")
    print("=" * 60)

    df = load_workspace()

    matrix = load_task_matrix()

    df = generate_tasks(
        df,
        matrix
    )

    validate_output(df)

    save_output(df)

    print("\n" + "=" * 60)
    print("TASK GENERATION COMPLETED")
    print("=" * 60)

    print(
        f"\nTotal incidents processed: {len(df)}"
    )


if __name__ == "__main__":
    main()