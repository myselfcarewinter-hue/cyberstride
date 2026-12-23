import pandas as pd
import json
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/incident_descriptions.csv")
OUTPUT_FILE = Path("data/cyberstride/soc_scenarios.csv")
TASK_MATRIX_FILE = Path("data/cyberstride/task_generation_matrix.json")

df = pd.read_csv(INPUT_FILE)

with open(TASK_MATRIX_FILE, "r", encoding="utf-8") as file:
    task_matrix = json.load(file)

SCENARIOS = {

    "BENIGN": (
        "Review the network activity and determine whether any "
        "further investigation is necessary."
    ),

    "DDoS": (
        "Investigate the suspected distributed denial-of-service "
        "activity, determine its scope, and identify appropriate "
        "response actions."
    ),

    "PortScan": (
        "Investigate the suspected reconnaissance activity and "
        "determine whether it represents a broader security threat."
    ),

    "Bot": (
        "Investigate the suspected bot activity and identify "
        "potentially affected systems."
    ),

    "DoS Hulk": (
        "Investigate the suspected denial-of-service activity and "
        "assess its impact."
    ),

    "DoS GoldenEye": (
        "Investigate the suspected denial-of-service activity and "
        "assess its severity."
    ),

    "DoS slowloris": (
        "Investigate the suspected slow denial-of-service attack and "
        "assess its impact."
    ),

    "DoS Slowhttptest": (
        "Investigate the suspected slow HTTP denial-of-service "
        "activity and assess its impact."
    ),

    "FTP-Patator": (
        "Investigate the suspected FTP brute-force activity and "
        "identify potentially targeted accounts or systems."
    ),

    "SSH-Patator": (
        "Investigate the suspected SSH brute-force activity and "
        "identify potentially targeted accounts or systems."
    ),

    "Web Attack - Brute Force": (
        "Investigate the suspected web application brute-force "
        "activity and assess affected resources."
    ),

    "Web Attack - XSS": (
        "Investigate the suspected cross-site scripting activity and "
        "assess potential impact."
    ),

    "Web Attack - Sql Injection": (
        "Investigate the suspected SQL injection activity and "
        "determine potential impact."
    ),

    "Infiltration": (
        "Investigate the suspected infiltration activity and "
        "identify potentially affected systems."
    ),

    "Heartbleed": (
        "Investigate the suspected Heartbleed-related activity and "
        "assess affected systems."
    )
}


def assign_task_levels(dataframe):

    dataframe = dataframe.copy()

    levels = [
        "level_1",
        "level_2",
        "level_3"
    ]

    dataframe["task_level"] = None

    for label, group in dataframe.groupby("incident_type"):

        indices = group.index.tolist()

        for position, index in enumerate(indices):

            dataframe.loc[index, "task_level"] = (
                levels[position % len(levels)]
            )

    return dataframe


def create_workflow(task_level):

    if task_level == "level_1":

        return (
            "Task Workflow: "
            "1. Summarize the observed activity. "
            "2. Identify the likely meaning of the available evidence. "
            "3. Provide a concise initial security assessment."
        )

    if task_level == "level_2":

        return (
            "Task Workflow: "
            "1. Analyze the available incident evidence. "
            "2. Correlate the incident with related alerts or events. "
            "3. Query available telemetry or relevant security logs. "
            "4. Compare the findings across available evidence sources. "
            "5. Summarize the investigation findings and recommend next steps."
        )

    if task_level == "level_3":

        return (
            "Task Workflow: "
            "1. Analyze the available incident evidence and form an initial hypothesis. "
            "2. Query additional telemetry and collect new investigation evidence. "
            "3. Correlate findings across multiple available security data sources. "
            "4. Maintain the investigation state and track significant findings. "
            "5. Re-evaluate the current hypothesis after each significant finding. "
            "6. Update the investigation plan when new evidence changes the situation. "
            "7. Repeat investigation and validation steps until a stopping condition is reached. "
            "8. Produce the final investigation conclusion and proposed response actions."
        )

    return ""


def create_scenario(row):

    objective = SCENARIOS.get(
        row["incident_type"],
        "Investigate the security event and determine the appropriate response."
    )

    task_info = task_matrix["task_levels"][row["task_level"]]

    workflow = create_workflow(row["task_level"])

    scenario = (
        f"{row['incident_description']} "
        f"SOC Objective: {objective} "
        f"Task Level: {task_info['name']}. "
        f"{workflow}"
    )

    return scenario


df = assign_task_levels(df)

df["soc_objective"] = df["incident_type"].map(
    SCENARIOS
).fillna(
    "Investigate the security event and determine the appropriate response."
)

df["soc_scenario"] = df.apply(
    create_scenario,
    axis=1
)

df.to_csv(
    OUTPUT_FILE,
    index=False
)

print("=" * 60)
print("SOC SCENARIO GENERATION COMPLETE")
print("=" * 60)

print(f"\nTotal scenarios: {len(df)}")

print("\nTask level distribution:\n")
print(df["task_level"].value_counts())

print("\nCandidate modality distribution:\n")

print(
    df["task_level"]
    .map(
        lambda level:
        task_matrix["task_levels"][level]["candidate_modality"]
    )
    .value_counts()
)

print("\nExample Level 1 scenario:\n")

print(
    df[
        df["task_level"] == "level_1"
    ].iloc[0]["soc_scenario"]
)

print("\nExample Level 2 scenario:\n")

print(
    df[
        df["task_level"] == "level_2"
    ].iloc[0]["soc_scenario"]
)

print("\nExample Level 3 scenario:\n")

print(
    df[
        df["task_level"] == "level_3"
    ].iloc[0]["soc_scenario"]
)

print(f"\nSaved to: {OUTPUT_FILE}")