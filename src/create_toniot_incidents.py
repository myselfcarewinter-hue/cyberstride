import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/toniot_validation_incidents.csv")
OUTPUT_FILE = Path("data/cyberstride/toniot_validation_tasks.csv")

df = pd.read_csv(INPUT_FILE, low_memory=False)

results = []

for _, row in df.iterrows():

    incident_id = row["incident_id"]
    incident_type = row["incident_type"]
    description = row["incident_description"]
    objective = row["soc_objective"]

    if incident_type == "scanning":

        task_level = 2

        task_summary = (
            "Investigate the observed network scanning activity, "
            "identify the communicating hosts and ports, and determine "
            "the scope of the activity."
        )

        workflow = (
            "1. Identify the source and destination hosts; "
            "2. examine destination ports and protocol information; "
            "3. determine whether the activity represents scanning; "
            "4. assess the observed scope."
        )

    else:

        task_level = 1

        task_summary = (
            "Verify whether the observed network communication "
            "is consistent with normal activity."
        )

        workflow = (
            "1. Examine the observed communication; "
            "2. verify the protocol and service; "
            "3. determine whether the activity is benign."
        )

    results.append({
        "incident_id": incident_id,
        "incident_type": incident_type,
        "incident_description": description,
        "soc_objective": objective,
        "task_level": task_level,
        "task_summary": task_summary,
        "workflow": workflow
    })

output = pd.DataFrame(results)

output.to_csv(OUTPUT_FILE, index=False)

print("=" * 70)
print("TON_IoT TASK DECOMPOSITION")
print("=" * 70)

print("Total incidents:", len(output))

print("\nTask-level distribution:")
print(output["task_level"].value_counts().sort_index())

print("\nIncident type vs task level:")
print(
    pd.crosstab(
        output["incident_type"],
        output["task_level"]
    )
)

print("\nSaved to:")
print(OUTPUT_FILE)

print("\nDONE.")