import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/toniot_validation_tasks.csv")
OUTPUT_FILE = Path("data/cyberstride/toniot_validation_complexity.csv")

df = pd.read_csv(INPUT_FILE, low_memory=False)

results = []

for _, row in df.iterrows():

    incident_type = row["incident_type"]

    if incident_type == "normal":

        R = 0
        T = 0
        S = 0
        D = 0
        SR = 0

    elif incident_type == "scanning":

        R = 1
        T = 1
        S = 1
        D = 1
        SR = 0

    else:
        raise ValueError(
            f"Unexpected incident type: {incident_type}"
        )

    complexity = (
        0.25 * R
        + 0.20 * T
        + 0.20 * S
        + 0.20 * D
        + 0.15 * SR
    )

    results.append({
        "incident_id": row["incident_id"],
        "incident_type": incident_type,
        "incident_description": row["incident_description"],
        "soc_objective": row["soc_objective"],
        "task_level": row["task_level"],
        "task_summary": row["task_summary"],
        "workflow": row["workflow"],
        "R": R,
        "T": T,
        "S": S,
        "D": D,
        "SR": SR,
        "complexity_score": round(complexity, 4)
    })

output = pd.DataFrame(results)

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
output.to_csv(OUTPUT_FILE, index=False)

print("=" * 70)
print("TON_IoT COMPLEXITY ANNOTATION")
print("=" * 70)

print("Total incidents:", len(output))

print("\nComplexity distribution:")
print(output["complexity_score"].value_counts().sort_index())

print("\nDimension means:")
print(output[["R", "T", "S", "D", "SR"]].mean())

print("\nSaved to:")
print(OUTPUT_FILE)

print("\nDONE.")