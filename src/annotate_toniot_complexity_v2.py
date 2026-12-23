import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/toniot_validation_incidents.csv")
TASK_FILE = Path("data/cyberstride/toniot_validation_tasks.csv")
OUTPUT_FILE = Path("data/cyberstride/toniot_validation_complexity_v2.csv")

df = pd.read_csv(INPUT_FILE, low_memory=False)
tasks = pd.read_csv(TASK_FILE, low_memory=False)

# Merge task information with original network evidence
df = df.merge(
    tasks[
        [
            "incident_id",
            "task_summary",
            "workflow",
            "task_level"
        ]
    ],
    on="incident_id",
    how="left"
)

results = []

for _, row in df.iterrows():

    incident_type = str(row["incident_type"]).lower()

    proto = str(row.get("proto", "-")).lower()
    service = str(row.get("service", "-")).lower()
    conn_state = str(row.get("conn_state", "-")).upper()

    try:
        duration = float(row.get("duration", 0))
    except:
        duration = 0

    try:
        src_pkts = float(row.get("src_pkts", 0))
    except:
        src_pkts = 0

    try:
        dst_pkts = float(row.get("dst_pkts", 0))
    except:
        dst_pkts = 0

    # --------------------------------------------------
    # Base values from investigation characteristics
    # --------------------------------------------------

    if incident_type == "normal":

        R = 0
        T = 0
        S = 0
        D = 0
        SR = 0

        # Normal events involving a service/protocol still
        # require basic inspection, but not complex reasoning.
        if service not in ["-", "nan"]:
            T = 1

        if proto not in ["-", "nan"]:
            R = 1

    elif incident_type == "scanning":

        # Scanning requires investigation of source,
        # destination and network behavior.
        R = 1
        T = 1

        # Multiple packets / longer communication provide
        # temporal/network state that must be examined.
        if src_pkts > 1 or dst_pkts > 1:
            S = 1

        if duration > 1000:
            D = 1

        # Re-evaluation is reserved for more complex
        # evidence patterns.
        if (
            src_pkts > 100
            or dst_pkts > 100
            or duration > 10000
        ):
            SR = 1

    else:
        raise ValueError(
            f"Unexpected incident type: {incident_type}"
        )

    # --------------------------------------------------
    # Weighted CyberSTRIDE complexity
    # --------------------------------------------------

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
        "complexity_score": round(complexity, 4),
        "proto": proto,
        "service": service,
        "conn_state": conn_state,
        "duration": duration,
        "src_pkts": src_pkts,
        "dst_pkts": dst_pkts
    })

output = pd.DataFrame(results)

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
output.to_csv(OUTPUT_FILE, index=False)

print("=" * 70)
print("TON_IoT EVIDENCE-DRIVEN COMPLEXITY ANNOTATION")
print("=" * 70)

print("Total incidents:", len(output))

print("\nComplexity distribution:")
print(
    output["complexity_score"]
    .value_counts()
    .sort_index()
)

print("\nDimension activation counts:")

for dimension in ["R", "T", "S", "D", "SR"]:
    print(
        f"{dimension}:",
        int((output[dimension] > 0).sum())
    )

print("\nMean dimensions:")
print(
    output[
        ["R", "T", "S", "D", "SR"]
    ].mean()
)

print("\nSaved to:")
print(OUTPUT_FILE)

print("\nDONE.")