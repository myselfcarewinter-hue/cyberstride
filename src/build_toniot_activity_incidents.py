import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/toniot_validation_events.csv")
OUTPUT_FILE = Path("data/cyberstride/toniot_activity_incidents.csv")

df = pd.read_csv(INPUT_FILE, low_memory=False)

# Convert timestamp to numeric
df["ts"] = pd.to_numeric(df["ts"], errors="coerce")

# Sort chronologically
df = df.sort_values("ts").reset_index(drop=True)

# --------------------------------------------------
# Create activity windows
# --------------------------------------------------
#
# Events from the same source within a short
# temporal window are treated as one activity.
#
# This gives us an activity-level representation
# instead of treating every network row independently.
# --------------------------------------------------

df["time_gap"] = df.groupby(
    ["src_ip", "type"]
)["ts"].diff()

# New activity when:
# - source changes
# - event type changes
# - gap > 60 seconds
df["new_activity"] = (
    df["time_gap"].isna()
    | (df["time_gap"] > 60)
)

df["activity_number"] = df.groupby(
    ["src_ip", "type"]
)["new_activity"].cumsum()

# Create unique activity ID
df["activity_id"] = (
    df["src_ip"].astype(str)
    + "_"
    + df["type"].astype(str)
    + "_"
    + df["activity_number"].astype(str)
)

# --------------------------------------------------
# Aggregate activity windows
# --------------------------------------------------

activities = []

for activity_id, group in df.groupby("activity_id"):

    group = group.sort_values("ts")

    incident_type = group["type"].iloc[0]

    start_ts = group["ts"].min()
    end_ts = group["ts"].max()

    duration = end_ts - start_ts

    source_ips = group["src_ip"].dropna().unique()
    destination_ips = group["dst_ip"].dropna().unique()

    destination_ports = group["dst_port"].dropna().unique()

    protocols = group["proto"].dropna().unique()

    services = group["service"].dropna().unique()

    total_src_pkts = pd.to_numeric(
        group["src_pkts"],
        errors="coerce"
    ).fillna(0).sum()

    total_dst_pkts = pd.to_numeric(
        group["dst_pkts"],
        errors="coerce"
    ).fillna(0).sum()

    total_src_bytes = pd.to_numeric(
        group["src_bytes"],
        errors="coerce"
    ).fillna(0).sum()

    total_dst_bytes = pd.to_numeric(
        group["dst_bytes"],
        errors="coerce"
    ).fillna(0).sum()

    event_count = len(group)

    if incident_type == "scanning":

        description = (
            f"Network scanning activity was observed from "
            f"{len(source_ips)} source host(s) over a "
            f"{duration:.1f}-second activity window. "
            f"The activity involved {len(destination_ips)} "
            f"destination host(s), {len(destination_ports)} "
            f"destination port(s), and {event_count} network "
            f"connection event(s). Observed protocols included "
            f"{', '.join(map(str, protocols[:5]))}."
        )

        objective = (
            "Determine the scope, temporal behavior, targeted "
            "hosts and services, and significance of the "
            "observed scanning activity."
        )

    else:

        description = (
            f"Normal network activity was observed from "
            f"{len(source_ips)} source host(s) over a "
            f"{duration:.1f}-second activity window. "
            f"The activity involved {len(destination_ips)} "
            f"destination host(s) and {event_count} network "
            f"connection event(s)."
        )

        objective = (
            "Determine whether the observed activity remains "
            "consistent with normal network behavior."
        )

    activities.append({
        "activity_id": activity_id,
        "incident_type": incident_type,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "activity_duration": duration,
        "event_count": event_count,
        "source_ip_count": len(source_ips),
        "destination_ip_count": len(destination_ips),
        "destination_port_count": len(destination_ports),
        "protocol_count": len(protocols),
        "service_count": len(services),
        "total_src_packets": total_src_pkts,
        "total_dst_packets": total_dst_pkts,
        "total_src_bytes": total_src_bytes,
        "total_dst_bytes": total_dst_bytes,
        "incident_description": description,
        "soc_objective": objective
    })

activities = pd.DataFrame(activities)

# --------------------------------------------------
# Sort by time
# --------------------------------------------------

activities = activities.sort_values(
    "start_ts"
).reset_index(drop=True)

# Assign IDs
activities.insert(
    0,
    "incident_id",
    [f"TON-ACT-{i:05d}" for i in range(1, len(activities) + 1)]
)

# --------------------------------------------------
# Save
# --------------------------------------------------

OUTPUT_FILE.parent.mkdir(
    parents=True,
    exist_ok=True
)

activities.to_csv(
    OUTPUT_FILE,
    index=False
)

# --------------------------------------------------
# Report
# --------------------------------------------------

print("=" * 70)
print("TON_IoT ACTIVITY-LEVEL INCIDENT CONSTRUCTION")
print("=" * 70)

print("Input events:", len(df))
print("Activity-level incidents:", len(activities))

print("\nIncident types:")
print(
    activities["incident_type"]
    .value_counts()
)

print("\nActivity event-count statistics:")
print(
    activities["event_count"].describe()
)

print("\nActivity duration statistics:")
print(
    activities["activity_duration"].describe()
)

print("\nSaved to:")
print(OUTPUT_FILE)

print("\nDONE.")