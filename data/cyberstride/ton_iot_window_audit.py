import pandas as pd
import numpy as np
from pathlib import Path

# ============================================================
# CONFIGURATION
# ============================================================

INPUT_FILE = Path("data/cyberstride/toniot_activity_windows.csv")
OUTPUT_FILE = Path("data/cyberstride/toniot_window_audit.csv")

# Thresholds for audit
EVENT_COUNT_REVIEW = 10000
EVENT_COUNT_EXTREME = 100000

DST_IP_REVIEW = 20
DST_IP_EXTREME = 100

DST_PORT_REVIEW = 1000
DST_PORT_EXTREME = 60000

DURATION_REVIEW = 3600
DURATION_EXTREME = 86400


# ============================================================
# LOAD DATA
# ============================================================

print("=" * 70)
print("TON_IoT WINDOW QUALITY AUDIT")
print("=" * 70)

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"\nInput file not found:\n{INPUT_FILE}\n\n"
        "Change INPUT_FILE at the top of the script to your "
        "actual activity-window CSV."
    )

df = pd.read_csv(INPUT_FILE)

print(f"\nInput file: {INPUT_FILE}")
print(f"Rows: {len(df):,}")
print(f"Columns: {len(df.columns)}")

print("\nColumns found:")
print(list(df.columns))


# ============================================================
# NORMALIZE COLUMN NAMES
# ============================================================

df.columns = (
    df.columns
    .str.strip()
    .str.lower()
    .str.replace(" ", "_")
    .str.replace("-", "_")
)

# Possible column-name variations
rename_map = {}

possible_names = {
    "activity": ["activity_type", "activity", "type"],
    "events": ["event_count", "events", "count"],
    "dst_ip": ["unique_dst_ips", "unique_destination_ips"],
    "dst_port": ["unique_dst_ports", "unique_destination_ports"],
    "duration": ["activity_duration", "duration"],
    "source_ip": ["source_ip", "src_ip", "src"],
    "destination_ip": ["destination_ip", "dst_ip", "dest_ip"],
    "start_time": ["start_time", "start", "window_start"],
    "end_time": ["end_time", "end", "window_end"]
}

for standard_name, alternatives in possible_names.items():
    for col in alternatives:
        if col in df.columns:
            rename_map[col] = standard_name
            break

df = df.rename(columns=rename_map)

required = [
    "activity",
    "events",
    "dst_ip",
    "dst_port",
    "duration"
]

missing = [c for c in required if c not in df.columns]

if missing:
    raise ValueError(
        "\nMissing required columns:\n"
        + "\n".join(f"  - {c}" for c in missing)
        + "\n\nColumns available:\n"
        + "\n".join(f"  - {c}" for c in df.columns)
    )


# ============================================================
# CREATE WINDOW ID
# ============================================================

if "window_id" not in df.columns:
    df.insert(0, "window_id", range(1, len(df) + 1))


# ============================================================
# NUMERIC CLEANING
# ============================================================

numeric_columns = [
    "events",
    "dst_ip",
    "dst_port",
    "duration"
]

for col in numeric_columns:
    df[col] = pd.to_numeric(df[col], errors="coerce")

df["activity"] = df["activity"].astype(str).str.strip().str.lower()


# ============================================================
# BASIC DATA QUALITY CHECKS
# ============================================================

df["missing_numeric"] = df[numeric_columns].isna().any(axis=1)

df["negative_value"] = (
    (df["events"] < 0)
    | (df["dst_ip"] < 0)
    | (df["dst_port"] < 0)
    | (df["duration"] < 0)
)

df["zero_event"] = df["events"].fillna(0) == 0


# ============================================================
# EVENT COUNT FLAGS
# ============================================================

df["event_count_flag"] = "NORMAL"

df.loc[
    df["events"] >= EVENT_COUNT_REVIEW,
    "event_count_flag"
] = "REVIEW"

df.loc[
    df["events"] >= EVENT_COUNT_EXTREME,
    "event_count_flag"
] = "EXTREME"


# ============================================================
# DESTINATION IP FLAGS
# ============================================================

df["dst_ip_flag"] = "NORMAL"

df.loc[
    df["dst_ip"] >= DST_IP_REVIEW,
    "dst_ip_flag"
] = "REVIEW"

df.loc[
    df["dst_ip"] >= DST_IP_EXTREME,
    "dst_ip_flag"
] = "EXTREME"


# ============================================================
# DESTINATION PORT FLAGS
# ============================================================

df["dst_port_flag"] = "NORMAL"

df.loc[
    df["dst_port"] >= DST_PORT_REVIEW,
    "dst_port_flag"
] = "REVIEW"

df.loc[
    df["dst_port"] >= DST_PORT_EXTREME,
    "dst_port_flag"
] = "EXTREME"


# ============================================================
# DURATION FLAGS
# ============================================================

df["duration_flag"] = "NORMAL"

df.loc[
    df["duration"] >= DURATION_REVIEW,
    "duration_flag"
] = "REVIEW"

df.loc[
    df["duration"] >= DURATION_EXTREME,
    "duration_flag"
] = "EXTREME"


# ============================================================
# POSSIBLE MERGED WINDOW
# ============================================================

df["possible_merge"] = False

merge_condition = (
    (df["events"] >= EVENT_COUNT_REVIEW)
    & (
        (df["dst_ip"] >= DST_IP_REVIEW)
        | (df["dst_port"] >= DST_PORT_REVIEW)
    )
)

df.loc[merge_condition, "possible_merge"] = True


# ============================================================
# POSSIBLE ARTIFACT
# ============================================================

df["possible_artifact"] = False

artifact_condition = (
    df["missing_numeric"]
    | df["negative_value"]
    | df["zero_event"]
)

df.loc[artifact_condition, "possible_artifact"] = True


# ============================================================
# SCANNING-SPECIFIC CHECK
# ============================================================

df["scanning_consistency"] = "NOT_SCANNING"

scanning = df["activity"].eq("scanning")

df.loc[scanning, "scanning_consistency"] = "LOW_ACTIVITY"

df.loc[
    scanning
    & (
        (df["dst_ip"] >= 10)
        | (df["dst_port"] >= 100)
    ),
    "scanning_consistency"
] = "CONSISTENT"

df.loc[
    scanning
    & (df["events"] >= EVENT_COUNT_EXTREME),
    "scanning_consistency"
] = "EXTREME_REVIEW"


# ============================================================
# FINAL AUDIT STATUS
# ============================================================

df["audit_status"] = "VALID"
df["audit_reason"] = "No major quality issue detected"


# Artifact gets highest priority
df.loc[
    df["possible_artifact"],
    "audit_status"
] = "POSSIBLE_ARTIFACT"

df.loc[
    df["possible_artifact"],
    "audit_reason"
] = "Missing, zero, or invalid numeric values"


# Possible merge
merge_mask = (
    (~df["possible_artifact"])
    & df["possible_merge"]
)

df.loc[
    merge_mask,
    "audit_status"
] = "POSSIBLE_MERGE"

df.loc[
    merge_mask,
    "audit_reason"
] = (
    "Very high event volume combined with "
    "large destination diversity"
)


# Extreme values that are not necessarily merged
extreme_mask = (
    (~df["possible_artifact"])
    & (~df["possible_merge"])
    & (
        (df["events"] >= EVENT_COUNT_EXTREME)
        | (df["dst_port"] >= DST_PORT_EXTREME)
        | (df["duration"] >= DURATION_EXTREME)
    )
)

df.loc[
    extreme_mask,
    "audit_status"
] = "REVIEW"

df.loc[
    extreme_mask,
    "audit_reason"
] = "Extreme metric requires manual inspection"


# Moderate review
review_mask = (
    (~df["possible_artifact"])
    & (~df["possible_merge"])
    & (~extreme_mask)
    & (
        (df["events"] >= EVENT_COUNT_REVIEW)
        | (df["dst_ip"] >= DST_IP_REVIEW)
        | (df["dst_port"] >= DST_PORT_REVIEW)
        | (df["duration"] >= DURATION_REVIEW)
    )
)

df.loc[
    review_mask,
    "audit_status"
] = "REVIEW"

df.loc[
    review_mask,
    "audit_reason"
] = "Metric exceeds review threshold"


# ============================================================
# ADD PERCENTILE INFORMATION
# ============================================================

df["event_count_percentile"] = (
    df["events"].rank(pct=True) * 100
)

df["dst_ip_percentile"] = (
    df["dst_ip"].rank(pct=True) * 100
)

df["dst_port_percentile"] = (
    df["dst_port"].rank(pct=True) * 100
)

df["duration_percentile"] = (
    df["duration"].rank(pct=True) * 100
)


# ============================================================
# SAVE AUDIT
# ============================================================

OUTPUT_FILE.parent.mkdir(
    parents=True,
    exist_ok=True
)

df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# SUMMARY
# ============================================================

print("\n" + "=" * 70)
print("AUDIT SUMMARY")
print("=" * 70)

print(f"\nTotal windows: {len(df):,}")

print("\nActivity type:")
print(df["activity"].value_counts())

print("\nAudit status:")
print(df["audit_status"].value_counts())

print("\nPercentages:")
print(
    (df["audit_status"].value_counts(normalize=True) * 100)
    .round(2)
    .astype(str)
    + "%"
)

print("\nPossible merge windows:")
print(df["possible_merge"].sum())

print("Possible artifact windows:")
print(df["possible_artifact"].sum())

print("\nExtreme event-count windows:")
print(
    (df["events"] >= EVENT_COUNT_EXTREME).sum()
)

print("Extreme destination-port windows:")
print(
    (df["dst_port"] >= DST_PORT_EXTREME).sum()
)

print("Extreme duration windows:")
print(
    (df["duration"] >= DURATION_EXTREME).sum()
)


# ============================================================
# TOP SUSPICIOUS WINDOWS
# ============================================================

print("\n" + "=" * 70)
print("TOP 20 WINDOWS REQUIRING ATTENTION")
print("=" * 70)

attention = df[
    df["audit_status"] != "VALID"
].copy()

attention["severity_score"] = (
    attention["events"].rank(pct=True)
    + attention["dst_port"].rank(pct=True)
    + attention["dst_ip"].rank(pct=True)
    + attention["duration"].rank(pct=True)
)

attention = attention.sort_values(
    "severity_score",
    ascending=False
)

display_columns = [
    "window_id",
    "activity",
    "events",
    "dst_ip",
    "dst_port",
    "duration",
    "audit_status",
    "audit_reason"
]

print(
    attention[display_columns]
    .head(20)
    .to_string(index=False)
)


# ============================================================
# SCANNING WINDOWS
# ============================================================

print("\n" + "=" * 70)
print("TOP 20 SCANNING WINDOWS")
print("=" * 70)

scanning_df = df[
    df["activity"] == "scanning"
].copy()

scanning_df = scanning_df.sort_values(
    "events",
    ascending=False
)

print(
    scanning_df[display_columns]
    .head(20)
    .to_string(index=False)
)


# ============================================================
# FINAL MESSAGE
# ============================================================

print("\n" + "=" * 70)
print("AUDIT COMPLETE")
print("=" * 70)

print(f"\nSaved to:")
print(OUTPUT_FILE)

print(
    "\nDo NOT delete REVIEW/POSSIBLE_MERGE records yet."
)

print(
    "They must be manually inspected before deciding "
    "whether they are valid CyberSTRIDE activity windows."
)