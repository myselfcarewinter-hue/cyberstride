import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/toniot_window_audit.csv")
OUTPUT_FILE = Path("data/cyberstride/toniot_flagged_windows.csv")

df = pd.read_csv(INPUT_FILE)

flagged = df[
    df["audit_status"].isin([
        "REVIEW",
        "POSSIBLE_MERGE"
    ])
].copy()

flagged = flagged.sort_values(
    ["audit_status", "events"],
    ascending=[True, False]
)

columns = [
    "window_id",
    "activity",
    "start_time",
    "end_time",
    "events",
    "dst_ip",
    "dst_port",
    "duration",
    "event_count_flag",
    "dst_ip_flag",
    "dst_port_flag",
    "duration_flag",
    "possible_merge",
    "possible_artifact",
    "scanning_consistency",
    "audit_status",
    "audit_reason",
    "source_ip",
    "destination_ip",
    "event_count_percentile",
    "dst_ip_percentile",
    "dst_port_percentile",
    "duration_percentile"
]

available = [
    col for col in columns
    if col in flagged.columns
]

flagged[available].to_csv(
    OUTPUT_FILE,
    index=False
)

print("=" * 70)
print("TON_IoT FLAGGED WINDOW INSPECTION")
print("=" * 70)

print(f"\nTotal flagged windows: {len(flagged)}")

print("\nBy status:")
print(flagged["audit_status"].value_counts())

print("\nBy activity:")
print(flagged["activity"].value_counts())

print("\nSaved:")
print(OUTPUT_FILE)

print("\n" + "=" * 70)
print("ALL FLAGGED WINDOWS")
print("=" * 70)

print(
    flagged[available]
    .to_string(index=False)
)