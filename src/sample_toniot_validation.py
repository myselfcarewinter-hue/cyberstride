import pandas as pd
from pathlib import Path

# --------------------------------------------------
# Configuration
# --------------------------------------------------

TONIOT_DIR = Path("TON_IoT/Processed_Network_dataset")
OUTPUT_DIR = Path("data/cyberstride")

FILES = [
    TONIOT_DIR / f"Network_dataset_{i}.csv"
    for i in range(1, 6)
]

OUTPUT_FILE = OUTPUT_DIR / "toniot_validation_events.csv"

SAMPLES_PER_TYPE = 25
RANDOM_STATE = 42

# --------------------------------------------------
# Read the five files
# --------------------------------------------------

frames = []

print("=" * 70)
print("TON_IoT VALIDATION SAMPLING")
print("=" * 70)

for file in FILES:

    print(f"Reading {file.name}...")

    if not file.exists():
        raise FileNotFoundError(f"Missing file: {file}")

    df = pd.read_csv(file, low_memory=False)

    # Keep source file for traceability
    df["source_file"] = file.name

    frames.append(df)

# --------------------------------------------------
# Combine
# --------------------------------------------------

df = pd.concat(frames, ignore_index=True)

print(f"\nTotal records before duplicate removal: {len(df):,}")

# --------------------------------------------------
# Remove exact duplicate records
# --------------------------------------------------

before = len(df)

df = df.drop_duplicates()

after = len(df)

print(f"Duplicate records removed: {before - after:,}")
print(f"Records after duplicate removal: {after:,}")

# --------------------------------------------------
# Check required columns
# --------------------------------------------------

required = [
    "ts",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "proto",
    "service",
    "label",
    "type",
]

missing = [c for c in required if c not in df.columns]

if missing:
    raise ValueError(f"Missing required columns: {missing}")

# --------------------------------------------------
# Show available types
# --------------------------------------------------

print("\nAvailable event types:")
print(df["type"].value_counts())

# --------------------------------------------------
# Stratified temporal sampling
# --------------------------------------------------
#
# We divide the timestamp range into 5 temporal bins.
# For each event type, we select 5 records from
# each bin.
#
# 5 bins × 5 samples = 25 per type
# --------------------------------------------------

df["time_bin"] = pd.qcut(
    df["ts"],
    q=5,
    labels=False,
    duplicates="drop"
)

selected = []

for event_type in ["normal", "scanning"]:

    subset = df[df["type"] == event_type].copy()

    print(f"\nSampling {event_type}...")

    for bin_id in sorted(subset["time_bin"].dropna().unique()):

        bin_data = subset[subset["time_bin"] == bin_id]

        n = min(5, len(bin_data))

        sample = bin_data.sample(
            n=n,
            random_state=RANDOM_STATE + int(bin_id)
        )

        selected.append(sample)

# --------------------------------------------------
# Combine selected records
# --------------------------------------------------

validation = pd.concat(selected, ignore_index=True)

# --------------------------------------------------
# Assign CyberSTRIDE validation IDs
# --------------------------------------------------

validation.insert(
    0,
    "incident_id",
    [f"TON-{i:05d}" for i in range(1, len(validation) + 1)]
)

# --------------------------------------------------
# Sort by timestamp
# --------------------------------------------------

validation = validation.sort_values("ts").reset_index(drop=True)

# --------------------------------------------------
# Save
# --------------------------------------------------

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

validation.to_csv(
    OUTPUT_FILE,
    index=False
)

# --------------------------------------------------
# Final report
# --------------------------------------------------

print("\n" + "=" * 70)
print("VALIDATION SAMPLE CREATED")
print("=" * 70)

print("Total validation records:", len(validation))

print("\nEvent distribution:")
print(validation["type"].value_counts())

print("\nLabel distribution:")
print(validation["label"].value_counts())

print("\nTimestamp range:")
print(validation["ts"].min(), "to", validation["ts"].max())

print("\nSource-file distribution:")
print(validation["source_file"].value_counts())

print("\nSaved to:")
print(OUTPUT_FILE)

print("\nDONE.")