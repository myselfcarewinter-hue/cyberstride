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

# --------------------------------------------------
# Read five TON_IoT files
# --------------------------------------------------

frames = []

print("=" * 70)
print("TON_IoT FIVE-FILE VALIDATION AUDIT")
print("=" * 70)

for file in FILES:

    if not file.exists():
        print(f"\n[ERROR] Missing: {file}")
        continue

    print(f"\nReading: {file.name}")

    df = pd.read_csv(file, low_memory=False)

    print(f"Rows: {len(df):,}")
    print(f"Columns: {len(df.columns)}")

    if "label" in df.columns:
        print("\nLabels:")
        print(df["label"].value_counts(dropna=False))

    if "type" in df.columns:
        print("\nTypes:")
        print(df["type"].value_counts(dropna=False))

    frames.append(df)

# --------------------------------------------------
# Combine
# --------------------------------------------------

if not frames:
    raise RuntimeError("No TON_IoT CSV files were found.")

combined = pd.concat(frames, ignore_index=True)

print("\n" + "=" * 70)
print("COMBINED DATASET")
print("=" * 70)

print(f"Total rows: {len(combined):,}")
print(f"Total columns: {len(combined.columns)}")

print("\nOverall labels:")
print(combined["label"].value_counts(dropna=False))

print("\nOverall event types:")
print(combined["type"].value_counts(dropna=False))

# --------------------------------------------------
# Timestamp information
# --------------------------------------------------

if "ts" in combined.columns:

    print("\nTimestamp range:")

    print("Minimum:", combined["ts"].min())
    print("Maximum:", combined["ts"].max())

# --------------------------------------------------
# Missing values
# --------------------------------------------------

print("\nMissing values:")

missing = combined.isna().sum()
missing = missing[missing > 0].sort_values(ascending=False)

if len(missing) == 0:
    print("No missing values.")
else:
    print(missing)

# --------------------------------------------------
# Duplicate records
# --------------------------------------------------

print("\nDuplicate rows:", combined.duplicated().sum())

# --------------------------------------------------
# Save audit copy
# --------------------------------------------------

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

audit_file = OUTPUT_DIR / "toniot_five_file_audit.csv"

summary = pd.DataFrame({
    "metric": [
        "files_used",
        "total_rows",
        "total_columns",
        "duplicate_rows"
    ],
    "value": [
        len(frames),
        len(combined),
        len(combined.columns),
        combined.duplicated().sum()
    ]
})

summary.to_csv(audit_file, index=False)

print("\nAudit summary saved to:")
print(audit_file)

print("\nDONE.")