import pandas as pd
from pathlib import Path

INPUT_DIR = Path("data/processed")

all_files = list(INPUT_DIR.rglob("*.csv"))

all_files = [
    file for file in all_files
    if "reports" not in file.parts
    and file.name != "cyberstride_source_pool.csv"
]

seen_names = set()
unique_files = []

for file in all_files:
    if file.name not in seen_names:
        unique_files.append(file)
        seen_names.add(file.name)

all_files = unique_files

print("\nDATASET FILES SELECTED:")

for file in all_files:
    print(file)

print(f"\nTotal unique dataset files: {len(all_files)}")
OUTPUT_DIR = Path(f"data/cyberstride")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

SAMPLES_PER_LABEL = {
    "BENIGN": 200,
    "DDoS": 150,
    "PortScan": 150,
    "Bot": 100,
    "DoS Hulk": 150,
    "DoS GoldenEye": 100,
    "DoS slowloris": 100,
    "DoS Slowhttptest": 100,
    "FTP-Patator": 100,
    "SSH-Patator": 100,
    "Web Attack - Brute Force": 100,
    "Web Attack - XSS": 100,
    "Web Attack - Sql Injection": 21,
    "Infiltration": 36,
    "Heartbleed": 11
}



dataframes = []

for file in all_files:
    try:
        df = pd.read_csv(file)
        dataframes.append(df)
        print(f"Loaded: {file.name}")
    except Exception as e:
        print(f"Skipped: {file.name}")
        print(e)

dataset = pd.concat(dataframes, ignore_index=True)

dataset.columns = dataset.columns.str.strip()

samples = []

for label, requested_samples in SAMPLES_PER_LABEL.items():

    label_data = dataset[
        dataset["Label"] == label
    ]

    available = len(label_data)

    sample_size = min(
        requested_samples,
        available
    )

    sampled = label_data.sample(
        n=sample_size,
        random_state=42
    )

    samples.append(sampled)

    print(
        f"{label}: "
        f"selected {sample_size} "
        f"from {available}"
    )

incident_samples = pd.concat(
    samples,
    ignore_index=True
)

incident_samples = incident_samples.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

incident_samples.insert(
    0,
    "incident_id",
    [
        f"INC-{i:05d}"
        for i in range(1, len(incident_samples) + 1)
    ]
)

output_file = OUTPUT_DIR / "incident_samples.csv"

incident_samples.to_csv(
    output_file,
    index=False
)

print("\nINCIDENT SAMPLING COMPLETE")
print(f"Total incidents: {len(incident_samples)}")
print(f"Saved to: {output_file}")

print("\nLABEL DISTRIBUTION")

print(
    incident_samples["Label"]
    .value_counts()
)