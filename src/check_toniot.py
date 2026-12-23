import pandas as pd
from pathlib import Path

folder = Path("TON_IoT/Processed_Network_dataset")

for i in range(1, 6):
    file = folder / f"Network_dataset_{i}.csv"

    print("\n" + "=" * 60)
    print(file.name)

    if not file.exists():
        print("FILE NOT FOUND")
        continue

    df = pd.read_csv(file, low_memory=False)

    print("Rows:", len(df))
    print("Columns:", len(df.columns))

    print("\nLabels:")
    print(df["label"].value_counts(dropna=False))

    print("\nTypes:")
    print(df["type"].value_counts(dropna=False))