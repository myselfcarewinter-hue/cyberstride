import os
import pandas as pd

INPUT_FOLDER = "data/processed/feature_selected"
OUTPUT_FILE = "data/processed/reports/dataset_inventory.csv"


def create_inventory():

    records = []

    csv_files = [
        file for file in os.listdir(INPUT_FOLDER)
        if file.endswith(".csv")
    ]

    for filename in csv_files:

        filepath = os.path.join(INPUT_FOLDER, filename)

        df = pd.read_csv(filepath)

        label_counts = df["Label"].value_counts()

        for label, count in label_counts.items():

            records.append({
                "source_file": filename,
                "label": label,
                "available_samples": count
            })

    inventory = pd.DataFrame(records)

    inventory = inventory.sort_values(
        by="available_samples",
        ascending=False
    )

    inventory.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\nCYBERSTRIDE DATASET INVENTORY\n")

    print(inventory.to_string(index=False))

    print(f"\nSaved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    create_inventory()