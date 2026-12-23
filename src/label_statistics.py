import os
import pandas as pd


INPUT_FOLDER = "data/processed/feature_selected"
OUTPUT_FILE = "data/processed/reports/label_feature_statistics.csv"


def calculate_label_statistics():

    csv_files = [
        file for file in os.listdir(INPUT_FOLDER)
        if file.endswith(".csv")
    ]

    datasets = []

    for filename in csv_files:

        filepath = os.path.join(
            INPUT_FOLDER,
            filename
        )

        df = pd.read_csv(filepath)

        datasets.append(df)

    dataset = pd.concat(
        datasets,
        ignore_index=True
    )

    numeric_columns = dataset.select_dtypes(
        include="number"
    ).columns

    statistics = (
        dataset
        .groupby("Label")[numeric_columns]
        .agg([
            "count",
            "mean",
            "median",
            "min",
            "max"
        ])
    )

    statistics.to_csv(OUTPUT_FILE)

    print("\nLABEL-SPECIFIC FEATURE STATISTICS\n")

    print(statistics)

    print(
        f"\nSaved to:\n{OUTPUT_FILE}"
    )


if __name__ == "__main__":
    calculate_label_statistics()