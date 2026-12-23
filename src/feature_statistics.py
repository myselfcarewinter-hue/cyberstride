import os
import pandas as pd


INPUT_FOLDER = "data/processed/feature_selected"
OUTPUT_FILE = "data/processed/reports/feature_statistics.csv"


def calculate_statistics():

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

    numeric_data = dataset.select_dtypes(
        include="number"
    )

    statistics = numeric_data.describe(
        percentiles=[0.05, 0.25, 0.50, 0.75, 0.95]
    ).T

    statistics.to_csv(
        OUTPUT_FILE
    )

    print("\nFEATURE STATISTICS\n")

    print(statistics)

    print(
        f"\nSaved to:\n{OUTPUT_FILE}"
    )


if __name__ == "__main__":
    calculate_statistics()