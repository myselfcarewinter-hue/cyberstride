import os
import pandas as pd
import numpy as np

DATASET_FOLDER = "data/processed/cleaned_csv"
REPORT_FOLDER = "data/processed/reports"


def validate_dataset():
    csv_files = [
        file for file in os.listdir(DATASET_FOLDER)
        if file.lower().endswith(".csv")
    ]

    results = []

    for filename in csv_files:
        filepath = os.path.join(DATASET_FOLDER, filename)
        df = pd.read_csv(filepath)

        missing_values = df.isnull().sum().sum()
        duplicates = df.duplicated().sum()

        numeric_df = df.select_dtypes(include=[np.number])
        infinite_values = np.isinf(numeric_df.to_numpy()).sum()

        result = {
            "filename": filename,
            "rows": len(df),
            "columns": len(df.columns),
            "missing_values": missing_values,
            "duplicate_rows": duplicates,
            "infinite_values": infinite_values,
            "labels": df["Label"].nunique()
        }

        results.append(result)

        print("\n" + "=" * 60)
        print(filename)

        for key, value in result.items():
            print(f"{key}: {value}")

        print("\nLabel distribution:")
        print(df["Label"].value_counts())

    results_df = pd.DataFrame(results)

    output_path = os.path.join(
        REPORT_FOLDER,
        "validation_report.csv"
    )

    results_df.to_csv(output_path, index=False)

    print("\nVALIDATION COMPLETE")


if __name__ == "__main__":
    validate_dataset()