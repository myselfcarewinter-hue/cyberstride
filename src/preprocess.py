import os
import pandas as pd
import numpy as np


DATASET_FOLDER = "mlcve"
OUTPUT_FOLDER = "data/processed/cleaned_csv"
REPORT_FOLDER = "data/processed/reports"


def clean_label(label):
    if isinstance(label, str):
        label = label.strip()
        label = label.replace("�", "-")
        label = " ".join(label.split())

    return label


def preprocess_file(filepath, filename):
    print("\n" + "=" * 70)
    print(f"PROCESSING: {filename}")
    print("=" * 70)

    df = pd.read_csv(filepath)

    original_rows = len(df)

    df.columns = df.columns.str.strip()

    df = df.dropna(how="all")

    rows_after_empty_removal = len(df)

    df = df.replace([np.inf, -np.inf], np.nan)

    numeric_columns = df.select_dtypes(include=[np.number]).columns

    for column in numeric_columns:
        if df[column].isnull().any():
            df[column] = df[column].fillna(df[column].median())

    df = df.dropna()

    rows_after_missing_removal = len(df)

    df = df.drop_duplicates()

    final_rows = len(df)

    if "Label" in df.columns:
        df["Label"] = df["Label"].apply(clean_label)

    output_path = os.path.join(OUTPUT_FOLDER, filename)

    df.to_csv(output_path, index=False)

    report = {
        "filename": filename,
        "original_rows": original_rows,
        "after_empty_row_removal": rows_after_empty_removal,
        "after_missing_value_handling": rows_after_missing_removal,
        "final_rows": final_rows,
        "rows_removed": original_rows - final_rows
    }

    print("\nCleaning Summary")
    print("-" * 40)

    for key, value in report.items():
        print(f"{key}: {value}")

    print("\nCleaned file saved successfully.")

    return report


def preprocess_dataset():
    os.makedirs(OUTPUT_FOLDER, exist_ok=True)
    os.makedirs(REPORT_FOLDER, exist_ok=True)

    csv_files = [
        file for file in os.listdir(DATASET_FOLDER)
        if file.lower().endswith(".csv")
    ]

    all_reports = []

    print("\n" + "=" * 70)
    print("CYBERSTRIDE DATA PREPROCESSING")
    print("=" * 70)

    for filename in csv_files:

        filepath = os.path.join(DATASET_FOLDER, filename)

        try:
            report = preprocess_file(filepath, filename)

            all_reports.append(report)

        except Exception as error:

            print(f"\nERROR PROCESSING {filename}")
            print(error)

    report_df = pd.DataFrame(all_reports)

    report_path = os.path.join(
        REPORT_FOLDER,
        "preprocessing_report.csv"
    )

    report_df.to_csv(report_path, index=False)

    print("\n" + "=" * 70)
    print("PREPROCESSING COMPLETE")
    print("=" * 70)

    print(f"\nCleaned files saved to:")
    print(OUTPUT_FOLDER)

    print(f"\nReport saved to:")
    print(report_path)


if __name__ == "__main__":
    preprocess_dataset()