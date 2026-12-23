from pathlib import Path
import argparse
import json

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

SAMPLES_FILE = DATA_DIR / "incident_samples.csv"
DESCRIPTIONS_FILE = DATA_DIR / "incident_descriptions.csv"
SCENARIOS_FILE = DATA_DIR / "soc_scenarios.csv"

DEFAULT_OUTPUT_FILE = DATA_DIR / "annotation_pilot.csv"
DEFAULT_REPORT_FILE = DATA_DIR / "annotation_pilot_report.json"

DEFAULT_PILOT_SIZE = 50
RANDOM_STATE = 42


ID_CANDIDATES = [
    "incident_id",
    "sample_id",
    "record_id",
    "id",
]

LABEL_CANDIDATES = [
    "label",
    "attack_label",
    "class",
    "attack_type",
    "category",
]


def find_column(columns, candidates):
    normalized = {
        column.lower().strip(): column
        for column in columns
    }

    for candidate in candidates:
        if candidate in normalized:
            return normalized[candidate]

    return None


def find_common_id_column(dataframes):
    for candidate in ID_CANDIDATES:

        matching_columns = []

        for df in dataframes:

            normalized = {
                column.lower().strip(): column
                for column in df.columns
            }

            if candidate in normalized:
                matching_columns.append(normalized[candidate])

        if len(matching_columns) == len(dataframes):
            return matching_columns

    return None


def load_csv(file_path, name):

    if not file_path.exists():
        raise FileNotFoundError(
            f"\n{name} not found:\n{file_path}"
        )

    print(f"\nLoading {name}...")

    df = pd.read_csv(file_path)

    print(f"Shape: {df.shape}")
    print(f"Columns: {df.columns.tolist()}")

    return df


def validate_files(samples, descriptions, scenarios):

    print("\n" + "=" * 60)
    print("VALIDATING DATASET STRUCTURE")
    print("=" * 60)

    dataframes = [
        samples,
        descriptions,
        scenarios
    ]

    id_columns = find_common_id_column(dataframes)

    if id_columns is None:

        raise ValueError(
            "\nCould not automatically detect a common incident ID "
            "column across all three files.\n\n"
            f"Expected names include:\n{ID_CANDIDATES}"
        )

    sample_id, description_id, scenario_id = id_columns

    print("\nCommon incident identifier detected:")

    print(f"incident_samples.csv      -> {sample_id}")
    print(f"incident_descriptions.csv -> {description_id}")
    print(f"soc_scenarios.csv         -> {scenario_id}")

    return sample_id, description_id, scenario_id


def detect_label_column(samples):

    label_column = find_column(
        samples.columns,
        LABEL_CANDIDATES
    )

    if label_column is None:

        raise ValueError(
            "\nCould not automatically detect the attack label column.\n\n"
            f"Expected names include:\n{LABEL_CANDIDATES}\n\n"
            f"Available columns:\n{samples.columns.tolist()}"
        )

    print(f"\nAttack label column detected: {label_column}")

    return label_column


def merge_data(
    samples,
    descriptions,
    scenarios,
    sample_id,
    description_id,
    scenario_id
):

    print("\n" + "=" * 60)
    print("MERGING INCIDENT DATA")
    print("=" * 60)

    samples = samples.copy()
    descriptions = descriptions.copy()
    scenarios = scenarios.copy()

    samples = samples.rename(
        columns={sample_id: "incident_id"}
    )

    descriptions = descriptions.rename(
        columns={description_id: "incident_id"}
    )

    scenarios = scenarios.rename(
        columns={scenario_id: "incident_id"}
    )

    if descriptions["incident_id"].duplicated().any():

        duplicate_count = descriptions[
            "incident_id"
        ].duplicated().sum()

        print(
            f"\nWARNING: {duplicate_count} duplicate IDs "
            "found in incident descriptions."
        )

        descriptions = descriptions.drop_duplicates(
            subset=["incident_id"],
            keep="first"
        )

    if scenarios["incident_id"].duplicated().any():

        duplicate_count = scenarios[
            "incident_id"
        ].duplicated().sum()

        print(
            f"\nWARNING: {duplicate_count} duplicate IDs "
            "found in SOC scenarios."
        )

        scenarios = scenarios.drop_duplicates(
            subset=["incident_id"],
            keep="first"
        )

    merged = samples.merge(
        descriptions,
        on="incident_id",
        how="left",
        suffixes=("", "_description")
    )

    merged = merged.merge(
        scenarios,
        on="incident_id",
        how="left",
        suffixes=("", "_scenario")
    )

    print(f"\nMerged dataset shape: {merged.shape}")

    return merged


def validate_merge(merged):

    print("\n" + "=" * 60)
    print("VALIDATING MERGED DATASET")
    print("=" * 60)

    total_incidents = len(merged)

    unique_incidents = merged[
        "incident_id"
    ].nunique()

    print(f"Total rows: {total_incidents}")
    print(f"Unique incident IDs: {unique_incidents}")

    if total_incidents != unique_incidents:

        raise ValueError(
            "\nMerged dataset contains duplicate incident IDs."
        )

    if unique_incidents == 0:

        raise ValueError(
            "\nNo incidents found after merging."
        )

    print("\nMerge validation passed.")


def create_representative_sample(
    df,
    label_column,
    pilot_size
):

    print("\n" + "=" * 60)
    print("CREATING REPRESENTATIVE PILOT SAMPLE")
    print("=" * 60)

    label_counts = df[label_column].value_counts()

    print("\nOriginal label distribution:")
    print(label_counts)

    total_rows = len(df)

    if pilot_size >= total_rows:

        print(
            "\nPilot size is greater than or equal to "
            "dataset size."
        )

        return df.sample(
            n=total_rows,
            random_state=RANDOM_STATE
        )

    proportions = (
        df[label_column]
        .value_counts(normalize=True)
    )

    allocated = (
        proportions * pilot_size
    ).round().astype(int)

    allocated[allocated == 0] = 1

    current_total = allocated.sum()

    while current_total > pilot_size:

        largest_label = allocated.idxmax()

        if allocated[largest_label] > 1:

            allocated[largest_label] -= 1
            current_total -= 1

        else:
            break

    while current_total < pilot_size:

        remaining_capacity = (
            label_counts - allocated
        )

        available = remaining_capacity[
            remaining_capacity > 0
        ]

        if available.empty:
            break

        label = available.idxmax()

        allocated[label] += 1
        current_total += 1

    sampled_frames = []

    for label, n_samples in allocated.items():

        label_df = df[
            df[label_column] == label
        ]

        n_samples = min(
            n_samples,
            len(label_df)
        )

        sample = label_df.sample(
            n=n_samples,
            random_state=RANDOM_STATE
        )

        sampled_frames.append(sample)

    pilot_df = pd.concat(
        sampled_frames,
        ignore_index=True
    )

    pilot_df = pilot_df.sample(
        frac=1,
        random_state=RANDOM_STATE
    ).reset_index(drop=True)

    print("\nPilot label distribution:")
    print(
        pilot_df[label_column]
        .value_counts()
    )

    print(
        f"\nFinal pilot size: "
        f"{len(pilot_df)}"
    )

    return pilot_df


def create_report(
    merged,
    pilot_df,
    label_column,
    pilot_size
):

    report = {
        "total_incidents": int(len(merged)),
        "unique_incidents": int(
            merged["incident_id"].nunique()
        ),
        "requested_pilot_size": int(pilot_size),
        "actual_pilot_size": int(
            len(pilot_df)
        ),
        "full_dataset_label_distribution": {
            str(key): int(value)
            for key, value in
            merged[label_column]
            .value_counts()
            .to_dict()
            .items()
        },
        "pilot_label_distribution": {
            str(key): int(value)
            for key, value in
            pilot_df[label_column]
            .value_counts()
            .to_dict()
            .items()
        }
    }

    return report


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--size",
        type=int,
        default=DEFAULT_PILOT_SIZE
    )

    parser.add_argument(
        "--output",
        type=str,
        default=str(DEFAULT_OUTPUT_FILE)
    )

    args = parser.parse_args()

    pilot_size = args.size

    output_file = Path(
        args.output
    )

    samples = load_csv(
        SAMPLES_FILE,
        "incident_samples.csv"
    )

    descriptions = load_csv(
        DESCRIPTIONS_FILE,
        "incident_descriptions.csv"
    )

    scenarios = load_csv(
        SCENARIOS_FILE,
        "soc_scenarios.csv"
    )

    (
        sample_id,
        description_id,
        scenario_id
    ) = validate_files(
        samples,
        descriptions,
        scenarios
    )

    label_column = detect_label_column(
        samples
    )

    merged = merge_data(
        samples,
        descriptions,
        scenarios,
        sample_id,
        description_id,
        scenario_id
    )

    validate_merge(
        merged
    )

    pilot_df = create_representative_sample(
        merged,
        label_column,
        pilot_size
    )

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    pilot_df.to_csv(
        output_file,
        index=False
    )

    report = create_report(
        merged,
        pilot_df,
        label_column,
        pilot_size
    )

    with open(
        DEFAULT_REPORT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )

    print("\n" + "=" * 60)
    print("PILOT CREATION COMPLETED")
    print("=" * 60)

    print(
        f"\nPilot dataset saved to:\n"
        f"{output_file}"
    )

    print(
        f"\nReport saved to:\n"
        f"{DEFAULT_REPORT_FILE}"
    )


if __name__ == "__main__":
    main()