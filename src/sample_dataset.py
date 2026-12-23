import os
import pandas as pd


INPUT_FOLDER = "data/processed/feature_selected"
OUTPUT_FOLDER = "data/processed/sampled"
RANDOM_STATE = 42


SAMPLE_SIZES = {
    "BENIGN": 100,
    "DDoS": 30,
    "PortScan": 30,
    "DoS Hulk": 30,
    "DoS GoldenEye": 25,
    "FTP-Patator": 25,
    "DoS slowloris": 25,
    "DoS Slowhttptest": 25,
    "SSH-Patator": 25,
    "Bot": 20,
    "Web Attack - Brute Force": 20,
    "Web Attack - XSS": 20,
    "Infiltration": 20,
    "Web Attack - Sql Injection": 21,
    "Heartbleed": 11
}


def sample_dataset():

    os.makedirs(OUTPUT_FOLDER, exist_ok=True)

    sampled_data = []

    csv_files = [
        file for file in os.listdir(INPUT_FOLDER)
        if file.endswith(".csv")
    ]

    combined_data = []

    for filename in csv_files:

        filepath = os.path.join(
            INPUT_FOLDER,
            filename
        )

        df = pd.read_csv(filepath)

        df["source_file"] = filename

        combined_data.append(df)

    dataset = pd.concat(
        combined_data,
        ignore_index=True
    )

    for label, requested_size in SAMPLE_SIZES.items():

        label_data = dataset[
            dataset["Label"] == label
        ]

        sample_size = min(
            requested_size,
            len(label_data)
        )

        sample = label_data.sample(
            n=sample_size,
            random_state=RANDOM_STATE
        )

        sampled_data.append(sample)

    final_dataset = pd.concat(
        sampled_data,
        ignore_index=True
    )

    output_path = os.path.join(
        OUTPUT_FOLDER,
        "cyberstride_source_pool.csv"
    )

    final_dataset.to_csv(
        output_path,
        index=False
    )

    print("\nCYBERSTRIDE SOURCE POOL CREATED\n")

    print(
        final_dataset["Label"]
        .value_counts()
    )

    print(
        f"\nTotal samples: "
        f"{len(final_dataset)}"
    )

    print(
        f"\nSaved to:\n{output_path}"
    )


if __name__ == "__main__":
    sample_dataset()