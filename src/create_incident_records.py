import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/incident_samples.csv")
OUTPUT_FILE = Path("data/cyberstride/incident_records.csv")

df = pd.read_csv(INPUT_FILE)

records = []

for _, row in df.iterrows():

    label = row["Label"]

    record = {
        "incident_id": row["incident_id"],
        "source_label": label,

        "incident_type": label,

        "destination_port": row.get("Destination Port"),

        "flow_duration": row.get("Flow Duration"),

        "total_fwd_packets": row.get("Total Fwd Packets"),

        "total_backward_packets": row.get("Total Backward Packets"),

        "flow_bytes_per_second": row.get("Flow Bytes/s"),

        "flow_packets_per_second": row.get("Flow Packets/s"),

        "syn_flag_count": row.get("SYN Flag Count"),

        "ack_flag_count": row.get("ACK Flag Count"),

        "rst_flag_count": row.get("RST Flag Count"),

        "psh_flag_count": row.get("PSH Flag Count"),

        "fin_flag_count": row.get("FIN Flag Count")
    }

    records.append(record)

incident_records = pd.DataFrame(records)

incident_records.to_csv(
    OUTPUT_FILE,
    index=False
)

print("=" * 60)
print("CYBERSTRIDE INCIDENT RECORD GENERATION COMPLETE")
print("=" * 60)

print(f"\nInput incidents: {len(df)}")
print(f"Output records: {len(incident_records)}")

print("\nColumns:")

for column in incident_records.columns:
    print(f"- {column}")

print(f"\nSaved to: {OUTPUT_FILE}")