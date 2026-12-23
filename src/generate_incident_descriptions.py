import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/cyberstride/incident_records.csv")
OUTPUT_FILE = Path("data/cyberstride/incident_descriptions.csv")

df = pd.read_csv(INPUT_FILE)

def create_description(row):

    description = (
        f"A cybersecurity network event was detected and classified "
        f"as {row['incident_type']}. "
        f"The destination port was {row['destination_port']}. "
        f"The network flow duration was {row['flow_duration']}. "
        f"The event contained {row['total_fwd_packets']} forward packets "
        f"and {row['total_backward_packets']} backward packets. "
        f"The observed traffic rate was "
        f"{row['flow_bytes_per_second']} bytes per second and "
        f"{row['flow_packets_per_second']} packets per second. "
        f"Security indicators included SYN={row['syn_flag_count']}, "
        f"ACK={row['ack_flag_count']}, "
        f"RST={row['rst_flag_count']}, "
        f"PSH={row['psh_flag_count']}, "
        f"and FIN={row['fin_flag_count']}."
    )

    return description


df["incident_description"] = df.apply(
    create_description,
    axis=1
)

df.to_csv(
    OUTPUT_FILE,
    index=False
)

print("=" * 60)
print("INCIDENT DESCRIPTION GENERATION COMPLETE")
print("=" * 60)

print(f"\nTotal incidents: {len(df)}")

print("\nExample incident description:\n")

print(
    df.iloc[0]["incident_description"]
)

print(f"\nSaved to: {OUTPUT_FILE}")