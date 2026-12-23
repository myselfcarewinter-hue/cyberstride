"""Select the TON_IoT activity-level sample from the discovered windows.

Groups (fixed before any complexity scoring; modality plays no part):
  * scanner - scanning windows from hosts that scan. All are taken.
  * reply   - scanning-labelled windows from other hosts, whose flows all go to
              the scanner hosts. Sampled.
  * normal  - normal windows. Sampled.

A scanner host sends scanning-labelled flows to at least 10 distinct
destinations. Reply and normal windows are stratified by event count, with the
same number drawn at random from each band. sampling_weight is
(windows in stratum) / (windows drawn).

Run from anywhere:  python src/select_toniot_activity_sample.py
"""
import argparse
import json

import numpy as np
import pandas as pd

from discover_toniot_activity_windows import (
    FILES, OUTPUT_DIR, TONIOT_DIR, load_events, preserve_existing,
)

SEED = 42
PER_BAND = 5
MIN_SCANNER_DESTINATIONS = 10
BAND_EDGES = [0, 1, 9, 99, 999, float("inf")]
BAND_LABELS = ["1", "2-9", "10-99", "100-999", "1000+"]
GROUPS = ["scanner", "reply", "normal"]


def find_scanner_hosts(scanning_pairs):
    destinations = scanning_pairs.groupby("src_ip")["dst_ip"].nunique()
    return sorted(destinations[destinations >= MIN_SCANNER_DESTINATIONS].index)


def assign_groups(windows, scanning_pairs):
    """Group per window; scanning_pairs lists (src_ip, dst_ip) of scanning flows."""
    scanners = find_scanner_hosts(scanning_pairs)
    unexplained = scanning_pairs[
        ~scanning_pairs["src_ip"].isin(scanners) & ~scanning_pairs["dst_ip"].isin(scanners)
    ]
    if len(unexplained):
        raise ValueError(
            "Scanning flows that neither come from nor go to a scanner host: "
            f"{unexplained.head().to_dict('records')}"
        )
    is_scanning = windows["type"] == "scanning"
    from_scanner = windows["src_ip"].isin(scanners)
    return pd.Series(
        np.select([is_scanning & from_scanner, is_scanning], ["scanner", "reply"], "normal"),
        index=windows.index,
    )


def size_bands(event_count):
    return pd.cut(event_count, BAND_EDGES, labels=BAND_LABELS).astype(str)


def select_sample(windows, scanning_pairs, per_band=PER_BAND, seed=SEED):
    pool = windows.sort_values("activity_id").reset_index(drop=True)
    pool["sample_group"] = assign_groups(pool, scanning_pairs)
    pool["size_band"] = size_bands(pool["event_count"])

    scanning = pool[pool["type"] == "scanning"]
    pool["in_scanning_period"] = (
        (pool["end_ts"] >= scanning["start_ts"].min())
        & (pool["start_ts"] <= scanning["end_ts"].max())
    )

    chosen = []
    for g, group in enumerate(GROUPS):
        for b, band in enumerate(BAND_LABELS):
            stratum = pool[(pool["sample_group"] == group) & (pool["size_band"] == band)]
            if stratum.empty:
                continue
            n = len(stratum) if group == "scanner" else min(per_band, len(stratum))
            rng = np.random.default_rng([seed, g, b])
            drawn = stratum.iloc[np.sort(rng.choice(len(stratum), n, replace=False))]
            chosen.append(drawn.assign(
                stratum_size=len(stratum), sampling_weight=len(stratum) / n))

    # Shuffled neutral IDs, so an ID or its position does not reveal the group.
    sample = pd.concat(chosen, ignore_index=True)
    sample = sample.iloc[np.random.default_rng(seed).permutation(len(sample))]
    sample = sample.reset_index(drop=True)
    sample.insert(0, "sample_id", [f"TON-S{i:03d}" for i in range(1, len(sample) + 1)])
    return sample


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--per-band", type=int, default=PER_BAND)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--workers", type=int, default=5, help="files read in parallel")
    args = parser.parse_args()
    if args.per_band < 1:
        parser.error("--per-band must be at least 1")

    source = OUTPUT_DIR / "toniot_activity_windows.csv"
    windows = pd.read_csv(source)
    events, _ = load_events([TONIOT_DIR / name for name in FILES], args.workers)
    if len(events) != windows["event_count"].sum():
        raise RuntimeError(f"{source.name} does not match the raw files; rerun discovery.")
    pairs = (
        events.loc[events["type"] == "scanning", ["src_ip", "dst_ip"]]
        .drop_duplicates().astype(str)
    )

    sample = select_sample(windows, pairs, args.per_band, args.seed)
    strata = (
        sample.groupby(["sample_group", "size_band"], sort=False)
        .agg(population=("stratum_size", "first"), selected=("sample_id", "size"),
             weight=("sampling_weight", "first"), hosts=("src_ip", "nunique"),
             in_scanning_period=("in_scanning_period", "sum"))
        .reset_index()
    )
    strata = strata.sort_values(
        ["sample_group", "size_band"],
        key=lambda c: c.map({v: i for i, v in enumerate(GROUPS + BAND_LABELS)}),
    )
    report = {
        "input": source.name,
        "seed": args.seed,
        "per_band": args.per_band,
        "scanner_rule": f"at least {MIN_SCANNER_DESTINATIONS} distinct scanning destinations",
        "scanner_hosts": find_scanner_hosts(pairs),
        "sample_size": len(sample),
        "population": len(windows),
        "by_group": sample["sample_group"].value_counts().to_dict(),
        "strata": json.loads(strata.to_json(orient="records")),
    }

    output = OUTPUT_DIR / "toniot_activity_sample.csv"
    report_path = OUTPUT_DIR / "toniot_activity_sample_report.json"
    for path in (output, report_path):
        preserve_existing(path)
    sample.to_csv(output, index=False)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print({k: v for k, v in report.items() if k != "strata"})
    print(strata.to_string(index=False))
    print(f"Saved: {output.name}, {report_path.name}")


if __name__ == "__main__":
    main()
