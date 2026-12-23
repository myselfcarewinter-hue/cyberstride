"""Discover TON_IoT activity windows across the five processed network files.

A window is a run of flows with the same source IP and event type in which
consecutive flow start times are at most --gap-seconds apart.

Preprocessing decisions (each one is counted in the JSON report):
  * The files are one continuous capture cut every 1,000,000 rows, so they are
    windowed as a single timeline. source_file is where a window starts and
    source_files lists every file it touches.
  * Only rows identical in ALL original columns are removed as duplicates.
  * Rows without a usable timestamp, source IP or type are excluded.
  * Rows with an invalid duration are kept; the duration is treated as missing.
  * Service "-" means "not identified" and is not counted as a service.

`type` is the dataset's ground truth. It is part of the window key as specified,
so windows are label-aware; the sensitivity table shows label-blind windowing.

Run from anywhere:  python src/discover_toniot_activity_windows.py
"""
import argparse
import hashlib
import json
import shutil
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

BASE = Path(__file__).resolve().parents[1]
TONIOT_DIR = BASE / "TON_IoT" / "Processed_Network_dataset"
OUTPUT_DIR = BASE / "data" / "cyberstride"
FILES = [f"Network_dataset_{i}.csv" for i in range(1, 6)]

GAP_SECONDS = 60
SENSITIVITY_GAPS = [10, 30, 60, 120, 300, 600, 1800]

CATEGORICAL = ["src_ip", "dst_ip", "dst_port", "proto", "service", "type"]
NUMERIC = ["ts", "duration", "label"]
REQUIRED_COLUMNS = CATEGORICAL + NUMERIC

METRICS = [
    "event_count", "activity_duration", "unique_dst_ips", "unique_dst_ports",
    "unique_protocols", "unique_services",
]


def hash_rows(path):
    """64-bit hash of every complete data row, used to find exact duplicates."""
    with open(path, "rb") as handle:
        handle.readline()
        return np.fromiter(
            (
                int.from_bytes(
                    hashlib.blake2b(line.rstrip(b"\r\n"), digest_size=8).digest(),
                    "little",
                )
                for line in handle
            ),
            dtype=np.uint64,
        )


def load_file(path):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"TON_IoT file not found: {path}")

    header = pd.read_csv(path, nrows=0, encoding="utf-8-sig").columns
    missing = [c for c in REQUIRED_COLUMNS if c not in header]
    if missing:
        raise ValueError(f"{path.name}: missing required columns {missing}")

    df = pd.read_csv(
        path,
        usecols=REQUIRED_COLUMNS,
        dtype={**dict.fromkeys(CATEGORICAL, "category"), **dict.fromkeys(NUMERIC, str)},
        keep_default_na=False,
        encoding="utf-8-sig",
    )
    df["row_hash"] = hash_rows(path) if len(df) else np.array([], dtype=np.uint64)

    audit = {"file": path.name, "rows_read": len(df)}
    for column in NUMERIC:
        df[column] = pd.to_numeric(df[column], errors="coerce")
    audit["invalid_durations"] = int(df["duration"].isna().sum())

    usable = df["ts"].notna() & (df["src_ip"] != "") & (df["type"] != "")
    audit["unusable_rows_removed"] = int((~usable).sum())
    return df[usable], audit


def load_events(paths, workers=1):
    """Load all files as one timeline; return (events, preprocessing audit)."""
    paths = [Path(p) for p in paths]
    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            loaded = list(pool.map(load_file, paths))
    else:
        loaded = [load_file(p) for p in paths]

    frames = [frame for frame, _ in loaded]
    file_audits = [audit for _, audit in loaded]
    for column in CATEGORICAL:
        union = pd.api.types.union_categoricals([f[column] for f in frames]).categories
        frames = [
            f.assign(**{column: f[column].cat.set_categories(union)}) for f in frames
        ]
    events = pd.concat(
        [f.assign(file_no=np.int8(i)) for i, f in enumerate(frames)], ignore_index=True
    )

    duplicate = events["row_hash"].duplicated()
    removed = events.loc[duplicate, "file_no"].value_counts()
    for i, audit in enumerate(file_audits):
        audit["exact_duplicates_removed"] = int(removed.get(i, 0))
        audit["rows_used"] = (
            audit["rows_read"]
            - audit["unusable_rows_removed"]
            - audit["exact_duplicates_removed"]
        )
    events = events[~duplicate].drop(columns="row_hash").reset_index(drop=True)
    events.attrs["files"] = [p.name for p in paths]
    return events, {"files": file_audits}


def number_windows(events, keys, gap_seconds):
    """Return events sorted by keys and time, with a 0-based window number."""
    ordered = events.sort_values([*keys, "ts"], kind="stable")
    new = ordered["ts"].diff() > gap_seconds
    for key in keys:
        codes = ordered[key].cat.codes
        new |= codes != codes.shift()
    return ordered, new.cumsum().to_numpy() - 1


def build_windows(events, gap_seconds):
    ordered, window = number_windows(events, ["src_ip", "type"], gap_seconds)

    codes = {c: ordered[c].cat.codes for c in ["dst_ip", "dst_port", "proto", "service"]}
    unidentified = ordered["service"] == "-"
    work = pd.DataFrame({
        **codes,
        "service": codes["service"].where(~unidentified),
        "unidentified": unidentified,
        "ts": ordered["ts"],
        "flow_end": ordered["ts"] + ordered["duration"].fillna(0),
        "duration": ordered["duration"],
        "label": ordered["label"],
        "file_no": ordered["file_no"],
        "src_ip": ordered["src_ip"],
        "type": ordered["type"],
    })
    grouped = work.groupby(window, sort=False)
    if (grouped["label"].nunique() > 1).any():
        raise ValueError("A window contains one type but conflicting labels.")

    windows = grouped.agg(
        src_ip=("src_ip", "first"),
        type=("type", "first"),
        start_ts=("ts", "min"),
        end_ts=("ts", "max"),
        event_count=("ts", "size"),
        unique_dst_ips=("dst_ip", "nunique"),
        unique_dst_ports=("dst_port", "nunique"),
        unique_protocols=("proto", "nunique"),
        unique_services=("service", "nunique"),
        unidentified_service_events=("unidentified", "sum"),
        total_duration=("duration", "sum"),
        max_duration=("duration", "max"),
        last_flow_end_ts=("flow_end", "max"),
        label=("label", "first"),
        first_file=("file_no", "min"),
    )
    windows["activity_duration"] = windows["end_ts"] - windows["start_ts"]

    names = events.attrs["files"]
    pairs = pd.DataFrame({"w": window, "f": work["file_no"].to_numpy()}).drop_duplicates()
    windows["source_file"] = [names[i] for i in windows.pop("first_file")]
    windows["source_files"] = (
        pairs.sort_values(["w", "f"])
        .groupby("w")["f"]
        .agg(lambda files: "|".join(names[i] for i in files))
    )

    windows[["src_ip", "type"]] = windows[["src_ip", "type"]].astype(str)
    number = windows.groupby(["src_ip", "type"]).cumcount() + 1
    windows.insert(0, "activity_id", (
        windows["source_file"].str.removesuffix(".csv") + "_" + windows["src_ip"]
        + "_" + windows["type"] + "_" + number.astype(str)
    ))
    return windows.sort_values(
        ["type", "event_count", "unique_dst_ips", "activity_id"],
        ascending=[True, False, False, True],
    ).reset_index(drop=True)


def discover_activities(paths, gap_seconds=GAP_SECONDS, workers=1):
    events, audit = load_events(paths, workers)
    return build_windows(events, gap_seconds), audit


def summarize_distributions(windows):
    """Long-form distribution table by class, source file, and both."""
    rows = []
    for group_by in ["type", "source_file", ["source_file", "type"]]:
        for name, part in windows.groupby(group_by):
            for metric in METRICS:
                values = part[metric]
                rows.append({
                    "group_by": group_by if isinstance(group_by, str) else "+".join(group_by),
                    "group": name if isinstance(name, str) else "+".join(name),
                    "metric": metric,
                    "windows": len(values),
                    "total": values.sum(),
                    "mean": round(values.mean(), 3),
                    "min": values.min(),
                    **{f"p{q}": values.quantile(q / 100) for q in (25, 50, 75, 90, 95, 99)},
                    "max": values.max(),
                })
    return pd.DataFrame(rows)


def gap_sensitivity(events, gaps):
    """Window counts per threshold, with and without the label in the key."""
    is_scan = (events["type"] == "scanning").astype("int8")
    rows = []
    for gap in gaps:
        row = {"gap_seconds": gap}
        ordered, window = number_windows(events, ["src_ip", "type"], gap)
        info = ordered.groupby(window).agg(
            type=("type", "first"), n=("ts", "size"), a=("ts", "min"), b=("ts", "max"),
            files=("file_no", "nunique"))
        for name in ["normal", "scanning"]:
            part = info[info["type"] == name]
            row[f"{name}_windows"] = len(part)
            row[f"{name}_single_event_windows"] = int((part["n"] == 1).sum())
            row[f"{name}_median_events"] = part["n"].median()
            row[f"{name}_max_duration"] = (part["b"] - part["a"]).max()
        row["windows_crossing_files"] = int((info["files"] > 1).sum())

        ordered, window = number_windows(events, ["src_ip"], gap)
        share = is_scan.loc[ordered.index].groupby(window).agg(["mean", "size"])
        mixed = share["mean"].between(0, 1, inclusive="neither")
        row["label_blind_windows"] = len(share)
        row["label_blind_mixed_windows"] = int(mixed.sum())
        row["events_in_mixed_windows"] = int(share.loc[mixed, "size"].sum())
        rows.append(row)
    return pd.DataFrame(rows)


def preserve_existing(path):
    """Copy an existing output to archive/, stamped with its modification time."""
    path = Path(path)
    if not path.exists():
        return None
    stamp = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y%m%dT%H%M%S")
    copy = path.parent / "archive" / f"{path.stem}_{stamp}{path.suffix}"
    copy.parent.mkdir(parents=True, exist_ok=True)
    if not copy.exists():
        shutil.copy2(path, copy)
    return copy


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gap-seconds", type=float, default=GAP_SECONDS)
    parser.add_argument("--input-dir", type=Path, default=TONIOT_DIR)
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--workers", type=int, default=5, help="files read in parallel")
    args = parser.parse_args()
    if args.gap_seconds < 0:
        parser.error("--gap-seconds must not be negative")

    events, audit = load_events([args.input_dir / name for name in FILES], args.workers)
    windows = build_windows(events, args.gap_seconds)

    used = sum(f["rows_used"] for f in audit["files"])
    if windows["event_count"].sum() != used or not windows["activity_id"].is_unique:
        raise RuntimeError("Window totals do not reconcile with the rows used.")

    distributions = summarize_distributions(windows)
    sensitivity = gap_sensitivity(events, SENSITIVITY_GAPS)
    report = {
        "gap_seconds": args.gap_seconds,
        "window_key": ["src_ip", "type"],
        "random_seed": None,
        "preprocessing": audit["files"],
        "rows_used": int(used),
        "total_windows": len(windows),
        "windows_by_type": windows["type"].value_counts().to_dict(),
        "events_by_type": windows.groupby("type")["event_count"].sum().to_dict(),
        "windows_crossing_files": int(windows["source_files"].str.contains("|", regex=False).sum()),
    }

    args.output_dir.mkdir(parents=True, exist_ok=True)
    stem = args.output_dir / "toniot_activity_windows"
    outputs = {
        stem.with_suffix(".csv"): windows,
        stem.with_name("toniot_activity_distributions.csv"): distributions,
        stem.with_name("toniot_activity_gap_sensitivity.csv"): sensitivity,
    }
    report_path = stem.with_name("toniot_activity_windows_report.json")
    for path in [*outputs, report_path]:
        preserve_existing(path)
    for path, table in outputs.items():
        table.to_csv(path, index=False)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report, indent=2))
    print(sensitivity.to_string(index=False))
    print("Saved:", *[p.name for p in [*outputs, report_path]], sep="\n  ")


if __name__ == "__main__":
    main()
