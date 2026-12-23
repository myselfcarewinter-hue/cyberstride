"""Recommend an AI modality for each activity window in saved Zeek logs.

  python src/recommend_from_zeek.py path/to/zeek_logs
  python src/recommend_from_zeek.py path/to/conn.log --output-dir results

Give a folder to read conn logs together with any dns, http, ssl and weird logs, which supply
the text for the Input Trust check. Give a single conn log to use connection records only.
Tab-separated and JSON logs are read, also when gzipped or rotated.

A window is a run of connections from one source address whose start times are at most
60 seconds apart. Scoring uses evidence_task_rules.json, exactly as for the datasets.
Actions are only proposed; nothing is ever executed.
"""
import argparse
import gzip
import json
import re
from collections import defaultdict
from pathlib import Path

import pandas as pd

from discover_toniot_activity_windows import (
    GAP_SECONDS, OUTPUT_DIR, number_windows, preserve_existing,
)
from score_evidence_based import build_audit_records, load_rules, score, toniot_features

CONN_FIELDS = {
    "uid": "uid", "ts": "ts", "id.orig_h": "src_ip", "id.resp_h": "dst_ip", "id.resp_p": "dst_port",
    "proto": "proto", "orig_bytes": "src_bytes", "resp_bytes": "dst_bytes", "conn_state": "conn_state",
}
# Text that a remote party can control.
TEXT_FIELDS = {
    "dns": ["query"],
    "http": ["host", "uri", "referrer", "user_agent"],
    "ssl": ["server_name", "subject", "issuer"],
    "weird": ["addl"],
}
_ESCAPED = re.compile(rb"\\x([0-9a-fA-F]{2})")


def find_logs(folder, kind):
    """Current and rotated logs of one kind. conn-summary.log is a different kind."""
    pattern = re.compile(rf"{kind}\.(.+\.)?log(\.gz)?")
    return sorted(p for p in Path(folder).iterdir() if pattern.fullmatch(p.name))


def _unescape(text):
    if "\\x" not in text:
        return text
    raw = _ESCAPED.sub(lambda m: bytes([int(m[1], 16)]), text.encode("utf-8"))
    return raw.decode("utf-8", "replace")


def read_log(path, wanted):
    """Yield one tuple per record with the wanted fields; unset fields are ''."""
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    separator, unset, empty, positions = "\t", "-", "(empty)", None
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="\n") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("{"):
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path.name}, line {number}: invalid JSON.") from error
                yield tuple("" if record.get(f) is None else str(record[f]) for f in wanted)
            elif line.startswith("#"):
                if line.startswith("#separator"):
                    separator = _unescape(line.split(" ", 1)[1])
                    continue
                name, *values = line.split(separator)
                if name == "#unset_field":
                    unset = values[0]
                elif name == "#empty_field":
                    empty = values[0]
                elif name == "#fields":
                    positions = [values.index(f) if f in values else None for f in wanted]
                    width = len(values)
            else:
                if positions is None:
                    raise ValueError(f"{path.name} is not a Zeek log: it has no #fields line.")
                values = line.split(separator)
                if len(values) != width:
                    raise ValueError(f"{path.name}, line {number}: expected {width} fields, found {len(values)}.")
                row = ("" if p is None else values[p] for p in positions)
                yield tuple("" if v in (unset, empty) else _unescape(v) for v in row)


def _seconds(values):
    """Epoch seconds, or ISO 8601 times as some Zeek JSON logs have."""
    seconds = pd.to_numeric(values, errors="coerce")
    other = seconds.isna() & (values != "")
    if other.any():
        times = pd.to_datetime(values[other], utc=True, errors="coerce", format="ISO8601")
        seconds[other] = (times - pd.Timestamp(0, tz="UTC")).dt.total_seconds()
    return seconds.astype(float)


def load_connections(paths):
    """Return (connections, counts)."""
    rows = [row for path in paths for row in read_log(path, list(CONN_FIELDS))]
    frame = pd.DataFrame(rows, columns=list(CONN_FIELDS.values()), dtype=str)
    absent = [zeek for zeek, name in CONN_FIELDS.items() if len(frame) and (frame[name] == "").all()]
    essential = [f for f in absent if f in ("ts", "id.orig_h", "id.resp_h", "proto", "conn_state")]
    if essential:
        raise ValueError(f"The connection log has no values for: {', '.join(essential)}")

    # Overlapping rotated logs can repeat a connection. Its uid identifies it.
    duplicate = (frame["uid"] != "") & frame["uid"].duplicated()
    counts = {"connections_read": len(frame), "duplicates_removed": int(duplicate.sum())}
    frame = frame[~duplicate].copy()

    frame["ts"] = _seconds(frame["ts"])
    usable = frame["ts"].notna() & (frame["src_ip"] != "") & (frame["dst_ip"] != "")
    counts["unusable_removed"] = int((~usable).sum())
    frame = frame[usable].reset_index(drop=True)
    counts["connections_used"] = len(frame)

    frame["proto"] = frame["proto"].str.lower()
    for column in ["src_bytes", "dst_bytes"]:  # unset means Zeek recorded no payload size
        frame[column] = pd.to_numeric(frame[column], errors="coerce").fillna(0)
    frame["conn_state"] = frame["conn_state"].replace("", "OTH")
    return frame, counts


def load_text(folder, window_of):
    """Remote-controlled text per window, linked through the connection uid."""
    text = defaultdict(lambda: defaultdict(set))
    read, unmatched = [], 0
    for kind, fields in TEXT_FIELDS.items():
        paths = find_logs(folder, kind)
        if paths:
            read.append(kind)
        for path in paths:
            for uid, *values in read_log(path, ["uid", *fields]):
                if not any(values):
                    continue
                if uid not in window_of:
                    unmatched += 1
                    continue
                for field, value in zip(fields, values):
                    if value:
                        text[window_of[uid]][f"{kind}_{field}"].add(value)
    return text, {"text_logs_read": read, "text_records_without_connection": unmatched}


def recommend_logs(source, gap_seconds=GAP_SECONDS):
    """Return (one decision per activity window, summary)."""
    source = Path(source)
    paths = find_logs(source, "conn") if source.is_dir() else [source]
    if not paths:
        raise ValueError(f"No conn.log was found in {source}")
    connections, summary = load_connections(paths)
    if connections.empty:
        raise ValueError("No usable connections were found in the log.")

    ordered, numbers = number_windows(
        connections.astype({"src_ip": "category"}), ["src_ip"], gap_seconds)
    ordered = ordered.assign(src_ip=ordered["src_ip"].astype(str), window=numbers)
    text, text_summary = {}, {"text_logs_read": [], "text_records_without_connection": 0}
    if source.is_dir():
        text, text_summary = load_text(source, dict(zip(ordered["uid"], ordered["window"])))

    rules = load_rules()
    rows = []
    for number, flows in ordered.groupby("window", sort=False):
        fields = {k: sorted(v) for k, v in text[number].items()} if number in text else {}
        rows.append({
            "src_ip": flows["src_ip"].iloc[0], "start_ts": flows["ts"].min(), "end_ts": flows["ts"].max(),
            **toniot_features(flows, rules["outcome_min_share"]), "free_text": json.dumps(fields),
        })
    frame = pd.DataFrame(rows).sort_values(["start_ts", "src_ip"], kind="stable")
    frame.insert(0, "incident_id", [f"ZEEK-{i:05d}" for i in range(1, len(frame) + 1)])
    result = score(frame, rules)

    summary = {
        **summary, **text_summary,
        "rules_version": rules["version"], "gap_seconds": gap_seconds, "activity_windows": len(result),
        "modalities": result["recommended_modality"].value_counts().to_dict(),
        "needs_human_approval": int(result["incident_approval_required"].sum()),
        "needs_evidence_review": int(result["incident_evidence_review_required"].sum()),
        "validation_status": "not independently validated",
    }
    return result, summary


def save(result, summary, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    records = build_audit_records(result, load_rules())
    for record, row in zip(records, result.to_dict("records")):
        record["source"] = {k: row[k] for k in ["src_ip", "start_ts", "end_ts"]}
    files = {name: output_dir / name for name in ["decisions.csv", "audit_trail.json", "summary.json"]}
    for path in files.values():
        preserve_existing(path)
    result.to_csv(files["decisions.csv"], index=False)
    files["audit_trail.json"].write_text(json.dumps(records, indent=1), encoding="utf-8")
    files["summary.json"].write_text(json.dumps(summary, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", type=Path, help="folder of Zeek logs, or one conn log")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR / "zeek")
    args = parser.parse_args()
    try:
        result, summary = recommend_logs(args.source)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Could not process the logs: {error}")
    save(result, summary, args.output_dir)

    print(json.dumps(summary, indent=2))
    if not summary["text_logs_read"]:
        print("\nNo dns, http, ssl or weird logs were read, so text was not checked for injection.")
    print(f"\nSaved to {args.output_dir}")


if __name__ == "__main__":
    main()
