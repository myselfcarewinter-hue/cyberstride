"""Write class-blind descriptions of the sampled TON_IoT activity windows.

Every number comes from the raw flows of the window. All windows share one
template. The text states what was recorded; it does not name the class, the
sample group, a verdict, an objective or an action. Addresses are given by type
only, because the same few hosts recur and would reveal the class. The real
addresses are in toniot_activity_sample.csv under the same sample_id.

Run from anywhere:  python src/describe_toniot_activity_sample.py
"""
import ipaddress
import re
from concurrent.futures import ProcessPoolExecutor

import pandas as pd

from discover_toniot_activity_windows import (
    FILES, OUTPUT_DIR, TONIOT_DIR, hash_rows, preserve_existing,
)

TEXT_COLUMNS = ["src_ip", "dst_ip", "dst_port", "proto", "service", "conn_state", "type"]
NUMBER_COLUMNS = ["ts", "duration", "src_bytes", "dst_bytes"]
LISTED = 3

# Zeek conn_state codes, worded without judgement.
CONNECTION_STATES = {
    "S0": "connection attempt with no reply seen",
    "S1": "established, no close seen",
    "SF": "established and closed",
    "REJ": "connection attempt rejected",
    "S2": "established, close attempt from the source only",
    "S3": "established, close attempt from the destination only",
    "RSTO": "established, reset by the source",
    "RSTR": "reset by the destination",
    "RSTOS0": "source sent SYN then reset, no SYN-ACK seen",
    "RSTRH": "destination sent SYN-ACK then reset, no SYN seen",
    "SH": "source sent SYN then FIN, no SYN-ACK seen",
    "SHR": "destination sent SYN-ACK then FIN, no SYN seen",
    "OTH": "traffic seen without a connection start",
}

REVEALING = re.compile(
    r"\b(normal|benign|legitimate|scan|scans|scanned|scanner|scanning|attack\w*|malicious|"
    r"suspicious|threat\w*|intrusion|recon\w*|probe\w*|probing|anomal\w*|victim\w*)\b",
    re.IGNORECASE,
)


def revealing_words(text):
    return [m.lower() for m in REVEALING.findall(text)]


def plural(count, noun):
    if count != 1:
        noun = re.sub(r"s$", "se", noun) + "s"
    return f"{count:,} {noun}"


def top(counts):
    """Largest counts first; ties broken by name so the text is reproducible."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))


def address_type(ip):
    address = ipaddress.ip_address(ip)
    # x.x.x.255 is treated as a broadcast address (assumes /24 networks).
    if address.version == 4 and ip.endswith(".255") and not address.is_multicast:
        return "broadcast"
    for kind in ["unspecified", "loopback", "multicast", "link_local", "private"]:
        if getattr(address, f"is_{kind}"):
            return kind.replace("_", "-")
    return "public"


def observe(flows):
    is_port = flows["proto"].isin(["tcp", "udp"])
    ports = flows.loc[is_port, "dst_port"].astype(int)
    service = flows["service"].map(
        {s: "+".join(sorted(s.split(";"))) for s in flows["service"].unique()})
    identified = service[service != "-"]
    return {
        "source_address_type": address_type(flows["src_ip"].iloc[0]),
        "flow_count": len(flows),
        "span_seconds": int(flows["ts"].max() - flows["ts"].min()),
        "unique_dst_ips": flows["dst_ip"].nunique(),
        "dst_type_counts": pd.Series(flows["dst_ip"].unique()).map(address_type)
                             .value_counts().to_dict(),
        "sends_to_itself": bool((flows["dst_ip"] == flows["src_ip"]).any()),
        "busiest_dst_flows": int(flows["dst_ip"].value_counts().iloc[0]),
        "unique_tcp_udp_dst_ports": ports.nunique(),
        "port_counts": ports.value_counts().to_dict(),
        "protocol_counts": flows["proto"].value_counts().to_dict(),
        "service_counts": identified.value_counts().to_dict(),
        "unidentified_service_flows": int((service == "-").sum()),
        "state_counts": flows["conn_state"].value_counts().to_dict(),
        "src_bytes": int(flows["src_bytes"].sum()),
        "dst_bytes": int(flows["dst_bytes"].sum()),
        "zero_duration_flows": int((flows["duration"] == 0).sum()),
        "longest_flow_seconds": float(flows["duration"].max()),
    }


def describe_destinations(o):
    kinds = sorted(o["dst_type_counts"].items())
    listed = kinds[0][0] if o["unique_dst_ips"] == 1 else ", ".join(f"{n:,} {k}" for k, n in kinds)
    text = f"{plural(o['unique_dst_ips'], 'destination address')} ({listed})"
    if o["sends_to_itself"]:
        text += ", including the source itself"
    if o["unique_dst_ips"] > 1:
        text += f"; the busiest destination received {plural(o['busiest_dst_flows'], 'flow')}"
    return text


def describe_ports(o):
    ranked = top(o["port_counts"])
    if not ranked:
        return "no TCP or UDP destination port"
    text = plural(len(ranked), "destination port")
    ports = sorted(o["port_counts"])
    if len(ranked) <= LISTED:
        return f"{text} ({', '.join(map(str, ports))})"
    return f"{text} between {ports[0]} and {ports[-1]}" + most_frequent(ranked, "port ")


def most_frequent(ranked, prefix):
    if ranked[0][1] == ranked[-1][1]:
        return ""
    # Name only entries that stand above the next one, so ties are not presented as leaders.
    cut = next((i for i in range(LISTED, 0, -1) if ranked[i - 1][1] > ranked[i][1]), 0)
    if not cut:
        return ""
    named = ", ".join(f"{prefix}{name} ({plural(n, 'flow')})" for name, n in ranked[:cut])
    return f", most frequent {named}"


def describe(o):
    unknown = set(o["state_counts"]) - set(CONNECTION_STATES)
    if unknown:
        raise ValueError(f"Unknown connection states: {sorted(unknown)}")

    if o["flow_count"] == 1:
        span = ""
    elif o["span_seconds"]:
        span = f" that started over {plural(o['span_seconds'], 'second')}"
    else:
        span = " that started within the same second"
    protocols = ", ".join(f"{p.upper()} {n:,}" for p, n in top(o["protocol_counts"]))
    missing = f"{plural(o['unidentified_service_flows'], 'flow')} had no identified service"
    if o["service_counts"]:
        services = ", ".join(
            f"{s} ({plural(n, 'flow')})" for s, n in top(o["service_counts"]))
        services = f"Identified services: {services}"
        services += f"; {missing}." if o["unidentified_service_flows"] else "."
    else:
        services = "No service was identified for any flow."
    states = "; ".join(
        f"{CONNECTION_STATES[s]}: {n:,}" for s, n in top(o["state_counts"]))
    if o["flow_count"] == 1:
        length = (f"The flow lasted {o['longest_flow_seconds']:,.1f} seconds."
                  if o["longest_flow_seconds"] else "The flow had a recorded duration of zero.")
    elif o["longest_flow_seconds"] > 0:
        length = (f"{plural(o['zero_duration_flows'], 'flow')} had a recorded duration of zero, "
                  f"and the longest single flow lasted {o['longest_flow_seconds']:,.1f} seconds.")
    else:
        length = "Every flow had a recorded duration of zero."

    return " ".join([
        f"A host with {'an' if o['source_address_type'][0] in 'aeiou' else 'a'} "
        f"{o['source_address_type']} address was the recorded source of "
        f"{plural(o['flow_count'], 'network flow')}{span}.",
        f"Destinations: {describe_destinations(o)}; {describe_ports(o)}.",
        f"Flows by protocol: {protocols}.",
        services,
        f"Connection states (flows): {states}.",
        f"Recorded payload: {plural(o['src_bytes'], 'byte')} from the source and "
        f"{plural(o['dst_bytes'], 'byte')} from the destinations.",
        length,
    ])


def build_descriptions(sample, flows):
    rows = []
    by_window = dict(list(flows.groupby(["src_ip", "type"])))
    for w in sample.itertuples():
        host = by_window[(w.src_ip, w.type)]
        part = host[host["ts"].between(w.start_ts, w.end_ts)]
        if len(part) != w.event_count:
            raise RuntimeError(
                f"{w.sample_id}: found {len(part)} flows, the sample records {w.event_count}.")
        observed = observe(part)
        text = describe(observed)
        if revealing_words(text):
            raise RuntimeError(f"{w.sample_id}: revealing wording {revealing_words(text)}")
        rows.append({
            "sample_id": w.sample_id,
            "incident_description": text,
            **{k: v for k, v in observed.items() if not isinstance(v, dict)},
        })
    return pd.DataFrame(rows)


def load_part(args):
    """args: (path, windows) or (path, windows, additional text columns)."""
    path, windows, *extra = args
    text_columns = TEXT_COLUMNS + (list(extra[0]) if extra else [])
    frame = pd.read_csv(
        path, usecols=text_columns + NUMBER_COLUMNS,
        dtype={**dict.fromkeys(text_columns, "category"), **dict.fromkeys(NUMBER_COLUMNS, str)},
        keep_default_na=False, encoding="utf-8-sig")
    for column in NUMBER_COLUMNS:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    frame["row_hash"] = hash_rows(path)
    keep = pd.Series(False, index=frame.index)
    for ip, kind, start, end in windows:
        keep |= (frame["src_ip"] == ip) & (frame["type"] == kind) & frame["ts"].between(start, end)
    frame = frame[keep].astype(dict.fromkeys(text_columns, str))
    unreadable = [c for c in NUMBER_COLUMNS if frame[c].isna().any()]
    if unreadable:
        raise ValueError(f"{path}: non-numeric values in a sampled window: {unreadable}")
    return frame


def main():
    sample = pd.read_csv(OUTPUT_DIR / "toniot_activity_sample.csv")
    windows = list(sample[["src_ip", "type", "start_ts", "end_ts"]].itertuples(index=False, name=None))
    with ProcessPoolExecutor(max_workers=5) as pool:
        parts = pool.map(load_part, [(TONIOT_DIR / name, windows) for name in FILES])
        flows = pd.concat(parts, ignore_index=True)
    # Same rule as window discovery: only rows identical in every column are duplicates.
    flows = flows[~flows["row_hash"].duplicated()]

    descriptions = build_descriptions(sample, flows)
    output = OUTPUT_DIR / "toniot_activity_descriptions.csv"
    preserve_existing(output)
    descriptions.to_csv(output, index=False)
    print(f"Descriptions: {len(descriptions)} from {len(flows):,} flows")
    print(f"Saved: {output.name}")


if __name__ == "__main__":
    main()
