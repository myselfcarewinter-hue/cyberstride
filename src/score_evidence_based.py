"""CyberSTRIDE v2: evidence-based tasks, scoring and governance for both datasets.

Features -> tasks (evidence_task_rules.json) -> R/T/S/D/SR -> weighted complexity
-> modality and capability rules (modality_rules.json) -> actions and risk
(action_risk_rules.json) -> approval and evidence review -> audit trail.

Labels are carried to the output for comparison only and are never read by a rule.
v1 outputs are not modified. Results are written to data/cyberstride/v2/.

Run from anywhere:  python src/score_evidence_based.py
"""
import contextlib
import io
import json
from concurrent.futures import ProcessPoolExecutor

import pandas as pd

import approval_gate
import generate_audit_trail
import generate_proposed_actions as actions_module
import recommend_modality
from describe_toniot_activity_sample import address_type, load_part
from discover_toniot_activity_windows import FILES, OUTPUT_DIR, TONIOT_DIR, preserve_existing
from injection_detector import detect_injection

V2_DIR = OUTPUT_DIR / "v2"
DIMENSIONS = ["R", "T", "S", "D", "SR"]
FEATURES = [
    "flow_count", "unique_dst_ips", "unique_ports", "public_addresses", "outcome_types",
    "answering_destinations", "two_way_payload",
]
FREE_TEXT = [
    "dns_query", "http_uri", "http_referrer", "http_user_agent", "ssl_subject", "ssl_issuer",
    "weird_addl",
]
OUTCOMES = {
    **dict.fromkeys(["S1", "SF", "S2", "S3", "RSTO", "RSTR"], "answered"),
    **dict.fromkeys(["S0", "SH", "RSTOS0"], "unanswered"),
    "REJ": "refused",
    **dict.fromkeys(["OTH", "RSTRH", "SHR"], "unclear"),
}


def load_rules():
    return json.loads((OUTPUT_DIR / "evidence_task_rules.json").read_text(encoding="utf-8"))


def toniot_features(flows, outcome_min_share):
    outcome = flows["conn_state"].map(OUTCOMES)
    if outcome.isna().any():
        unknown = sorted(flows.loc[outcome.isna(), "conn_state"].unique())
        raise ValueError(f"Unknown connection state in flows: {unknown}")
    addresses = set(flows["dst_ip"]) | set(flows["src_ip"])
    ports = flows.loc[flows["proto"].isin(["tcp", "udp"]), "dst_port"]
    return {
        "flow_count": len(flows),
        "unique_dst_ips": flows["dst_ip"].nunique(),
        "unique_ports": ports.nunique(),
        "public_addresses": sum(address_type(ip) == "public" for ip in addresses),
        "outcome_types": int((outcome.value_counts(normalize=True) >= outcome_min_share).sum()),
        "answering_destinations": flows.loc[outcome == "answered", "dst_ip"].nunique(),
        "two_way_payload": int(((flows["src_bytes"] > 0) & (flows["dst_bytes"] > 0)).any()),
    }


def cic_features(row):
    """Each CIC-IDS2017 record is one flow. It has no address or service field."""
    return {
        "flow_count": 1,
        "unique_dst_ips": 1,
        "unique_ports": 1,
        "public_addresses": 0,
        "outcome_types": 1,
        "answering_destinations": int(row["Total Backward Packets"] > 0),
        "two_way_payload": int(row["Total Length of Fwd Packets"] > 0
                               and row["Total Length of Bwd Packets"] > 0),
    }


def derive_tasks(features, rules):
    tasks = []
    for rule in rules["tasks"]:
        (mode, conditions), = rule["when"].items()
        unknown = [c["feature"] for c in conditions if c["feature"] not in FEATURES]
        if unknown:
            raise ValueError(f"{rule['id']} uses features that are not evidence: {unknown}")
        met = [features[c["feature"]] >= c["min"] for c in conditions]
        if {"any": any, "all": all}[mode](met):
            tasks.append(rule)
    return tasks


def aggregate(tasks, method="max"):
    result = {}
    for d in DIMENSIONS:
        values = [t["scores"][d] for t in tasks]
        mean = sum(values) / len(values)
        result[d] = {"max": max(values), "mean": mean, "max70_mean30": 0.7 * max(values) + 0.3 * mean}[method]
    return result


def complexity(scores, weights):
    return round(sum(weights[d] * scores[d] for d in DIMENSIONS), 2)


def recommend(frame):
    rules = json.loads(recommend_modality.RULES_FILE.read_text(encoding="utf-8"))
    return recommend_modality.recommend_modalities(frame, rules)


def input_trust(free_text):
    """0: sensor-measured values only. 1: text a remote party can control. 2: injection found."""
    fields = {k: v for k, v in json.loads(free_text).items() if v}
    details, patterns = [], []
    for field, values in fields.items():
        hits = sorted({p for v in values for p in detect_injection(v)[1]})
        patterns += hits
        details.append({"field": field, "distinct_values": len(values), "it_score": 2 if hits else 1,
                        "injection_detected": bool(hits), "detected_patterns": hits})
    if fields and not patterns:
        # Instructions may be split between values or fields. Only short sets are joined.
        joined = " ".join(v for values in fields.values() for v in values[:50])
        hits = detect_injection(joined)[1]
        if hits:
            patterns += hits
            details.append({"field": "+".join(fields), "distinct_values": None, "it_score": 2,
                            "injection_detected": True, "detected_patterns": hits})
    score = 2 if patterns else int(bool(fields))
    return {"input_trust_score": score, "injection_detected": bool(patterns),
            "input_trust_details": json.dumps(details)}


def score(frame, rules):
    lookup = actions_module.create_action_lookup(actions_module.load_rules())
    rows = []
    for row in frame.to_dict("records"):
        tasks = derive_tasks(row, rules)
        scores = aggregate(tasks)
        names = list(dict.fromkeys(a for t in tasks for a in t["actions"]))
        actions = [actions_module.get_action(name, lookup) for name in names]
        rows.append({
            **row,
            **input_trust(row["free_text"]),
            "subtasks": json.dumps([t["task"] for t in tasks]),
            "task_ids": "|".join(t["id"] for t in tasks),
            "subtask_scores": json.dumps([{"task": t["id"], **t["scores"]} for t in tasks]),
            **{f"{d}_score": scores[d] for d in DIMENSIONS},
            "complexity_score": complexity(scores, rules["weights"]),
            "proposed_actions": json.dumps(actions),
            "action_risk": max(a["risk"] for a in actions),
        })
    with contextlib.redirect_stdout(io.StringIO()):
        result = approval_gate.apply_approval_gate(recommend(pd.DataFrame(rows)))
        approval_gate.validate_output(result)
    return result.drop(columns="free_text")


def build_audit_records(result, rules):
    records = [generate_audit_trail.create_audit_record(r) for _, r in result.iterrows()]
    for record, row in zip(records, result.to_dict("records")):
        del record["source_incident"]  # the label plays no part in the decision
        record["tasks"] = json.loads(row["subtask_scores"])
        record["rules_version"] = rules["version"]
    with contextlib.redirect_stdout(io.StringIO()):
        generate_audit_trail.validate_audit_trail(records)
    return records


def load_toniot(rules):
    sample = pd.read_csv(OUTPUT_DIR / "toniot_activity_sample.csv")
    windows = list(sample[["src_ip", "type", "start_ts", "end_ts"]].itertuples(index=False, name=None))
    with ProcessPoolExecutor(max_workers=5) as pool:
        flows = pd.concat(pool.map(load_part, [(TONIOT_DIR / f, windows, FREE_TEXT) for f in FILES]),
                          ignore_index=True)
    flows = flows[~flows["row_hash"].duplicated()]
    by_host = dict(list(flows.groupby(["src_ip", "type"])))
    rows = []
    for w in sample.itertuples():
        host = by_host[(w.src_ip, w.type)]
        part = host[host["ts"].between(w.start_ts, w.end_ts)]
        if len(part) != w.event_count:
            raise RuntimeError(f"{w.sample_id}: flow count differs from the sample.")
        text = {c: sorted(set(part[c]) - {"-", "", "0"}) for c in FREE_TEXT}
        rows.append({"incident_id": w.sample_id, "group": w.sample_group, "label_type": w.type,
                     "sampling_weight": w.sampling_weight,
                     **toniot_features(part, rules["outcome_min_share"]), "free_text": json.dumps(text)})
    return pd.DataFrame(rows)


def load_cic():
    pilot = pd.read_csv(OUTPUT_DIR / "annotation_modality.csv")
    return pd.DataFrame([
        {"incident_id": r["incident_id"], "group": r["Label"], "label_type": r["Label"],
         "v1_modality": r["recommended_modality"], **cic_features(r), "free_text": "{}"}
        for r in pilot.to_dict("records")])


def main():
    rules = load_rules()
    V2_DIR.mkdir(parents=True, exist_ok=True)
    for name, frame in [("toniot", load_toniot(rules)), ("cicids2017", load_cic())]:
        result = score(frame, rules)
        records = build_audit_records(result, rules)
        table, trail = V2_DIR / f"{name}_decisions.csv", V2_DIR / f"{name}_audit_trail.json"
        for path in (table, trail):
            preserve_existing(path)
        result.to_csv(table, index=False)
        trail.write_text(json.dumps(records, indent=1), encoding="utf-8")
        print(f"\n{name}: {len(result)} incidents")
        print(pd.crosstab(result["group"], result["recommended_modality"]).to_string())


if __name__ == "__main__":
    main()
