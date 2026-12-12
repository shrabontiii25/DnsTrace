import argparse
import csv
import json
import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from entropy import extract_subdomain, shannon_entropy


@dataclass(slots=True)
class DnsRecord:
    ts: datetime
    src_ip: str
    resolver_ip: str
    qtype: str
    domain: str
    rcode: str


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def extract_base_domain(domain: str) -> str:
    parts = domain.strip(".").split(".")
    if len(parts) <= 2:
        return domain.strip(".")
    return ".".join(parts[-2:])


def parse_dns_logs(log_path: Path) -> list[DnsRecord]:
    records: list[DnsRecord] = []
    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ts_str, src_ip, resolver_ip, qtype, domain, rcode = line.split()
            records.append(
                DnsRecord(parse_ts(ts_str), src_ip, resolver_ip, qtype, domain, rcode)
            )
    return records


def detect_dns_tunneling(
    records: list[DnsRecord],
    min_entropy: float = 3.6,
    min_sub_len: int = 24,
    min_queries: int = 15,
    window_seconds: int = 600,
) -> list[dict]:
    """Flag (src_ip, base_domain) pairs emitting bursts of long, high-entropy subdomains."""
    window = timedelta(seconds=window_seconds)
    flows: dict[str, deque[tuple[datetime, int, float]]] = defaultdict(deque)
    active_alerts: dict[str, dict] = {}
    alerts: list[dict] = []

    for rec in records:
        sub = extract_subdomain(rec.domain)
        if not sub:
            continue

        entity = f"{rec.src_ip}->{extract_base_domain(rec.domain)}"
        q = flows[entity]
        q.append((rec.ts, len(sub), shannon_entropy(sub)))
        while q and (rec.ts - q[0][0]) > window:
            q.popleft()

        if len(q) >= min_queries:
            avg_len = sum(item[1] for item in q) / len(q)
            avg_ent = sum(item[2] for item in q) / len(q)
            if avg_len >= min_sub_len and avg_ent >= min_entropy:
                existing = active_alerts.get(entity)
                if existing and (rec.ts - existing["_last_dt"]) <= window:
                    existing["end_time"] = rec.ts
                    existing["_last_dt"] = rec.ts
                    existing["query_count"] += 1
                else:
                    alert = {
                        "type": "dns_tunneling",
                        "entity": entity,
                        "start_time": q[0][0],
                        "end_time": rec.ts,
                        "_last_dt": rec.ts,
                        "query_count": len(q),
                        "avg_entropy": round(avg_ent, 2),
                    }
                    active_alerts[entity] = alert
                    alerts.append(alert)

    for a in alerts:
        a.pop("_last_dt", None)
    return alerts


def detect_c2_beaconing(
    records: list[DnsRecord],
    min_beacons: int = 15,
    min_interval: float = 15.0,
    max_interval: float = 300.0,
    max_cv: float = 0.08,
) -> list[dict]:
    """Flag periodic DNS queries whose inter-arrival coefficient of variation (std/mean) <= max_cv."""
    timestamps_by_pair: dict[str, list[datetime]] = defaultdict(list)
    for rec in records:
        timestamps_by_pair[f"{rec.src_ip}->{rec.domain}"].append(rec.ts)

    alerts: list[dict] = []
    for entity, times in timestamps_by_pair.items():
        if len(times) < min_beacons:
            continue

        sessions: list[list[datetime]] = [[times[0]]]
        for ts in times[1:]:
            gap = (ts - sessions[-1][-1]).total_seconds()
            if gap <= max_interval:
                sessions[-1].append(ts)
            else:
                sessions.append([ts])

        for session in sessions:
            if len(session) < min_beacons:
                continue
            deltas = [
                (session[i] - session[i - 1]).total_seconds()
                for i in range(1, len(session))
            ]
            mean_dt = sum(deltas) / len(deltas)
            if not (min_interval <= mean_dt <= max_interval):
                continue

            variance = sum((d - mean_dt) ** 2 for d in deltas) / len(deltas)
            cv = math.sqrt(variance) / mean_dt
            if cv <= max_cv:
                alerts.append(
                    {
                        "type": "c2_beaconing",
                        "entity": entity,
                        "start_time": session[0],
                        "end_time": session[-1],
                        "beacon_count": len(session),
                        "mean_interval_sec": round(mean_dt, 1),
                        "jitter_cv": round(cv, 4),
                    }
                )

    return alerts


def intervals_overlap(
    a_start: datetime,
    a_end: datetime,
    b_start: datetime,
    b_end: datetime,
    tolerance_sec: int = 60,
) -> bool:
    tol = timedelta(seconds=tolerance_sec)
    return (a_start - tol) <= b_end and (b_start - tol) <= a_end


def evaluate(alerts: list[dict], ground_truth: list[dict]) -> dict:
    """Match detected alerts against ground-truth incidents and compute metrics."""
    matched_gt: set[int] = set()
    tp = 0
    fp = 0

    for alert in alerts:
        match_idx = None
        for idx, gt in enumerate(ground_truth):
            if idx in matched_gt:
                continue
            if alert["type"] != gt["type"] or alert["entity"] != gt["entity"]:
                continue
            gt_start = parse_ts(gt["start_time"])
            gt_end = parse_ts(gt["end_time"])
            if intervals_overlap(alert["start_time"], alert["end_time"], gt_start, gt_end):
                match_idx = idx
                break

        if match_idx is not None:
            matched_gt.add(match_idx)
            tp += 1
        else:
            fp += 1

    fn = len(ground_truth) - len(matched_gt)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def run_sweep(records: list[DnsRecord], ground_truth: list[dict]) -> None:
    """Evaluate precision/recall tradeoffs across entropy, subdomain length, and beacon jitter settings."""
    configs = [
        (2.5, 8, 0.45),
        (3.2, 12, 0.20),
        (3.6, 24, 0.08),
        (4.0, 32, 0.04),
        (4.5, 45, 0.01),
    ]

    print("\n=== Threshold Sensitivity Sweep ===")
    print("| Min Entropy | Min Sub Len | Max Jitter CV | TP | FP | FN | Precision | Recall | F1 |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for ent, sub_len, cv in configs:
        alerts = detect_dns_tunneling(records, min_entropy=ent, min_sub_len=sub_len) + detect_c2_beaconing(
            records, max_cv=cv
        )
        m = evaluate(alerts, ground_truth)
        print(
            f"| {ent:.1f} bits | {sub_len} chars | {cv:.2f} | "
            f"{m['tp']} | {m['fp']} | {m['fn']} | "
            f"{m['precision']:.1%} | {m['recall']:.1%} | {m['f1']:.1%} |"
        )



def serialize_alerts(alerts: list[dict]) -> list[dict]:
    """Convert internal alert dicts into JSON/CSV-ready records with ISO-8601 strings."""
    serialized: list[dict] = []
    for idx, alert in enumerate(alerts, start=1):
        serialized.append(
            {
                "alert_id": f"ALT-{idx:03d}",
                "type": alert["type"],
                "entity": alert["entity"],
                "start_time": alert["start_time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end_time": alert["end_time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                "query_count": alert.get("query_count", ""),
                "avg_entropy": alert.get("avg_entropy", ""),
                "beacon_count": alert.get("beacon_count", ""),
                "mean_interval_sec": alert.get("mean_interval_sec", ""),
                "jitter_cv": alert.get("jitter_cv", ""),
            }
        )
    return serialized



def export_alerts(alerts: list[dict], out_path: Path, fmt: str) -> None:
    """Write structured alerts to disk as JSON or CSV."""
    rows = serialize_alerts(alerts)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        out_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    else:
        fieldnames = [
            "alert_id",
            "type",
            "entity",
            "start_time",
            "end_time",
            "query_count",
            "avg_entropy",
            "beacon_count",
            "mean_interval_sec",
            "jitter_cv",
        ]
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="DnsTrace DNS tunneling & C2 beaconing detector")
    parser.add_argument("--log", type=Path, default=Path("data/dns.log"), help="Input DNS log path")
    parser.add_argument("--key", type=Path, default=Path("data/ground_truth.json"), help="Ground truth JSON path")
    parser.add_argument("--min-entropy", type=float, default=3.6, help="Minimum mean Shannon entropy")
    parser.add_argument("--min-sub-len", type=int, default=24, help="Minimum mean subdomain length")
    parser.add_argument("--max-cv", type=float, default=0.08, help="Maximum beacon inter-arrival jitter CV")
    parser.add_argument("--sweep", action="store_true", help="Run threshold sensitivity sweep")
    parser.add_argument("--alerts-out", type=Path, default=None, help="Optional path to export alerts")
    parser.add_argument("--alert-format", choices=["json", "csv"], default="json", help="Alert export format")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_dns_logs(args.log)
    tun_alerts = detect_dns_tunneling(records, args.min_entropy, args.min_sub_len)
    bcn_alerts = detect_c2_beaconing(records, max_cv=args.max_cv)
    elapsed = time.perf_counter() - t0

    all_alerts = tun_alerts + bcn_alerts
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    print(f"Processed {len(records):,} lines in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")
    print(f"Detections: {len(all_alerts)} total ({len(tun_alerts)} dns-tunneling, {len(bcn_alerts)} c2-beaconing)")
    if args.alerts_out:
        export_alerts(all_alerts, args.alerts_out, args.alert_format)
        print(f"Exported {len(all_alerts)} alerts ({args.alert_format.upper()}) -> {args.alerts_out}")

    if args.key.exists():
        ground_truth = json.loads(args.key.read_text(encoding="utf-8"))
        metrics = evaluate(all_alerts, ground_truth)
        print(
            f"Evaluation -> TP: {metrics['tp']} | FP: {metrics['fp']} | FN: {metrics['fn']} | "
            f"Precision: {metrics['precision']:.1%} | Recall: {metrics['recall']:.1%} | F1: {metrics['f1']:.1%}"
        )
        if args.sweep:
            run_sweep(records, ground_truth)


if __name__ == "__main__":
    main()
