import argparse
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

        # Split into contiguous sessions whenever silence exceeds max_interval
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


def main() -> None:
    parser = argparse.ArgumentParser(description="DnsTrace DNS tunneling & C2 beaconing detector")
    parser.add_argument("--log", type=Path, default=Path("data/dns.log"), help="Input DNS log path")
    parser.add_argument("--min-entropy", type=float, default=3.6, help="Minimum mean Shannon entropy")
    parser.add_argument("--min-sub-len", type=int, default=24, help="Minimum mean subdomain length")
    parser.add_argument("--max-cv", type=float, default=0.08, help="Maximum beacon inter-arrival jitter CV")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_dns_logs(args.log)
    tun_alerts = detect_dns_tunneling(records, args.min_entropy, args.min_sub_len)
    bcn_alerts = detect_c2_beaconing(records, max_cv=args.max_cv)
    elapsed = time.perf_counter() - t0
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    all_alerts = tun_alerts + bcn_alerts
    print(f"Processed {len(records):,} lines in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")
    print(f"Detections: {len(all_alerts)} total ({len(tun_alerts)} dns-tunneling, {len(bcn_alerts)} c2-beaconing)")


if __name__ == "__main__":
    main()
