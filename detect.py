import argparse
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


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


def main() -> None:
    parser = argparse.ArgumentParser(description="DnsTrace DNS tunneling & C2 beaconing detector")
    parser.add_argument("--log", type=Path, default=Path("data/dns.log"), help="Input DNS log path")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_dns_logs(args.log)
    elapsed = time.perf_counter() - t0
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    print(f"Parsed {len(records):,} DNS records in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")


if __name__ == "__main__":
    main()
