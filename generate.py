import argparse
import json
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path
from entropy import DNS_RESOLVER, INTERNAL_HOSTS

NORMAL_DOMAINS = [
    "github.com",
    "api.github.com",
    "slack.com",
    "login.microsoftonline.com",
    "pypi.org",
    "www.google.com",
    "stackoverflow.com",
    "zoom.us",
    "docs.python.org",
    "calendar.google.com",
]

CDN_BASES = [
    "cloudfront.net",
    "amazonaws.com",
    "akamaihd.net",
]

POLL_DOMAINS = [
    "security.ubuntu.com",
    "ocsp.digicert.com",
    "time.cloudflare.com",
]


def fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_normal_dns(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    count: int,
) -> list[tuple[datetime, str, str, str, str, str]]:
    """Generate realistic enterprise DNS traffic, CDN hash subdomains, and routine OS polling."""
    events: list[tuple[datetime, str, str, str, str, str]] = []
    step = span_seconds / max(1, count)
    cursor = base_time
    hex_chars = "0123456789abcdef"

    while len(events) < count:
        cursor += timedelta(seconds=rng.uniform(0.2 * step, 1.8 * step))
        src_ip = rng.choice(INTERNAL_HOSTS)
        roll = rng.random()

        if roll < 0.12:
            # Benign CDN/cloud subdomain with short random hex identifier
            label_len = rng.randint(10, 14)
            label = "".join(rng.choice(hex_chars) for _ in range(label_len))
            domain = f"{label}.{rng.choice(CDN_BASES)}"
            qtype = "A"
        elif roll < 0.18:
            # Routine OS/certificate polling
            domain = rng.choice(POLL_DOMAINS)
            qtype = "A"
        else:
            domain = rng.choice(NORMAL_DOMAINS)
            qtype = rng.choice(["A", "A", "AAAA"])

        rcode = "NXDOMAIN" if rng.random() < 0.015 else "NOERROR"
        events.append((cursor, src_ip, DNS_RESOLVER, qtype, domain, rcode))

    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="DnsTrace synthetic DNS log generator")
    parser.add_argument("--lines", type=int, default=10000, help="Total DNS log lines to generate")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    parser.add_argument("--log-out", type=Path, default=Path("data/dns.log"), help="Output DNS log path")
    parser.add_argument("--key-out", type=Path, default=Path("data/ground_truth.json"), help="Output answer key path")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    base_time = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
    span_seconds = 24 * 3600

    events = generate_normal_dns(rng, base_time, span_seconds, args.lines)
    events.sort(key=lambda e: e[0])

    args.log_out.parent.mkdir(parents=True, exist_ok=True)
    with args.log_out.open("w", encoding="utf-8") as f:
        for dt, src, dst, qtype, domain, rcode in events:
            f.write(f"{fmt_ts(dt)} {src} {dst} {qtype} {domain} {rcode}\n")

    with args.key_out.open("w", encoding="utf-8") as f:
        json.dump([], f, indent=2)

    print(f"Generated {len(events):,} normal DNS lines -> {args.log_out}")


if __name__ == "__main__":
    main()
