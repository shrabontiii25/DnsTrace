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

TUNNEL_DOMAINS = [
    "c2-sync.org",
    "cdn-metrics.xyz",
    "ns1-update.net",
    "telemetry-edge.io",
]

BEACON_DOMAINS = [
    "api-telemetry.info",
    "edge-health.biz",
    "sync-gateway.co",
    "cloud-heartbeat.net",
]


def fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def inject_dns_tunneling(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    tunnel_attacks: int,
) -> tuple[list[tuple[datetime, str, str, str, str, str]], list[dict]]:
    """Inject high-entropy encoded subdomain bursts simulating DNS data exfiltration."""
    events: list[tuple[datetime, str, str, str, str, str]] = []
    ground_truth: list[dict] = []
    alphabet = string.ascii_lowercase + string.digits

    for i in range(1, tunnel_attacks + 1):
        src_ip = INTERNAL_HOSTS[(i - 1) % len(INTERNAL_HOSTS)]
        base_domain = TUNNEL_DOMAINS[(i - 1) % len(TUNNEL_DOMAINS)]
        cursor = base_time + timedelta(seconds=rng.randint(300, span_seconds - 1800))
        query_count = rng.randint(25, 45)
        qtype = rng.choice(["TXT", "A"])

        query_times: list[datetime] = []
        for _ in range(query_count):
            cursor += timedelta(seconds=rng.randint(1, 4))
            payload_len = rng.randint(36, 52)
            payload = "".join(rng.choice(alphabet) for _ in range(payload_len))
            events.append((cursor, src_ip, DNS_RESOLVER, qtype, f"{payload}.{base_domain}", "NOERROR"))
            query_times.append(cursor)

        ground_truth.append(
            {
                "id": f"TUN-{i:03d}",
                "type": "dns_tunneling",
                "entity": f"{src_ip}->{base_domain}",
                "start_time": fmt_ts(query_times[0]),
                "end_time": fmt_ts(query_times[-1]),
                "query_count": query_count,
            }
        )

    return events, ground_truth


def inject_c2_beaconing(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    beacon_attacks: int,
) -> tuple[list[tuple[datetime, str, str, str, str, str]], list[dict]]:
    """Inject periodic DNS C2 check-ins with low inter-arrival jitter."""
    events: list[tuple[datetime, str, str, str, str, str]] = []
    ground_truth: list[dict] = []

    for i in range(1, beacon_attacks + 1):
        src_ip = INTERNAL_HOSTS[(i + 5) % len(INTERNAL_HOSTS)]
        c2_domain = BEACON_DOMAINS[(i - 1) % len(BEACON_DOMAINS)]
        interval_sec = rng.choice([30, 45, 60, 90])
        beacon_count = rng.randint(20, 35)
        max_offset = span_seconds - (beacon_count * interval_sec) - 300
        cursor = base_time + timedelta(seconds=rng.randint(300, max(600, max_offset)))

        beacon_times: list[datetime] = []
        for _ in range(beacon_count):
            jitter = rng.choice([-1, 0, 0, 1])
            cursor += timedelta(seconds=interval_sec + jitter)
            events.append((cursor, src_ip, DNS_RESOLVER, "A", c2_domain, "NOERROR"))
            beacon_times.append(cursor)

        ground_truth.append(
            {
                "id": f"BCN-{i:03d}",
                "type": "c2_beaconing",
                "entity": f"{src_ip}->{c2_domain}",
                "start_time": fmt_ts(beacon_times[0]),
                "end_time": fmt_ts(beacon_times[-1]),
                "interval_sec": interval_sec,
                "beacon_count": beacon_count,
            }
        )

    return events, ground_truth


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
            label_len = rng.randint(10, 14)
            label = "".join(rng.choice(hex_chars) for _ in range(label_len))
            domain = f"{label}.{rng.choice(CDN_BASES)}"
            qtype = "A"
        elif roll < 0.18:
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
    parser.add_argument("--tunnels", type=int, default=10, help="Number of DNS tunneling campaigns")
    parser.add_argument("--beacons", type=int, default=8, help="Number of C2 beaconing campaigns")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    parser.add_argument("--log-out", type=Path, default=Path("data/dns.log"), help="Output DNS log path")
    parser.add_argument("--key-out", type=Path, default=Path("data/ground_truth.json"), help="Output answer key path")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    base_time = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
    span_seconds = 24 * 3600

    tun_events, tun_gt = inject_dns_tunneling(rng, base_time, span_seconds, args.tunnels)
    bcn_events, bcn_gt = inject_c2_beaconing(rng, base_time, span_seconds, args.beacons)

    normal_count = max(0, args.lines - len(tun_events) - len(bcn_events))
    normal_events = generate_normal_dns(rng, base_time, span_seconds, normal_count)

    events = sorted(tun_events + bcn_events + normal_events, key=lambda e: e[0])
    ground_truth = sorted(tun_gt + bcn_gt, key=lambda g: g["start_time"])

    args.log_out.parent.mkdir(parents=True, exist_ok=True)
    with args.log_out.open("w", encoding="utf-8") as f:
        for dt, src, dst, qtype, domain, rcode in events:
            f.write(f"{fmt_ts(dt)} {src} {dst} {qtype} {domain} {rcode}\n")

    with args.key_out.open("w", encoding="utf-8") as f:
        json.dump(ground_truth, f, indent=2)

    print(
        f"Generated {len(events):,} lines -> {args.log_out} "
        f"with {len(ground_truth)} attacks ({args.tunnels} TUN, {args.beacons} BCN) -> {args.key_out}"
    )


if __name__ == "__main__":
    main()
