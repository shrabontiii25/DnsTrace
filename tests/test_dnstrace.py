import csv
import json
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detect import (
    DnsRecord,
    detect_c2_beaconing,
    detect_dns_tunneling,
    evaluate,
    export_alerts,
    parse_dns_logs,
)
from entropy import extract_subdomain, shannon_entropy
from generate import generate_normal_dns, inject_c2_beaconing, inject_dns_tunneling


def make_ts(seconds: float) -> datetime:
    return datetime(2026, 12, 12, 8, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)


class TestEntropyAndGenerator(unittest.TestCase):
    def test_subdomain_and_entropy_separation(self) -> None:
        self.assertEqual(extract_subdomain("github.com"), "")
        normal_sub = extract_subdomain("api.github.com")
        tunnel_sub = extract_subdomain("a9f8k2m7z4q1p6x8c3v5b9n2m4k7j1h5g8f3d2s6.c2-sync.org")

        self.assertEqual(normal_sub, "api")
        self.assertLess(shannon_entropy(normal_sub), 2.0)
        self.assertGreater(shannon_entropy(tunnel_sub), 4.0)

    def test_generator_reproducibility_and_ground_truth(self) -> None:
        base = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
        span = 24 * 3600

        tun1, tun_gt1 = inject_dns_tunneling(random.Random(42), base, span, 3)
        tun2, tun_gt2 = inject_dns_tunneling(random.Random(42), base, span, 3)
        self.assertEqual(tun1, tun2)
        self.assertEqual(len(tun_gt1), 3)

        bcn, bcn_gt = inject_c2_beaconing(random.Random(42), base, span, 2)
        self.assertEqual(len(bcn_gt), 2)
        self.assertEqual(sum(item["beacon_count"] for item in bcn_gt), len(bcn))

        normal = generate_normal_dns(random.Random(42), base, span, 150)
        self.assertEqual(len(normal), 150)


class TestDetectorsAndExport(unittest.TestCase):
    def test_tunneling_ignores_short_cdn_subdomains(self) -> None:
        # 20 benign 12-char CDN queries + 20 40-char tunneling queries
        cdn_records = [
            DnsRecord(make_ts(i * 5), "10.0.1.10", "10.0.0.53", "A", f"a1b2c3d4e5{i:02d}.cloudfront.net", "NOERROR")
            for i in range(20)
        ]
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        tun_records = [
            DnsRecord(
                make_ts(200 + i * 2),
                "10.0.1.12",
                "10.0.0.53",
                "TXT",
                f"{''.join(alphabet[(i + j) % len(alphabet)] for j in range(40))}.c2-sync.org",
                "NOERROR",
            )
            for i in range(20)
        ]

        alerts = detect_dns_tunneling(cdn_records + tun_records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["entity"], "10.0.1.12->c2-sync.org")

    def test_c2_beaconing_detects_periodic_callbacks(self) -> None:
        # 20 periodic 60s callbacks (+1/-1s jitter)
        offsets = [0, 60, 121, 180, 239, 300, 360, 421, 480, 540, 599, 660, 720, 781, 840, 900, 960, 1019, 1080, 1140]
        records = [
            DnsRecord(make_ts(off), "10.0.1.15", "10.0.0.53", "A", "api-telemetry.info", "NOERROR")
            for off in offsets
        ]
        alerts = detect_c2_beaconing(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["entity"], "10.0.1.15->api-telemetry.info")
        self.assertLess(alerts[0]["jitter_cv"], 0.02)

    def test_parse_evaluate_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "dns.log"
            log_path.write_text(
                "2026-12-12T08:00:00Z 10.0.1.10 10.0.0.53 A github.com NOERROR\n",
                encoding="utf-8",
            )
            recs = parse_dns_logs(log_path)
            self.assertEqual(len(recs), 1)

            alerts = [
                {
                    "type": "c2_beaconing",
                    "entity": "10.0.1.15->api-telemetry.info",
                    "start_time": make_ts(0),
                    "end_time": make_ts(1140),
                    "beacon_count": 20,
                    "mean_interval_sec": 60.0,
                    "jitter_cv": 0.011,
                }
            ]
            gt = [
                {
                    "id": "BCN-001",
                    "type": "c2_beaconing",
                    "entity": "10.0.1.15->api-telemetry.info",
                    "start_time": "2026-12-12T08:00:00Z",
                    "end_time": "2026-12-12T08:19:00Z",
                }
            ]
            metrics = evaluate(alerts, gt)
            self.assertEqual((metrics["tp"], metrics["fp"], metrics["fn"]), (1, 0, 0))

            json_out = tmp / "alerts.json"
            csv_out = tmp / "alerts.csv"
            export_alerts(alerts, json_out, "json")
            export_alerts(alerts, csv_out, "csv")

            self.assertEqual(json.loads(json_out.read_text(encoding="utf-8"))[0]["alert_id"], "ALT-001")
            with csv_out.open("r", encoding="utf-8") as f:
                self.assertEqual(list(csv.DictReader(f))[0]["entity"], "10.0.1.15->api-telemetry.info")


if __name__ == "__main__":
    unittest.main()
