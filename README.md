# DnsTrace — DNS Tunneling & C2 Beaconing Detector

![CI](https://github.com/shrabontiii25/DnsTrace/actions/workflows/tests.yml/badge.svg)

**DnsTrace** is a zero-dependency Python 3 command-line network telemetry analyzer and synthetic benchmark harness targeting **MITRE ATT&CK T1071.004 (Application Layer Protocol: DNS)**. It generates realistic corporate DNS traffic alongside covert exfiltration and command-and-control campaigns, detects **DNS tunneling** and **low-jitter C2 beaconing**, exports structured alerts, and evaluates precision, recall, F1 score, and throughput against a ground-truth answer key.

## Architecture

- `entropy.py` — Subdomain payload extraction (`extract_subdomain()`) and Shannon entropy calculation (`shannon_entropy()` in bits per character).
- `generate.py` — Synthetic DNS log generator producing normal enterprise lookups, benign 10–14 character CDN cache subdomains, routine OS/OCSP polling, and labeled DNS tunneling (`TUN-001`) and C2 beaconing (`BCN-001`) incidents (`data/ground_truth.json`).
- `detect.py` — Space-separated UTC ISO-8601 DNS log parser (`DnsRecord` with `slots=True`), sliding-window Shannon-entropy tunneling detector, coefficient-of-variation ($\sigma / \mu$) C2 beaconing detector, ground-truth evaluator, threshold sensitivity sweep runner, and JSON/CSV alert exporter.
- `tests/` — Standard-library `unittest` suite (`test_dnstrace.py`) verifying entropy separation, generator reproducibility, CDN false-positive filtering, beacon jitter thresholds, evaluation metrics, and alert serialization.
- `.github/workflows/tests.yml` — Automated CI pipeline running `unittest` discovery and a 1,000-line end-to-end CLI smoke check across Python 3.11–3.13.

## Log Format

One space-separated DNS event per line with UTC ISO-8601 timestamps:

```text
2026-12-12T00:08:48Z 10.0.1.10 10.0.0.53 A login.microsoftonline.com NOERROR
2026-12-12T00:11:25Z 10.0.1.27 10.0.0.53 A 1026706d7e805.akamaihd.net NOERROR
```

## Quickstart

```bash
# 1. Generate 100,000 synthetic DNS log lines with 22 injected campaigns (12 TUN, 10 BCN)
python3 generate.py --lines 100000 --tunnels 12 --beacons 10 --seed 42

# 2. Run detectors and evaluate against the ground-truth answer key
python3 detect.py --log data/dns.log --key data/ground_truth.json

# 3. Run the threshold sensitivity sweep
python3 detect.py --log data/dns.log --key data/ground_truth.json --sweep

# 4. Export structured alerts to JSON or CSV
python3 detect.py --log data/dns.log --alerts-out data/alerts.json --alert-format json

# 5. Run the unit test suite
python3 -m unittest discover -s tests -v
```

## Benchmark Results

Measured on a 100,000-line synthetic dataset (`--seed 42`, 22 injected campaigns: 12 DNS tunneling bursts, 10 C2 beaconing sessions):

- **Throughput:** `309,503 lines/sec` (`0.3231s` total parse + detection time)
- **Default Thresholds (`3.6 bits`, `24 chars`, `0.08 CV`):** `100.0%` Precision, `100.0%` Recall, `100.0%` F1 (`22` TP, `0` FP, `0` FN)

### Threshold Sensitivity Tradeoff

| Min Entropy | Min Sub Len | Max Jitter CV | TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.5 bits | 8 chars | 0.45 | 22 | 10 | 0 | 68.8% | 100.0% | 81.5% |
| 3.2 bits | 12 chars | 0.20 | 22 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| 3.6 bits | 24 chars | 0.08 | 22 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| 4.0 bits | 32 chars | 0.04 | 22 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| 4.5 bits | 45 chars | 0.01 | 5 | 0 | 17 | 100.0% | 22.7% | 37.0% |

### Observations on the Threshold Tradeoff

1. **CDN & polling false positives at permissive thresholds (`2.5 bits`, `8 chars`, `0.45 CV`):** Precision drops to `68.8%` (`10` false positives) because benign 10–14 character hex subdomains on `cloudfront.net` / `akamaihd.net` and periodic OS/OCSP lookups cross the lower entropy and jitter bounds.
2. **Missed campaigns at strict thresholds (`4.5 bits`, `45 chars`, `0.01 CV`):** Recall falls to `22.7%` (`17` missed attacks) because 36–44 character tunneling payloads and C2 beacons with `±1s` timing jitter are filtered out.
