import math
from collections import Counter

INTERNAL_HOSTS = [f"10.0.1.{i}" for i in range(10, 30)]
DNS_RESOLVER = "10.0.0.53"


def extract_subdomain(domain: str) -> str:
    """Return subdomain labels preceding the registered domain (e.g., payload.example.com -> payload)."""
    parts = domain.strip(".").split(".")
    if len(parts) <= 2:
        return ""
    return ".".join(parts[:-2])


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
