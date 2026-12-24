"""Measure the detector on public data: popular domains and the OpenPhish feed.

Usage: python tools/evaluate.py    (needs internet access)
"""

import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dns_sentry.blocklist import match, normalize, parse
from dns_sentry.config import DEFAULT_LISTS, Config
from dns_sentry.phishing import PhishingDetector

RAW = "https://raw.githubusercontent.com"
POPULAR = f"{RAW}/opendns/public-domain-lists/master/opendns-top-domains.txt"
OPENPHISH = f"{RAW}/openphish/public_feed/refs/heads/main/feed.txt"


def fetch(url: str) -> list[str]:
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read().decode("utf-8", "replace").splitlines()


def main() -> None:
    limit = Config().alert_score
    detector = PhishingDetector()
    popular = set(parse(fetch(POPULAR)))
    phishing = {d for u in fetch(OPENPHISH) if (d := normalize(urlsplit(u).hostname or ""))}
    listed = set(parse(fetch(DEFAULT_LISTS["phishing"][0])))

    def flagged(domains: set[str]) -> set[str]:
        return {d for d in domains if detector.score(d).score >= limit}

    by_list = {d for d in phishing if match(d, listed)}
    by_score = flagged(phishing)
    print(f"popular domains flagged by mistake: {len(flagged(popular))} of {len(popular)}")
    print(f"live phishing hosts: {len(phishing)}")
    print(f"  caught by the blocklist:  {len(by_list)}")
    print(f"  caught by the heuristics: {len(by_score)}")
    print(f"  caught by either:         {len(by_list | by_score)}")


if __name__ == "__main__":
    main()
