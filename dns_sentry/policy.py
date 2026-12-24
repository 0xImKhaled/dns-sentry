"""Decides what happens to a domain. No network code, so it is easy to test."""

from __future__ import annotations

import time
from dataclasses import dataclass

from .blocklist import Blocklist
from .phishing import PhishingDetector


@dataclass(frozen=True)
class Decision:
    action: str  # allow | alert | block
    category: str = ""
    detail: str = ""


class Policy:
    def __init__(self, blocklist: Blocklist, detector: PhishingDetector, alert: int, block: int):
        self.blocklist = blocklist
        self.detector = detector
        self.alert_score = alert
        self.block_score = block
        self.paused_until = 0.0

    @property
    def paused(self) -> bool:
        return time.monotonic() < self.paused_until

    def pause(self, minutes: float) -> None:
        self.paused_until = time.monotonic() + minutes * 60

    def decide(self, domain: str) -> Decision:
        if self.paused or self.blocklist.is_allowed(domain):
            return Decision("allow")
        if hit := self.blocklist.lookup(domain):
            return Decision("block", hit[0], f"on a blocklist (rule: {hit[1]})")
        verdict = self.detector.score(domain)
        detail = f"score {verdict.score}/100: {'; '.join(verdict.reasons)}"
        if verdict.score >= self.block_score:
            return Decision("block", "suspicious", detail)
        if verdict.score >= self.alert_score:
            return Decision("alert", "suspicious", detail)
        return Decision("allow")
