"""Blocklists: parsing, suffix matching, downloads, and the user's own rules."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path

log = logging.getLogger(__name__)

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_SINKS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
_MAX_BYTES = 100 * 1024 * 1024


def normalize(name: str) -> str | None:
    """Return a lowercase ASCII domain, or None if `name` is not a usable one."""
    name = name.strip().rstrip(".").lower()
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or labels[-1].isdigit():
        return None
    return name if all(_LABEL.match(label) for label in labels) else None


def parse(lines: Iterable[str]) -> Iterator[str]:
    """Yield domains from hosts files, plain domain lists, or `||domain^` rules."""
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("!", "@@", "[")):
            continue
        if line.startswith("||"):
            candidates = [line[2:-1]] if line.endswith("^") else []
        else:
            parts = line.split()
            candidates = parts[1:] if parts[0] in _SINKS else parts[:1]
        for candidate in candidates:
            if domain := normalize(candidate.removeprefix("*.")):
                yield domain


def match(domain: str, rules: set[str]) -> str | None:
    """Return the rule covering `domain`: the domain itself or a parent of it."""
    while domain:
        if domain in rules:
            return domain
        domain = domain.partition(".")[2]
    return None


def _write_atomic(path: Path, text: str) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, "utf-8")
    os.replace(tmp, path)


class Blocklist:
    def __init__(self, state_dir: str | Path, sources: dict[str, list[str]]):
        self.dir = Path(state_dir)
        self.cache = self.dir / "lists"
        self.cache.mkdir(parents=True, exist_ok=True)
        self.sources = sources
        self.rules: dict[str, set[str]] = {}
        self.allow = self._read_user("allow")
        self.block = self._read_user("block")

    def _read_user(self, kind: str) -> set[str]:
        path = self.dir / f"{kind}.txt"
        return set(parse(path.read_text("utf-8").splitlines())) if path.exists() else set()

    def set_user_rule(self, kind: str, domain: str) -> None:
        """Add `domain` to 'allow' or 'block', removing it from the other list."""
        target, other = (self.allow, self.block) if kind == "allow" else (self.block, self.allow)
        target.add(domain)
        other.discard(domain)
        self._save_user()

    def remove_user_rule(self, domain: str) -> bool:
        found = domain in self.allow or domain in self.block
        self.allow.discard(domain)
        self.block.discard(domain)
        self._save_user()
        return found

    def _save_user(self) -> None:
        for kind, rules in (("allow", self.allow), ("block", self.block)):
            _write_atomic(self.dir / f"{kind}.txt", "".join(f"{d}\n" for d in sorted(rules)))

    def _cache_path(self, url: str) -> Path:
        return self.cache / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".txt")

    def load(self) -> int:
        """Load cached lists into memory and return the number of rules."""
        rules: dict[str, set[str]] = {}
        for category, urls in self.sources.items():
            domains = rules.setdefault(category, set())
            for url in urls:
                path = self._cache_path(url)
                if path.exists():
                    with path.open(encoding="utf-8") as handle:
                        domains.update(line.strip() for line in handle)
        self.rules = rules
        return sum(map(len, rules.values()))

    def update(self) -> list[str]:
        """Download every list. A failed or suspicious download keeps the old copy."""
        problems = []
        for url in {u for urls in self.sources.values() for u in urls}:
            path = self._cache_path(url)
            try:
                if not url.startswith("https://"):
                    raise ValueError("only https lists are accepted")
                with urllib.request.urlopen(url, timeout=60) as response:
                    raw = response.read(_MAX_BYTES + 1)
                if len(raw) > _MAX_BYTES:
                    raise ValueError("list is too large")
                domains = set(parse(raw.decode("utf-8", "replace").splitlines()))
                previous = sum(1 for _ in path.open(encoding="utf-8")) if path.exists() else 0
                if not domains or len(domains) < previous / 2:
                    raise ValueError(f"list shrank from {previous} to {len(domains)} domains")
                _write_atomic(path, "".join(f"{d}\n" for d in sorted(domains)))
            except (OSError, ValueError) as exc:
                log.warning("list update failed for %s: %s", url, exc)
                problems.append(url)
        return problems

    def lookup(self, domain: str) -> tuple[str, str] | None:
        """Return (category, rule). The caller checks the allow list first."""
        if rule := match(domain, self.block):
            return "custom", rule
        # Phishing is checked first so that a domain on both lists raises an alert.
        for category in sorted(self.rules, key=lambda c: c != "phishing"):
            if rule := match(domain, self.rules[category]):
                return category, rule
        return None

    def is_allowed(self, domain: str) -> bool:
        return match(domain, self.allow) is not None
