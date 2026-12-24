"""Configuration: a TOML file for settings, environment variables for secrets."""

from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

DEFAULT_LISTS = {
    "ads": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"],
    "phishing": [
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt"
    ],
}


@dataclass
class Config:
    listen: str = "127.0.0.1"
    port: int = 53
    upstreams: list[str] = field(default_factory=lambda: ["9.9.9.9", "1.1.1.1"])
    upstream_timeout: float = 2.0
    allowed_clients: list[str] = field(
        default_factory=lambda: [
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7",
            "fe80::/10",
        ]
    )
    state_dir: str = "/var/lib/dns-sentry"
    lists: dict[str, list[str]] = field(default_factory=lambda: dict(DEFAULT_LISTS))
    update_hours: float = 24
    alert_score: int = 50
    block_score: int = 70
    brands: dict[str, list[str]] = field(default_factory=dict)
    log_allowed: bool = False
    retention_days: int = 7
    alert_cooldown_hours: float = 6
    alerts_per_hour: int = 20
    telegram_api: str = "https://api.telegram.org"
    telegram_token: str = ""
    telegram_chat_id: str = ""

    def validate(self) -> None:
        for upstream in self.upstreams:
            ipaddress.ip_address(upstream.partition("#")[0])
        for net in self.allowed_clients:
            ipaddress.ip_network(net)
        if not self.upstreams:
            raise ValueError("at least one upstream is required")
        if not 0 < self.alert_score <= self.block_score:
            raise ValueError("scores must satisfy 0 < alert_score <= block_score")


def load(path: str | None) -> Config:
    data = tomllib.loads(Path(path).read_text("utf-8")) if path else {}
    known = {f.name for f in fields(Config)}
    secret = {"telegram_token", "telegram_chat_id"}
    if found := secret & data.keys():
        raise ValueError(f"set {', '.join(sorted(found))} in the environment, not in this file")
    if unknown := data.keys() - known:
        raise ValueError(f"unknown config keys: {', '.join(sorted(unknown))}")
    cfg = Config(**data)
    cfg.telegram_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    cfg.telegram_chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    cfg.validate()
    return cfg
