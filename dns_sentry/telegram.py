"""Telegram alerts and remote control, using only the standard library."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import urllib.request
from collections import deque
from html import escape

from .blocklist import normalize
from .config import Config
from .phishing import registrable
from .policy import Decision, Policy
from .store import Store

log = logging.getLogger(__name__)

HELP = """<b>dns-sentry</b>
/stats - today's numbers
/recent - last 10 events
/check domain - explain a decision
/allow domain - always allow
/block domain - always block
/remove domain - drop your own rule
/pause minutes - stop filtering (default 10)
/resume - filter again"""


def defang(domain: str) -> str:
    """Make a domain unclickable, as analysts do in reports."""
    return escape(domain.replace(".", "[.]"))


class Telegram:
    def __init__(self, cfg: Config, policy: Policy, store: Store):
        self.cfg, self.policy, self.store = cfg, policy, store
        self.enabled = bool(cfg.telegram_token and cfg.telegram_chat_id)
        self._queue: asyncio.Queue[str] = asyncio.Queue(maxsize=100)
        self._last: dict[tuple[str, str], float] = {}
        self._sent: deque[float] = deque()
        self._suppressed = 0

    def notify(self, client: str, domain: str, decision: Decision) -> None:
        """Queue an alert for phishing only. Blocked ads are far too common to report."""
        if not self.enabled or decision.category not in ("phishing", "suspicious"):
            return
        now = time.monotonic()
        cooldown = self.cfg.alert_cooldown_hours * 3600
        key = (client, registrable(domain))
        if now - self._last.get(key, -cooldown) < cooldown:
            return
        while self._sent and now - self._sent[0] > 3600:
            self._sent.popleft()
        if len(self._sent) >= self.cfg.alerts_per_hour or self._queue.full():
            self._suppressed += 1
            return
        self._last = {k: t for k, t in self._last.items() if now - t < cooldown}
        self._last[key] = now
        self._sent.append(now)

        title = "🛑 Blocked" if decision.action == "block" else "⚠️ Suspicious (not blocked)"
        lines = [
            f"<b>{title}</b>",
            f"Domain: <code>{defang(domain)}</code>",
            f"Device: <code>{escape(client)}</code>",
            f"Why: {escape(decision.detail)}",
            f"Wrong? /allow {defang(domain)}",
        ]
        if self._suppressed:
            lines.append(f"({self._suppressed} alerts were held back by the hourly limit)")
            self._suppressed = 0
        self._queue.put_nowait("\n".join(lines))

    async def call(self, method: str, params: dict, wait: float = 15) -> object:
        def request() -> object:
            req = urllib.request.Request(
                f"{self.cfg.telegram_api}/bot{self.cfg.telegram_token}/{method}",
                data=json.dumps(params).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=wait) as response:
                return json.load(response)["result"]

        return await asyncio.to_thread(request)

    async def send(self, text: str) -> None:
        await self.call(
            "sendMessage",
            {
                "chat_id": self.cfg.telegram_chat_id,
                "text": text,
                "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": True},
            },
        )

    async def run_sender(self) -> None:
        while True:
            text = await self._queue.get()
            for delay in (0, 5, 30):
                await asyncio.sleep(delay)
                try:
                    await self.send(text)
                    break
                except (OSError, ValueError, KeyError) as exc:
                    # Never log the request: its URL contains the bot token.
                    log.warning("telegram send failed: %s", type(exc).__name__)

    async def run_commands(self) -> None:
        offset = 0
        while True:
            try:
                for update in await self.call(
                    "getUpdates", {"offset": offset, "timeout": 50}, wait=60
                ):
                    offset = update["update_id"] + 1
                    message = update.get("message") or {}
                    if str(message.get("chat", {}).get("id")) != self.cfg.telegram_chat_id:
                        continue  # Only the owner may control the filter.
                    if text := message.get("text"):
                        await self.send(self.command(text))
            except (OSError, ValueError, KeyError) as exc:
                log.warning("telegram poll failed: %s", type(exc).__name__)
                await asyncio.sleep(10)

    def command(self, text: str) -> str:
        name, _, arg = text.strip().partition(" ")
        name = name.partition("@")[0].lower()
        if name == "/stats":
            return self._stats()
        if name == "/recent":
            rows = self.store.recent()
            return "\n".join(
                f"{time.strftime('%H:%M', time.localtime(ts))} {action} "
                f"<code>{defang(domain)}</code> ({escape(category)}) {escape(client)}"
                for ts, client, domain, action, category in rows
            ) or "Nothing blocked yet."
        if name == "/pause":
            try:
                minutes = min(max(float(arg or 10), 1), 1440)
            except ValueError:
                return "Usage: /pause minutes"
            self.policy.pause(minutes)
            return f"⏸ Filtering is off for {minutes:g} minutes."
        if name == "/resume":
            self.policy.paused_until = 0
            return "▶️ Filtering is on."
        if name in ("/allow", "/block", "/remove", "/check"):
            domain = normalize(arg.replace("[.]", "."))
            if not domain:
                return f"Usage: {name} example.com"
            shown = f"<code>{defang(domain)}</code>"
            if name == "/check":
                decision = self.policy.decide(domain)
                return f"{shown}: <b>{decision.action}</b>\n{escape(decision.detail)}".rstrip()
            if name == "/remove":
                found = self.policy.blocklist.remove_user_rule(domain)
                return f"{shown} removed." if found else f"No rule of yours for {shown}."
            self.policy.blocklist.set_user_rule(name[1:], domain)
            return f"{shown} added to your {name[1:]} list."
        return HELP

    def _stats(self) -> str:
        data = self.store.today()
        blocked = sum(data["blocked"].values())
        share = 100 * blocked / data["queries"] if data["queries"] else 0
        lines = [f"<b>Today</b>: {data['queries']} queries, {blocked} blocked ({share:.1f}%)"]
        lines += [f"• {escape(category)}: {n}" for category, n in data["blocked"].items()]
        if data["top"]:
            lines.append("<b>Top blocked</b>")
            lines += [f"• <code>{defang(domain)}</code> {n}" for domain, n in data["top"]]
        if self.policy.paused:
            lines.append("⏸ Filtering is paused.")
        return "\n".join(lines)
