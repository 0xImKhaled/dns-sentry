"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys
from pathlib import Path

from . import __version__
from .blocklist import Blocklist, normalize
from .config import Config, load
from .phishing import PhishingDetector
from .policy import Policy
from .server import Server
from .store import Store
from .telegram import Telegram

log = logging.getLogger("dns_sentry")


def build_policy(cfg: Config) -> Policy:
    blocklist = Blocklist(cfg.state_dir, cfg.lists)
    blocklist.load()
    return Policy(blocklist, PhishingDetector(cfg.brands), cfg.alert_score, cfg.block_score)


async def _maintain(cfg: Config, policy: Policy, store: Store) -> None:
    """Refresh the lists and prune old events, now and then every `update_hours`."""
    while True:
        try:
            problems = await asyncio.to_thread(policy.blocklist.update)
            rules = await asyncio.to_thread(policy.blocklist.load)
            log.info("%d rules loaded, %d list(s) failed", rules, len(problems))
            await asyncio.to_thread(store.prune, cfg.retention_days)
        except Exception:
            log.exception("maintenance failed")
        await asyncio.sleep(cfg.update_hours * 3600)


async def _flush(store: Store) -> None:
    while True:
        await asyncio.sleep(5)
        try:
            await asyncio.to_thread(store.flush)
        except Exception:
            log.exception("could not write events")


async def serve(cfg: Config) -> None:
    policy = build_policy(cfg)
    store = Store(Path(cfg.state_dir) / "events.db")
    telegram = Telegram(cfg, policy, store)
    server = Server(cfg, policy, store, telegram.notify)
    await server.start()

    jobs = [_maintain(cfg, policy, store), _flush(store)]
    if telegram.enabled:
        jobs += [telegram.run_sender(), telegram.run_commands()]
    else:
        log.warning("telegram is not configured, alerts are only logged")
    tasks = [asyncio.create_task(job) for job in jobs]

    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    await stop.wait()
    await server.stop()
    for task in tasks:
        task.cancel()
    store.close()


def main() -> int:
    parser = argparse.ArgumentParser(prog="dns-sentry", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-c", "--config", help="path to config.toml")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="start the DNS server")
    sub.add_parser("update", help="download the blocklists now")
    sub.add_parser("test-telegram", help="send a test message")
    sub.add_parser("check", help="explain the decision for a domain").add_argument("domain")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    try:
        cfg = load(args.config)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(f"config: {exc}")

    if args.command == "run":
        asyncio.run(serve(cfg))
        return 0
    policy = build_policy(cfg)
    if args.command == "update":
        problems = policy.blocklist.update()
        print(f"{policy.blocklist.load()} rules loaded, {len(problems)} list(s) failed")
        return bool(problems)
    if args.command == "check":
        if not (domain := normalize(args.domain)):
            parser.error("not a valid domain")
        decision = policy.decide(domain)
        print(f"{domain}: {decision.action}", decision.detail, sep="\n")
        return 0
    if not (cfg.telegram_token and cfg.telegram_chat_id):
        parser.error("set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID first")
    bot = Telegram(cfg, policy, None)
    try:
        asyncio.run(bot.send("✅ dns-sentry can reach you."))
    except OSError as exc:
        print(f"failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print("sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
