# dns-sentry

> **One old laptop. Every device. Zero ads.**
> Network-wide ad + phishing blocking you host yourself — about 1,000 lines of Python.

[![CI](https://github.com/0xImKhaled/dns-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/0xImKhaled/dns-sentry/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/tests-52%20passing-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

I didn't want to install an ad-blocker on every phone, TV and console at home — and I didn't want to
hand my DNS over to some company either. So I built my own. dns-sentry runs on a laptop that was
collecting dust, blocks ads and phishing for the **whole network at once**, scores domains no
blocklist has seen yet, and pings me on Telegram when something smells like phishing. It even cuts
the ad and tracking calls that games and apps fire off in the background.

One dependency ([`dnslib`](https://pypi.org/project/dnslib/)). The resolver, the scoring and the bot
are all standard library.

![Ads blocked, before and after](docs/before-after.png)

*Same Speedtest page, same browser — the only thing that changed is the DNS server. (Public IP hidden.)*

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Scoring unknown domains](#scoring-unknown-domains)
- [Results](#results)
- [Install](#install)
- [Pointing devices at it](#pointing-devices-at-it)
- [Telegram](#telegram)
- [Running on real hardware](#running-on-real-hardware)
- [Security notes](#security-notes)
- [Limitations](#limitations)
- [What this project shows](#what-this-project-shows)
- [Development](#development)

## What it does

- Filters the whole network from one box, over UDP and TCP. Nothing to install per-device.
- Tells you *why* something was blocked — a score and the reasons, not just a yes/no.
- Ships with the brands people here actually get phished for (Absher, Nafath, Tawakkalna, Al Rajhi,
  STC Pay) next to the global ones, so `absher-update.top` gets caught too.
- Unmasks CNAME cloaking — trackers hiding behind a first-party name are checked on the reply.
- Only alerts on phishing, and only once per device+domain every 6 hours, so it isn't noisy.
- Doesn't log your browsing. It keeps blocked events for 7 days and nothing else.
- Control it from Telegram, locked to one chat ID.
- Built to be left alone: systemd sandbox, unprivileged user, and a blocklist that fails to download
  is ignored instead of leaving you unprotected.

## How it works

```text
 phone / TV / PC            dns-sentry  (old laptop)              upstream
       │                          │
       │   "where is ads.com?"    │
       ├─────────────────────────►│  1. in your allow list?   ──► answer it
       │                          │  2. on a blocklist?       ──► 0.0.0.0  (blocked)
       │                          │  3. phishing score ≥ 70?  ──► 0.0.0.0  + Telegram alert
       │                          │  4. else forward          ──────────────► 9.9.9.9 / 1.1.1.1
       │                          │  5. CNAME points at junk? ──► 0.0.0.0  (blocked)
       │◄─────────────────────────┤
       │        the answer        │   answers are cached; your own rules always win
```

Every query ends in one of three states: **allow**, **alert** (answered, but you hear about it), or
**block** (`0.0.0.0` / `::`). Allow rules are checked first and override everything.

## Scoring unknown domains

A domain on no list still gets scored on the one thing DNS can see — the name. Each signal adds
points and a plain-language reason.

```console
$ dns-sentry check paypa1-login.xyz
paypa1-login.xyz: block
score 100/100: look-alike characters imitating 'paypal'; lure words: login; high-abuse TLD .xyz
```

| Signal | Points | Example |
| --- | --- | --- |
| Look-alike characters | 75 | `g00gle.com`, Cyrillic `а` in `аpple.com` |
| Real domain used as a subdomain | 60 | `www.paypal.com.account-check.net` |
| One typo away from a brand | 55 | `gogle.com` |
| Contains a brand name | 45 | `absher-update.top` |
| High-abuse TLD | 25 | `.top`, `.xyz`, `.click` |
| Random-looking name (entropy) | 25 | `xkqzjwvbnrtp.com` |
| Free hosting platform | 20 | `paypal-login.pages.dev` |
| Lure words | 15 | `login`, `verify`, `secure` |

Alert at 50, block at 70. Both thresholds are in the config.

Maps to MITRE ATT&CK [T1566.002](https://attack.mitre.org/techniques/T1566/002/) (spearphishing
link), [T1583.001](https://attack.mitre.org/techniques/T1583/001/) (acquired domains), and
[T1568.002](https://attack.mitre.org/techniques/T1568/002/) (DGA).

## Results

`python tools/evaluate.py` reproduces this against live feeds. Last run, 24 Dec 2026:

| Test | Result |
| --- | --- |
| Popular domains flagged by mistake | 7 of 10,000 (0.07%) |
| Live OpenPhish hosts caught by the blocklist alone | 35 of 262 (13%) |
| Caught by the blocklist + heuristics together | 65 of 262 (25%) |

The heuristics roughly double what the list alone catches. I'm not going to oversell it: a quarter
is not "protection", and most of what slips past now lives on free hosting (`*.pages.dev`,
`*.vercel.app`) under random names that give nothing away. This is one layer. I tuned the brand and
hosting rules on part of this feed, so a fresh feed will score a bit lower.

## Install

You need a spare machine on Ubuntu 24.04+ (an old laptop is ideal), and — for alerts — a bot token
from [@BotFather](https://t.me/BotFather) and your numeric chat ID from
[@userinfobot](https://t.me/userinfobot).

```bash
git clone https://github.com/0xImKhaled/dns-sentry && cd dns-sentry
sudo ./install.sh
```

The installer makes an unprivileged `dns-sentry` user, installs into a venv under `/opt`, drops a
config in `/etc/dns-sentry/`, asks for the bot token and chat ID (stored in a root-only file), and
starts the service. It prints the address it listens on when it's done.

Confirm the bot can reach you:

```bash
set -a; . /etc/dns-sentry/secrets.env; set +a
/opt/dns-sentry/bin/dns-sentry -c /etc/dns-sentry/config.toml test-telegram   # prints: sent
```

If `ufw` is on, open DNS to the LAN only — never the whole internet:

```bash
sudo ufw allow from 192.168.100.0/24 to any port 53
```

Laptop lid stays shut without sleeping: set `HandleLidSwitch=ignore` in
`/etc/systemd/logind.conf.d/lid.conf` and reboot.

## Pointing devices at it

Test one device before you touch the router. Set its DNS to the box's IP, then:

```bash
nslookup doubleclick.net <dns-sentry-ip>     # → 0.0.0.0   (blocked)
nslookup github.com      <dns-sentry-ip>     # → a real address
```

Once you're happy, set the box's IP as the DNS server in the router's DHCP settings so every device
picks it up. Two things that will quietly bypass the filter — I hit both on my own router:

- **Leave the secondary DNS empty.** Anything like `8.8.8.8` there just leaks around the filter.
- **Kill IPv6 DNS on the router** (RA / DHCPv6), or clients keep the router's IPv6 resolver
  alongside dns-sentry and resolve ads through it. More on this below.

To undo it all: set the router DNS back to automatic (re-enable IPv6 if you disabled it), then
`sudo systemctl disable --now dns-sentry`.

Note: once the router points here, this box is a single point of failure. If it's off, the network
has no DNS until you revert the router. Keep it powered and cool.

## Telegram

![Phishing alert in Telegram](docs/telegram-alert.png)

| Command | Does |
| --- | --- |
| `/stats` | today's totals and the top blocked domains |
| `/recent` | the last 10 blocked / alerted events |
| `/check <domain>` | explain what the filter would do with a domain |
| `/allow <domain>` | always allow it (fixes a false positive) |
| `/block <domain>` | always block it |
| `/remove <domain>` | drop your own rule |
| `/pause <minutes>` | stop filtering for a while (default 10) |
| `/resume` | start again |

`/stats` and `/recent` from the live box — a game's ad SDKs (AppLovin, Pangle, Mintegral) phoning
home, all blocked:

<p align="center">
  <img src="docs/telegram-stats.png" width="47%" alt="/stats output">
  <img src="docs/telegram-recent.png" width="47%" alt="/recent output">
</p>

## Running on real hardware

This isn't just a container test. It runs 24/7 on a 2016 HP Pavilion x360 (Core i5-6200U) on Ubuntu
Server 24.04, filtering the whole house behind an STC Huawei fibre router. Three real problems came
up on the way, the kind any home or small-office rollout runs into:

**1. Realtek RTL8723BE Wi-Fi flooding the kernel log.** On this Skylake chipset the card throws a
non-stop `PCIe Bus Error (AER)` storm that fills the disk and hangs boot. Fixed with
`pci=noaer pcie_aspm=off` on the kernel line, plus `options rtl8723be ips=0 fwlps=0` so the card's
own power-saving stops dropping the link. After that: 30/30 pings to the gateway, 0% loss, ~2 ms.

**2. The router wouldn't hand out a custom DNS over DHCP** — the field was greyed out behind a "DNS
proxy" mode, which is common on carrier-locked routers. Fixed with the full admin account: set the
primary DNS in the DHCP server to the box, secondary left blank.

**3. IPv6 was leaking DNS.** Even with IPv4 DNS pointed at the filter, clients still got the router's
link-local IPv6 (`fe80::1`) as a resolver over Router Advertisement / DHCPv6 and resolved ads through
it. I could see it on the client — both `192.168.100.196` and `fe80::1` listed. Fixed by turning off
RA + DHCPv6 DNS on the router. Ad-blocking only went network-wide after that.

The lesson, and the thing I'd say in an interview: know the ways traffic routes around your control
— secondary DNS, encrypted DNS, IPv6, VPNs — not just the path you tested.

## Security notes

- **Never an open resolver.** It answers private (RFC 1918 / ULA / link-local) clients only.
- **Spoofing-resistant upstream.** Each forwarded query uses a random ID and source port, and a
  reply is dropped unless its question matches (name, type, class).
- **Least privilege.** Unprivileged user in a systemd sandbox (`ProtectSystem=strict`,
  `NoNewPrivileges`, `MemoryDenyWriteExecute`, a `@system-service` syscall filter), with one
  capability — `CAP_NET_BIND_SERVICE` for port 53.
- **Token isn't in config.** It lives in a root-only `secrets.env`; the program refuses to read it
  from the world-readable config.
- **Fail safe.** A list that won't download, or suddenly halves in size, is rejected and the old copy
  stays — a bad update can't silently turn off your protection.

## Limitations

- DNS sees names, not pages. It can't strip ads served from the content's own domain (YouTube, most
  in-app ads). It *does* block the separate ad/tracking domains those apps call, which is most of it.
- A device using its own DoH/DoT or a VPN goes around the filter. Firefox and iCloud Private Relay
  are nudged off via their canary domains, but a determined app can still bypass.
- Heuristics are wrong sometimes. That's what `/allow` is for, and why 50–70 alerts instead of
  blocking.
- Single point of failure once the router points here.
- Upstream is plain DNS for now. DNS-over-TLS is next.

## What this project shows

If you're reviewing this to see how I work, the short version:

- **Async network service** — a non-blocking UDP/TCP DNS resolver with caching, upstream failover
  and anti-spoofing, built on `asyncio`.
- **Detection engineering** — explainable phishing heuristics (look-alikes, confusables, entropy,
  brand distance) mapped to MITRE ATT&CK, measured against live feeds instead of guessed at.
- **Linux hardening** — a locked-down systemd service: unprivileged user, strict sandbox, least
  capability, secrets kept out of config.
- **Real deployment** — shipped onto actual old hardware and debugged for real: kernel-level Wi-Fi
  bug, carrier-router DNS lock, IPv6 DNS leak.
- **Testing & CI** — 52 tests including end-to-end runs against a fake resolver and a fake Telegram
  API, green on Python 3.11 and 3.13.

## Development

```bash
pip install -e '.[dev]'
pytest && ruff check .
```

The end-to-end tests stand up the real server with a fake upstream resolver and a fake Telegram API
over real sockets, so they need no internet and no secrets. CI runs them on Python 3.11 and 3.13
with `ruff` and `shellcheck`. The installer was also run end-to-end on Ubuntu 24.04.

## Contact

Khaled Alqahtani — [khaledoffalqahtani@gmail.com](mailto:khaledoffalqahtani@gmail.com) ·
[github.com/0xImKhaled](https://github.com/0xImKhaled)

Happy to walk through the design, or help set it up on your own network.

## License

MIT © Khaled Alqahtani
