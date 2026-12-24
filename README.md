# dns-sentry

A small DNS filter for a home network. It runs on an old laptop or a Raspberry Pi, blocks ads and
known phishing for **every device at once** — no app to install on each phone — scores domains that
are *not* on any list yet, and sends phishing alerts to Telegram.

Written in Python with one dependency ([`dnslib`](https://pypi.org/project/dnslib/)). Everything
else — the resolver, the heuristics, the Telegram bot — is the standard library.

![Ads blocked, before and after](docs/before-after.png)

*The same Speedtest page, same browser. Left: DNS pointed at the ISP router. Right: DNS pointed at
dns-sentry. (Public IP redacted.)*

---

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [How a suspicious domain is scored](#how-a-suspicious-domain-is-scored)
- [Measured results](#measured-results)
- [Install](#install)
- [Point a device or router at it](#point-a-device-or-router-at-it)
- [Telegram commands](#telegram-commands)
- [It really catches things](#it-really-catches-things)
- [Deployed in the real world](#deployed-in-the-real-world)
- [Security design](#security-design)
- [Limitations (read these)](#limitations-read-these)
- [Development](#development)

## What it does

- **Protects the whole network** from one box, over both UDP and TCP. No client software.
- **Explains every decision.** A blocked domain comes with a score and the reasons, not just
  "blocked" — e.g. `look-alike characters imitating 'paypal'; lure words: login; high-abuse TLD`.
- **Knows local brands.** Absher, Nafath, Tawakkalna, Al Rajhi, STC Pay and the global names, so
  `absher-update.top` is caught, not just `paypa1.com`.
- **Catches CNAME cloaking** — trackers that hide behind a first-party name are checked on the reply.
- **Quiet by design.** Only phishing raises a Telegram alert, once per device + domain every 6 hours.
- **Private by default.** Normal browsing is never logged. Only blocked events are kept, for 7 days.
- **Remote control** from Telegram, locked to a single chat ID.
- **Safe to run unattended** — systemd sandbox, unprivileged user, lists that fail to download are
  ignored instead of wiping your protection.

## How it works

```text
 phone / TV / PC            dns-sentry  (old laptop)              the internet
       │                          │
       │   "where is ads.com?"    │
       ├─────────────────────────►│  1. your allow list?      ──► always answer
       │                          │  2. on a blocklist?       ──► return 0.0.0.0  (blocked)
       │                          │  3. phishing score ≥ 70?  ──► return 0.0.0.0  + Telegram alert
       │                          │  4. otherwise ask upstream ──────────────────► 9.9.9.9 / 1.1.1.1
       │                          │  5. CNAME in the reply on a blocklist? ──► block
       │◄─────────────────────────┤
       │      the answer          │   (answers are cached; your own rules always win)
```

Every answer is one of three outcomes: **allow**, **alert** (answered, but you get a heads-up), or
**block** (returns `0.0.0.0` / `::`). Your own `/allow` rules are checked first and always win.

## How a suspicious domain is scored

For a domain that is on no list, dns-sentry scores the **name itself** — that is all DNS can see.
Each signal adds points and a human-readable reason.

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

At **50** points you get an alert; at **70** the domain is blocked. Both limits live in the config.

Related MITRE ATT&CK techniques: [T1566.002](https://attack.mitre.org/techniques/T1566/002/)
(spearphishing link), [T1583.001](https://attack.mitre.org/techniques/T1583/001/) (acquired
domains), [T1568.002](https://attack.mitre.org/techniques/T1568/002/) (domain generation algorithms).

## Measured results

Reproduce any time with `python tools/evaluate.py` (needs internet). Run on 24 December 2026:

| Test | Result |
| --- | --- |
| Popular domains flagged by mistake (false positives) | **7 of 10,000** (0.07%) |
| Live OpenPhish hosts caught by the blocklist alone | 35 of 262 (13%) |
| Caught by the blocklist **and** heuristics together | **65 of 262** (25%) |

The heuristics nearly double what the blocklist alone catches. But most phishing still gets through,
and the README says so on purpose: most of it now sits on free hosting (`*.pages.dev`,
`*.vercel.app`) under random names that reveal nothing. **This is one layer, not a silver bullet.**
The brand and hosting rules were tuned on part of this feed, so expect somewhat lower numbers on a
fresh one.

## Install

**You need:** a spare machine on Ubuntu 24.04+ (an old laptop is perfect), and — if you want alerts
— a Telegram bot token from [@BotFather](https://t.me/BotFather) plus your numeric chat ID from
[@userinfobot](https://t.me/userinfobot).

```bash
git clone https://github.com/0xImKhaled/dns-sentry && cd dns-sentry
sudo ./install.sh
```

The installer creates an unprivileged `dns-sentry` user, installs into a venv under `/opt`, writes a
config to `/etc/dns-sentry/`, asks for your bot token and chat ID (kept in a root-only file), and
starts the systemd service. When it finishes it prints the address it is listening on.

**Check the Telegram link:**

```bash
set -a; . /etc/dns-sentry/secrets.env; set +a
/opt/dns-sentry/bin/dns-sentry -c /etc/dns-sentry/config.toml test-telegram   # should print: sent
```

If `ufw` is on, allow DNS from your LAN only (never the whole internet):

```bash
sudo ufw allow from 192.168.100.0/24 to any port 53
```

To keep a laptop awake with the lid shut: set `HandleLidSwitch=ignore` in
`/etc/systemd/logind.conf.d/lid.conf` and reboot.

## Point a device or router at it

**Always test on one device first.** Set that device's DNS to the dns-sentry box's IP, then:

```bash
nslookup doubleclick.net <dns-sentry-ip>     # → 0.0.0.0   (ad domain, blocked)
nslookup github.com      <dns-sentry-ip>     # → a real address
```

Happy with it? Set the dns-sentry IP as the **DNS server** in your router's DHCP settings, so every
device uses it automatically. Two gotchas that will silently bypass the filter — both real, both hit
during this project's own deployment:

- **Leave the secondary DNS blank.** A secondary like `8.8.8.8` lets ads slip through it.
- **Turn off IPv6 DNS** on the router (RA / DHCPv6), or clients keep getting the router's own IPv6
  DNS alongside dns-sentry and bypass it. See the deployment notes below.

**To undo everything:** set the router's DNS back to automatic (and re-enable IPv6 if you turned it
off), then `sudo systemctl disable --now dns-sentry`.

> ⚠️ Once the whole network points here, the box becomes a single point of failure: if it is off,
> the network has no DNS until you revert the router setting. Keep it powered and somewhere cool.

## Telegram commands

| Command | What it does |
| --- | --- |
| `/stats` | today's totals and the top blocked domains |
| `/recent` | the last 10 blocked / alerted events |
| `/check <domain>` | explain what the filter would do with a domain |
| `/allow <domain>` | always allow it (fixes a false positive) |
| `/block <domain>` | always block it |
| `/remove <domain>` | drop your own rule for it |
| `/pause <minutes>` | stop filtering for a while (default 10) |
| `/resume` | start filtering again |

## It really catches things

A live `/recent` from the deployed box — a game's ad SDKs calling home, all blocked:

```text
block  metrics[.]icloud[.]com            (ads)   192.168.100.4
block  sts[.]applovin[.]com              (ads)   192.168.100.4
block  ms[.]applovin[.]com               (ads)   192.168.100.4
block  prod-mediate-events[.]applovin[.]com (ads) 192.168.100.4
block  observe-tcp[.]mtgglobals[.]com    (ads)   192.168.100.4
block  api16-access-wf-sg[.]pangle[.]io  (ads)   192.168.100.4
```

A phishing alert as it lands in Telegram:

```text
🛑 Blocked
Domain: paypa1-login[.]xyz
Device: 192.168.100.4
Why: score 100/100: look-alike characters imitating 'paypal'; lure words: login; high-abuse TLD .xyz
Wrong? /allow paypa1-login[.]xyz
```

## Deployed in the real world

Not just tested in a container — running 24/7 on a **2016 HP Pavilion x360 (Core i5-6200U)** with
Ubuntu Server 24.04, filtering a whole household behind an STC Huawei fibre router. The install
surfaced three real problems worth writing down, because they are the kind a home or small-office
rollout actually hits:

1. **Realtek RTL8723BE Wi-Fi flooding the kernel log.** On this Skylake chipset the card triggers a
   non-stop `PCIe Bus Error (AER)` storm that fills the disk and hangs boot. Fixed with
   `pci=noaer pcie_aspm=off` on the kernel command line, plus `options rtl8723be ips=0 fwlps=0` to
   stop the card's own power-saving from dropping the link. After that: 30/30 pings to the gateway,
   0% loss, ~2 ms.
2. **The ISP router wouldn't let DHCP hand out a custom DNS** — the field was greyed out behind a
   "DNS proxy" mode, common on carrier-locked routers. Solved with the full admin account, by
   setting the primary DNS in the DHCP server to the dns-sentry box and leaving the secondary blank.
3. **IPv6 was leaking DNS.** Even with IPv4 DNS pointed at the filter, clients still received the
   router's link-local IPv6 address (`fe80::1`) as a resolver via Router Advertisement / DHCPv6, and
   quietly resolved ads through it. Confirmed on the client (`192.168.100.196` **and** `fe80::1`
   listed), fixed by disabling RA + DHCPv6 DNS on the router. Ad-blocking only became network-wide
   after this.

The takeaway, and a good interview answer: **know the limits of your own tool and the ways traffic
routes around it** (secondary DNS, encrypted DNS, IPv6, VPNs) — not just the happy path.

## Security design

- **Never an open resolver.** It answers private (RFC 1918 / ULA / link-local) clients only.
- **Spoofing-resistant upstream.** Each forwarded query uses a fresh random ID and source port, and
  replies must match the question (name, type, class) or they're dropped.
- **Least privilege.** Runs as an unprivileged user in a systemd sandbox (`ProtectSystem=strict`,
  `NoNewPrivileges`, `MemoryDenyWriteExecute`, a `@system-service` syscall filter) with exactly one
  capability: `CAP_NET_BIND_SERVICE` to bind port 53.
- **Secrets stay out of config.** The bot token lives in a root-only `secrets.env`; the program
  refuses to read it from the world-readable config file.
- **Fail safe, not open.** A blocklist that fails to download, or suddenly shrinks by half, is
  rejected and the previous copy is kept — a bad update can't silently disable your protection.

## Limitations (read these)

- DNS sees **names, not pages**. It can't strip ads served from the same domain as the content
  (YouTube, most in-app ads) — though it *does* block the separate ad/tracking domains those apps
  call, which is most of the traffic.
- A device using **its own encrypted DNS (DoH/DoT) or a VPN** bypasses the filter. Firefox and
  iCloud Private Relay are nudged off via their official canary domains, but a determined app can
  still go around it.
- **Heuristics make mistakes.** A real site will occasionally be flagged — that's what `/allow` is
  for, and why the default is "alert, don't block" between 50 and 70.
- **Single point of failure** once the router points here (see the warning above).
- Upstream queries are **plain DNS** today. DNS-over-TLS is the next planned feature.

## Development

```bash
pip install -e '.[dev]'
pytest && ruff check .
```

The suite is 49 tests. The end-to-end tests spin up the real server with a **fake upstream resolver
and a fake Telegram API** over real sockets, so they need no internet and no secrets. CI runs them
on Python 3.11 and 3.13, plus `ruff` and `shellcheck` on the installer. The installer itself was
also exercised end-to-end on Ubuntu 24.04.

## License

MIT © Khaled Alqahtani
