# dns-sentry

A DNS filter for a home network. It runs on an old laptop, blocks ads and known phishing for every
device, scores domains that are *not* on any list yet, and sends phishing alerts to Telegram.

```text
phone / TV / PC ──► dns-sentry ──► 9.9.9.9 / 1.1.1.1
                        │
                        ├─ your allow / block rules
                        ├─ blocklists (ads, phishing)
                        ├─ phishing heuristics ──► Telegram alert
                        └─ CNAME check on the answer
```

## Features

- **Blocks for the whole network** with no app on each device, over UDP and TCP.
- **Explains itself.** Each heuristic decision has a score and reasons, not just "blocked".
- **Knows local brands**, such as Absher, Nafath and Al Rajhi, alongside the global ones.
- **Catches CNAME cloaking**, where a tracker hides behind the site's own domain.
- **Quiet alerts.** Only phishing is reported, once per device and domain every 6 hours.
- **Remote control** from Telegram, restricted to one chat ID.
- **Private by default.** Normal browsing is not logged. Blocked events are kept for 7 days.

## How a suspicious domain is scored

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
| Free hosting platform | 20 | `paypal-login.pages.dev` |
| High-abuse TLD | 25 | `.top`, `.xyz` |
| Random-looking name | 25 | `xkqzjwvbnrtp.com` |
| Lure words | 15 | `login`, `verify` |

At 50 points you get an alert. At 70 the domain is blocked. Both limits are configurable.

Related MITRE ATT&CK techniques: [T1566.002](https://attack.mitre.org/techniques/T1566/002/)
(spearphishing link), [T1583.001](https://attack.mitre.org/techniques/T1583/001/) (acquired domains)
and [T1568.002](https://attack.mitre.org/techniques/T1568/002/) (domain generation algorithms).

## Measured results

Run on 24 December 2026 with `python tools/evaluate.py`:

| Test | Result |
| --- | --- |
| Popular domains flagged by mistake | 7 of 10,000 (0.07%) |
| Live OpenPhish hosts caught by the blocklist alone | 35 of 262 (13%) |
| Caught by the blocklist and heuristics together | 65 of 262 (25%) |

The heuristics nearly double what the blocklist catches, but most phishing still gets through. Most
of it now sits on free hosting under random names, which say nothing about the page. This is one
layer of defence, not a replacement for browser protection. The brand list and hosting rules were
improved after looking at part of this data, so expect somewhat lower numbers on a fresh feed.

## Install

You need Ubuntu 24.04 or newer, and a Telegram bot from [@BotFather](https://t.me/BotFather) if you
want alerts.

1. In your router, reserve a fixed IP address for the laptop.
2. On the laptop:

   ```bash
   git clone https://github.com/0xImKhaled/dns-sentry && cd dns-sentry
   sudo ./install.sh
   ```

3. If `ufw` is enabled, allow DNS from your network only:

   ```bash
   sudo ufw allow from 192.168.1.0/24 to any port 53
   ```

4. Test from another device: `nslookup doubleclick.net LAPTOP_IP` should return `0.0.0.0`.
5. Set the laptop's IP as the DNS server in your router's DHCP settings.

To keep the laptop running with the lid closed, set `HandleLidSwitch=ignore` in
`/etc/systemd/logind.conf` and reboot.

**To undo everything:** set the router's DNS back to automatic first, then run
`sudo systemctl disable --now dns-sentry`.

## Telegram commands

`/stats` `/recent` `/check domain` `/allow domain` `/block domain` `/remove domain`
`/pause minutes` `/resume`

## Security design

- Answers private addresses only, so it cannot be abused as an open resolver.
- Upstream queries use a random ID and source port, and replies must match the question.
- Runs as an unprivileged user in a systemd sandbox, with one capability: binding to port 53.
- The bot token lives in a root-only file. The program refuses to read it from the config file.
- A blocklist that fails to download or suddenly shrinks by half is ignored and the old copy stays.

## Limitations

- DNS sees names, not pages. It cannot remove ads served from the same domain as the content, such
  as YouTube ads, or tell a good page from a bad one on a shared host.
- A device using its own encrypted DNS or a VPN bypasses the filter. Firefox and iCloud Private
  Relay are asked to turn theirs off through their official canary domains.
- Heuristics make mistakes. Use `/allow` for a false positive.
- If the laptop is off, the network has no DNS until the router setting is changed back.
- Upstream queries are plain DNS. DNS over TLS is the next planned feature.

## Development

```bash
pip install -e '.[dev]'
pytest && ruff check .
```

The end-to-end tests use real sockets with a fake upstream resolver and a fake Telegram API, and
need no internet access. The installer was also run on Ubuntu 24.04 in a container, with a stand-in
for systemd.

## License

MIT
