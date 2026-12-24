#!/usr/bin/env bash
# Installs or upgrades dns-sentry on Ubuntu 24.04 or newer. Run: sudo ./install.sh
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run this with sudo." >&2; exit 1; }
cd "$(dirname "${BASH_SOURCE[0]}")"

python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
  || { echo "Python 3.11 or newer is required (Ubuntu 24.04+)." >&2; exit 1; }
apt-get update -qq
apt-get install -y -qq python3-venv

id dns-sentry &>/dev/null \
  || useradd --system --home-dir /var/lib/dns-sentry --shell /usr/sbin/nologin dns-sentry
[[ -x /opt/dns-sentry/bin/python ]] || python3 -m venv /opt/dns-sentry
/opt/dns-sentry/bin/pip install --quiet --upgrade --force-reinstall .

install -d -m 755 /etc/dns-sentry
if [[ ! -f /etc/dns-sentry/config.toml ]]; then
  # Binding to the LAN address leaves Ubuntu's own resolver on 127.0.0.53 alone.
  lan_ip=$(ip -4 route get 1.1.1.1 | grep -oP 'src \K\S+')
  sed "s/^listen = .*/listen = \"$lan_ip\"/" config.example.toml > /etc/dns-sentry/config.toml
fi
if [[ ! -f /etc/dns-sentry/secrets.env ]]; then
  read -rsp "Telegram bot token (Enter to skip): " token; echo
  read -rp "Your Telegram chat ID (Enter to skip): " chat
  (umask 077; printf 'TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' "$token" "$chat" \
    > /etc/dns-sentry/secrets.env)
fi

install -m 644 systemd/dns-sentry.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --quiet dns-sentry
systemctl restart dns-sentry
sleep 2
systemctl is-active --quiet dns-sentry \
  || { journalctl -u dns-sentry -n 20 --no-pager >&2; exit 1; }

echo "dns-sentry is running. $(grep ^listen /etc/dns-sentry/config.toml)"
echo "Test it from another device before changing the DNS setting on your router."
