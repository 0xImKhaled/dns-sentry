import pytest

from dns_sentry.blocklist import Blocklist, match, normalize, parse
from dns_sentry.config import Config, load
from dns_sentry.phishing import PhishingDetector, edit_distance, registrable
from dns_sentry.policy import Decision, Policy
from dns_sentry.store import Store
from dns_sentry.telegram import Telegram


@pytest.fixture
def policy(tmp_path):
    blocklist = Blocklist(tmp_path, {})
    blocklist.rules = {"ads": {"ads.example"}, "phishing": {"evil.example"}}
    return Policy(blocklist, PhishingDetector(), 50, 70)


def test_parse_accepts_common_formats():
    lines = ["# note", "0.0.0.0 a.com b.com # x", "plain.net", "||rule.org^", "||path.org/x^",
             "@@||ok.com^", "! note", "0.0.0.0 0.0.0.0", "*.wild.io", "bad_domain"]
    assert list(parse(lines)) == ["a.com", "b.com", "plain.net", "rule.org", "wild.io"]


def test_match_covers_subdomains_but_not_lookalikes():
    assert match("x.y.ads.com", {"ads.com"}) == "ads.com"
    assert match("badads.com", {"ads.com"}) is None


@pytest.mark.parametrize("bad", ["", "localhost", "1.2.3.4", "a..com", "-a.com", "a" * 64 + ".com"])
def test_normalize_rejects_non_domains(bad):
    assert normalize(bad) is None


def test_registrable():
    assert registrable("www.bank.com.sa") == "bank.com.sa"
    assert registrable("a.b.example.com") == "example.com"
    assert registrable("x.shop.pages.dev") == "shop.pages.dev"


@pytest.mark.parametrize(("a", "b", "n"), [("paypal", "paypla", 1), ("abc", "abc", 0),
                                           ("google", "gogle", 1), ("kitten", "sitting", 3)])
def test_edit_distance(a, b, n):
    assert edit_distance(a, b) == n


@pytest.mark.parametrize("domain", [
    "www.paypal.com", "absher.sa", "www.absher.sa", "my.gov.sa", "accounts.google.com",
    "www.apple.com.edgekey.net", "github.com", "pineapple.com", "amazon.fr", "wikipedia.org",
    "login.microsoftonline.com", "0ximkhaled.github.io", "spilcloud.com",
    "d111111abcdef8.cloudfront.net",
])
def test_legitimate_domains_pass(policy, domain):
    assert policy.decide(domain).action == "allow"


@pytest.mark.parametrize("domain", [
    "paypa1-login.xyz", "absher-update.top", "www.paypal.com.account-check.net",
    normalize("аpple.com"),  # Cyrillic a
    "nafath-verify.click", "g00gle.com", "paypal-login.pages.dev",
])
def test_phishing_domains_are_blocked(policy, domain):
    decision = policy.decide(domain)
    assert decision.action == "block", decision


@pytest.mark.parametrize("domain", ["paypa1.com", "paypai.com", "app1e.com", "netf1ix.com"])
def test_one_i_and_l_are_interchangeable(domain):
    assert "look-alike" in PhishingDetector().score(domain).reasons[0]


def test_single_typo_alerts_without_blocking(policy):
    assert policy.decide("gogle.com").action == "alert"


def test_allow_rule_wins_and_survives_restart(policy, tmp_path):
    policy.blocklist.set_user_rule("allow", "ads.example")
    assert policy.decide("x.ads.example").action == "allow"
    assert Blocklist(tmp_path, {}).is_allowed("ads.example")


def test_pause(policy):
    policy.pause(1)
    assert policy.decide("evil.example").action == "allow"
    policy.paused_until = 0
    assert policy.decide("evil.example").action == "block"


def test_update_keeps_old_list_when_new_one_is_suspicious(tmp_path, monkeypatch):
    import io

    url = "https://lists.test/a"
    blocklist = Blocklist(tmp_path, {"ads": [url]})
    body = "\n".join(f"d{i}.com" for i in range(10))
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: io.BytesIO(body.encode()))
    assert blocklist.update() == [] and blocklist.load() == 10
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: io.BytesIO(b"<html>oops"))
    assert blocklist.update() == [url] and blocklist.load() == 10


def test_secrets_are_refused_in_config_file(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text('telegram_token = "x"')
    with pytest.raises(ValueError, match="environment"):
        load(str(path))


@pytest.fixture
def bot(policy, tmp_path):
    cfg = Config(telegram_token="t", telegram_chat_id="1", alerts_per_hour=2)
    return Telegram(cfg, policy, Store(tmp_path / "e.db"))


def test_alerts_are_deduplicated_limited_and_skip_ads(bot):
    hit = Decision("block", "phishing", "<b>why</b>")
    bot.notify("10.0.0.2", "ads.example", Decision("block", "ads", ""))
    assert bot._queue.empty()
    bot.notify("10.0.0.2", "a.evil.com", hit)
    bot.notify("10.0.0.2", "b.evil.com", hit)
    assert bot._queue.qsize() == 1
    text = bot._queue.get_nowait()
    assert "a[.]evil[.]com" in text and "&lt;b&gt;" in text
    bot.notify("10.0.0.3", "evil2.com", hit)
    bot.notify("10.0.0.3", "evil3.com", hit)
    assert bot._queue.qsize() == 1 and bot._suppressed == 1


def test_bot_commands(bot):
    assert "allow list" in bot.command("/allow ads[.]example")
    assert "allow" in bot.command("/check ads.example")
    assert "removed" in bot.command("/remove ads.example")
    assert "Usage" in bot.command("/block not a domain")
    assert "off" in bot.command("/pause 5") and bot.policy.paused
    assert "on" in bot.command("/resume") and not bot.policy.paused
    assert "0 queries" in bot.command("/stats")
    assert "/allow" in bot.command("hello")
