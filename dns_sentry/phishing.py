"""Explainable phishing scoring for domains that are not on any list yet.

Only the domain name is visible at the DNS layer, so every signal here is a
property of the name. Each one adds points and a reason that appears in the alert.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

# Brand -> registrable domains it really uses. Extend this in config.toml.
BRANDS: dict[str, set[str]] = {
    "absher": {"absher.sa"},
    "nafath": {"nafath.sa"},
    "tawakkalna": {"tawakkalna.sa"},
    "alrajhi": {"alrajhibank.com.sa", "alrajhi-capital.com"},
    "alahli": {"alahli.com"},
    "stcpay": {"stcpay.com.sa"},
    "aramco": {"aramco.com", "aramco.jobs"},
    "paypal": {"paypal.com", "paypalobjects.com", "paypal.me"},
    "apple": {"apple.com"},
    "icloud": {"icloud.com", "icloud-content.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "microsoft365.com"},
    "outlook": {"outlook.com"},
    "google": {"google.com", "googleapis.com", "googleusercontent.com", "googlevideo.com",
               "googletagmanager.com", "googlesyndication.com", "googleadservices.com",
               "google-analytics.com"},
    "amazon": {"amazon.com", "amazon.sa", "amazonaws.com", "amazontrust.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "facebook": {"facebook.com", "facebook.net"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com", "netflix.net"},
    "snapchat": {"snapchat.com"},
    "telegram": {"telegram.org", "telegram.me"},
    "youtube": {"youtube.com", "youtube-nocookie.com"},
    "twitter": {"twitter.com"},
    "tiktok": {"tiktok.com", "tiktokcdn.com", "tiktokv.com"},
    "linkedin": {"linkedin.com"},
    "discord": {"discord.com", "discord.gg", "discordapp.com", "discordapp.net"},
    "spotify": {"spotify.com"},
    "roblox": {"roblox.com"},
    "steamcommunity": {"steamcommunity.com"},
    "sharepoint": {"sharepoint.com"},
    "office365": {"office365.com"},
    "onedrive": {"onedrive.com"},
    "dropbox": {"dropbox.com", "dropboxstatic.com", "dropboxusercontent.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "ebay": {"ebay.com", "ebayimg.com", "ebaystatic.com"},
    "aliexpress": {"aliexpress.com"},
    "airbnb": {"airbnb.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "metamask": {"metamask.io"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "mastercard": {"mastercard.com"},
    "aramex": {"aramex.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "usps": {"usps.com"},
}

# Suffixes only a vetted organisation can register under.
TRUSTED_SUFFIXES = ("gov.sa", "edu.sa", "mil.sa", "gov.bh", "edu.bh", "gov", "edu")

# CDNs carry customer names in subdomains, e.g. www.apple.com.edgekey.net.
INFRASTRUCTURE = {
    "akadns.net", "akamai.net", "akamaiedge.net", "akamaized.net", "azureedge.net",
    "cloudflare.net", "cloudfront.net", "edgekey.net", "edgesuite.net", "fastly.net",
    "trafficmanager.net",
}

# Anyone can publish under these for free, so the name to judge is the customer's.
FREE_HOSTING = {
    "azurewebsites.net", "blogspot.com", "firebaseapp.com", "github.io", "gitlab.io",
    "herokuapp.com", "netlify.app", "onrender.com", "pages.dev", "r2.dev", "surge.sh",
    "vercel.app", "web.app", "webflow.io", "weebly.com", "wixsite.com", "wixstudio.com",
    "workers.dev",
}

SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "mil", "net", "org", "sch"}
SUSPICIOUS_TLDS = {
    "bond", "buzz", "cam", "cfd", "click", "cyou", "gq", "icu", "lol", "ml", "monster", "rest",
    "sbs", "shop", "tk", "top", "vip", "xyz", "zip",
}
LURES = {
    "account", "alert", "bank", "billing", "confirm", "invoice", "login", "pay", "payment",
    "recover", "refund", "secure", "security", "signin", "support", "tracking", "unlock",
    "update", "verification", "verify", "wallet",
}
# Look-alike characters: digits, then Cyrillic and Greek letters. "1", "i" and "l" can each
# stand for the others, so all three become "l", in brand names as well as in domains.
_CONFUSABLES = str.maketrans(
    "013457" + "аеорсухіјѕԁһӏкмтвн" + "αορνικτ",
    "oleast" + "aeopcyxljsdhlkmtbh" + "aopvlkt",
) | {ord("i"): "l"}


@dataclass(frozen=True)
class Verdict:
    score: int
    reasons: tuple[str, ...] = ()


def registrable(domain: str) -> str:
    """Approximate the registrable domain without shipping the Public Suffix List."""
    labels = domain.split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    if ".".join(labels[-2:]) in FREE_HOSTING:
        size = 3
    return ".".join(labels[-size:])


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insert, delete, replace, swap neighbours."""
    before: list[int] = []
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            cost = min(previous[j] + 1, current[-1] + 1, previous[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cost = min(cost, before[j - 2] + 1)
            current.append(cost)
        before, previous = previous, current
    return previous[-1]


def _decode(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except UnicodeError:
            pass
    return label


def _looks_random(label: str) -> bool:
    if len(label) < 12 or "-" in label or not label.isascii():
        return False
    entropy = -sum(n / len(label) * math.log2(n / len(label)) for n in Counter(label).values())
    vowels = sum(c in "aeiou" for c in label) / len(label)
    return entropy > 3.3 and vowels < 0.2


class PhishingDetector:
    def __init__(self, extra_brands: dict[str, list[str]] | None = None):
        self.brands = {brand: set(domains) for brand, domains in BRANDS.items()}
        for brand, domains in (extra_brands or {}).items():
            self.brands.setdefault(brand.lower(), set()).update(d.lower() for d in domains)
        self.official = set().union(*self.brands.values())

    def _brand_signal(self, label: str) -> tuple[int, str] | None:
        """Return the strongest sign that `label` imitates a brand."""
        plain = label.translate(_CONFUSABLES)
        best: tuple[int, str] | None = None
        for brand in self.brands:
            found = None
            shape = brand.translate(_CONFUSABLES)
            if label == brand:
                # Often a genuine regional site such as amazon.fr, so this is weak alone.
                found = 25, f"uses the name '{brand}' on an unlisted domain"
            elif brand in label.split("-") or (len(brand) >= 6 and brand in label):
                found = 45, f"contains the brand '{brand}'"
            elif shape in plain.split("-") or (
                len(brand) >= 6 and shape in plain and re.search(r"[^a-z-]", label)
            ):
                found = 75, f"look-alike characters imitating '{brand}'"
            elif len(brand) >= 6 and any(
                abs(len(token) - len(brand)) <= 1 and edit_distance(token, shape) == 1
                for token in plain.split("-")
            ):
                found = 55, f"one typo away from '{brand}'"
            if found and (best is None or found[0] > best[0]):
                best = found
        return best

    def score(self, domain: str) -> Verdict:
        base = registrable(domain)
        if base in self.official or base in INFRASTRUCTURE:
            return Verdict(0)
        if any(domain.endswith("." + suffix) for suffix in TRUSTED_SUFFIXES):
            return Verdict(0)

        label = _decode(base.partition(".")[0])
        subdomain = domain[: -len(base)].rstrip(".")
        signals: list[tuple[int, str]] = []

        if brand := self._brand_signal(label):
            signals.append(brand)
        if subdomain:
            padded = f".{subdomain}."
            if real := next((d for d in sorted(self.official) if f".{d}." in padded), None):
                signals.append((60, f"real domain '{real}' used as a subdomain"))
            elif name := next((b for b in self.brands if f".{b}." in padded), None):
                signals.append((15, f"brand '{name}' in a subdomain"))

        words = set(label.split("-")) | set(subdomain.replace(".", "-").split("-"))
        if lures := sorted(words & LURES):
            signals.append((15, f"lure words: {', '.join(lures)}"))
        if base.partition(".")[2] in FREE_HOSTING:
            signals.append((20, "free hosting platform"))
        if (tld := base.rpartition(".")[2]) in SUSPICIOUS_TLDS:
            signals.append((25, f"high-abuse TLD .{tld}"))
        if label.count("-") >= 3:
            signals.append((10, "many hyphens"))
        if _looks_random(label):
            signals.append((25, "random-looking name"))

        return Verdict(min(100, sum(s for s, _ in signals)), tuple(r for _, r in signals))
