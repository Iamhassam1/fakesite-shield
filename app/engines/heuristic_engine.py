"""Heuristic engine: offline, pattern-based analysis of the URL string itself."""
from __future__ import annotations

import re
import time
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

from app.engines.base import BaseEngine
from app.models import EngineResult
from app.url_utils import (
    get_tld,
    is_ip_address,
    registrable_domain,
    registrable_label,
    subdomain_labels,
)

# Brand -> official registrable domains (anything else using the brand is suspect).
BRANDS: dict[str, frozenset[str]] = {
    "google": frozenset({
        "google.com", "google.co.uk", "google.com.pk", "google.co.in", "google.de",
        "googleapis.com", "googleusercontent.com", "googlevideo.com",
        "googlesyndication.com", "googletagmanager.com",
    }),
    "paypal": frozenset({"paypal.com", "paypal.me", "paypalobjects.com"}),
    "microsoft": frozenset({"microsoft.com", "microsoftonline.com", "microsoft365.com"}),
    "apple": frozenset({"apple.com"}),
    "amazon": frozenset({
        "amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ca",
        "amazon.fr", "amazon.co.jp", "amazon.com.au", "amazonaws.com",
    }),
    "facebook": frozenset({"facebook.com", "facebook.net"}),
}

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "verification", "secure", "security", "account",
    "update", "bank", "password", "confirm", "wallet", "suspend", "billing",
    "webscr", "authenticate", "recover", "unlock", "support",
)

RISKY_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov", "work",
    "country", "kim", "loan", "men", "party", "review", "science", "stream",
    "download", "racing", "win", "bid", "icu", "cyou", "buzz", "rest", "monster", "cam",
})

LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

# Points per indicator
P_LOOKALIKE = 55
P_BRAND_ABUSE = 40
P_BRAND_SUBSTRING = 35
P_AT_SYMBOL = 40
P_AT_SYMBOL_DOMAIN = 50
P_RAW_IP = 35
P_PUNYCODE = 15
P_RISKY_TLD = 20
P_NO_HTTPS = 10
P_KEYWORD_HOST, CAP_KEYWORD_HOST = 10, 30
P_KEYWORD_PATH, CAP_KEYWORD_PATH = 4, 12
MAX_SUBDOMAINS = 3


class Finding(NamedTuple):
    points: int
    text: str
    group: str = "general"


def _collapse_repeats(text: str) -> str:
    return re.sub(r"(.)\1+", r"\1", text)


def _edit_distance(a: str, b: str) -> int:
    """Optimal-string-alignment distance (insert/delete/substitute/transpose)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def is_lookalike(candidate: str, brand: str) -> bool:
    """True if `candidate` imitates `brand` (leetspeak, rn->m, repeated or swapped letters)."""
    if candidate == brand:
        return False
    leet = candidate.translate(LEET_MAP)
    for variant in {leet, leet.replace("rn", "m"), leet.replace("vv", "w")}:
        if variant == brand or _collapse_repeats(variant) == _collapse_repeats(brand):
            return True
        if len(brand) >= 6 and _edit_distance(variant, brand) == 1:
            return True
    return False


def check_brand_impersonation(host: str) -> list[Finding]:
    reg = registrable_domain(host)
    label = registrable_label(host)
    tokens = [t for t in label.split("-") if t]
    joined = label.replace("-", "")
    subs = subdomain_labels(host)
    findings: list[Finding] = []

    for brand, official in BRANDS.items():
        if reg in official:
            continue
        # 1) lookalike spelling in the domain name
        lookalike = next((c for c in [*tokens, joined] if is_lookalike(c, brand)), None)
        if lookalike:
            findings.append(Finding(
                P_LOOKALIKE,
                f"Possible typosquatting: '{lookalike}' imitates '{brand}' but the domain is {reg}.",
                "brand",
            ))
            continue
        # 2) exact brand name used on a non-official domain
        if brand in tokens or joined == brand:
            findings.append(Finding(
                P_BRAND_ABUSE, f"Brand name '{brand}' used on unofficial domain {reg}.", "brand"))
        # 3) brand embedded inside a longer name (long brands only, avoids 'pineapple')
        elif len(brand) >= 6 and brand in label:
            findings.append(Finding(
                P_BRAND_SUBSTRING, f"Domain name '{label}' embeds the brand '{brand}'.", "brand"))
        # 4) brand used as a subdomain of an unrelated domain
        if any(brand in s.split("-") or (len(brand) >= 6 and brand in s) for s in subs):
            findings.append(Finding(
                P_BRAND_ABUSE, f"Brand '{brand}' appears as a subdomain of unrelated domain {reg}.", "brand"))
    return findings


class HeuristicEngine(BaseEngine):
    name = "Heuristic URL Analysis"

    def analyze(self, url: str) -> list[Finding]:
        """Pure, synchronous analysis (easy to unit test)."""
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        findings: list[Finding] = []

        # '@' trick: everything before '@' is user-info, the real host comes after it.
        if "@" in parts.netloc:
            userinfo = parts.netloc.rpartition("@")[0]
            looks_like_domain = "." in userinfo
            findings.append(Finding(
                P_AT_SYMBOL_DOMAIN if looks_like_domain else P_AT_SYMBOL,
                f"URL contains '@' - '{userinfo}' is ignored and the real host is '{host}'.",
            ))

        if parts.scheme == "http":
            findings.append(Finding(P_NO_HTTPS, "URL does not use HTTPS."))

        if is_ip_address(host):
            findings.append(Finding(P_RAW_IP, f"URL uses a raw IP address ({host}) instead of a domain name."))
        else:
            findings.extend(self._check_domain(host))

        path_text = unquote(f"{parts.path}?{parts.query}").lower()
        path_hits = [k for k in SUSPICIOUS_KEYWORDS if k in path_text]
        if path_hits:
            findings.append(Finding(
                min(P_KEYWORD_PATH * len(path_hits), CAP_KEYWORD_PATH),
                f"Suspicious keywords in path/query: {', '.join(path_hits)}.",
            ))
        return findings

    def _check_domain(self, host: str) -> list[Finding]:
        findings = check_brand_impersonation(host)

        if "xn--" in host:
            findings.append(Finding(P_PUNYCODE, "Punycode (xn--) domain - possible homograph attack."))

        tld = get_tld(host)
        if tld in RISKY_TLDS:
            findings.append(Finding(P_RISKY_TLD, f"Risky top-level domain '.{tld}'."))

        subs = subdomain_labels(host)
        if len(subs) > MAX_SUBDOMAINS:
            points = min(15 + 5 * (len(subs) - MAX_SUBDOMAINS - 1), 30)
            findings.append(Finding(points, f"Excessive subdomains ({len(subs)} levels) in '{host}'."))

        hyphens = host.count("-")
        if hyphens >= 3:
            findings.append(Finding(20, f"Excessive hyphens in hostname ({hyphens})."))
        elif hyphens == 2:
            findings.append(Finding(10, "Multiple hyphens in hostname (2)."))

        host_hits = [k for k in SUSPICIOUS_KEYWORDS if k in host]
        if host_hits:
            findings.append(Finding(
                min(P_KEYWORD_HOST * len(host_hits), CAP_KEYWORD_HOST),
                f"Suspicious keywords in hostname: {', '.join(host_hits)}.",
            ))
        return findings

    async def scan(self, url: str) -> EngineResult:
        started = time.perf_counter()
        if not urlsplit(url).hostname:
            return self.error_result("URL has no hostname to analyse.", started)

        findings = self.analyze(url)
        brand = [f for f in findings if f.group == "brand"]
        # Several brand findings describe the same impersonation: count only the strongest.
        points = sum(f.points for f in findings if f.group != "brand")
        points += max((f.points for f in brand), default=0)
        points = min(points, 100)

        summary = (
            f"{len(findings)} suspicious URL indicator(s) found."
            if findings else "No suspicious URL patterns detected."
        )
        return self.build_result(points, summary, [f.text for f in findings], started)
