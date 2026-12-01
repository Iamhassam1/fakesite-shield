"""URL normalization/validation and host helpers shared by all engines."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}

# Minimal public-suffix stand-in for common two-part suffixes (no external dependency).
MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au",
        "co.in", "co.jp", "co.nz", "co.za",
        "com.br", "com.pk", "com.tr", "com.mx", "com.cn", "com.sg",
    }
)

_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$")
_SCHEME_LIKE_RE = re.compile(r"^[a-z][a-z0-9+.\-]*:(?!\d+([/?#]|$))", re.IGNORECASE)


class InvalidURLError(ValueError):
    """Raised when a URL is empty, malformed, or uses an unsupported scheme."""


def normalize_url(raw: str) -> str:
    """Validate and normalize a user-supplied URL.

    - trims whitespace, rejects control chars and over-long input
    - defaults to https:// when no scheme is given
    - only http/https allowed (rejects javascript:, data:, file:, ftp:, ...)
    - lower-cases the host, drops default ports and fragments
    - the userinfo part (`user@`) is kept so the `@` trick stays detectable
    """
    if raw is None or not raw.strip():
        raise InvalidURLError("URL is empty.")
    candidate = raw.strip()
    if len(candidate) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL is longer than {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise InvalidURLError("URL contains whitespace or control characters.")

    if "://" not in candidate:
        if _SCHEME_LIKE_RE.match(candidate):
            raise InvalidURLError("Unsupported URL scheme (only http/https allowed).")
        candidate = ("https:" + candidate) if candidate.startswith("//") else "https://" + candidate

    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError(f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidURLError("Unsupported URL scheme (only http/https allowed).")

    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise InvalidURLError("URL has no hostname.")

    if host.isdigit() and int(host) <= 0xFFFFFFFF:  # decimal-encoded IPv4, e.g. 3232235777
        host = str(ipaddress.IPv4Address(int(host)))
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidURLError("Hostname cannot be IDNA-encoded.") from exc
    host = host.lower()

    if not is_ip_address(host):
        if "." not in host:
            raise InvalidURLError("Hostname must be a fully qualified domain name.")
        if len(host) > 253 or not all(_LABEL_RE.match(label) for label in host.split(".")):
            raise InvalidURLError("Hostname contains invalid characters or labels.")

    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != DEFAULT_PORTS[scheme]:
        netloc += f":{port}"
    if "@" in parts.netloc:
        netloc = parts.netloc.rpartition("@")[0] + "@" + netloc

    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def get_hostname(url: str) -> str:
    """Return the lower-cased hostname of a (normalized) URL, or '' if none."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1 (e.g. 'a.b.paypal.co.uk' -> 'paypal.co.uk')."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def registrable_label(host: str) -> str:
    """The name part of the registrable domain (e.g. 'paypal' for 'paypal.co.uk')."""
    return registrable_domain(host).split(".")[0]


def subdomain_labels(host: str) -> list[str]:
    reg = registrable_domain(host)
    if len(host) <= len(reg):
        return []
    return host[: -len(reg)].rstrip(".").split(".")


def get_tld(host: str) -> str:
    return host.rsplit(".", 1)[-1]
