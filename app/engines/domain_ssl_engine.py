"""Domain & SSL engine: DNS resolution and TLS certificate validation (with safe fallbacks)."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time
from urllib.parse import urlsplit

from app.engines.base import BaseEngine
from app.models import EngineResult
from app.url_utils import get_hostname, is_ip_address

# DNS "this name does not exist" codes. Anything else (e.g. EAI_AGAIN) is inconclusive.
_NOT_FOUND_CODES = {socket.EAI_NONAME}
if hasattr(socket, "EAI_NODATA"):
    _NOT_FOUND_CODES.add(socket.EAI_NODATA)

CANARY_HOST = "example.com"  # IANA-reserved; used to confirm the resolver itself works

P_NO_DNS = 60
P_PRIVATE_IP = 25
P_CERT_INVALID = 50
P_CERT_EXPIRED = 50
P_CERT_EXPIRING = 10
P_TLS_FAILURE = 30
P_NO_HTTPS_SERVICE = 15
P_SSL_TIMEOUT = 5


class DomainSSLEngine(BaseEngine):
    name = "Domain & SSL Analysis"

    def __init__(
        self,
        dns_timeout: float = 3.0,
        ssl_timeout: float = 5.0,
        expiry_warning_days: int = 14,
    ) -> None:
        self.dns_timeout = dns_timeout
        self.ssl_timeout = ssl_timeout
        self.expiry_warning_days = expiry_warning_days

    # ---- network primitives (separate methods so tests can replace them) -------------
    async def _resolve_dns(self, host: str) -> list[str]:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), self.dns_timeout
        )
        return sorted({str(info[4][0]) for info in infos})

    async def _resolver_works(self) -> bool:
        """Canary lookup: distinguishes 'domain does not exist' from 'we are offline'."""
        try:
            return bool(await self._resolve_dns(CANARY_HOST))
        except (OSError, asyncio.TimeoutError):
            return False

    async def _fetch_certificate(self, host: str, port: int) -> dict:
        """Open a verified TLS connection (chain + hostname checked) and return the cert."""
        context = ssl.create_default_context()
        _, writer = await asyncio.open_connection(host, port, ssl=context, server_hostname=host)
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            return ssl_obj.getpeercert() if ssl_obj else {}
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - closing errors are irrelevant
                pass

    # ---- main entry point --------------------------------------------------------------
    async def scan(self, url: str) -> EngineResult:
        started = time.perf_counter()
        host = get_hostname(url)
        if not host:
            return self.error_result("URL has no hostname to analyse.", started)

        parts = urlsplit(url)
        port = parts.port if (parts.scheme == "https" and parts.port) else 443
        findings: list[str] = []
        points = 0

        # 1) DNS
        if is_ip_address(host):
            addresses = [host]
        else:
            try:
                addresses = await self._resolve_dns(host)
            except (asyncio.TimeoutError, TimeoutError):
                return self.error_result(f"DNS lookup timed out after {self.dns_timeout:g}s.", started)
            except socket.gaierror as exc:
                if exc.errno in _NOT_FOUND_CODES:
                    if not await self._resolver_works():
                        return self.error_result(
                            "DNS resolver unavailable (offline or blocked); cannot judge domain.", started)
                    return self.build_result(
                        P_NO_DNS,
                        "Domain does not resolve.",
                        [f"DNS lookup found no records for '{host}'."],
                        started,
                    )
                return self.error_result(f"DNS lookup inconclusive: {exc}", started)

        if any(self._is_internal(a) for a in addresses):
            points += P_PRIVATE_IP
            findings.append("Host resolves to a private/loopback/internal address.")

        # 2) SSL certificate
        ssl_note = "SSL check not completed."
        try:
            cert = await asyncio.wait_for(self._fetch_certificate(host, port), self.ssl_timeout)
        except (asyncio.TimeoutError, TimeoutError):
            points += P_SSL_TIMEOUT
            findings.append(f"SSL check timed out after {self.ssl_timeout:g}s (inconclusive).")
        except ssl.SSLCertVerificationError as exc:
            reason = getattr(exc, "verify_message", None) or str(exc)
            points += P_CERT_INVALID
            findings.append(f"SSL certificate failed verification: {reason}.")
            ssl_note = "SSL certificate is invalid."
        except ssl.SSLError as exc:
            points += P_TLS_FAILURE
            findings.append(f"TLS handshake failed: {exc.reason or exc}.")
            ssl_note = "TLS handshake failed."
        except OSError as exc:
            points += P_NO_HTTPS_SERVICE
            findings.append(f"No HTTPS service reachable on port {port} ({type(exc).__name__}).")
            ssl_note = "No HTTPS service available."
        else:
            delta, note, extra = self._assess_certificate(cert)
            points += delta
            findings.extend(extra)
            ssl_note = note

        summary = f"Domain resolves ({len(addresses)} address(es)). {ssl_note}"
        return self.build_result(points, summary, findings, started)

    # ---- helpers -----------------------------------------------------------------------
    @staticmethod
    def _is_internal(address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address.split("%")[0])
        except ValueError:
            return False
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved

    def _assess_certificate(self, cert: dict) -> tuple[int, str, list[str]]:
        not_after = cert.get("notAfter")
        if not not_after:
            return 0, "SSL certificate is valid.", []
        try:
            days_left = (ssl.cert_time_to_seconds(not_after) - time.time()) / 86400
        except ValueError:
            return 0, "SSL certificate is valid.", []
        if days_left < 0:
            return P_CERT_EXPIRED, "SSL certificate has expired.", ["SSL certificate has expired."]
        if days_left < self.expiry_warning_days:
            msg = f"SSL certificate expires in {int(days_left)} day(s)."
            return P_CERT_EXPIRING, msg, [msg]
        return 0, f"SSL certificate is valid (expires in {int(days_left)} days).", []
