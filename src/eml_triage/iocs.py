"""Extract, deduplicate, and optionally defang indicators."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from eml_triage.domains import looks_like_domain, normalize_domain
from eml_triage.hops import Hop
from eml_triage.parser import ParsedEmail

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BRACKET_IP_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]")


@dataclass
class Indicators:
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    attachment_hashes: list[dict[str, str]] = field(default_factory=list)
    private_ips_omitted: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "ips": self.ips,
            "domains": self.domains,
            "urls": self.urls,
            "attachment_sha256": self.attachment_hashes,
            "private_ips_omitted": self.private_ips_omitted,
        }


def defang_url(url: str) -> str:
    out = url
    out = re.sub(r"(?i)^https://", "hxxps://", out)
    out = re.sub(r"(?i)^http://", "hxxp://", out)
    out = re.sub(r"(?i)^hxxps://", "hxxps://", out)
    return out.replace(".", "[.]")


def defang_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


def defang_ip(ip: str) -> str:
    if ":" in ip:
        return ip.replace(":", "[:]")
    return ip.replace(".", "[.]")


def _parse_ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


_PRIVATE_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)
_PRIVATE_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def is_private_or_local(value: str) -> bool:
    """True for RFC 1918 space and loopback. Documentation ranges stay visible."""
    addr = _parse_ip(value)
    if addr is None:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _PRIVATE_V4)
    return any(addr in net for net in _PRIVATE_V6)


def _add(bucket: list[str], value: str) -> None:
    if value and value not in bucket:
        bucket.append(value)


def _ips_in(text: str) -> list[str]:
    found: list[str] = []
    for match in _IPV4_RE.findall(text or ""):
        if _parse_ip(match) is not None:
            _add(found, match)
    for match in _BRACKET_IP_RE.findall(text or ""):
        if _parse_ip(match) is not None:
            _add(found, match)
    return found


def collect_indicators(
    parsed: ParsedEmail,
    hops: list[Hop],
    *,
    include_private_ips: bool = False,
    defang: bool = True,
) -> Indicators:
    ips: list[str] = []
    domains: list[str] = []
    urls: list[str] = []

    for hop in hops:
        for ip in hop.ips:
            _add(ips, ip)
        for host in (hop.from_host, hop.by_host):
            if host and _parse_ip(host) is None and looks_like_domain(host):
                _add(domains, normalize_domain(host))

    for header_name in ("X-Originating-IP",):
        for value in parsed.header_all(header_name):
            for ip in _ips_in(value):
                _add(ips, ip)

    for sender in parsed.from_addresses:
        if sender.domain:
            _add(domains, normalize_domain(sender.domain))
    for reply in parsed.reply_to:
        if reply.domain:
            _add(domains, normalize_domain(reply.domain))
    if "@" in parsed.return_path:
        _add(domains, normalize_domain(parsed.return_path.rsplit("@", 1)[1].strip("<> ")))

    for url in parsed.urls:
        _add(urls, url)
        host = urlparse(url).hostname or ""
        if host and _parse_ip(host) is not None:
            _add(ips, host)
        elif host and looks_like_domain(host):
            _add(domains, normalize_domain(host))

    kept_ips: list[str] = []
    omitted: list[str] = []
    for ip in ips:
        if not include_private_ips and is_private_or_local(ip):
            _add(omitted, ip)
        else:
            _add(kept_ips, ip)

    hashes = [
        {"filename": att.filename, "sha256": att.sha256, "content_type": att.content_type}
        for att in parsed.attachments
    ]

    if defang:
        kept_ips = [defang_ip(ip) for ip in kept_ips]
        omitted = [defang_ip(ip) for ip in omitted]
        domains = [defang_domain(d) for d in domains]
        urls = [defang_url(u) for u in urls]

    return Indicators(
        ips=kept_ips,
        domains=domains,
        urls=urls,
        attachment_hashes=hashes,
        private_ips_omitted=omitted,
    )
