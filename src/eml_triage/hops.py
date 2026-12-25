"""Reconstruct the Received hop chain in chronological order."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime

# A relay that sits on a message for more than an hour is worth a look.
LONG_DELAY_SECONDS = 3600
# Small negative gaps are ordinary clock drift. Past a minute, call it skew.
CLOCK_SKEW_SECONDS = -60

_IP_RE = re.compile(
    r"(?<![\w:])("
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|"
    r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
    r")(?![\w:])"
)
_FROM_RE = re.compile(r"(?is)\bfrom\s+([^\s;]+)")
_BY_RE = re.compile(r"(?is)\bby\s+([^\s;]+)")
_PAREN_RE = re.compile(r"\(([^)]*)\)")


@dataclass
class Hop:
    index: int
    raw: str
    from_host: str = ""
    by_host: str = ""
    ips: list[str] = field(default_factory=list)
    timestamp: datetime | None = None
    timestamp_raw: str = ""
    delay_seconds: int | None = None
    flags: list[str] = field(default_factory=list)


def _clean_host(value: str) -> str:
    return value.strip().strip("[]").rstrip(".").lower()


def _extract_timestamp(raw: str) -> tuple[datetime | None, str]:
    if ";" not in raw:
        return None, ""
    stamp = raw.rsplit(";", 1)[1].strip()
    # Drop trailing comments some servers append after the date.
    stamp = re.sub(r"\s+", " ", stamp)
    try:
        parsed = parsedate_to_datetime(stamp)
    except (TypeError, ValueError, IndexError):
        return None, stamp
    return parsed, stamp


def parse_received(raw: str, index: int = 0) -> Hop:
    collapsed = re.sub(r"\s+", " ", raw).strip()
    hop = Hop(index=index, raw=collapsed)
    from_match = _FROM_RE.search(collapsed)
    by_match = _BY_RE.search(collapsed)
    if from_match:
        hop.from_host = _clean_host(from_match.group(1))
    if by_match:
        hop.by_host = _clean_host(by_match.group(1))

    ips: list[str] = []
    for group in _PAREN_RE.findall(collapsed):
        for ip in _IP_RE.findall(group):
            if ip not in ips:
                ips.append(ip)
    # Some traces put the IP outside parentheses.
    if not ips:
        for ip in _IP_RE.findall(collapsed):
            if ip not in ips:
                ips.append(ip)
    hop.ips = ips
    hop.timestamp, hop.timestamp_raw = _extract_timestamp(collapsed)
    return hop


def build_hop_chain(received_headers: list[str]) -> list[Hop]:
    """Received headers are prepended, so the last one in the file is the oldest hop."""
    chronological = list(reversed(received_headers))
    hops = [parse_received(raw, index=i + 1) for i, raw in enumerate(chronological)]

    previous: datetime | None = None
    for hop in hops:
        if hop.timestamp is not None and previous is not None:
            try:
                delta = int((hop.timestamp - previous).total_seconds())
            except TypeError:
                # Mixed naive/aware timestamps: compare as naive wall times.
                delta = int(
                    (hop.timestamp.replace(tzinfo=None) - previous.replace(tzinfo=None)).total_seconds()
                )
            hop.delay_seconds = delta
            if delta < CLOCK_SKEW_SECONDS:
                hop.flags.append("clock-skew")
            elif delta > LONG_DELAY_SECONDS:
                hop.flags.append("long-delay")
        if hop.timestamp is not None:
            previous = hop.timestamp
    return hops
