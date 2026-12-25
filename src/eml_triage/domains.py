"""Domain helpers shared by the checks and the IOC extractor."""

from __future__ import annotations

import re
import unicodedata

# Two-label public suffixes that show up often enough to matter for a
# "same organization?" comparison. This is deliberately not the full Public
# Suffix List: the tool stays offline and dependency-free, and a wrong guess
# here only affects how strictly two domains are compared.
_TWO_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "net.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp",
        "com.br", "net.br", "org.br",
        "co.in", "net.in", "org.in",
        "com.mx", "com.ar", "com.cn", "com.sg", "com.hk", "com.tw",
        "co.za", "org.za", "co.kr", "com.tr", "com.pl",
    }
)

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$",
    re.IGNORECASE,
)


def normalize_domain(domain: str) -> str:
    """Lowercase a domain and drop a trailing root dot."""
    return domain.strip().strip(".").lower()


def looks_like_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(normalize_domain(value)))


def registrable_domain(domain: str) -> str:
    """Return the registrable part of a domain (example.co.uk, mail.example.com -> example.com)."""
    domain = normalize_domain(domain)
    labels = [label for label in domain.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_organization(a: str, b: str) -> bool:
    """True when two domains share a registrable domain."""
    if not a or not b:
        return False
    return registrable_domain(a) == registrable_domain(b)


def domain_of_address(address: str) -> str:
    """Domain part of an email address, or '' if there isn't one."""
    address = address.strip().strip("<>").strip()
    if "@" not in address:
        return ""
    return normalize_domain(address.rsplit("@", 1)[1])


def to_unicode(domain: str) -> str:
    """Decode punycode labels so mixed-script checks see the real characters."""
    out: list[str] = []
    for label in normalize_domain(domain).split("."):
        if label.startswith("xn--"):
            try:
                out.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def _script_of(char: str) -> str | None:
    if not char.isalpha():
        return None
    try:
        name = unicodedata.name(char)
    except ValueError:
        return "UNKNOWN"
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"):
        if name.startswith(script):
            return script
    return name.split(" ", 1)[0]


def scripts_in(text: str) -> set[str]:
    found: set[str] = set()
    for char in text:
        script = _script_of(char)
        if script:
            found.add(script)
    return found


def mixed_script_labels(domain: str) -> list[str]:
    """Labels that mix writing systems, e.g. a Cyrillic 'а' inside a Latin word."""
    flagged: list[str] = []
    for label in to_unicode(domain).split("."):
        if len(scripts_in(label)) > 1:
            flagged.append(label)
    return flagged


def has_punycode(domain: str) -> bool:
    return any(label.startswith("xn--") for label in normalize_domain(domain).split("."))
