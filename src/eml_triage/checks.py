"""Deterministic defensive checks over a parsed message and its hop chain."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from eml_triage.domains import (
    domain_of_address,
    has_punycode,
    mixed_script_labels,
    same_organization,
    to_unicode,
)
from eml_triage.hops import CLOCK_SKEW_SECONDS, LONG_DELAY_SECONDS, Hop
from eml_triage.parser import ParsedEmail

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEVERITY_WEIGHT = {"high": 40, "medium": 20, "low": 8, "info": 0}

SUSPICIOUS_EXTENSIONS = frozenset(
    {
        ".html", ".htm", ".iso", ".img", ".lnk", ".js", ".jse", ".vbs", ".vbe",
        ".ps1", ".exe", ".scr", ".com", ".bat", ".cmd", ".hta", ".docm", ".xlsm",
        ".pptm", ".jar", ".wsf", ".msi",
    }
)
_DOCUMENT_EXTENSIONS = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".png", ".csv"}
)

_EMAIL_IN_TEXT = re.compile(r"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}", re.IGNORECASE)
_AUTH_RESULT = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy)\b",
    re.IGNORECASE,
)
_RECEIVED_SPF = re.compile(
    r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str

    def as_dict(self) -> dict[str, str]:
        return {
            "check": self.check,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
        }


def _sender(parsed: ParsedEmail):
    return parsed.from_addresses[0] if parsed.from_addresses else None


def check_reply_to_mismatch(parsed: ParsedEmail) -> list[Finding]:
    sender = _sender(parsed)
    if sender is None or not sender.domain or not parsed.reply_to:
        return []
    findings: list[Finding] = []
    for reply in parsed.reply_to:
        if not reply.domain:
            continue
        if not same_organization(sender.domain, reply.domain):
            findings.append(
                Finding(
                    check="reply_to_mismatch",
                    severity="high",
                    title="From and Reply-To domains do not match",
                    detail=(
                        f"From is on {sender.domain}, but Reply-To is on {reply.domain}. "
                        "A reply would go somewhere other than the apparent sender."
                    ),
                )
            )
    return findings


def check_return_path_mismatch(parsed: ParsedEmail) -> list[Finding]:
    sender = _sender(parsed)
    return_domain = domain_of_address(parsed.return_path)
    if sender is None or not sender.domain or not return_domain:
        return []
    if same_organization(sender.domain, return_domain):
        return []
    return [
        Finding(
            check="return_path_mismatch",
            severity="medium",
            title="From and Return-Path domains do not match",
            detail=(
                f"From is on {sender.domain}, but the envelope sender (Return-Path) is on "
                f"{return_domain}. That can be a mailing list, or a spoofed From with a "
                "different bounce address."
            ),
        )
    ]


def check_display_name_spoof(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for sender in parsed.from_addresses:
        embedded = _EMAIL_IN_TEXT.findall(sender.display_name or "")
        for shown in embedded:
            shown_addr = shown.lower()
            actual = sender.address.lower()
            if shown_addr != actual:
                findings.append(
                    Finding(
                        check="display_name_spoof",
                        severity="high",
                        title="Display name contains a different email address",
                        detail=(
                            f'The display name shows "{shown}", but the actual sender address '
                            f"is {sender.address or '(missing)'}. The visible name is trying to "
                            "look like someone else."
                        ),
                    )
                )
    return findings


def _auth_results(parsed: ParsedEmail) -> dict[str, list[str]]:
    results: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    blobs = parsed.header_all("Authentication-Results")
    for blob in blobs:
        for method, result in _AUTH_RESULT.findall(blob):
            results[method.lower()].append(result.lower())
    for blob in parsed.header_all("Received-SPF"):
        match = _RECEIVED_SPF.search(blob)
        if match and match.group(1).lower() not in results["spf"]:
            results["spf"].append(match.group(1).lower())
    return results


def check_authentication(parsed: ParsedEmail) -> list[Finding]:
    results = _auth_results(parsed)
    findings: list[Finding] = []
    saw_any = any(results.values())

    if not saw_any:
        findings.append(
            Finding(
                check="auth_missing",
                severity="medium",
                title="No SPF, DKIM, or DMARC result recorded",
                detail=(
                    "Neither Authentication-Results nor Received-SPF records an authentication "
                    "outcome. The message may have skipped normal inbound checks, or those "
                    "headers were stripped."
                ),
            )
        )
        return findings

    labels = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC"}
    for method in ("spf", "dkim", "dmarc"):
        values = results[method]
        if not values:
            findings.append(
                Finding(
                    check=f"{method}_missing",
                    severity="low",
                    title=f"No {labels[method]} result recorded",
                    detail=f"Authentication headers are present, but none of them report a {labels[method]} result.",
                )
            )
            continue
        # Prefer the worst result if several are recorded.
        worst_rank = {"fail": 0, "permerror": 1, "softfail": 2, "temperror": 3, "neutral": 4, "none": 5, "policy": 6, "pass": 7}
        worst = sorted(values, key=lambda v: worst_rank.get(v, 9))[0]
        if worst == "pass":
            continue
        if worst in {"fail", "permerror"}:
            severity = "high" if method in {"spf", "dmarc"} else "high"
            findings.append(
                Finding(
                    check=f"{method}_{worst}",
                    severity=severity,
                    title=f"{labels[method]} {worst}",
                    detail=(
                        f"{labels[method]} result is {worst}. The sending host or signature did not "
                        "authenticate as the claimed domain."
                    ),
                )
            )
        elif worst in {"softfail", "temperror", "neutral", "none", "policy"}:
            findings.append(
                Finding(
                    check=f"{method}_{worst}",
                    severity="medium" if worst == "softfail" else "low",
                    title=f"{labels[method]} {worst}",
                    detail=(
                        f"{labels[method]} result is {worst}, which is not a pass. "
                        "Treat the claimed sender as unverified until something else confirms it."
                    ),
                )
            )
    return findings


def _domains_to_inspect(parsed: ParsedEmail) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for sender in parsed.from_addresses:
        if sender.domain:
            items.append(("From", sender.domain))
    for reply in parsed.reply_to:
        if reply.domain:
            items.append(("Reply-To", reply.domain))
    return_domain = domain_of_address(parsed.return_path)
    if return_domain:
        items.append(("Return-Path", return_domain))
    for url in parsed.urls:
        host = urlparse(url).hostname or ""
        if host:
            items.append(("URL", host))
    return items


def check_lookalike_domains(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for source, domain in _domains_to_inspect(parsed):
        key = (source, domain.lower())
        if key in seen:
            continue
        seen.add(key)
        if has_punycode(domain):
            decoded = to_unicode(domain)
            extra = f" It decodes to {decoded}." if decoded != domain.lower() else ""
            findings.append(
                Finding(
                    check="punycode_domain",
                    severity="high",
                    title="Punycode domain",
                    detail=(
                        f"{source} uses {domain}, which contains an xn-- label.{extra} "
                        "Punycode is how internationalized names are stored, and it is often "
                        "used to disguise a lookalike domain."
                    ),
                )
            )
        mixed = mixed_script_labels(domain)
        if mixed:
            findings.append(
                Finding(
                    check="mixed_script_domain",
                    severity="high",
                    title="Mixed-script domain",
                    detail=(
                        f"{source} domain {domain} mixes writing systems in: {', '.join(mixed)}. "
                        "A lookalike character from another script can make a domain read as a trusted name."
                    ),
                )
            )
    return findings


def _extensions(filename: str) -> list[str]:
    name = filename.strip().lower()
    parts = name.split(".")
    if len(parts) < 2:
        return []
    return ["." + part for part in parts[1:] if part]


def check_attachments(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for attachment in parsed.attachments:
        exts = _extensions(attachment.filename)
        if not exts:
            continue
        last = exts[-1]
        double = len(exts) >= 2 and exts[-2] in _DOCUMENT_EXTENSIONS and last in SUSPICIOUS_EXTENSIONS
        if double:
            findings.append(
                Finding(
                    check="double_extension",
                    severity="high",
                    title="Attachment uses a double extension",
                    detail=(
                        f"{attachment.filename} ends in {exts[-2]}{last}. The first extension "
                        "makes the file look like a document; the real type is the last one."
                    ),
                )
            )
        elif last in SUSPICIOUS_EXTENSIONS:
            findings.append(
                Finding(
                    check="suspicious_attachment",
                    severity="high" if last in {".exe", ".scr", ".js", ".vbs", ".ps1", ".lnk", ".iso", ".hta"} else "medium",
                    title="Suspicious attachment type",
                    detail=(
                        f"{attachment.filename} ({attachment.content_type}, {attachment.size} bytes) "
                        f"uses the {last} extension, which is commonly abused to deliver a lure or payload. "
                        "The file was hashed only; it was not opened."
                    ),
                )
            )
    return findings


def check_hop_timing(hops: list[Hop]) -> list[Finding]:
    findings: list[Finding] = []
    for hop in hops:
        if hop.delay_seconds is None:
            continue
        if hop.delay_seconds < CLOCK_SKEW_SECONDS:
            findings.append(
                Finding(
                    check="hop_clock_skew",
                    severity="medium",
                    title="Hop timestamp goes backwards",
                    detail=(
                        f"Hop {hop.index} ({hop.by_host or 'unknown receiver'}) is timestamped "
                        f"{hop.delay_seconds} seconds relative to the previous hop. A jump backwards "
                        "of more than a minute is clock skew or a forged Received header."
                    ),
                )
            )
        elif hop.delay_seconds > LONG_DELAY_SECONDS:
            findings.append(
                Finding(
                    check="hop_long_delay",
                    severity="low",
                    title="Long delay between hops",
                    detail=(
                        f"Hop {hop.index} ({hop.by_host or 'unknown receiver'}) arrived "
                        f"{hop.delay_seconds} seconds after the previous hop. Delays over an hour "
                        "can mean greylisting, a queue, or a relay that held the message."
                    ),
                )
            )
    return findings


def run_checks(parsed: ParsedEmail, hops: list[Hop]) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(check_reply_to_mismatch(parsed))
    findings.extend(check_return_path_mismatch(parsed))
    findings.extend(check_display_name_spoof(parsed))
    findings.extend(check_authentication(parsed))
    findings.extend(check_lookalike_domains(parsed))
    findings.extend(check_attachments(parsed))
    findings.extend(check_hop_timing(hops))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.check))
    return findings


def score_findings(findings: list[Finding]) -> tuple[int, str]:
    """Return a 0-100 score and a short verdict label."""
    score = min(100, sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings))
    if score >= 70:
        verdict = "likely malicious"
    elif score >= 35:
        verdict = "suspicious"
    elif score > 0:
        verdict = "low concern"
    else:
        verdict = "no obvious issues"
    return score, verdict
