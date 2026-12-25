"""Render a triage report as text, JSON, or Markdown."""

from __future__ import annotations

import json
from datetime import datetime

from eml_triage.hops import Hop
from eml_triage.triage import TriageReport


def _fmt_time(value: datetime | None, raw: str) -> str:
    if value is None:
        return raw or "(no timestamp)"
    return value.isoformat()


def _fmt_delay(hop: Hop) -> str:
    if hop.delay_seconds is None:
        return "-"
    sign = "+" if hop.delay_seconds >= 0 else ""
    text = f"{sign}{hop.delay_seconds}s"
    if hop.flags:
        text += " (" + ", ".join(hop.flags) + ")"
    return text


def _header_lines(report: TriageReport) -> list[tuple[str, str]]:
    parsed = report.parsed
    rows: list[tuple[str, str]] = []
    for name in (
        "From",
        "To",
        "Reply-To",
        "Return-Path",
        "Subject",
        "Date",
        "Message-ID",
        "X-Originating-IP",
    ):
        values = parsed.header_all(name)
        if values:
            rows.append((name, " | ".join(values)))
    return rows


def render_text(report: TriageReport) -> str:
    parsed = report.parsed
    lines: list[str] = []
    lines.append("eml-triage report")
    lines.append("=" * 72)
    lines.append(f"File:     {parsed.path}")
    lines.append(f"Verdict:  {report.verdict}  (score {report.score}/100)")
    lines.append(f"Findings: {len(report.findings)}")
    lines.append("")
    lines.append("Headers")
    lines.append("-" * 72)
    headers = _header_lines(report)
    for name, value in headers:
        lines.append(f"  {name + ':':<18} {value}")
    if not headers:
        lines.append("  (none of the core headers were present)")

    lines.append("")
    lines.append("Findings")
    lines.append("-" * 72)
    if not report.findings:
        lines.append("  None. No check fired.")
    for finding in report.findings:
        lines.append(f"  [{finding.severity.upper():<6}] {finding.title}")
        lines.append(f"           {finding.detail}")

    lines.append("")
    lines.append("Hop chain (oldest -> newest)")
    lines.append("-" * 72)
    if not report.hops:
        lines.append("  No Received headers.")
    for hop in report.hops:
        ips = ", ".join(hop.ips) if hop.ips else "no IP"
        lines.append(f"  {hop.index}. from {hop.from_host or '?'} ({ips})")
        lines.append(f"     by   {hop.by_host or '?'}")
        lines.append(
            f"     time {_fmt_time(hop.timestamp, hop.timestamp_raw)}   delay {_fmt_delay(hop)}"
        )

    lines.append("")
    label = "defanged" if report.defanged else "raw"
    lines.append(f"Indicators ({label})")
    lines.append("-" * 72)
    ind = report.indicators
    lines.append("  IPs:")
    if ind.ips:
        for ip in ind.ips:
            lines.append(f"    {ip}")
    else:
        lines.append("    (none)")
    if ind.private_ips_omitted:
        lines.append("  Private/local IPs omitted:")
        for ip in ind.private_ips_omitted:
            lines.append(f"    {ip}")
    lines.append("  Domains:")
    if ind.domains:
        for domain in ind.domains:
            lines.append(f"    {domain}")
    else:
        lines.append("    (none)")
    lines.append("  URLs:")
    if ind.urls:
        for url in ind.urls:
            lines.append(f"    {url}")
    else:
        lines.append("    (none)")
    lines.append("  Attachment SHA-256:")
    if ind.attachment_hashes:
        for item in ind.attachment_hashes:
            lines.append(f"    {item['sha256']}  {item['filename']}  ({item['content_type']})")
    else:
        lines.append("    (none)")

    if parsed.attachments:
        lines.append("")
        lines.append("Attachments")
        lines.append("-" * 72)
        for att in parsed.attachments:
            lines.append(f"  {att.filename}  {att.content_type}  {att.size} bytes")
            lines.append(f"    sha256 {att.sha256}")

    lines.append("")
    return "\n".join(lines)


def render_json(report: TriageReport) -> str:
    parsed = report.parsed
    payload = {
        "file": parsed.path,
        "verdict": report.verdict,
        "score": report.score,
        "defanged": report.defanged,
        "headers": {name: values for name, values in parsed.headers.items()},
        "findings": [f.as_dict() for f in report.findings],
        "hops": [
            {
                "index": hop.index,
                "from": hop.from_host,
                "by": hop.by_host,
                "ips": hop.ips,
                "timestamp": hop.timestamp.isoformat() if hop.timestamp else None,
                "timestamp_raw": hop.timestamp_raw,
                "delay_seconds": hop.delay_seconds,
                "flags": hop.flags,
            }
            for hop in report.hops
        ],
        "indicators": report.indicators.as_dict(),
        "attachments": [
            {
                "filename": att.filename,
                "content_type": att.content_type,
                "size": att.size,
                "sha256": att.sha256,
            }
            for att in parsed.attachments
        ],
        "urls_in_body": parsed.urls,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|")


def render_markdown(report: TriageReport) -> str:
    parsed = report.parsed
    q = chr(96)
    lines: list[str] = []
    lines.append("# Email triage note")
    lines.append("")
    lines.append(f"- **File:** {q}{parsed.path}{q}")
    lines.append(f"- **Verdict:** {report.verdict} (score {report.score}/100)")
    lines.append(f"- **Findings:** {len(report.findings)}")
    lines.append("")
    lines.append("## Headers")
    lines.append("")
    lines.append("| Header | Value |")
    lines.append("| --- | --- |")
    for name, value in _header_lines(report):
        lines.append(f"| {name} | {_md_escape(value)} |")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No check fired.")
    else:
        lines.append("| Severity | Check | Detail |")
        lines.append("| --- | --- | --- |")
        for finding in report.findings:
            lines.append(
                f"| {finding.severity} | {finding.check} | {_md_escape(finding.detail)} |"
            )
    lines.append("")
    lines.append("## Hop chain (oldest -> newest)")
    lines.append("")
    if not report.hops:
        lines.append("No Received headers.")
    else:
        lines.append("| # | From | By | IPs | Time | Delay |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for hop in report.hops:
            ips = ", ".join(hop.ips) if hop.ips else ""
            lines.append(
                f"| {hop.index} | {_md_escape(hop.from_host)} | {_md_escape(hop.by_host)} | "
                f"{_md_escape(ips)} | {_md_escape(_fmt_time(hop.timestamp, hop.timestamp_raw))} | "
                f"{_md_escape(_fmt_delay(hop))} |"
            )
    lines.append("")
    label = "defanged" if report.defanged else "raw"
    lines.append(f"## Indicators ({label})")
    lines.append("")
    ind = report.indicators

    def bullets(title: str, values: list[str]) -> None:
        lines.append(f"**{title}**")
        lines.append("")
        if values:
            for value in values:
                lines.append(f"- {q}{value}{q}")
        else:
            lines.append("- none")
        lines.append("")

    bullets("IPs", ind.ips)
    if ind.private_ips_omitted:
        bullets("Private/local IPs omitted", ind.private_ips_omitted)
    bullets("Domains", ind.domains)
    bullets("URLs", ind.urls)
    lines.append("**Attachment SHA-256**")
    lines.append("")
    if ind.attachment_hashes:
        for item in ind.attachment_hashes:
            lines.append(
                f"- {q}{item['sha256']}{q} - {item['filename']} ({item['content_type']})"
            )
    else:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines)


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
}


def render(report: TriageReport, fmt: str) -> str:
    try:
        renderer = RENDERERS[fmt]
    except KeyError as exc:
        raise ValueError(f"unknown format: {fmt}") from exc
    return renderer(report)
