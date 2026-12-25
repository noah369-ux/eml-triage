"""Run a full triage pass and hold the result."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from eml_triage.checks import Finding, run_checks, score_findings
from eml_triage.hops import Hop, build_hop_chain
from eml_triage.iocs import Indicators, collect_indicators
from eml_triage.parser import ParsedEmail, parse_eml_file


@dataclass
class TriageReport:
    parsed: ParsedEmail
    hops: list[Hop]
    findings: list[Finding]
    indicators: Indicators
    score: int
    verdict: str
    defanged: bool


def analyze(
    path: str | Path,
    *,
    include_private_ips: bool = False,
    defang: bool = True,
) -> TriageReport:
    parsed = parse_eml_file(path)
    hops = build_hop_chain(parsed.received)
    findings = run_checks(parsed, hops)
    indicators = collect_indicators(
        parsed,
        hops,
        include_private_ips=include_private_ips,
        defang=defang,
    )
    score, verdict = score_findings(findings)
    return TriageReport(
        parsed=parsed,
        hops=hops,
        findings=findings,
        indicators=indicators,
        score=score,
        verdict=verdict,
        defanged=defang,
    )
