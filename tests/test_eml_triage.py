from __future__ import annotations

import json
from pathlib import Path

import pytest

from eml_triage.checks import (
    check_attachments,
    check_authentication,
    check_display_name_spoof,
    check_hop_timing,
    check_lookalike_domains,
    check_reply_to_mismatch,
    check_return_path_mismatch,
    run_checks,
)
from eml_triage.cli import main
from eml_triage.formatters import render
from eml_triage.hops import build_hop_chain, parse_received
from eml_triage.iocs import collect_indicators, defang_url
from eml_triage.parser import EmlParseError, parse_eml_bytes, parse_eml_file
from eml_triage.triage import analyze

ROOT = Path(__file__).resolve().parents[1]
BENIGN = ROOT / "examples" / "benign_newsletter.eml"
PHISH = ROOT / "examples" / "phishing_invoice.eml"


def test_parser_extracts_core_headers_and_attachment() -> None:
    parsed = parse_eml_file(PHISH)
    assert "evil-sender.example" in parsed.header("From")
    assert parsed.header("Reply-To") == "payments@other-domain.example"
    assert "mailer-drop.example" in parsed.header("Return-Path")
    assert parsed.header("Subject").startswith("Overdue invoice")
    assert parsed.header("Message-ID")
    assert parsed.header("X-Originating-IP")
    assert parsed.header("Authentication-Results")
    assert parsed.header("Received-SPF").lower().startswith("fail")
    assert len(parsed.received) == 3
    assert parsed.from_addresses[0].address == "invoices@evil-sender.example"
    assert "billing@trusted-vendor.example" in parsed.from_addresses[0].display_name
    assert parsed.attachments
    attachment = parsed.attachments[0]
    assert attachment.filename == "invoice_18422.html"
    assert attachment.content_type == "text/html"
    assert len(attachment.sha256) == 64
    assert any("xn--paypa1-login-9db.example" in url for url in parsed.urls)


def test_parser_benign_has_dkim_and_no_attachment() -> None:
    parsed = parse_eml_file(BENIGN)
    assert parsed.header("DKIM-Signature")
    assert parsed.attachments == []
    assert "newsletter.example" in parsed.body_text or parsed.urls


def test_parser_rejects_empty_and_missing(tmp_path: Path) -> None:
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"")
    with pytest.raises(EmlParseError):
        parse_eml_file(empty)
    with pytest.raises(FileNotFoundError):
        parse_eml_file(tmp_path / "missing.eml")
    with pytest.raises(IsADirectoryError):
        parse_eml_file(tmp_path)


def test_hop_chain_is_oldest_first_and_detects_skew() -> None:
    parsed = parse_eml_file(PHISH)
    hops = build_hop_chain(parsed.received)
    assert [hop.from_host for hop in hops] == [
        "workstation.evil-sender.example",
        "relay.evil-sender.example",
        "mx.recipient.example",
    ]
    assert hops[0].delay_seconds is None
    assert hops[1].delay_seconds == -350
    assert "clock-skew" in hops[1].flags
    assert hops[2].delay_seconds == 90
    assert hops[1].ips == ["203.0.113.77"]


def test_benign_hops_have_normal_delays() -> None:
    hops = build_hop_chain(parse_eml_file(BENIGN).received)
    assert len(hops) == 3
    assert all(hop.delay_seconds in (None, 13) for hop in hops)
    assert all(not hop.flags for hop in hops)


def test_long_delay_flag() -> None:
    headers = [
        "from b.example (b.example [203.0.113.2]) by c.example; Fri, 18 Dec 2026 12:00:00 -0800",
        "from a.example (a.example [203.0.113.1]) by b.example; Fri, 18 Dec 2026 09:00:00 -0800",
    ]
    hops = build_hop_chain(headers)
    assert hops[1].delay_seconds == 3 * 3600
    assert "long-delay" in hops[1].flags
    findings = check_hop_timing(hops)
    assert any(f.check == "hop_long_delay" for f in findings)


def test_parse_received_without_timestamp() -> None:
    hop = parse_received("from mail.example by mx.example with ESMTP")
    assert hop.from_host == "mail.example"
    assert hop.by_host == "mx.example"
    assert hop.timestamp is None


def _checks(path: Path) -> set[str]:
    parsed = parse_eml_file(path)
    hops = build_hop_chain(parsed.received)
    return {finding.check for finding in run_checks(parsed, hops)}


def test_phishing_fixture_fires_expected_checks() -> None:
    checks = _checks(PHISH)
    assert "reply_to_mismatch" in checks
    assert "return_path_mismatch" in checks
    assert "display_name_spoof" in checks
    assert "spf_fail" in checks
    assert "dmarc_fail" in checks
    assert "punycode_domain" in checks
    assert "suspicious_attachment" in checks
    assert "hop_clock_skew" in checks


def test_benign_fixture_is_clean() -> None:
    report = analyze(BENIGN)
    assert report.findings == []
    assert report.score == 0
    assert report.verdict == "no obvious issues"


def test_individual_mismatch_checks() -> None:
    parsed = parse_eml_file(PHISH)
    assert check_reply_to_mismatch(parsed)
    assert check_return_path_mismatch(parsed)
    assert check_display_name_spoof(parsed)
    assert check_authentication(parsed)
    assert check_lookalike_domains(parsed)
    assert check_attachments(parsed)


def test_missing_authentication_is_flagged() -> None:
    raw = b"From: a@example.com\nTo: b@example.net\nSubject: hi\n\nhello\n"
    parsed = parse_eml_bytes(raw)
    findings = check_authentication(parsed)
    assert any(f.check == "auth_missing" for f in findings)


def test_double_extension_attachment() -> None:
    raw = (
        b"From: a@example.com\n"
        b"Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n"
        b"MIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="b"\n'
        b"\n"
        b"--b\n"
        b"Content-Type: text/plain\n"
        b"\n"
        b"see attached\n"
        b"--b\n"
        b"Content-Type: application/octet-stream\n"
        b'Content-Disposition: attachment; filename="invoice.pdf.exe"\n'
        b"\n"
        b"not a real binary\n"
        b"--b--\n"
    )
    parsed = parse_eml_bytes(raw)
    findings = check_attachments(parsed)
    assert any(f.check == "double_extension" for f in findings)


def test_mixed_script_domain() -> None:
    # Cyrillic small letter a (U+0430) inside an otherwise Latin label.
    spoof = "p\u0430ypal.example"
    raw = (
        f"From: billing@{spoof}\n"
        "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n"
        "\n"
        "hello\n"
    ).encode("utf-8")
    parsed = parse_eml_bytes(raw)
    findings = check_lookalike_domains(parsed)
    assert any(f.check == "mixed_script_domain" for f in findings)


def test_iocs_defang_and_private_filter() -> None:
    parsed = parse_eml_file(PHISH)
    hops = build_hop_chain(parsed.received)
    indicators = collect_indicators(parsed, hops)
    assert indicators.urls
    assert all(url.startswith("hxxps://") or url.startswith("hxxp://") for url in indicators.urls)
    assert all("[.]" in url for url in indicators.urls)
    assert "203[.]0[.]113[.]77" in indicators.ips
    assert "198[.]51[.]100[.]20" in indicators.ips
    assert any(ip.startswith("10[.]") for ip in indicators.private_ips_omitted)
    assert indicators.attachment_hashes[0]["filename"] == "invoice_18422.html"

    raw = collect_indicators(parsed, hops, defang=False, include_private_ips=True)
    assert any(url.startswith("https://") for url in raw.urls)
    assert "10.0.0.8" in raw.ips
    assert raw.private_ips_omitted == []


def test_defang_url_helper() -> None:
    assert defang_url("https://evil.example/a") == "hxxps://evil[.]example/a"
    assert defang_url("http://evil.example/a") == "hxxp://evil[.]example/a"


def test_output_formats() -> None:
    report = analyze(PHISH)
    text = render(report, "text")
    assert "eml-triage report" in text
    assert "likely malicious" in text
    assert "Hop chain (oldest -> newest)" in text
    assert "hxxps://" in text

    payload = json.loads(render(report, "json"))
    assert payload["verdict"] == "likely malicious"
    assert payload["score"] == 100
    assert payload["findings"]
    assert payload["hops"][0]["from"] == "workstation.evil-sender.example"
    assert payload["defanged"] is True

    markdown = render(report, "markdown")
    assert markdown.startswith("# Email triage note")
    assert "## Findings" in markdown
    assert "## Indicators (defanged)" in markdown


def test_cli_formats_and_output_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(PHISH)]) == 0
    text = capsys.readouterr().out
    assert "Verdict:" in text

    assert main([str(PHISH), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["file"].endswith("phishing_invoice.eml")

    assert main([str(BENIGN), "--format", "markdown"]) == 0
    assert "# Email triage note" in capsys.readouterr().out

    out = tmp_path / "note.md"
    assert main([str(PHISH), "--format", "markdown", "--output", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Email triage note")

    assert main([str(PHISH), "--no-defang", "--include-private-ips", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["defanged"] is False
    assert "10.0.0.8" in payload["indicators"]["ips"]


def test_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "nope.eml")]) == 2
    assert "file not found" in capsys.readouterr().err

    assert main([str(tmp_path)]) == 2
    assert "directory" in capsys.readouterr().err

    empty = tmp_path / "empty.eml"
    empty.write_text("", encoding="utf-8")
    assert main([str(empty)]) == 2
    assert "empty" in capsys.readouterr().err
