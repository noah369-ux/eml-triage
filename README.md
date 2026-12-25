# eml-triage

Offline triage for a saved `.eml`. Drop the message in, get the header story, the Received chain, and a defanged IOC list. No network calls, no attachment execution, no third-party runtime dependencies.

Built for the moment you have one suspicious message and a laptop that is not allowed to phone home.

## Quickstart

```bash
pip install -e .
eml-triage examples/phishing_invoice.eml
```

Python 3.10 or newer. The runtime is the standard library only.

```bash
eml-triage message.eml --format json
eml-triage message.eml --format markdown --output ticket.md
eml-triage message.eml --include-private-ips --no-defang
```

| Flag | What it does |
| --- | --- |
| `--format text\|json\|markdown` | Terminal report (default), machine-readable JSON, or a paste-ready ticket note |
| `--include-private-ips` | Keep RFC 1918 and loopback addresses in the IOC list (omitted by default) |
| `--no-defang` | Print URLs, domains, and IPs as they appear instead of `hxxps://` and `[.]` |
| `--output FILE` | Write the report to a file |

Exit code is 0 on success. A missing file, a directory, or an empty file exits 2 with a short error on stderr.

## What it checks

- `From` vs `Reply-To` domain mismatch
- `From` vs `Return-Path` domain mismatch
- Display-name spoofing, when the visible name contains a different email address
- SPF, DKIM, and DMARC failure, or no authentication result at all
- Punycode (`xn--`) and mixed-script lookalike domains in sender headers and extracted URLs
- Suspicious attachment extensions (`.html`, `.iso`, `.lnk`, `.js`, `.vbs`, `.ps1`, `.exe`, `.scr`, `.docm`, `.xlsm`, and double extensions such as `.pdf.exe`)
- Hop timing: a backwards jump of more than 60 seconds, or a relay delay over an hour

Received headers are read oldest to newest. Attachments are hashed with SHA-256 and never opened as programs.

## Sample output

`eml-triage examples/phishing_invoice.eml`

```
eml-triage report
========================================================================
File:     examples/phishing_invoice.eml
Verdict:  likely malicious  (score 100/100)
Findings: 9

Headers
------------------------------------------------------------------------
  From:              "Accounts Payable <billing@trusted-vendor.example>" <invoices@evil-sender.example>
  To:                ap@recipient.example
  Reply-To:          payments@other-domain.example
  Return-Path:       <bounce@mailer-drop.example>
  Subject:           Overdue invoice 18422 - payment required
  Date:              Fri, 18 Dec 2026 09:13:02 -0800
  Message-ID:        <invoice-18422@evil-sender.example>
  X-Originating-IP:  [203.0.113.77]

Findings
------------------------------------------------------------------------
  [HIGH  ] Display name contains a different email address
           The display name shows "billing@trusted-vendor.example", but the actual sender address is invoices@evil-sender.example. The visible name is trying to look like someone else.
  [HIGH  ] DMARC fail
           DMARC result is fail. The sending host or signature did not authenticate as the claimed domain.
  [HIGH  ] Punycode domain
           URL uses xn--paypa1-login-9db.example, which contains an xn-- label. It decodes to épaypa1-login.example. Punycode is how internationalized names are stored, and it is often used to disguise a lookalike domain.
  [HIGH  ] From and Reply-To domains do not match
           From is on evil-sender.example, but Reply-To is on other-domain.example. A reply would go somewhere other than the apparent sender.
  [HIGH  ] SPF fail
           SPF result is fail. The sending host or signature did not authenticate as the claimed domain.
  [MEDIUM] Hop timestamp goes backwards
           Hop 2 (mx.recipient.example) is timestamped -350 seconds relative to the previous hop. A jump backwards of more than a minute is clock skew or a forged Received header.
  [MEDIUM] From and Return-Path domains do not match
           From is on evil-sender.example, but the envelope sender (Return-Path) is on mailer-drop.example. That can be a mailing list, or a spoofed From with a different bounce address.
  [MEDIUM] Suspicious attachment type
           invoice_18422.html (text/html, 164 bytes) uses the .html extension, which is commonly abused to deliver a lure or payload. The file was hashed only; it was not opened.
  [LOW   ] DKIM none
           DKIM result is none, which is not a pass. Treat the claimed sender as unverified until something else confirms it.

Hop chain (oldest -> newest)
------------------------------------------------------------------------
  1. from workstation.evil-sender.example (10.0.0.8)
     by   relay.evil-sender.example
     time 2026-12-18T09:20:00-08:00   delay -
  2. from relay.evil-sender.example (203.0.113.77)
     by   mx.recipient.example
     time 2026-12-18T09:14:10-08:00   delay -350s (clock-skew)
  3. from mx.recipient.example (198.51.100.20)
     by   inbox.recipient.example
     time 2026-12-18T09:15:40-08:00   delay +90s

Indicators (defanged)
------------------------------------------------------------------------
  IPs:
    203[.]0[.]113[.]77
    198[.]51[.]100[.]20
  Private/local IPs omitted:
    10[.]0[.]0[.]8
  Domains:
    workstation[.]evil-sender[.]example
    relay[.]evil-sender[.]example
    mx[.]recipient[.]example
    inbox[.]recipient[.]example
    evil-sender[.]example
    other-domain[.]example
    mailer-drop[.]example
    xn--paypa1-login-9db[.]example
  URLs:
    hxxps://xn--paypa1-login-9db[.]example/invoice/18422
    hxxps://xn--paypa1-login-9db[.]example/secure/login
  Attachment SHA-256:
    1237109e2878aa750a67859570419d382e344cd07dc88341a7a5633f4dcfd284  invoice_18422.html  (text/html)

Attachments
------------------------------------------------------------------------
  invoice_18422.html  text/html  164 bytes
    sha256 1237109e2878aa750a67859570419d382e344cd07dc88341a7a5633f4dcfd284

```

The benign fixture, `examples/benign_newsletter.eml`, is a normal authenticated newsletter. It scores 0 with no findings.

Both samples are synthetic. Domains use the reserved `.example` suffix.

## Development

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT. See [LICENSE](LICENSE).
