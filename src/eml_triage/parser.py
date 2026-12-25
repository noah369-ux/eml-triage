"""Read a .eml file and pull out the parts triage cares about.

Uses only the standard library. Attachments are hashed, never opened or run.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

CORE_HEADERS: tuple[str, ...] = (
    "From",
    "To",
    "Reply-To",
    "Return-Path",
    "Subject",
    "Date",
    "Message-ID",
    "X-Originating-IP",
    "Authentication-Results",
    "Received-SPF",
    "DKIM-Signature",
)

_URL_RE = re.compile(r"""(?i)\b(?:https?|hxxps?)://[^\s<>"'\)\]\}]+""")
_TRAILING_PUNCT = ".,;:!?\"'>"


class EmlParseError(ValueError):
    """The file could not be read as an email message."""


@dataclass
class Address:
    display_name: str
    address: str

    @property
    def domain(self) -> str:
        if "@" not in self.address:
            return ""
        return self.address.rsplit("@", 1)[1].strip().strip(".").lower()


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    path: str
    headers: dict[str, list[str]]
    from_addresses: list[Address] = field(default_factory=list)
    reply_to: list[Address] = field(default_factory=list)
    return_path: str = ""
    received: list[str] = field(default_factory=list)
    body_text: str = ""
    body_html: str = ""
    urls: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    defects: list[str] = field(default_factory=list)

    def header(self, name: str) -> str:
        values = self.headers.get(name, [])
        return values[0] if values else ""

    def header_all(self, name: str) -> list[str]:
        return list(self.headers.get(name, []))


class _LinkCollector(HTMLParser):
    """Collect href/src targets and visible text from an HTML body."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"a", "area", "img", "form", "iframe", "link", "script"}:
            for key, value in attrs:
                if key in {"href", "src", "action"} and value:
                    self.links.append(value.strip())

    def handle_data(self, data: str) -> None:
        self.text_parts.append(data)


def _decode_header(value: object) -> str:
    if value is None:
        return ""
    try:
        return str(value).strip()
    except Exception:
        # A malformed encoded-word should not abort triage of the rest of the message.
        raw = getattr(value, "_raw", None)
        return str(raw).strip() if raw is not None else ""


def _addresses_from_header(msg: Message, name: str) -> list[Address]:
    raw_values = [_decode_header(v) for v in msg.get_all(name, [])]
    found: list[Address] = []
    for display, addr in getaddresses(raw_values):
        display = display.strip().strip('"').strip()
        addr = addr.strip()
        if display or addr:
            found.append(Address(display_name=display, address=addr))
    if not found and raw_values:
        # getaddresses can drop a badly formed header; keep the raw text visible.
        display, addr = parseaddr(raw_values[0])
        if display or addr:
            found.append(Address(display_name=display.strip(), address=addr.strip()))
    return found


def _part_text(part: Message) -> str:
    try:
        content = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
        return ""
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    if isinstance(content, str):
        return content
    return ""


def _part_bytes(part: Message) -> bytes:
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload
    raw = part.get_payload()
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="replace")
    if isinstance(raw, list):
        # multipart container used as an attachment (message/rfc822, etc.)
        return b"".join(
            child.as_bytes() if hasattr(child, "as_bytes") else str(child).encode()
            for child in raw
        )
    return b""


def _is_attachment(part: Message) -> bool:
    disposition = (part.get_content_disposition() or "").lower()
    if disposition == "attachment":
        return True
    filename = part.get_filename()
    if filename and disposition != "inline":
        return True
    if filename and part.get_content_maintype() not in {"text", "multipart"}:
        return True
    return False


def extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for match in _URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(_TRAILING_PUNCT)
        if url:
            urls.append(url)
    return urls


def _html_links_and_text(html: str) -> tuple[list[str], str]:
    collector = _LinkCollector()
    try:
        collector.feed(html)
        collector.close()
    except Exception:
        return extract_urls(html), html
    links = [link for link in collector.links if re.match(r"(?i)^(?:https?|hxxps?)://", link)]
    return links, "".join(collector.text_parts)


def parse_eml_bytes(data: bytes, path: str = "<bytes>") -> ParsedEmail:
    if not data or not data.strip():
        raise EmlParseError("file is empty")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # pragma: no cover - the stdlib parser is very tolerant
        raise EmlParseError(f"could not parse message: {exc}") from exc

    if not isinstance(msg, EmailMessage):
        raise EmlParseError("could not parse message")

    headers: dict[str, list[str]] = {}
    for name in CORE_HEADERS:
        values = [_decode_header(v) for v in msg.get_all(name, [])]
        if values:
            headers[name] = values

    received = [_decode_header(v) for v in msg.get_all("Received", [])]

    parsed = ParsedEmail(path=path, headers=headers, received=received)
    parsed.from_addresses = _addresses_from_header(msg, "From")
    parsed.reply_to = _addresses_from_header(msg, "Reply-To")
    return_paths = _addresses_from_header(msg, "Return-Path")
    if return_paths:
        parsed.return_path = return_paths[0].address or return_paths[0].display_name
    elif parsed.header("Return-Path"):
        parsed.return_path = parsed.header("Return-Path").strip("<> ")

    for defect in getattr(msg, "defects", []) or []:
        parsed.defects.append(type(defect).__name__)

    text_chunks: list[str] = []
    html_chunks: list[str] = []
    urls: list[str] = []

    parts = list(msg.walk()) if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        if _is_attachment(part):
            payload = _part_bytes(part)
            filename = part.get_filename() or ""
            parsed.attachments.append(
                Attachment(
                    filename=_decode_header(filename) if filename else "(unnamed)",
                    content_type=part.get_content_type(),
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
            # HTML attachments can carry the lure link. Record URLs, still never render.
            if part.get_content_type() in {"text/html", "application/xhtml+xml"} or filename.lower().endswith(
                (".html", ".htm")
            ):
                html = _part_text(part)
                links, visible = _html_links_and_text(html)
                urls.extend(links)
                urls.extend(extract_urls(html))
                urls.extend(extract_urls(visible))
            continue

        ctype = part.get_content_type()
        if ctype == "text/plain":
            text = _part_text(part)
            text_chunks.append(text)
            urls.extend(extract_urls(text))
        elif ctype == "text/html":
            html = _part_text(part)
            html_chunks.append(html)
            links, visible = _html_links_and_text(html)
            urls.extend(links)
            urls.extend(extract_urls(html))
            urls.extend(extract_urls(visible))

    parsed.body_text = "\n".join(text_chunks).strip()
    parsed.body_html = "\n".join(html_chunks).strip()

    seen: set[str] = set()
    for url in urls:
        key = url.strip()
        if key and key not in seen:
            seen.add(key)
            parsed.urls.append(key)
    return parsed


def parse_eml_file(path: str | Path) -> ParsedEmail:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"no such file: {file_path}")
    if file_path.is_dir():
        raise IsADirectoryError(f"expected a .eml file, got a directory: {file_path}")
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise EmlParseError(f"could not read {file_path}: {exc}") from exc
    return parse_eml_bytes(data, path=str(file_path))
