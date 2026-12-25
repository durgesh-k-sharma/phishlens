"""Turn raw .eml bytes into a ParsedEmail. Nothing is executed or fetched."""
import re
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import parseaddr
from html.parser import HTMLParser

from .models import Attachment, Link, ParsedEmail

URL_RE = re.compile(r"""https?://[^\s<>"')\]]+""", re.I)


def _decode(value) -> str:
    try:
        return str(make_header(decode_header(str(value or ""))))
    except Exception:  # malformed encoded words: keep the raw text
        return str(value or "")


class _LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._current = [], None

    def handle_starttag(self, tag, attrs):
        href = (dict(attrs).get("href") or "").strip()
        if tag in ("a", "area") and href:
            self._current = Link(href)
            self.links.append(self._current)

    def handle_data(self, data):
        if self._current:
            self._current.text += data

    def handle_endtag(self, tag):
        if tag == "a":
            self._current = None


def _text(part) -> str:
    payload = part.get_payload(decode=True) or b""
    try:
        return payload.decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:
        return payload.decode("utf-8", "replace")


def parse_auth(msg) -> dict:
    """Read only the topmost headers: lower ones can be forged by the sender."""
    results = {}
    header = str(msg.get("Authentication-Results", ""))
    header = re.sub(r"\([^()]*\)", " ", header)  # drop comments
    for method, result in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", header, re.I):
        method, result = method.lower(), result.lower()
        if results.get(method) != "pass":  # any passing signature counts
            results[method] = result
    received = str(msg.get("Received-SPF", "")).split()
    if "spf" not in results and received:
        results["spf"] = received[0].lower()
    return results


def parse_email(raw: bytes) -> ParsedEmail:
    msg = message_from_bytes(raw, policy=policy.compat32)
    name, addr = parseaddr(str(msg.get("From", "")))
    parsed = ParsedEmail(
        subject=_decode(msg.get("Subject")),
        from_name=_decode(name),
        from_addr=addr,
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1],
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1],
        auth=parse_auth(msg),
    )
    for part in msg.walk():
        ctype = part.get_content_type()
        filename = _decode(part.get_filename())
        if filename or part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            parsed.attachments.append(Attachment(filename or "(unnamed)", ctype, data))
        elif ctype == "text/html":
            extractor = _LinkExtractor()
            extractor.feed(_text(part))
            parsed.links += extractor.links
        elif ctype == "text/plain":
            parsed.links += [Link(u.rstrip(".,;:")) for u in URL_RE.findall(_text(part))]
    return parsed
