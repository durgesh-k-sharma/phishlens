"""Each check takes (ParsedEmail, trusted_domains) and returns Findings."""
import ipaddress
import re
from urllib.parse import urlsplit

from .domains import lookalike_reason, registrable, skeleton
from .models import Finding

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly"}
EXECUTABLE = {"exe", "scr", "js", "jse", "vbs", "bat", "cmd", "com", "msi", "jar",
              "ps1", "hta", "lnk", "wsf", "cpl"}
RISKY = {"html", "htm", "svg", "iso", "img", "one", "docm", "xlsm", "pptm"}
ARCHIVES = {"zip", "rar", "7z", "gz"}
DOCUMENTS = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}
SHOWN_DOMAIN = re.compile(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?", re.I)


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[1].lower() if "@" in address else ""


def check_headers(mail, trusted):
    sender = _domain(mail.from_addr)
    if not sender:
        yield Finding("no_sender", 20, "The From address is missing or invalid")
        return
    reply = _domain(mail.reply_to)
    if reply and registrable(reply) != registrable(sender):
        yield Finding("reply_to", 25, f"Replies go to {reply}, not the sender's {sender}")
    bounce = _domain(mail.return_path)
    if bounce and registrable(bounce) != registrable(sender):
        yield Finding("return_path", 5, f"Return-Path domain {bounce} differs from {sender}")
    if reason := lookalike_reason(sender, trusted):
        yield Finding("sender_lookalike", 30, f"Sender domain: {reason}")
    display = skeleton(mail.from_name)
    for domain in sorted(trusted):
        brand = skeleton(domain.split(".")[0])
        if re.search(rf"\b{re.escape(brand)}\b", display) and registrable(sender) not in trusted:
            yield Finding("display_name", 20, f"Display name mentions {domain} but the sender is {sender}")
            break


def check_auth(mail, trusted):
    if not mail.auth:
        yield Finding("auth_missing", 10, "No SPF, DKIM or DMARC results in the headers")
        return
    for method in ("spf", "dkim", "dmarc"):
        result = mail.auth.get(method, "missing")
        if result == "fail":
            points = 30 if method == "dmarc" else 20
        elif result == "softfail":
            points = 15
        elif result != "pass":
            points = 5
        else:
            continue
        yield Finding(f"auth_{method}", points, f"{method.upper()} result: {result}")


def check_links(mail, trusted):
    for link in mail.links:
        try:
            url = urlsplit(link.href)
            host = (url.hostname or "").rstrip(".")
        except ValueError:
            yield Finding("bad_url", 10, "A link has a malformed address")
            continue
        if url.scheme in ("javascript", "data"):
            yield Finding("script_link", 30, f"A link uses a {url.scheme}: address")
        if url.scheme not in ("http", "https") or not host:
            continue
        shown = SHOWN_DOMAIN.fullmatch(link.text.strip())
        if shown:
            text_host = shown.group(1).lower()
            is_file = text_host.rsplit(".", 1)[1] in DOCUMENTS
            if not is_file and registrable(text_host) != registrable(host):
                yield Finding("deceptive_link", 30, f"Link shows {text_host} but opens {host}")
        if "@" in url.netloc:
            yield Finding("url_userinfo", 25, f"Link hides its real host {host} behind an @")
        try:
            ipaddress.ip_address(host)
            yield Finding("ip_link", 25, f"Link points to a raw IP address: {host}")
            continue
        except ValueError:
            pass
        if registrable(host) in SHORTENERS:
            yield Finding("shortener", 10, f"Shortened link hides its destination: {host}")
        if reason := lookalike_reason(host, trusted):
            yield Finding("link_lookalike", 30, f"Link domain: {reason}")


def check_attachments(mail, trusted):
    for item in mail.attachments:
        name = item.filename.lower().rstrip(". ")
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        label = repr(item.filename)  # makes hidden control characters visible
        if ext in EXECUTABLE or item.data.startswith(b"MZ"):
            yield Finding("executable", 55, f"Executable or script attachment: {label}")
        elif ext in RISKY:
            yield Finding("risky_file", 30, f"Attachment type often used in attacks: {label}")
        elif ext in ARCHIVES:
            yield Finding("archive", 15, f"Archive may hide its contents: {label}")
        if len(parts) > 2 and parts[-2].strip() in DOCUMENTS and ext in EXECUTABLE | RISKY:
            yield Finding("double_ext", 20, f"Disguised double extension: {label}")
        if "\u202e" in name:
            yield Finding("rtl_override", 40, f"Filename reverses text to disguise itself: {label}")


CHECKS = (check_headers, check_auth, check_links, check_attachments)
