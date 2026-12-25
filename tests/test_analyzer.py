from pathlib import Path

import pytest

from analyzer import DEFAULT_TRUSTED, analyze
from analyzer.domains import lookalike_reason

SAMPLES = Path(__file__).parents[1] / "samples"
PASS = "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"


def codes(headers="", body="", auth=PASS):
    raw = f"{auth}From: a@example.com\n{headers}Content-Type: text/html\n\n{body}"
    return {f.code for f in analyze(raw.encode()).findings}


def test_clean_email_has_no_findings():
    assert codes(body='<a href="https://example.com">example.com</a>') == set()


def test_reply_to_mismatch():
    assert "reply_to" in codes("Reply-To: x@other.example\n")
    assert "reply_to" not in codes("Reply-To: x@mail.example.com\n")


@pytest.mark.parametrize("host", ["paypa1.com", "paypai.com", "rnicrosoft.com",
                                  "paypal.com.evil.example", "xn--pypal-4ve.com"])
def test_lookalikes(host):
    assert lookalike_reason(host, DEFAULT_TRUSTED)


@pytest.mark.parametrize("host", ["paypal.com", "www.google.com", "example.org"])
def test_not_lookalikes(host):
    assert lookalike_reason(host, DEFAULT_TRUSTED) is None


@pytest.mark.parametrize("anchor, code", [
    ('<a href="http://evil.example">www.bank.example</a>', "deceptive_link"),
    ('<a href="http://203.0.113.5/x">go</a>', "ip_link"),
    ('<a href="http://bank.example@evil.example">go</a>', "url_userinfo"),
    ('<a href="javascript:alert(1)">go</a>', "script_link"),
])
def test_links(anchor, code):
    assert code in codes(body=anchor)


def test_auth_uses_topmost_header():
    forged = "Authentication-Results: mx; spf=fail\n" + PASS
    assert "auth_spf" in codes(auth=forged)


@pytest.mark.parametrize("name, verdict", [
    ("legitimate.eml", "Low risk"),
    ("phishing.eml", "High risk"),
    ("bad_attachment.eml", "High risk"),
])
def test_samples(name, verdict):
    assert analyze((SAMPLES / name).read_bytes()).verdict == verdict
