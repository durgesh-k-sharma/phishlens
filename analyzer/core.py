from dataclasses import dataclass

from .checks import CHECKS
from .models import ParsedEmail
from .parser import parse_email

DEFAULT_TRUSTED = frozenset({
    "paypal.com", "microsoft.com", "google.com", "apple.com", "amazon.com",
    "amazon.in", "hdfcbank.com", "icicibank.com", "sbi.co.in",
})


@dataclass
class Report:
    score: int
    verdict: str
    findings: list
    email: ParsedEmail


def score_findings(findings) -> tuple[int, str]:
    """Count each kind of problem once, so ten bad links don't count ten times."""
    worst = {}
    for f in findings:
        worst[f.code] = max(f.points, worst.get(f.code, 0))
    score = min(sum(worst.values()), 100)
    verdict = "High risk" if score >= 55 else "Suspicious" if score >= 25 else "Low risk"
    return score, verdict


def analyze(raw: bytes, trusted=DEFAULT_TRUSTED) -> Report:
    mail = parse_email(raw)
    found = {f for check in CHECKS for f in check(mail, trusted)}
    findings = sorted(found, key=lambda f: (-f.points, f.reason))
    return Report(*score_findings(findings), findings, mail)
