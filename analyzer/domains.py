"""Domain comparison and lookalike detection (offline heuristics)."""
import os
import re

# Small subset of the Public Suffix List.
TWO_LEVEL = {"co.in", "net.in", "org.in", "gov.in", "ac.in", "bank.in", "fin.in",
             "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.nz", "co.za"}
CONFUSABLES = str.maketrans("0135аеорсхі", "olesaeopcxi")


def registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    size = 3 if ".".join(parts[-2:]) in TWO_LEVEL else 2
    return ".".join(parts[-size:])


def skeleton(label: str) -> str:
    return label.lower().translate(CONFUSABLES).replace("rn", "m").replace("vv", "w")


def _one_edit(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = len(os.path.commonprefix([a, b]))
    return a[i + 1:] == b[i + 1:] or a[i + 1:] == b[i:] or a[i:] == b[i + 1:]


def _unpunycode(label: str) -> str:
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def lookalike_reason(host: str, trusted) -> str | None:
    host = host.lower().strip(".")
    base = registrable(host)
    if not host or base in trusted:
        return None
    if not host.isascii() or any(p.startswith("xn--") for p in host.split(".")):
        shown = ".".join(_unpunycode(p) for p in host.split("."))
        return f"{host} uses international characters (displays as {shown})"
    name = base.split(".")[0]
    suffix_len = base.count(".")
    tokens = re.split(r"[.-]", ".".join(host.split(".")[:-suffix_len or None]))
    for domain in sorted(trusted):
        brand = domain.split(".")[0]
        if any(skeleton(t) == skeleton(brand) for t in tokens):
            return f"{host} imitates or borrows the name of {domain}"
        if len(brand) >= 6 and _one_edit(name, brand):
            return f"{host} is one character away from {domain}"
    return None
