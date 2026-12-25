from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    code: str
    points: int
    reason: str


@dataclass
class Link:
    href: str
    text: str = ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    data: bytes


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth: dict = field(default_factory=dict)  # {"spf": "pass", ...}
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
