"""Findings and the scale they're ranked on."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
EFFORT = {"small": 1, "medium": 2, "large": 3}


@dataclass(frozen=True)
class Finding:
    check: str            # e.g. IAM-MFA, MAIL-SPF
    area: str             # scorecard area, e.g. "Workforce identity"
    severity: str         # critical, high, medium, low, info
    effort: str           # small, medium, large
    title: str            # one line, what is wrong
    fix: str              # one line, what to do
    subject: str = ""     # the domain, population or object it's about
    count: int = 1        # how many objects are affected
    evidence: list[str] = field(default_factory=list)   # up to a handful of examples
    refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.title.startswith("1 ") and not self.title.startswith("1 of "):
            object.__setattr__(self, "title", singular(self.title))
        if self.severity not in SEVERITY:
            raise ValueError(f"unknown severity {self.severity}")
        if self.effort not in EFFORT:
            raise ValueError(f"unknown effort {self.effort}")

    @property
    def risk(self) -> int:
        return SEVERITY[self.severity]

    def to_dict(self) -> dict:
        return asdict(self)


ONE = [
    ("employees only have", "employee only has"), ("contractors only have", "contractor only has"),
    ("partners only have", "partner only has"), ("roles sit", "role sits"), ("accounts are", "account is"),
    ("accounts haven't", "account hasn't"), ("accounts have", "account has"), ("accounts hold", "account holds"),
    ("accounts allow", "account allows"), ("apps holding", "app holding"), ("apps aren't", "app isn't"),
    ("apps create", "app creates"), ("apps still allow", "app still allows"), ("apps got", "app got"),
    ("apps come", "app comes"), ("passwords are", "password is"), ("keys belong", "key belongs"),
    ("keys never expire", "key never expires"), ("keys are", "key is"), ("keys haven't", "key hasn't"),
    ("agents found", "agent found"),
    ("agents are still deployed after their", "agent is still deployed after its"),
    ("agents are", "agent is"), ("agents have", "agent has"),
    ("agents act", "agent acts"), ("policies are", "policy is"), ("includes that point", "include that points"),
]


def singular(title: str) -> str:
    for many, one in ONE:
        if many in title:
            return title.replace(many, one, 1)
    return title


def sample(items, n: int = 5) -> list[str]:
    items = sorted(str(i) for i in items)
    return items[:n] + ([f"... and {len(items) - n} more"] if len(items) > n else [])
