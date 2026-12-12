"""Shared finding model."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"critical": 3, "warning": 2, "info": 1, "pass": 0}


@dataclass
class Finding:
    check: str            # stable id, e.g. "header.csp" or "code.sql-injection"
    title: str
    severity: str         # critical | warning | info | pass
    detail: str           # what it means, one plain sentence
    fix: str = ""
    location: str = ""    # URL path or file:line
    evidence: str = ""

    @property
    def key(self) -> str:
        """Identity used to compare runs: same check at the same place."""
        return f"{self.check}|{self.location}"

    def to_dict(self) -> dict:
        return asdict(self)


def mask(value: str) -> str:
    value = value.strip().strip("'\"")
    return value[:4] + "****" if len(value) > 4 else "****"
