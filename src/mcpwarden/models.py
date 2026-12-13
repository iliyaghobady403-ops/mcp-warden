from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    file: str
    line: int = 1
    server: str | None = None
    evidence: str | None = None
    remediation: str = ""

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file}|{self.server}|{self.message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["fingerprint"] = self.fingerprint
        return data
