"""Shared data types."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


# Each finding carries an evidence weight in [0,1]; weights are combined by noisy-OR (see scoring.py).
DEFAULT_WEIGHT = {Severity.LOW: 0.10, Severity.MEDIUM: 0.35, Severity.HIGH: 0.80, Severity.CRITICAL: 0.95}


@dataclass
class Finding:
    rule: str
    severity: Severity
    message: str
    where: str = ""
    evidence: str = ""
    layer: str = "rules"
    weight: float = 0.0

    def __post_init__(self):
        if not self.weight:
            self.weight = DEFAULT_WEIGHT[self.severity]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d
