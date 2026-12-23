"""
Lightweight dataclass mirrors of the SQLite rows, used for type hints
and documentation. The application reads/writes dicts directly against
SQLite (see database/db.py) for simplicity, but these shapes document
the exact fields callers can rely on.
"""
from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class Finding:
    vulnerability: str
    severity: str  # Critical | High | Medium | Low | Info
    affected_url: Optional[str] = None
    description: str = ""
    impact: str = ""
    exploitation: str = ""
    recommendation: str = ""
    owasp_ref: str = ""
    status: str = "open"


@dataclass
class Scan:
    id: int
    target_url: str
    status: str  # running | completed | failed | stopped
    started_at: str
    finished_at: Optional[str] = None
    duration_seconds: float = 0.0
    pages_crawled: int = 0
    security_score: Optional[int] = None
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    findings: List[Finding] = field(default_factory=list)
