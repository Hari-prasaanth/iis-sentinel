"""Shared types for detectors."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# Result states.
VULNERABLE = "vulnerable"
NOT_VULNERABLE = "not_vulnerable"
ERROR = "error"
SKIPPED = "skipped"


@dataclass
class Finding:
    """The outcome of testing one (host, scheme, port) against one CVE."""

    cve: str
    name: str
    host: str
    port: int
    scheme: str
    status: str = NOT_VULNERABLE
    severity: str = ""
    proof: str = ""
    detail: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    @property
    def vulnerable(self) -> bool:
        return self.status == VULNERABLE

    @property
    def endpoint(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class Detector:
    """Base class. A detector tests one endpoint and returns a Finding.

    `targets()` yields the (scheme, port) pairs a detector wants to try for a
    host, so the scanner can skip closed ports before doing any real work.
    """

    cve: str = ""
    name: str = ""
    severity: str = ""

    def targets(self, opts: Dict[str, Any]) -> List[Tuple[str, int]]:  # noqa: D401
        raise NotImplementedError

    def check(self, host: str, scheme: str, port: int, opts: Dict[str, Any]) -> Finding:
        raise NotImplementedError

    # Convenience constructors for subclasses.
    def _vuln(self, host, scheme, port, proof, **detail) -> Finding:
        return Finding(self.cve, self.name, host, scheme=scheme, port=port,
                       severity=self.severity, status=VULNERABLE, proof=proof, detail=detail)

    def _safe(self, host, scheme, port, proof="", **detail) -> Finding:
        return Finding(self.cve, self.name, host, scheme=scheme, port=port,
                       severity=self.severity, status=NOT_VULNERABLE, proof=proof, detail=detail)

    def _error(self, host, scheme, port, err, **detail) -> Finding:
        return Finding(self.cve, self.name, host, scheme=scheme, port=port,
                       severity=self.severity, status=ERROR, error=str(err), detail=detail)

    def _skip(self, host, scheme, port, reason, **detail) -> Finding:
        return Finding(self.cve, self.name, host, scheme=scheme, port=port,
                       severity=self.severity, status=SKIPPED, proof=reason, detail=detail)
