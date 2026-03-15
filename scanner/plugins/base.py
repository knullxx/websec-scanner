"""
WebSec Scanner — Base Plugin Interface

All vulnerability scanner plugins must extend BasePlugin.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"


SEVERITY_SCORE = {
    Severity.CRITICAL: 10,
    Severity.HIGH:      7,
    Severity.MEDIUM:    4,
    Severity.LOW:       2,
    Severity.INFO:      0,
}

SEVERITY_COLOR = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH:     "#ea580c",
    Severity.MEDIUM:   "#ca8a04",
    Severity.LOW:      "#16a34a",
    Severity.INFO:     "#2563eb",
}


@dataclass
class Finding:
    endpoint: str
    title: str
    severity: Severity
    description: str
    remediation: str
    plugin: str = ""
    payload: str = ""
    evidence: str = ""
    parameter: str = ""
    request_sample: str = ""
    response_sample: str = ""
    cwe: str = ""
    cvss: float = 0.0
    references: List[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self.severity]

    def to_dict(self) -> dict:
        return {
            "endpoint": self.endpoint,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "plugin": self.plugin,
            "payload": self.payload,
            "evidence": self.evidence,
            "parameter": self.parameter,
            "request_sample": self.request_sample,
            "response_sample": self.response_sample,
            "cwe": self.cwe,
            "cvss": self.cvss,
            "references": self.references,
        }


class BasePlugin(ABC):
    """Base class for all vulnerability scanner plugins."""

    name: str = "base"
    description: str = ""
    enabled: bool = True

    @abstractmethod
    async def run(self, endpoint, requester) -> List[Finding]:
        """
        Execute vulnerability checks against the given endpoint.
        
        Args:
            endpoint: Endpoint object with url, params, forms, etc.
            requester: RequestEngine instance for making HTTP requests.
            
        Returns:
            List of Finding objects.
        """
        ...

    def _make_finding(self, **kwargs) -> Finding:
        f = Finding(**kwargs)
        f.plugin = self.name
        return f


__all__ = ["BasePlugin", "Finding", "Severity", "SEVERITY_SCORE", "SEVERITY_COLOR"]
