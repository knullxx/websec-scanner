"""
WebSec Scanner — SQLAlchemy Models
"""
import json
from datetime import datetime, timezone
from typing import Optional, List

from sqlalchemy import (
    Boolean, Column, Float, ForeignKey, Integer, String, Text, DateTime, create_engine
)
from sqlalchemy.orm import DeclarativeBase, relationship, Session


class Base(DeclarativeBase):
    pass


class Target(Base):
    __tablename__ = "targets"
    id          = Column(Integer, primary_key=True)
    url         = Column(String, nullable=False, unique=True)
    name        = Column(String)
    description = Column(Text)
    created_at  = Column(DateTime, default=datetime.now(timezone.utc))
    scans       = relationship("Scan", back_populates="target", cascade="all, delete")


class Scan(Base):
    __tablename__ = "scans"
    id           = Column(Integer, primary_key=True)
    target_id    = Column(Integer, ForeignKey("targets.id"))
    target_url   = Column(String, nullable=False)
    status       = Column(String, default="pending")
    phase        = Column(String, default="idle")
    config_json  = Column(Text)
    risk_score   = Column(Integer, default=0)
    started_at   = Column(DateTime)
    completed_at = Column(DateTime)
    created_at   = Column(DateTime, default=datetime.now(timezone.utc))

    target          = relationship("Target", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete")
    technologies    = relationship("Technology", back_populates="scan", cascade="all, delete")
    endpoints       = relationship("EndpointRecord", back_populates="scan", cascade="all, delete")
    logs            = relationship("ScanLog", back_populates="scan", cascade="all, delete")

    def to_dict(self):
        return {
            "id": self.id,
            "target_url": self.target_url,
            "status": self.status,
            "phase": self.phase,
            "risk_score": self.risk_score,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class EndpointRecord(Base):
    __tablename__ = "endpoints"
    id           = Column(Integer, primary_key=True)
    scan_id      = Column(Integer, ForeignKey("scans.id"))
    url          = Column(String, nullable=False)
    method       = Column(String, default="GET")
    status_code  = Column(Integer)
    content_type = Column(String)
    depth        = Column(Integer, default=0)
    has_params   = Column(Boolean, default=False)
    has_forms    = Column(Boolean, default=False)
    discovered_at = Column(DateTime, default=datetime.now(timezone.utc))

    scan = relationship("Scan", back_populates="endpoints")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id              = Column(Integer, primary_key=True)
    scan_id         = Column(Integer, ForeignKey("scans.id"))
    endpoint        = Column(String, nullable=False)
    plugin          = Column(String, nullable=False)
    title           = Column(String, nullable=False)
    severity        = Column(String, nullable=False)
    cvss            = Column(Float, default=0.0)
    cwe             = Column(String)
    description     = Column(Text)
    remediation     = Column(Text)
    payload         = Column(Text)
    parameter       = Column(String)
    evidence        = Column(Text)
    request_sample  = Column(Text)
    response_sample = Column(Text)
    references_json = Column(Text)
    false_positive  = Column(Boolean, default=False)
    confirmed       = Column(Boolean, default=False)
    discovered_at   = Column(DateTime, default=datetime.now(timezone.utc))

    scan = relationship("Scan", back_populates="vulnerabilities")

    def to_dict(self):
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "endpoint": self.endpoint,
            "plugin": self.plugin,
            "title": self.title,
            "severity": self.severity,
            "cvss": self.cvss,
            "cwe": self.cwe,
            "description": self.description,
            "remediation": self.remediation,
            "payload": self.payload,
            "parameter": self.parameter,
            "evidence": self.evidence,
            "references": json.loads(self.references_json or "[]"),
        }


class Technology(Base):
    __tablename__ = "technologies"
    id          = Column(Integer, primary_key=True)
    scan_id     = Column(Integer, ForeignKey("scans.id"))
    name        = Column(String, nullable=False)
    category    = Column(String, nullable=False)
    version     = Column(String)
    confidence  = Column(Integer, default=0)
    detected_at = Column(DateTime, default=datetime.now(timezone.utc))

    scan = relationship("Scan", back_populates="technologies")


class ScanLog(Base):
    __tablename__ = "scan_logs"
    id        = Column(Integer, primary_key=True)
    scan_id   = Column(Integer, ForeignKey("scans.id"))
    phase     = Column(String)
    message   = Column(Text)
    level     = Column(String, default="info")
    logged_at = Column(DateTime, default=datetime.now(timezone.utc))

    scan = relationship("Scan", back_populates="logs")


def get_engine(db_url: str = "sqlite:///websec.db"):
    engine = create_engine(db_url)
    Base.metadata.create_all(engine)
    return engine


__all__ = [
    "Base", "Target", "Scan", "EndpointRecord",
    "Vulnerability", "Technology", "ScanLog", "get_engine"
]
