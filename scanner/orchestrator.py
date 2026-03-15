"""
WebSec Scanner — Scan Orchestrator

Coordinates all scan phases:
  Phase 1: Discovery (crawling)
  Phase 2: Technology Fingerprinting
  Phase 3: Vulnerability Testing
  Phase 4: Analysis & Scoring
  Phase 5: Report Generation
"""
import asyncio
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional

from config.settings import ScanConfig
from core.crawler.crawler import CrawlerEngine, Endpoint
from core.engine.requester import RequestEngine
from core.fingerprint.fingerprinter import TechFingerprinter, TechSignature
from scanner.plugins.base import Finding, Severity


class ScanPhase(str, Enum):
    IDLE         = "idle"
    DISCOVERY    = "discovery"
    FINGERPRINT  = "fingerprinting"
    TESTING      = "testing"
    ANALYSIS     = "analysis"
    REPORTING    = "reporting"
    COMPLETE     = "complete"
    ERROR        = "error"


@dataclass
class ScanProgress:
    phase: ScanPhase = ScanPhase.IDLE
    total_endpoints: int = 0
    tested_endpoints: int = 0
    findings_count: int = 0
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    message: str = ""

    @property
    def elapsed_seconds(self) -> float:
        end = self.end_time or time.time()
        return end - self.start_time

    @property
    def percent_complete(self) -> int:
        if self.total_endpoints == 0:
            return 0
        return min(100, int(self.tested_endpoints / self.total_endpoints * 100))


@dataclass
class ScanResult:
    target: str
    config: ScanConfig
    endpoints: List[Endpoint] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    technologies: List[TechSignature] = field(default_factory=list)
    progress: ScanProgress = field(default_factory=ScanProgress)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def risk_score(self) -> int:
        """Composite risk score 0-100."""
        score = (
            self.critical_count * 10 +
            self.high_count     *  7 +
            self.medium_count   *  4 +
            self.low_count      *  1
        )
        return min(100, score)

    def severity_breakdown(self) -> Dict[str, int]:
        return {
            "critical": self.critical_count,
            "high":     self.high_count,
            "medium":   self.medium_count,
            "low":      self.low_count,
            "info":     self.info_count,
        }


def _load_plugins(plugin_names: List[str]) -> list:
    """Dynamically load scanner plugins by name."""
    from scanner.plugins.headers_scanner import HeadersPlugin
    from scanner.plugins.xss_scanner    import XSSPlugin
    from scanner.plugins.sqli_scanner   import SQLiPlugin
    from scanner.plugins.cors_scanner   import CORSPlugin
    from scanner.plugins.redirect_scanner import OpenRedirectPlugin
    from scanner.plugins.sensitive_files import SensitiveFilesPlugin

    registry = {
        "headers":        HeadersPlugin,
        "xss":            XSSPlugin,
        "sqli":           SQLiPlugin,
        "cors":           CORSPlugin,
        "redirect":       OpenRedirectPlugin,
        "sensitive_files": SensitiveFilesPlugin,
    }

    plugins = []
    for name in plugin_names:
        cls = registry.get(name)
        if cls:
            plugins.append(cls())
    return plugins


class ScanOrchestrator:
    """
    Main scan coordinator. Runs all phases and returns a ScanResult.
    """

    def __init__(
        self,
        config: ScanConfig,
        progress_callback: Optional[Callable[[ScanProgress], None]] = None,
    ):
        self.config   = config
        self.result   = ScanResult(target=config.target, config=config)
        self.progress = self.result.progress
        self._cb      = progress_callback or (lambda p: None)
        self._plugins = _load_plugins(config.plugins)

    def _update(self, phase: ScanPhase, message: str = ""):
        self.progress.phase   = phase
        self.progress.message = message
        self._cb(self.progress)

    async def run(self) -> ScanResult:
        try:
            await self._phase_discovery()
            await self._phase_fingerprint()
            await self._phase_testing()
            self._phase_analysis()
            self._update(ScanPhase.COMPLETE, "Scan complete")
            self.progress.end_time = time.time()
        except Exception as e:
            self._update(ScanPhase.ERROR, str(e))
            raise

        return self.result

    # ------------------------------------------------------------------
    # Phase 1: Discovery
    # ------------------------------------------------------------------
    async def _phase_discovery(self):
        self._update(ScanPhase.DISCOVERY, f"Crawling {self.config.target}...")
        crawler = CrawlerEngine(self.config)
        self.result.endpoints = await crawler.crawl()
        self.progress.total_endpoints = len(self.result.endpoints)
        self._update(
            ScanPhase.DISCOVERY,
            f"Discovered {len(self.result.endpoints)} endpoints"
        )

    # ------------------------------------------------------------------
    # Phase 2: Fingerprinting
    # ------------------------------------------------------------------
    async def _phase_fingerprint(self):
        self._update(ScanPhase.FINGERPRINT, "Fingerprinting technologies...")
        fingerprinter = TechFingerprinter()

        async with RequestEngine(self.config) as req:
            result = await req.get(self.config.target)
            if result.ok:
                self.result.technologies = fingerprinter.analyze(
                    headers=result.response_headers,
                    body=result.response_body,
                    cookies=result.cookies,
                )

        count = len(self.result.technologies)
        self._update(ScanPhase.FINGERPRINT, f"Detected {count} technologies")

    # ------------------------------------------------------------------
    # Phase 3: Vulnerability Testing
    # ------------------------------------------------------------------
    async def _phase_testing(self):
        self._update(ScanPhase.TESTING, "Running vulnerability checks...")

        async with RequestEngine(self.config) as requester:
            # Run sensitive files scan on the base URL only (once)
            base_endpoint = self.result.endpoints[0] if self.result.endpoints else None
            seen_bases: set = set()

            # Semaphore to limit concurrency
            sem = asyncio.Semaphore(self.config.concurrency)

            async def test_endpoint(ep: Endpoint):
                async with sem:
                    for plugin in self._plugins:
                        # Run sensitive_files only once per base domain
                        if plugin.name == "sensitive_files":
                            from urllib.parse import urlparse
                            base = f"{urlparse(ep.url).scheme}://{urlparse(ep.url).netloc}"
                            if base in seen_bases:
                                continue
                            seen_bases.add(base)

                        try:
                            findings = await plugin.run(ep, requester)
                            self.result.findings.extend(findings)
                            self.progress.findings_count = len(self.result.findings)
                        except Exception:
                            pass

                    self.progress.tested_endpoints += 1
                    self._update(
                        ScanPhase.TESTING,
                        f"Testing {self.progress.tested_endpoints}/{self.progress.total_endpoints} endpoints"
                    )
                    # Rate limit
                    await asyncio.sleep(1.0 / self.config.rate_limit)

            tasks = [test_endpoint(ep) for ep in self.result.endpoints]
            await asyncio.gather(*tasks, return_exceptions=True)

    # ------------------------------------------------------------------
    # Phase 4: Analysis
    # ------------------------------------------------------------------
    def _phase_analysis(self):
        self._update(ScanPhase.ANALYSIS, "Analyzing and deduplicating findings...")
        # Deduplicate: same endpoint + title
        seen = set()
        unique = []
        for f in self.result.findings:
            key = (f.endpoint, f.title, f.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        # Sort by severity score descending
        unique.sort(key=lambda f: f.score, reverse=True)
        self.result.findings = unique
        self.progress.findings_count = len(unique)


__all__ = ["ScanOrchestrator", "ScanResult", "ScanProgress", "ScanPhase"]
