"""
WebSec Scanner — Configuration
"""
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class ScanConfig:
    target: str = ""
    max_depth: int = 3
    max_urls: int = 200
    rate_limit: float = 5.0          # requests per second
    timeout: int = 10
    user_agent: str = (
        "WebSecScanner/1.0 (Educational Security Testing Tool; "
        "authorized use only)"
    )
    follow_redirects: bool = True
    verify_ssl: bool = False
    proxy: Optional[str] = None
    plugins: List[str] = field(default_factory=lambda: [
        "headers", "cors", "redirect", "xss", "sqli", "sensitive_files"
    ])
    output_format: str = "html"      # json | markdown | html
    output_file: str = "report.html"
    concurrency: int = 5
    scope_domains: List[str] = field(default_factory=list)
    excluded_patterns: List[str] = field(default_factory=lambda: [
        "logout", "signout", "delete", "remove"
    ])


# ANSI colors for CLI
class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
