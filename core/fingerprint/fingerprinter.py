"""
WebSec Scanner — Technology Fingerprinting Engine

Detects server software, frameworks, CMS, CDN, analytics from:
  - HTTP response headers
  - HTML meta tags and patterns
  - Script file references
  - Cookie names
  - Response body patterns
"""
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class TechSignature:
    name: str
    category: str      # server | framework | cms | cdn | analytics | language | database
    confidence: int    # 0-100
    version: Optional[str] = None


# ---------------------------------------------------------------------------
# Signature Database
# ---------------------------------------------------------------------------
_HEADER_SIGS = [
    # (header_name, pattern, tech_name, category)
    ("server", r"Apache(?:/([0-9.]+))?", "Apache", "server"),
    ("server", r"nginx(?:/([0-9.]+))?", "nginx", "server"),
    ("server", r"Microsoft-IIS(?:/([0-9.]+))?", "IIS", "server"),
    ("server", r"LiteSpeed", "LiteSpeed", "server"),
    ("server", r"cloudflare", "Cloudflare", "cdn"),
    ("x-powered-by", r"PHP(?:/([0-9.]+))?", "PHP", "language"),
    ("x-powered-by", r"Express", "Express.js", "framework"),
    ("x-powered-by", r"ASP\.NET(?: MVC ([0-9.]+))?", "ASP.NET", "framework"),
    ("x-powered-by", r"Django", "Django", "framework"),
    ("x-generator", r"WordPress ([0-9.]+)", "WordPress", "cms"),
    ("x-drupal-cache", r".*", "Drupal", "cms"),
    ("x-joomla-token", r".*", "Joomla", "cms"),
    ("cf-ray", r".*", "Cloudflare", "cdn"),
    ("via", r"cloudfront", "CloudFront", "cdn"),
    ("x-amz-cf-id", r".*", "CloudFront", "cdn"),
    ("x-varnish", r".*", "Varnish Cache", "server"),
    ("x-cache", r".*", "Caching Layer", "server"),
    ("set-cookie", r"PHPSESSID", "PHP", "language"),
    ("set-cookie", r"JSESSIONID", "Java / J2EE", "language"),
    ("set-cookie", r"ASP\.NET_SessionId", "ASP.NET", "framework"),
    ("set-cookie", r"laravel_session", "Laravel", "framework"),
    ("set-cookie", r"django_session|csrftoken", "Django", "framework"),
    ("set-cookie", r"wp-settings-", "WordPress", "cms"),
]

_BODY_SIGS = [
    # (pattern, tech_name, category)
    (r'<meta name="generator" content="WordPress ([0-9.]+)"', "WordPress", "cms"),
    (r'<meta name="generator" content="Drupal ([0-9.]+)"', "Drupal", "cms"),
    (r'<meta name="generator" content="Joomla!', "Joomla", "cms"),
    (r'wp-content/|wp-includes/', "WordPress", "cms"),
    (r'Powered by <a[^>]*>Joomla', "Joomla", "cms"),
    (r'<script[^>]+angular', "AngularJS", "framework"),
    (r'__NEXT_DATA__', "Next.js", "framework"),
    (r'__nuxt', "Nuxt.js", "framework"),
    (r'window\.React|react\.production', "React", "framework"),
    (r'data-reactroot|data-reactid', "React", "framework"),
    (r'<div id="app" data-v-', "Vue.js", "framework"),
    (r'window\.__svelte', "Svelte", "framework"),
    (r'ga\(\'create\'|gtag\(', "Google Analytics", "analytics"),
    (r'_fbq\s*=|fbq\(', "Facebook Pixel", "analytics"),
    (r'hotjar', "Hotjar", "analytics"),
    (r'cdn\.shopify\.com', "Shopify", "cms"),
    (r'magento', "Magento", "cms"),
    (r'PrestaShop', "PrestaShop", "cms"),
    (r'woocommerce', "WooCommerce", "cms"),
    (r'laravel', "Laravel", "framework"),
    (r'Symfony', "Symfony", "framework"),
    (r'codeigniter', "CodeIgniter", "framework"),
    (r'Rails', "Ruby on Rails", "framework"),
    (r'Powered by vBulletin', "vBulletin", "cms"),
    (r'jQuery v([0-9.]+)', "jQuery", "framework"),
    (r'bootstrap(?:\.min)?\.(?:css|js)', "Bootstrap", "framework"),
    (r'tailwindcss', "Tailwind CSS", "framework"),
]


class TechFingerprinter:
    """
    Analyzes HTTP responses to identify technologies used by the target.
    """

    def analyze(
        self,
        headers: Dict[str, str],
        body: str,
        cookies: Dict[str, str] = None,
    ) -> List[TechSignature]:
        findings: Dict[str, TechSignature] = {}

        # Normalize headers to lowercase
        headers_lower = {k.lower(): v for k, v in headers.items()}

        # Header signatures
        for header_name, pattern, tech, category in _HEADER_SIGS:
            value = headers_lower.get(header_name, "")
            if not value:
                # Also check Set-Cookie via cookies
                if header_name == "set-cookie" and cookies:
                    value = "; ".join(f"{k}={v}" for k, v in cookies.items())

            if value:
                m = re.search(pattern, value, re.IGNORECASE)
                if m:
                    version = m.group(1) if m.lastindex and m.lastindex >= 1 else None
                    key = tech.lower()
                    if key not in findings:
                        findings[key] = TechSignature(
                            name=tech, category=category,
                            confidence=90, version=version
                        )

        # Body signatures
        for pattern, tech, category in _BODY_SIGS:
            m = re.search(pattern, body, re.IGNORECASE)
            if m:
                version = None
                if m.lastindex and m.lastindex >= 1:
                    try:
                        version = m.group(1)
                    except IndexError:
                        pass
                key = tech.lower()
                if key not in findings:
                    findings[key] = TechSignature(
                        name=tech, category=category,
                        confidence=75, version=version
                    )

        return list(findings.values())

    def summarize(self, signatures: List[TechSignature]) -> Dict[str, List[str]]:
        """Group by category for display."""
        result: Dict[str, List[str]] = {}
        for sig in signatures:
            label = sig.name
            if sig.version:
                label += f" {sig.version}"
            result.setdefault(sig.category, []).append(label)
        return result


__all__ = ["TechFingerprinter", "TechSignature"]
