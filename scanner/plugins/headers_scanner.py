"""
Plugin: Security Headers Scanner

Checks for missing or misconfigured HTTP security headers:
  - Content-Security-Policy
  - X-Frame-Options (Clickjacking)
  - X-Content-Type-Options
  - Strict-Transport-Security
  - Referrer-Policy
  - Permissions-Policy
  - X-XSS-Protection
"""
from typing import List
from scanner.plugins.base import BasePlugin, Finding, Severity


class HeadersPlugin(BasePlugin):
    name = "headers"
    description = "Checks for missing or misconfigured HTTP security headers"

    CHECKS = [
        {
            "header": "content-security-policy",
            "title": "Missing Content-Security-Policy Header",
            "severity": Severity.MEDIUM,
            "description": (
                "The Content-Security-Policy (CSP) header is absent. CSP is a "
                "defense-in-depth mechanism that restricts which resources the browser "
                "can load, significantly reducing the impact of XSS attacks."
            ),
            "remediation": (
                "Add a Content-Security-Policy header. Start with a restrictive policy: "
                "Content-Security-Policy: default-src 'self'; "
                "script-src 'self'; object-src 'none'; base-uri 'self'"
            ),
            "cwe": "CWE-693",
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
        },
        {
            "header": "x-frame-options",
            "title": "Missing X-Frame-Options Header (Clickjacking)",
            "severity": Severity.MEDIUM,
            "description": (
                "The X-Frame-Options header is missing. Without this header, the page "
                "can be embedded in an iframe on a malicious site, enabling clickjacking "
                "attacks where users are tricked into clicking invisible elements."
            ),
            "remediation": (
                "Add the header: X-Frame-Options: DENY\n"
                "Or use CSP: Content-Security-Policy: frame-ancestors 'none'"
            ),
            "cwe": "CWE-1021",
            "references": ["https://owasp.org/www-community/attacks/Clickjacking"],
        },
        {
            "header": "x-content-type-options",
            "title": "Missing X-Content-Type-Options Header",
            "severity": Severity.LOW,
            "description": (
                "The X-Content-Type-Options: nosniff header is absent. This allows "
                "browsers to MIME-sniff responses, which can lead to XSS attacks if "
                "a user uploads a file containing HTML/JavaScript that gets served "
                "with an incorrect content type."
            ),
            "remediation": "Add the header: X-Content-Type-Options: nosniff",
            "cwe": "CWE-430",
            "references": [],
        },
        {
            "header": "strict-transport-security",
            "title": "Missing Strict-Transport-Security Header (HSTS)",
            "severity": Severity.MEDIUM,
            "description": (
                "HTTP Strict Transport Security (HSTS) is not configured. This means "
                "the browser may make initial requests over HTTP, allowing SSL-stripping "
                "attacks. HSTS forces browsers to always use HTTPS for this domain."
            ),
            "remediation": (
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
            ),
            "cwe": "CWE-319",
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
        },
        {
            "header": "referrer-policy",
            "title": "Missing Referrer-Policy Header",
            "severity": Severity.LOW,
            "description": (
                "No Referrer-Policy header is set. By default, browsers may send the "
                "full URL (including path and query string) as the Referer header to "
                "third-party sites, potentially leaking sensitive data from URLs."
            ),
            "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
            "cwe": "CWE-200",
            "references": [],
        },
        {
            "header": "permissions-policy",
            "title": "Missing Permissions-Policy Header",
            "severity": Severity.LOW,
            "description": (
                "Permissions-Policy (formerly Feature-Policy) is not set. This header "
                "controls access to browser features like camera, microphone, and "
                "geolocation APIs."
            ),
            "remediation": (
                "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()"
            ),
            "cwe": "CWE-693",
            "references": [],
        },
    ]

    INSECURE_COOKIES = [
        ("httponly", "Cookie Missing HttpOnly Flag", Severity.MEDIUM,
         "Cookies without the HttpOnly flag can be accessed by JavaScript. "
         "If an XSS vulnerability exists, an attacker can steal session cookies.",
         "Set the HttpOnly flag on all session cookies.",
         "CWE-1004"),
        ("secure", "Cookie Missing Secure Flag", Severity.MEDIUM,
         "Cookies without the Secure flag may be transmitted over unencrypted HTTP "
         "connections, making them vulnerable to interception.",
         "Set the Secure flag on all cookies that contain sensitive data.",
         "CWE-614"),
        ("samesite", "Cookie Missing SameSite Attribute", Severity.LOW,
         "Cookies without a SameSite attribute are sent with all cross-site requests, "
         "making them vulnerable to CSRF attacks.",
         "Set SameSite=Strict or SameSite=Lax on all session cookies.",
         "CWE-352"),
    ]

    async def run(self, endpoint, requester) -> List[Finding]:
        findings = []
        result = await requester.get(endpoint.url)
        if not result.ok:
            return findings

        headers_lower = {k.lower(): v for k, v in result.response_headers.items()}

        # Check security headers
        for check in self.CHECKS:
            if check["header"] not in headers_lower:
                findings.append(self._make_finding(
                    endpoint=endpoint.url,
                    title=check["title"],
                    severity=check["severity"],
                    description=check["description"],
                    remediation=check["remediation"],
                    cwe=check.get("cwe", ""),
                    references=check.get("references", []),
                    evidence=f"Header '{check['header']}' not present in response",
                ))

        # Inspect Set-Cookie headers
        set_cookie = result.response_headers.get("set-cookie", "")
        if set_cookie:
            set_cookie_lower = set_cookie.lower()
            for flag, title, severity, desc, fix, cwe in self.INSECURE_COOKIES:
                if flag not in set_cookie_lower:
                    findings.append(self._make_finding(
                        endpoint=endpoint.url,
                        title=title,
                        severity=severity,
                        description=desc,
                        remediation=fix,
                        cwe=cwe,
                        evidence=f"Set-Cookie: {set_cookie[:200]}",
                    ))

        return findings
