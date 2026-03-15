"""
Plugin: Reflected XSS Scanner

Tests URL parameters and form fields for reflected Cross-Site Scripting (XSS).

Strategy:
  1. For each parameter in a URL, inject a unique probe string and check if
     it appears unencoded in the response body.
  2. For each form field, submit an XSS payload and inspect the response.

Note: This is a passive/reflective indicator — full DOM-based XSS requires
a headless browser (Playwright integration). This module identifies likely
reflection points that warrant manual testing.
"""
import re
from typing import List
from scanner.plugins.base import BasePlugin, Finding, Severity


class XSSPlugin(BasePlugin):
    name = "xss"
    description = "Detects reflected XSS indicators in URL parameters and forms"

    # Lightweight probe — unique enough to detect reflection without triggering WAFs
    PROBE = "WSCANXSS1337"

    # Actual XSS payloads to try after confirming reflection
    PAYLOADS = [
        '<script>alert(1)</script>',
        '"><script>alert(1)</script>',
        "'><script>alert(1)</script>",
        '<img src=x onerror=alert(1)>',
        '"><img src=x onerror=alert(1)>',
        "javascript:alert(1)",
        '<svg onload=alert(1)>',
        '{{7*7}}',           # Template injection indicator
        '${7*7}',            # EL injection indicator
    ]

    # HTML entity patterns that indicate encoding (safe)
    ENCODED_PATTERNS = [
        "&lt;", "&gt;", "&amp;", "&#60;", "&#62;", "&#x3C;", "&#x3E;",
    ]

    async def run(self, endpoint, requester) -> List[Finding]:
        findings = []

        # 1. Test URL parameters
        if endpoint.params:
            findings.extend(
                await self._test_url_params(endpoint, requester)
            )

        # 2. Test forms
        for form in endpoint.forms:
            findings.extend(
                await self._test_form(form, endpoint, requester)
            )

        return findings

    async def _test_url_params(self, endpoint, requester) -> List[Finding]:
        findings = []
        from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

        parsed = urlparse(endpoint.url)
        base_params = dict(parse_qsl(parsed.query))

        for param_name in base_params:
            # Step 1: probe for reflection
            test_params = dict(base_params)
            test_params[param_name] = self.PROBE
            test_url = urlunparse(parsed._replace(query=urlencode(test_params)))

            result = await requester.get(test_url)
            if not result.ok:
                continue

            if self.PROBE not in result.response_body:
                continue  # No reflection, skip

            # Step 2: try XSS payloads
            for payload in self.PAYLOADS:
                test_params[param_name] = payload
                test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                result2 = await requester.get(test_url)

                if not result2.ok:
                    continue

                # Check for unencoded payload in response
                if self._is_reflected_unencoded(payload, result2.response_body):
                    findings.append(self._make_finding(
                        endpoint=endpoint.url,
                        title="Reflected XSS Indicator",
                        severity=Severity.HIGH,
                        parameter=param_name,
                        payload=payload,
                        description=(
                            f"The parameter '{param_name}' reflects user input "
                            "without proper HTML encoding. An attacker can inject "
                            "malicious scripts that execute in victims' browsers, "
                            "enabling session hijacking, credential theft, and "
                            "malicious redirects."
                        ),
                        remediation=(
                            "1. Encode all user-controlled output using context-aware "
                            "escaping (HTML entity encoding for HTML context, "
                            "JS escaping for script context).\n"
                            "2. Implement a strict Content-Security-Policy.\n"
                            "3. Use a modern framework with automatic escaping "
                            "(React, Angular, Vue).\n"
                            "4. Validate and sanitize input server-side."
                        ),
                        evidence=self._extract_context(payload, result2.response_body),
                        request_sample=f"GET {test_url}",
                        response_sample=result2.response_body[:500],
                        cwe="CWE-79",
                        cvss=7.4,
                        references=[
                            "https://owasp.org/www-community/attacks/xss/",
                            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
                        ],
                    ))
                    break  # One finding per parameter is sufficient

        return findings

    async def _test_form(self, form, endpoint, requester) -> List[Finding]:
        findings = []

        text_fields = [
            f for f in form.fields
            if f.field_type in ("text", "search", "email", "url", "textarea", "hidden")
        ]

        if not text_fields:
            return findings

        for field in text_fields:
            for payload in self.PAYLOADS:
                post_data = {f.name: f.value or "test" for f in form.fields}
                post_data[field.name] = payload

                if form.method == "POST":
                    result = await requester.post(form.action, data=post_data)
                else:
                    result = await requester.get(form.action, params=post_data)

                if not result.ok:
                    continue

                if self._is_reflected_unencoded(payload, result.response_body):
                    findings.append(self._make_finding(
                        endpoint=form.action,
                        title="Reflected XSS in Form Field",
                        severity=Severity.HIGH,
                        parameter=field.name,
                        payload=payload,
                        description=(
                            f"The form field '{field.name}' at {form.action} "
                            "reflects user input without HTML encoding. "
                            "This indicates a reflected XSS vulnerability."
                        ),
                        remediation=(
                            "Encode all output. Validate input server-side. "
                            "Implement CSP. Use parameterized templates."
                        ),
                        evidence=self._extract_context(payload, result.response_body),
                        request_sample=f"POST {form.action}\n{post_data}",
                        response_sample=result.response_body[:500],
                        cwe="CWE-79",
                        cvss=7.4,
                    ))
                    break

        return findings

    def _is_reflected_unencoded(self, payload: str, body: str) -> bool:
        """Check if the payload appears in the response without HTML encoding."""
        if payload not in body:
            return False
        # Verify it's not entity-encoded
        for encoded in self.ENCODED_PATTERNS:
            if encoded in body:
                return False  # Likely encoded
        return True

    def _extract_context(self, payload: str, body: str, window: int = 100) -> str:
        """Extract surrounding context of the payload in the response."""
        idx = body.find(payload)
        if idx == -1:
            return ""
        start = max(0, idx - window)
        end = min(len(body), idx + len(payload) + window)
        return f"...{body[start:end]}..."
