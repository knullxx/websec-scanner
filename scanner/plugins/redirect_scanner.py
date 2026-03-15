"""
Plugin: Open Redirect Scanner
"""
from typing import List
from scanner.plugins.base import BasePlugin, Finding, Severity


class OpenRedirectPlugin(BasePlugin):
    name = "redirect"
    description = "Detects open redirect vulnerabilities in URL parameters"

    REDIRECT_PARAMS = [
        "redirect", "redirect_to", "redirect_url", "return", "return_to",
        "returnurl", "next", "url", "goto", "destination", "dest", "target",
        "ref", "continue", "forward", "location", "out", "view", "loginto",
        "image_url", "go", "callback",
    ]

    TEST_URL = "https://evil.attacker.com"

    async def run(self, endpoint, requester) -> List[Finding]:
        findings = []
        from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

        parsed = urlparse(endpoint.url)
        base_params = dict(parse_qsl(parsed.query))

        # Check existing params
        for param in base_params:
            if param.lower() in self.REDIRECT_PARAMS:
                findings.extend(
                    await self._test_param(param, base_params, parsed, requester)
                )

        # Try injecting redirect params if not already present
        for param in self.REDIRECT_PARAMS:
            if param not in base_params:
                test_params = dict(base_params)
                test_params[param] = self.TEST_URL
                test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                result = await requester.get(test_url)
                if result.ok and self._is_redirected_to(result, self.TEST_URL):
                    findings.append(self._make_finding(
                        endpoint=endpoint.url,
                        title="Open Redirect via URL Parameter",
                        severity=Severity.MEDIUM,
                        parameter=param,
                        payload=self.TEST_URL,
                        description=(
                            f"The parameter '{param}' accepted an external URL and "
                            "the server redirected to it. Open redirects can be abused "
                            "in phishing attacks to trick users into visiting malicious sites "
                            "while appearing to come from a trusted domain."
                        ),
                        remediation=(
                            "1. Avoid redirect-to-URL patterns where possible.\n"
                            "2. If redirects are necessary, use a whitelist of allowed destinations.\n"
                            "3. Never redirect to a URL constructed from user input without validation.\n"
                            "4. Consider using a mapping table (e.g., ?dest=1 → /dashboard) "
                            "instead of raw URLs."
                        ),
                        evidence=f"Redirected to: {result.response_headers.get('location', '')}",
                        cwe="CWE-601",
                        cvss=6.1,
                    ))
                    break

        return findings

    async def _test_param(self, param, base_params, parsed, requester):
        from urllib.parse import urlencode, urlunparse
        findings = []
        test_params = dict(base_params)
        test_params[param] = self.TEST_URL
        test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
        result = await requester.get(test_url)
        if result.ok and self._is_redirected_to(result, self.TEST_URL):
            findings.append(self._make_finding(
                endpoint=urlunparse(parsed),
                title="Open Redirect",
                severity=Severity.MEDIUM,
                parameter=param,
                payload=self.TEST_URL,
                description=f"Parameter '{param}' causes an open redirect.",
                remediation="Validate and whitelist redirect destinations.",
                evidence=f"Location: {result.response_headers.get('location', '')}",
                cwe="CWE-601",
                cvss=6.1,
            ))
        return findings

    def _is_redirected_to(self, result, target_url: str) -> bool:
        location = result.response_headers.get("location", "")
        if target_url in location:
            return True
        # Check final URL if redirects were followed
        if target_url in result.url:
            return True
        return False
