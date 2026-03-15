"""
Plugin: CORS Misconfiguration Scanner

Detects permissive or insecure Cross-Origin Resource Sharing configurations:
  - Wildcard origin with credentials
  - Arbitrary origin reflection
  - Null origin allowed
  - Overly permissive allowed methods/headers
"""
from typing import List
from scanner.plugins.base import BasePlugin, Finding, Severity


class CORSPlugin(BasePlugin):
    name = "cors"
    description = "Detects CORS misconfigurations that allow unauthorized cross-origin requests"

    TEST_ORIGINS = [
        "https://evil.attacker.com",
        "null",
        "https://attacker.com",
    ]

    async def run(self, endpoint, requester) -> List[Finding]:
        findings = []

        for origin in self.TEST_ORIGINS:
            result = await requester.get(
                endpoint.url,
                headers={"Origin": origin}
            )
            if not result.ok:
                continue

            acao = result.response_headers.get("access-control-allow-origin", "")
            acac = result.response_headers.get("access-control-allow-credentials", "").lower()
            acam = result.response_headers.get("access-control-allow-methods", "")

            if not acao:
                continue

            # Case 1: Wildcard with credentials
            if acao == "*" and acac == "true":
                findings.append(self._make_finding(
                    endpoint=endpoint.url,
                    title="CORS: Wildcard Origin With Credentials",
                    severity=Severity.HIGH,
                    description=(
                        "The server returns Access-Control-Allow-Origin: * along with "
                        "Access-Control-Allow-Credentials: true. While browsers block "
                        "credential use with wildcards, this configuration indicates "
                        "a misconfigured CORS policy."
                    ),
                    remediation=(
                        "Never combine wildcard origin (*) with Allow-Credentials: true. "
                        "Maintain an explicit allowlist of trusted origins."
                    ),
                    evidence=f"ACAO: {acao}\nACAC: {acac}",
                    cwe="CWE-346",
                    cvss=7.5,
                ))

            # Case 2: Origin reflected back (arbitrary origin)
            elif acao == origin and acac == "true":
                findings.append(self._make_finding(
                    endpoint=endpoint.url,
                    title="CORS: Arbitrary Origin Reflected With Credentials",
                    severity=Severity.HIGH,
                    description=(
                        f"The server reflects the arbitrary test origin '{origin}' in "
                        "Access-Control-Allow-Origin and also allows credentials. "
                        "This allows any origin to make credentialed cross-origin requests, "
                        "enabling cross-site request forgery and data exfiltration attacks."
                    ),
                    remediation=(
                        "1. Maintain an explicit allowlist of trusted origins.\n"
                        "2. Validate the Origin header against this list before reflecting.\n"
                        "3. Never set ACAO dynamically from the request Origin without validation.\n"
                        "4. Remove Allow-Credentials unless absolutely necessary."
                    ),
                    evidence=(
                        f"Test Origin sent: {origin}\n"
                        f"ACAO returned: {acao}\n"
                        f"ACAC: {acac}"
                    ),
                    payload=f"Origin: {origin}",
                    cwe="CWE-346",
                    cvss=8.1,
                    references=[
                        "https://portswigger.net/web-security/cors",
                        "https://owasp.org/www-project-web-security-testing-guide/"
                        "v42/4-Web_Application_Security_Testing/11-Client-side_Testing/"
                        "07-Testing_Cross_Origin_Resource_Sharing"
                    ],
                ))

            # Case 3: null origin allowed
            elif origin == "null" and acao in ("null", "*"):
                findings.append(self._make_finding(
                    endpoint=endpoint.url,
                    title="CORS: Null Origin Allowed",
                    severity=Severity.MEDIUM,
                    description=(
                        "The server allows the 'null' origin. The null origin can be "
                        "triggered from sandboxed iframes, local files, and data URIs. "
                        "This may allow attackers to bypass same-origin restrictions."
                    ),
                    remediation=(
                        "Do not add 'null' to your CORS allowlist. "
                        "Use only explicit, fully-qualified domain names."
                    ),
                    evidence=f"Origin: null → ACAO: {acao}",
                    payload="Origin: null",
                    cwe="CWE-346",
                    cvss=5.3,
                ))

            # Case 4: Origin reflected without credentials (lower severity)
            elif acao == origin and acac != "true":
                findings.append(self._make_finding(
                    endpoint=endpoint.url,
                    title="CORS: Arbitrary Origin Reflected (No Credentials)",
                    severity=Severity.LOW,
                    description=(
                        f"The server reflects the arbitrary origin '{origin}' but "
                        "credentials are not allowed. The impact is limited but the "
                        "CORS policy is overly permissive and should be restricted."
                    ),
                    remediation=(
                        "Restrict CORS to known trusted origins using an explicit allowlist."
                    ),
                    evidence=f"Test Origin: {origin}\nACAO: {acao}",
                    payload=f"Origin: {origin}",
                    cwe="CWE-346",
                    cvss=3.1,
                ))

            # Case 5: Dangerous methods allowed
            if acam and any(m in acam.upper() for m in ["DELETE", "PUT", "PATCH"]):
                findings.append(self._make_finding(
                    endpoint=endpoint.url,
                    title="CORS: Dangerous HTTP Methods Allowed Cross-Origin",
                    severity=Severity.MEDIUM,
                    description=(
                        f"CORS allows state-modifying methods: {acam}. "
                        "Cross-origin DELETE/PUT/PATCH requests combined with a "
                        "permissive origin policy can lead to unauthorized data modification."
                    ),
                    remediation=(
                        "Restrict CORS to GET and POST unless cross-origin mutation is required. "
                        "Implement CSRF tokens for state-changing operations."
                    ),
                    evidence=f"Access-Control-Allow-Methods: {acam}",
                    cwe="CWE-346",
                    cvss=5.0,
                ))

        return findings
