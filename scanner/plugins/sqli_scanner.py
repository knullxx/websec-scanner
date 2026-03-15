"""
Plugin: SQL Injection Indicator Scanner

Detects error-based and boolean-based SQLi indicators.

Approach:
  - Injects SQLi probe payloads into URL parameters and form fields
  - Analyzes responses for database error messages
  - Checks for boolean-based differences in response length/content

This is an indicator-based detector (not a full exploitation engine).
Findings should be manually verified.
"""
import re
from typing import List
from scanner.plugins.base import BasePlugin, Finding, Severity


class SQLiPlugin(BasePlugin):
    name = "sqli"
    description = "Detects SQL injection indicators via error messages and boolean responses"

    # Error-based payloads — trigger DB errors
    ERROR_PAYLOADS = [
        "'",
        "''",
        "`",
        '"',
        "1'",
        "1\"",
        "' OR '1'='1",
        "1 OR 1=1",
        "' --",
        "; DROP TABLE users--",
        "1; SELECT 1",
        "' AND 1=CONVERT(int, (SELECT @@VERSION))--",
        "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version())))--",
    ]

    # Boolean payloads — true vs. false condition check
    BOOL_TRUE  = "' OR '1'='1' --"
    BOOL_FALSE = "' OR '1'='2' --"

    # DB error patterns (case-insensitive)
    ERROR_PATTERNS = [
        r"you have an error in your sql syntax",
        r"warning: mysql",
        r"unclosed quotation mark",
        r"quoted string not properly terminated",
        r"microsoft ole db provider for sql server",
        r"odbc microsoft access driver",
        r"jdbc.*exception",
        r"pg_query\(\).*failed",
        r"supplied argument is not a valid mysql",
        r"division by zero",
        r"invalid query",
        r"sql command not properly ended",
        r"ora-\d{4,5}",              # Oracle ORA- errors
        r"psycopg2.*operationalerror",  # PostgreSQL via psycopg2
        r"syntax error.*near",
        r"db2 sql error",
        r"sqlite.*exception",
        r"microsoft sql server.*error",
        r"error in your sql",
        r"invalid use of null",
    ]

    async def run(self, endpoint, requester) -> List[Finding]:
        findings = []

        if endpoint.params:
            findings.extend(await self._test_url_params(endpoint, requester))

        for form in endpoint.forms:
            findings.extend(await self._test_form(form, endpoint, requester))

        return findings

    async def _test_url_params(self, endpoint, requester) -> List[Finding]:
        findings = []
        from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

        parsed = urlparse(endpoint.url)
        base_params = dict(parse_qsl(parsed.query))

        for param_name, original_value in base_params.items():
            # Error-based test
            for payload in self.ERROR_PAYLOADS:
                test_params = dict(base_params)
                test_params[param_name] = payload
                test_url = urlunparse(parsed._replace(query=urlencode(test_params)))

                result = await requester.get(test_url)
                if not result.ok:
                    continue

                error = self._detect_sql_error(result.response_body)
                if error:
                    findings.append(self._make_finding(
                        endpoint=endpoint.url,
                        title="SQL Injection Indicator (Error-Based)",
                        severity=Severity.CRITICAL,
                        parameter=param_name,
                        payload=payload,
                        description=(
                            f"Parameter '{param_name}' returned a database error message "
                            f"when injected with: {payload!r}\n\n"
                            "This strongly indicates the application is vulnerable to SQL "
                            "injection. An attacker could read, modify, or delete database "
                            "contents, bypass authentication, and potentially execute OS commands."
                        ),
                        remediation=(
                            "1. Use parameterized queries / prepared statements for ALL "
                            "database interactions.\n"
                            "2. NEVER concatenate user input into SQL strings.\n"
                            "3. Apply principle of least privilege to database accounts.\n"
                            "4. Disable verbose database error messages in production.\n"
                            "5. Consider a WAF as a defense-in-depth layer."
                        ),
                        evidence=f"DB error detected: {error}\nPayload: {payload}",
                        request_sample=f"GET {test_url}",
                        response_sample=result.response_body[:600],
                        cwe="CWE-89",
                        cvss=9.8,
                        references=[
                            "https://owasp.org/www-community/attacks/SQL_Injection",
                            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
                        ],
                    ))
                    break  # One finding per parameter

            # Boolean-based test (only if no error finding)
            already_found = any(
                f.parameter == param_name for f in findings
            )
            if not already_found:
                await self._boolean_test(
                    param_name, base_params, parsed, requester, findings
                )

        return findings

    async def _boolean_test(self, param_name, base_params, parsed, requester, findings):
        from urllib.parse import urlencode, urlunparse

        params_true = dict(base_params)
        params_true[param_name] = self.BOOL_TRUE
        url_true = urlunparse(parsed._replace(query=urlencode(params_true)))

        params_false = dict(base_params)
        params_false[param_name] = self.BOOL_FALSE
        url_false = urlunparse(parsed._replace(query=urlencode(params_false)))

        r_true  = await requester.get(url_true)
        r_false = await requester.get(url_false)

        if not r_true.ok or not r_false.ok:
            return

        # Significant length difference = boolean-based SQLi indicator
        len_diff = abs(len(r_true.response_body) - len(r_false.response_body))
        if len_diff > 50 and r_true.status_code != r_false.status_code or len_diff > 300:
            findings.append(self._make_finding(
                endpoint=urlunparse(parsed),
                title="SQL Injection Indicator (Boolean-Based)",
                severity=Severity.HIGH,
                parameter=param_name,
                payload=f"TRUE: {self.BOOL_TRUE} | FALSE: {self.BOOL_FALSE}",
                description=(
                    f"Parameter '{param_name}' shows different responses for "
                    "boolean TRUE vs FALSE SQL conditions. This is a common "
                    "indicator of blind SQL injection."
                ),
                remediation=(
                    "Use parameterized queries. Do not build SQL from user input."
                ),
                evidence=(
                    f"Response length with TRUE condition: {len(r_true.response_body)}\n"
                    f"Response length with FALSE condition: {len(r_false.response_body)}\n"
                    f"Difference: {len_diff} bytes"
                ),
                cwe="CWE-89",
                cvss=8.5,
            ))

    async def _test_form(self, form, endpoint, requester) -> List[Finding]:
        findings = []
        text_fields = [
            f for f in form.fields
            if f.field_type in ("text", "search", "email", "url", "textarea", "password", "hidden")
        ]

        for field in text_fields:
            for payload in self.ERROR_PAYLOADS[:5]:  # Use fewer payloads for forms
                post_data = {f.name: f.value or "1" for f in form.fields}
                post_data[field.name] = payload

                if form.method == "POST":
                    result = await requester.post(form.action, data=post_data)
                else:
                    result = await requester.get(form.action, params=post_data)

                if not result.ok:
                    continue

                error = self._detect_sql_error(result.response_body)
                if error:
                    findings.append(self._make_finding(
                        endpoint=form.action,
                        title="SQL Injection in Form Field",
                        severity=Severity.CRITICAL,
                        parameter=field.name,
                        payload=payload,
                        description=(
                            f"Form field '{field.name}' at {form.action} returned "
                            "a database error, indicating SQL injection."
                        ),
                        remediation="Use parameterized queries. Sanitize all inputs.",
                        evidence=f"DB error: {error}",
                        cwe="CWE-89",
                        cvss=9.8,
                    ))
                    break

        return findings

    def _detect_sql_error(self, body: str) -> str:
        """Return the matched error pattern string, or empty string."""
        body_lower = body.lower()
        for pattern in self.ERROR_PATTERNS:
            m = re.search(pattern, body_lower)
            if m:
                return m.group(0)
        return ""
