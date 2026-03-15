"""
Plugin: Sensitive File Exposure Scanner

Probes for commonly exposed sensitive files and directories:
  - Backup files, source code, config files
  - Version control directories
  - Debug endpoints, admin panels
  - Log files, database dumps
"""
from typing import List
from scanner.plugins.base import BasePlugin, Finding, Severity


SENSITIVE_PATHS = [
    # Version control
    ("/.git/HEAD",              Severity.HIGH,     "Git Repository Exposed",       "CWE-538"),
    ("/.git/config",            Severity.HIGH,     "Git Config Exposed",           "CWE-538"),
    ("/.svn/entries",           Severity.HIGH,     "SVN Repository Exposed",       "CWE-538"),
    ("/.hg/",                   Severity.HIGH,     "Mercurial Repository Exposed", "CWE-538"),

    # Config / credentials
    ("/.env",                   Severity.CRITICAL, ".env File Exposed",            "CWE-312"),
    ("/.env.local",             Severity.CRITICAL, ".env.local File Exposed",      "CWE-312"),
    ("/.env.production",        Severity.CRITICAL, ".env.production Exposed",      "CWE-312"),
    ("/config.php",             Severity.HIGH,     "PHP Config File Exposed",      "CWE-312"),
    ("/wp-config.php",          Severity.CRITICAL, "WordPress Config Exposed",     "CWE-312"),
    ("/configuration.php",      Severity.HIGH,     "Joomla Config Exposed",        "CWE-312"),
    ("/config/database.yml",    Severity.HIGH,     "Rails Database Config Exposed","CWE-312"),
    ("/settings.py",            Severity.HIGH,     "Django Settings Exposed",      "CWE-312"),
    ("/appsettings.json",       Severity.HIGH,     ".NET App Settings Exposed",    "CWE-312"),
    ("/web.config",             Severity.MEDIUM,   "IIS Web.config Exposed",       "CWE-312"),
    ("/application.properties", Severity.HIGH,     "Spring Properties Exposed",    "CWE-312"),

    # Backup files
    ("/backup.sql",             Severity.HIGH,     "Database Backup Exposed",      "CWE-530"),
    ("/backup.zip",             Severity.HIGH,     "Backup Archive Exposed",       "CWE-530"),
    ("/dump.sql",               Severity.HIGH,     "SQL Dump Exposed",             "CWE-530"),
    ("/database.sql",           Severity.HIGH,     "SQL File Exposed",             "CWE-530"),
    ("/backup.tar.gz",          Severity.HIGH,     "Backup Tarball Exposed",       "CWE-530"),

    # Debug / admin
    ("/phpinfo.php",            Severity.HIGH,     "phpinfo() Page Exposed",       "CWE-200"),
    ("/info.php",               Severity.HIGH,     "PHP Info Page Exposed",        "CWE-200"),
    ("/test.php",               Severity.MEDIUM,   "PHP Test File Exposed",        "CWE-200"),
    ("/admin",                  Severity.INFO,     "Admin Panel Detected",         "CWE-200"),
    ("/admin/",                 Severity.INFO,     "Admin Panel Detected",         "CWE-200"),
    ("/wp-admin/",              Severity.INFO,     "WordPress Admin Detected",     "CWE-200"),
    ("/administrator/",         Severity.INFO,     "Joomla Admin Detected",        "CWE-200"),
    ("/.well-known/security.txt", Severity.INFO,   "Security.txt Present",         ""),
    ("/server-status",          Severity.MEDIUM,   "Apache Server-Status Exposed", "CWE-200"),
    ("/server-info",            Severity.MEDIUM,   "Apache Server-Info Exposed",   "CWE-200"),

    # Log files
    ("/access.log",             Severity.MEDIUM,   "Access Log Exposed",           "CWE-532"),
    ("/error.log",              Severity.MEDIUM,   "Error Log Exposed",            "CWE-532"),
    ("/debug.log",              Severity.HIGH,     "Debug Log Exposed",            "CWE-532"),
    ("/app.log",                Severity.MEDIUM,   "App Log Exposed",              "CWE-532"),

    # API docs
    ("/swagger.json",           Severity.INFO,     "Swagger API Docs Exposed",     "CWE-200"),
    ("/openapi.json",           Severity.INFO,     "OpenAPI Docs Exposed",         "CWE-200"),
    ("/api/docs",               Severity.INFO,     "API Docs Endpoint",            "CWE-200"),
    ("/graphql",                Severity.INFO,     "GraphQL Endpoint Detected",    "CWE-200"),
    ("/graphiql",               Severity.MEDIUM,   "GraphiQL Interface Exposed",   "CWE-200"),

    # SSH / SSL keys
    ("/id_rsa",                 Severity.CRITICAL, "Private SSH Key Exposed",      "CWE-321"),
    ("/id_rsa.pub",             Severity.HIGH,     "Public SSH Key Exposed",       "CWE-200"),
    ("/.ssh/id_rsa",            Severity.CRITICAL, "Private SSH Key Exposed",      "CWE-321"),
]


class SensitiveFilesPlugin(BasePlugin):
    name = "sensitive_files"
    description = "Probes for exposed sensitive files, config files, and debug endpoints"

    async def run(self, endpoint, requester) -> List[Finding]:
        findings = []
        from urllib.parse import urlparse

        parsed = urlparse(endpoint.url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        for path, severity, title, cwe in SENSITIVE_PATHS:
            test_url = base + path
            result = await requester.get(test_url)

            if result.status_code == 200 and len(result.response_body) > 10:
                # Avoid false positives: check it's not a generic 404 page
                body_lower = result.response_body.lower()
                if any(fp in body_lower for fp in ["not found", "error 404", "page not found"]):
                    continue

                # Extract snippet of response
                snippet = result.response_body[:300].strip()

                findings.append(self._make_finding(
                    endpoint=test_url,
                    title=title,
                    severity=severity,
                    description=self._describe(title, path),
                    remediation=self._remediate(path),
                    evidence=f"HTTP 200 OK — {len(result.response_body)} bytes\n\n{snippet}",
                    cwe=cwe,
                    cvss=self._cvss_for_severity(severity),
                ))

        return findings

    def _describe(self, title: str, path: str) -> str:
        return (
            f"The resource at '{path}' returned HTTP 200 and appears to contain "
            f"sensitive content. {title} can expose credentials, configuration, "
            "source code, or internal infrastructure details to attackers."
        )

    def _remediate(self, path: str) -> str:
        if ".git" in path or ".svn" in path or ".hg" in path:
            return (
                "Remove version control directories from web-accessible paths. "
                "Configure your web server to deny access to hidden directories. "
                "Example (nginx): location ~ /\\.git { deny all; }"
            )
        if ".env" in path or "config" in path.lower():
            return (
                "Move configuration files outside the web root. "
                "Never store credentials in web-accessible files. "
                "Use environment variables or a secrets manager."
            )
        if ".log" in path:
            return (
                "Move log files outside the web root or restrict access to them. "
                "Apply IP-based access controls to any admin/log paths."
            )
        return (
            "Restrict access to this file via web server configuration. "
            "Remove unnecessary files from production deployments. "
            "Apply principle of least exposure."
        )

    def _cvss_for_severity(self, severity) -> float:
        from scanner.plugins.base import Severity
        return {
            Severity.CRITICAL: 9.1,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.3,
            Severity.LOW: 3.1,
            Severity.INFO: 0.0,
        }.get(severity, 0.0)
