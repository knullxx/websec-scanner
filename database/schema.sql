-- WebSec Scanner — Database Schema
-- Compatible with PostgreSQL and SQLite

-- Targets: websites being scanned
CREATE TABLE IF NOT EXISTS targets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT NOT NULL UNIQUE,
    name        TEXT,
    description TEXT,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Scans: individual scan jobs
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       INTEGER REFERENCES targets(id) ON DELETE CASCADE,
    target_url      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',  -- pending|running|complete|error|cancelled
    phase           TEXT DEFAULT 'idle',
    config_json     TEXT,                              -- JSON of ScanConfig
    risk_score      INTEGER DEFAULT 0,
    started_at      TIMESTAMP,
    completed_at    TIMESTAMP,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Endpoints: discovered URLs and their properties
CREATE TABLE IF NOT EXISTS endpoints (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    url             TEXT NOT NULL,
    method          TEXT DEFAULT 'GET',
    status_code     INTEGER,
    content_type    TEXT,
    depth           INTEGER DEFAULT 0,
    has_params      BOOLEAN DEFAULT FALSE,
    has_forms       BOOLEAN DEFAULT FALSE,
    discovered_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Parameters: URL query parameters per endpoint
CREATE TABLE IF NOT EXISTS parameters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
    scan_id     INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    value       TEXT,
    param_type  TEXT DEFAULT 'query'  -- query|form|header|cookie
);

-- Vulnerabilities: findings from scanner plugins
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id          INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    endpoint         TEXT NOT NULL,
    plugin           TEXT NOT NULL,
    title            TEXT NOT NULL,
    severity         TEXT NOT NULL,  -- critical|high|medium|low|info
    cvss             REAL DEFAULT 0,
    cwe              TEXT,
    description      TEXT,
    remediation      TEXT,
    payload          TEXT,
    parameter        TEXT,
    evidence         TEXT,
    request_sample   TEXT,
    response_sample  TEXT,
    references_json  TEXT,  -- JSON array of reference URLs
    false_positive   BOOLEAN DEFAULT FALSE,
    confirmed        BOOLEAN DEFAULT FALSE,
    discovered_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Technologies: detected tech stack
CREATE TABLE IF NOT EXISTS technologies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    category    TEXT NOT NULL,
    version     TEXT,
    confidence  INTEGER DEFAULT 0,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Scan logs: timestamped progress events
CREATE TABLE IF NOT EXISTS scan_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    phase       TEXT,
    message     TEXT,
    level       TEXT DEFAULT 'info',  -- info|warn|error|debug
    logged_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_scans_target    ON scans(target_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_scan  ON endpoints(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_scan      ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_severity  ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_tech_scan       ON technologies(scan_id);
CREATE INDEX IF NOT EXISTS idx_logs_scan       ON scan_logs(scan_id);
