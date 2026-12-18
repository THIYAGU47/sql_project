-- =====================================================================
-- Stage 1: ETL & Normalization Pipeline for Security Alert Exports
-- =====================================================================
CREATE DATABASE IF NOT EXISTS secops_warehouse;
USE secops_warehouse;

-- Raw landing/staging table (mirrors CSV/SIEM export before cleaning)
CREATE TABLE IF NOT EXISTS stg_raw_alerts (
    raw_id INT AUTO_INCREMENT PRIMARY KEY,
    source_system VARCHAR(40),
    asset_hostname VARCHAR(100),
    asset_ip VARCHAR(45),
    asset_env VARCHAR(20),
    attacker_ip VARCHAR(45),
    alert_category VARCHAR(60),
    disposition VARCHAR(25),
    severity_label VARCHAR(20),
    analyst_email VARCHAR(120),
    event_ts_raw VARCHAR(40),
    incident_state VARCHAR(25)
);

TRUNCATE TABLE stg_raw_alerts;

INSERT INTO stg_raw_alerts (
    source_system, asset_hostname, asset_ip, asset_env, attacker_ip,
    alert_category, disposition, severity_label, analyst_email, event_ts_raw, incident_state
) VALUES
('SIEM', 'web-prod-01', '192.168.10.10', 'prod', '45.33.32.156', 'ssh_brute_force', 'blocked', 'HIGH', 'thiyagarajan@secops.local', '2026-12-10 09:15:00', 'resolved'),
('SIEM', 'web-prod-01', '192.168.10.10', 'PROD', '45.33.32.156', 'ssh_brute_force', 'blocked', 'high', 'thiyagarajan@secops.local', '2026-12-10 09:15:00', 'resolved'), -- duplicate row
('WAF',  'web-prod-01', '192.168.10.10', 'prod', '45.33.32.156', 'admin_probe',     'blocked', 'medium', 'thiyagarajan@secops.local', '2026-12-10 09:18:00', 'resolved'),
('EDR',  'db-prod-01',  '192.168.10.20', 'prod', '103.21.244.0', 'sqli_attempt',    'blocked', 'critical', 'tinu@secops.local',         '2026-12-11 14:22:10', 'investigating'),
('FW',   'auth-stg-01', '192.168.20.15', 'stage','185.220.101.4', 'port_scan',       'dropped', 'medium', 'tharan@secops.local',       '2026-12-12 22:05:40', 'resolved'),
('IAM',  'web-prod-01', '192.168.10.10', 'prod', '192.168.10.50', 'login_ok',        'allowed', 'info',     NULL,                          '2026-12-13 08:30:00', 'closed'),
('SIEM', 'db-prod-01',  '192.168.10.20', 'prod', '203.0.113.19',  'auth_bypass',     'failed',  'high',     'sudharshan@secops.local',   '2026-12-14 03:12:45', 'open'),
('IDS',  'dev-app-01',  '192.168.30.5',  'dev',  '198.51.100.7',  'ssh_brute_force', 'failed',  'low',      'tinu@secops.local',         '2026-12-15 11:40:00', 'open');

-- Normalized dimension & fact tables
CREATE TABLE IF NOT EXISTS dim_assets (
    asset_id INT AUTO_INCREMENT PRIMARY KEY,
    hostname VARCHAR(100) NOT NULL UNIQUE,
    ip_address VARCHAR(45) NOT NULL,
    environment ENUM('Production', 'Staging', 'Development') NOT NULL
);

CREATE TABLE IF NOT EXISTS dim_analysts (
    analyst_id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(120) NOT NULL UNIQUE,
    display_name VARCHAR(80) NOT NULL,
    tier ENUM('L1', 'L2', 'IR') NOT NULL DEFAULT 'L1'
);

CREATE TABLE IF NOT EXISTS fact_security_events (
    event_id INT AUTO_INCREMENT PRIMARY KEY,
    asset_id INT NOT NULL,
    analyst_id INT NULL,
    source_system VARCHAR(40) NOT NULL,
    attacker_ip VARCHAR(45) NOT NULL,
    alert_category VARCHAR(60) NOT NULL,
    disposition ENUM('Allowed', 'Blocked', 'Dropped', 'Failed') NOT NULL,
    severity ENUM('Info', 'Low', 'Medium', 'High', 'Critical') NOT NULL,
    incident_state ENUM('Open', 'Investigating', 'Resolved', 'Closed') NOT NULL,
    event_ts DATETIME NOT NULL,
    event_fingerprint CHAR(64) NOT NULL,
    UNIQUE KEY uq_event_fingerprint (event_fingerprint),
    CONSTRAINT fk_events_asset FOREIGN KEY (asset_id) REFERENCES dim_assets(asset_id),
    CONSTRAINT fk_events_analyst FOREIGN KEY (analyst_id) REFERENCES dim_analysts(analyst_id)
);

-- Load dim_assets
INSERT IGNORE INTO dim_assets (hostname, ip_address, environment)
SELECT DISTINCT
    TRIM(asset_hostname),
    TRIM(asset_ip),
    CASE LOWER(TRIM(asset_env))
        WHEN 'prod' THEN 'Production'
        WHEN 'stage' THEN 'Staging'
        ELSE 'Development'
    END
FROM stg_raw_alerts;

-- Load dim_analysts
INSERT IGNORE INTO dim_analysts (email, display_name, tier)
SELECT DISTINCT
    LOWER(TRIM(analyst_email)),
    SUBSTRING_INDEX(LOWER(TRIM(analyst_email)), '@', 1),
    'L1'
FROM stg_raw_alerts
WHERE analyst_email IS NOT NULL AND TRIM(analyst_email) <> '';

-- Deduplicated load into fact_security_events using SHA-2 fingerprint
INSERT IGNORE INTO fact_security_events (
    asset_id, analyst_id, source_system, attacker_ip, alert_category,
    disposition, severity, incident_state, event_ts, event_fingerprint
)
SELECT
    a.asset_id,
    an.analyst_id,
    UPPER(TRIM(s.source_system)),
    TRIM(s.attacker_ip),
    LOWER(TRIM(s.alert_category)),
    CASE LOWER(TRIM(s.disposition))
        WHEN 'allowed' THEN 'Allowed'
        WHEN 'blocked' THEN 'Blocked'
        WHEN 'dropped' THEN 'Dropped'
        ELSE 'Failed'
    END,
    CASE LOWER(TRIM(s.severity_label))
        WHEN 'critical' THEN 'Critical'
        WHEN 'high'     THEN 'High'
        WHEN 'medium'   THEN 'Medium'
        WHEN 'low'      THEN 'Low'
        ELSE 'Info'
    END,
    CASE LOWER(TRIM(s.incident_state))
        WHEN 'open'          THEN 'Open'
        WHEN 'investigating' THEN 'Investigating'
        WHEN 'resolved'      THEN 'Resolved'
        ELSE 'Closed'
    END,
    STR_TO_DATE(s.event_ts_raw, '%Y-%m-%d %H:%i:%s'),
    SHA2(CONCAT_WS('|',
        TRIM(s.asset_hostname),
        TRIM(s.attacker_ip),
        LOWER(TRIM(s.alert_category)),
        s.event_ts_raw
    ), 256)
FROM stg_raw_alerts s
JOIN dim_assets a ON a.hostname = TRIM(s.asset_hostname)
LEFT JOIN dim_analysts an ON an.email = LOWER(TRIM(s.analyst_email));

-- ETL reconciliation check
SELECT
    (SELECT COUNT(*) FROM stg_raw_alerts) AS raw_rows,
    (SELECT COUNT(*) FROM fact_security_events) AS loaded_unique_events,
    (SELECT COUNT(*) FROM stg_raw_alerts) - (SELECT COUNT(*) FROM fact_security_events) AS duplicates_or_skipped;
