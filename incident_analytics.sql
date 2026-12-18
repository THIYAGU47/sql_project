-- =====================================================================
-- Stage 2: Analytical Queries, Window Functions, Views & Stored Proc
-- =====================================================================
USE secops_warehouse;

-- 1. Rank repeat attacker IPs by hostile event volume (Window Function)
WITH hostile_counts AS (
    SELECT
        attacker_ip,
        COUNT(*) AS hostile_events,
        COUNT(DISTINCT asset_id) AS targeted_assets,
        MAX(event_ts) AS last_seen_ts
    FROM fact_security_events
    WHERE disposition IN ('Blocked', 'Dropped', 'Failed')
    GROUP BY attacker_ip
)
SELECT
    DENSE_RANK() OVER (ORDER BY hostile_events DESC, last_seen_ts DESC) AS threat_rank,
    attacker_ip,
    hostile_events,
    targeted_assets,
    last_seen_ts
FROM hostile_counts;

-- 2. Environment risk breakdown (Conditional Aggregation)
SELECT
    a.environment,
    COUNT(f.event_id) AS total_events,
    SUM(CASE WHEN f.severity IN ('High', 'Critical') THEN 1 ELSE 0 END) AS high_crit_events,
    SUM(CASE WHEN f.incident_state IN ('Open', 'Investigating') THEN 1 ELSE 0 END) AS active_backlog
FROM fact_security_events f
JOIN dim_assets a ON a.asset_id = f.asset_id
GROUP BY a.environment
ORDER BY high_crit_events DESC;

-- 3. Analyst containment ratio (LEFT JOIN + NULL-safe division)
SELECT
    an.display_name AS analyst,
    COUNT(f.event_id) AS assigned_events,
    SUM(CASE WHEN f.incident_state IN ('Resolved', 'Closed') THEN 1 ELSE 0 END) AS closed_events,
    ROUND(
        100.0 * SUM(CASE WHEN f.incident_state IN ('Resolved', 'Closed') THEN 1 ELSE 0 END)
        / NULLIF(COUNT(f.event_id), 0),
        1
    ) AS closure_pct
FROM dim_analysts an
LEFT JOIN fact_security_events f ON f.analyst_id = an.analyst_id
GROUP BY an.analyst_id, an.display_name
ORDER BY closure_pct DESC;

-- 4. Reusable SOC triage view
CREATE OR REPLACE VIEW v_active_triage_queue AS
SELECT
    f.event_id,
    f.event_ts,
    a.hostname,
    a.environment,
    f.attacker_ip,
    f.alert_category,
    f.severity,
    f.incident_state,
    COALESCE(an.display_name, 'UNASSIGNED') AS analyst_owner
FROM fact_security_events f
JOIN dim_assets a ON a.asset_id = f.asset_id
LEFT JOIN dim_analysts an ON an.analyst_id = f.analyst_id
WHERE f.incident_state IN ('Open', 'Investigating');

SELECT * FROM v_active_triage_queue;

-- 5. Stored procedure to escalate or close an incident cleanly
DELIMITER //
CREATE PROCEDURE sp_update_incident_state(
    IN p_event_id INT,
    IN p_new_state VARCHAR(20)
)
BEGIN
    UPDATE fact_security_events
    SET incident_state = p_new_state
    WHERE event_id = p_event_id;

    SELECT event_id, attacker_ip, severity, incident_state
    FROM fact_security_events
    WHERE event_id = p_event_id;
END //
DELIMITER ;
