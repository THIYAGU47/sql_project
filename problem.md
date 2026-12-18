# CyberSecurity Incident & Alert ETL Pipeline (MySQL)

## Problem Statement
Security operations teams often receive raw authentication failures, firewall blocks, and vulnerability alerts from multiple exports with inconsistent timestamps, duplicate entries, and missing severity labels. Without a structured ingestion and reporting layer, analysts waste time triaging noise instead of high-risk assets.

## Objective
Build a two-stage MySQL project that:
1. **Extracts, cleans, and loads** raw security event records via an ETL script (`incident_etl.sql`).
2. **Analyzes** repeat attacker IPs, uncontained incidents, analyst resolution rates, and asset risk trends via analytical SQL (`incident_analytics.sql`).
3. **Documents execution proof** using Workbench/CLI screenshots in `evidence/`.

## Deliverables
- `problem.md` — Scope, schema grain, and KPI definitions
- `incident_etl.sql` — Staging table, data-quality checks, deduplication, and normalized warehouse load
- `incident_analytics.sql` — Joins, CTEs, aggregations, window functions, views, and an incident-triage stored procedure
- `evidence/` — Screenshots of DDL, ETL counts, query outputs, and view results
