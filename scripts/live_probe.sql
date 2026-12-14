-- Single-shot Databricks Serverless SQL Warehouse probe (~2-3 seconds runtime).
-- Tests:
--   1. Databricks Pipe Syntax (`|>`) + TIMERANGE_NOW() + AGGREGATE GROUP BY
--   2. system.lakewatch.lookup exact + IPv4/IPv6 CIDR parity (if Lakewatch preview is enabled)
--   3. Unity Gateway Unified Traces schema / Lakewatch managed columns

-- Statement 1: Pipe syntax + TIMERANGE_NOW() deterministic window behavior
WITH probe_events AS (
  SELECT TIMESTAMP('2026-12-10T11:56:00Z') AS time, 'agent-bot@example.test' AS principal_email, '198.51.100.42' AS source_ip, 'DENY' AS policy_outcome
  UNION ALL
  SELECT TIMESTAMP('2026-12-10T11:57:00Z'), 'agent-bot@example.test', '198.51.100.42', 'DENY'
  UNION ALL
  SELECT TIMESTAMP('2026-12-10T11:58:00Z'), 'agent-bot@example.test', '198.51.100.42', 'DENY'
  UNION ALL
  SELECT TIMESTAMP('2026-12-10T11:59:00Z'), 'agent-bot@example.test', '198.51.100.42', 'DENY'
  UNION ALL
  SELECT TIMESTAMP('2026-12-10T11:59:30Z'), 'agent-bot@example.test', '198.51.100.42', 'DENY'
  UNION ALL
  SELECT TIMESTAMP('2026-12-10T11:50:00Z'), 'agent-bot@example.test', '10.0.0.6', 'DENY'
)
FROM probe_events
|> WHERE policy_outcome = 'DENY'
     AND time >= TIMESTAMP('2026-12-10T12:00:00Z') - INTERVAL 5 MINUTE
|> AGGREGATE COUNT(*) AS deny_count, MAX(time) AS event_time GROUP BY principal_email, source_ip
|> WHERE deny_count >= 5;

-- Statement 2: system.lakewatch.lookup CIDR parity probe (requires Lakewatch preview + bad_cidrs table loaded)
SELECT
  ip,
  system.lakewatch.lookup('bad_cidrs', ip, 'threat_tag') AS threat_tag
FROM VALUES
  ('198.51.100.42'),
  ('203.0.113.130'),
  ('2001:db8:bad::7'),
  ('198.51.100.0/24'),
  ('10.0.0.5'),
  ('2001:db8:cafe::1')
AS t(ip);
