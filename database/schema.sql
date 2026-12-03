-- aegoria dashboard schema. safe to run on every start: everything is idempotent.

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50),
    email VARCHAR(100),
    role VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    report_name VARCHAR(100),
    generated_at TIMESTAMP,
    status VARCHAR(50),
    summary TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE SET NULL,
    machine_id VARCHAR(50),
    event_type VARCHAR(100),
    event_message TEXT,
    event_time TIMESTAMP,
    severity VARCHAR(20)
);

CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    audit_id INT REFERENCES audit_logs(id) ON DELETE CASCADE,
    anomaly_score FLOAT,
    alert_type VARCHAR(50),
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- additive migrations for databases created by earlier versions

ALTER TABLE reports ADD COLUMN IF NOT EXISTS risk_score INT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS risk_level VARCHAR(20);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS payload JSONB;

ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS report_id INT REFERENCES reports(id) ON DELETE CASCADE;

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS severity VARCHAR(20);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'open';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS report_id INT REFERENCES reports(id) ON DELETE CASCADE;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP;

-- older seed rows stored the severity in alert_type: move it, and use the rule as the title
UPDATE alerts
SET severity = CASE lower(alert_type) WHEN 'warning' THEN 'medium' ELSE lower(alert_type) END,
    alert_type = COALESCE(substring(description FROM 'rule=([^)]+)\)'), initcap(alert_type))
WHERE severity IS NULL
  AND lower(alert_type) IN ('critical', 'high', 'medium', 'warning', 'low', 'info');

UPDATE alerts SET severity = 'low' WHERE severity IS NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_status_check') THEN
        ALTER TABLE alerts ADD CONSTRAINT alerts_status_check
            CHECK (status IN ('open', 'acknowledged', 'resolved'));
    END IF;
END $$;

-- event_message is free text: parse it without ever failing a whole query
CREATE OR REPLACE FUNCTION try_jsonb(input TEXT) RETURNS JSONB
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    RETURN input::jsonb;
EXCEPTION WHEN others THEN
    RETURN NULL;
END;
$$;

CREATE INDEX IF NOT EXISTS idx_audit_logs_event_time ON audit_logs (event_time DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_machine ON audit_logs (machine_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_report ON audit_logs (report_id);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status);
CREATE INDEX IF NOT EXISTS idx_reports_generated ON reports (generated_at DESC);
