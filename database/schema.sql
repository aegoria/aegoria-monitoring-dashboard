-- aegoria dashboard schema. safe to run on every start: everything is idempotent.

-- two api processes starting together wait for each other here instead of colliding below
SELECT pg_advisory_xact_lock(7270013);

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

-- incidents: related findings of the rust engine, with the operator's progress on them.
-- *_key columns hold the engine's own ids, which stay the same however often a log is analyzed.
-- they are what keeps a live report, or a second scan of the same file, from storing things twice

ALTER TABLE reports ADD COLUMN IF NOT EXISTS report_key VARCHAR(64);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS revision INT NOT NULL DEFAULT 0;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS event_key VARCHAR(64);

CREATE TABLE IF NOT EXISTS incidents (
    id SERIAL PRIMARY KEY,
    incident_key VARCHAR(64) NOT NULL UNIQUE,
    report_id INT REFERENCES reports(id) ON DELETE SET NULL,
    title VARCHAR(300) NOT NULL,
    summary TEXT,
    severity VARCHAR(20) NOT NULL,
    score INT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved', 'dismissed')),
    hosts TEXT[] NOT NULL DEFAULT '{}',
    techniques TEXT[] NOT NULL DEFAULT '{}',
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    event_count INT NOT NULL DEFAULT 0,
    payload JSONB NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- what was done about an incident, by whom and when. never edited, only added to
CREATE TABLE IF NOT EXISTS incident_notes (
    id SERIAL PRIMARY KEY,
    incident_id INT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    kind VARCHAR(10) NOT NULL CHECK (kind IN ('note', 'status')),
    author VARCHAR(100) NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS alert_key VARCHAR(64);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_id INT REFERENCES incidents(id) ON DELETE SET NULL;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS machine_id VARCHAR(50);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS payload JSONB;
ALTER TABLE alerts ALTER COLUMN alert_type TYPE VARCHAR(300);

CREATE UNIQUE INDEX IF NOT EXISTS uq_reports_key ON reports (report_key);
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_logs_key ON audit_logs (event_key);
CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_key ON alerts (alert_key);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts (incident_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status, score DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_findings ON incidents USING gin ((payload -> 'finding_ids'));
CREATE INDEX IF NOT EXISTS idx_incident_notes ON incident_notes (incident_id, id);

-- logs from another machine (./aegoria import) carry the name of where they came from, so they can be
-- told apart and removed again. background marks strangers who only guessed at passwords and got nowhere
ALTER TABLE reports ADD COLUMN IF NOT EXISTS source VARCHAR(40);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS source VARCHAR(40);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS background BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_reports_source ON reports (source) WHERE source IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_incidents_source ON incidents (source) WHERE source IS NOT NULL;

-- who connected from where, kept next to the event text so addresses can be counted without parsing it
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS source_ip VARCHAR(64);
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS username VARCHAR(100);
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS outcome VARCHAR(20);
CREATE INDEX IF NOT EXISTS idx_audit_logs_source_ip ON audit_logs (source_ip) WHERE source_ip IS NOT NULL;

-- one time changes to existing rows, too slow to repeat on every start
CREATE TABLE IF NOT EXISTS schema_steps (
    name VARCHAR(60) PRIMARY KEY,
    done_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM schema_steps WHERE name = 'event addresses') THEN
        UPDATE audit_logs l
        SET source_ip = left(x.d ->> 'source_ip', 64), username = left(x.d ->> 'username', 100), outcome = left(x.d ->> 'outcome', 20)
        FROM (SELECT id, try_jsonb(event_message) -> 'details' AS d FROM audit_logs) x
        WHERE x.id = l.id AND jsonb_typeof(x.d) = 'object' AND (x.d ? 'source_ip' OR x.d ? 'username');
        INSERT INTO schema_steps (name) VALUES ('event addresses');
    END IF;
END $$;

-- an investigation: who took the incident, when, the checklist they work through, and what they decided
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assignee VARCHAR(100);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS investigation_started TIMESTAMP;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS verdict VARCHAR(20);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incidents_verdict_check') THEN
        ALTER TABLE incidents ADD CONSTRAINT incidents_verdict_check
            CHECK (verdict IN ('attack', 'false_alarm', 'expected'));
    END IF;
    -- the history of an incident also records checklist steps and verdicts
    ALTER TABLE incident_notes DROP CONSTRAINT IF EXISTS incident_notes_kind_check;
    ALTER TABLE incident_notes ADD CONSTRAINT incident_notes_kind_check
        CHECK (kind IN ('note', 'status', 'step', 'verdict', 'assign'));
END $$;

CREATE TABLE IF NOT EXISTS investigation_steps (
    id SERIAL PRIMARY KEY,
    incident_id INT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    position INT NOT NULL,
    title VARCHAR(300) NOT NULL,
    why TEXT,
    added_by VARCHAR(100),
    done_by VARCHAR(100),
    done_at TIMESTAMP,
    UNIQUE (incident_id, position)
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_username ON audit_logs (username) WHERE username IS NOT NULL;

-- people who may sign in. the one named in the environment is created by the api and has its password from
-- there, the others choose their own through a link. (the older table users only belongs to the sample data)
CREATE TABLE IF NOT EXISTS accounts (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    role VARCHAR(10) NOT NULL CHECK (role IN ('reader', 'analyst', 'admin')),
    from_environment BOOLEAN NOT NULL DEFAULT FALSE,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    password TEXT,                          -- scrypt, with its salt and cost
    link_hash CHAR(64) UNIQUE,              -- of the link that lets its owner choose a password
    link_expires TIMESTAMP,
    totp_secret TEXT,                       -- encrypted with a key made from AUTH_SECRET
    totp_on BOOLEAN NOT NULL DEFAULT FALSE,
    totp_step BIGINT NOT NULL DEFAULT 0,    -- which code was used last, none works twice
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_accounts_username ON accounts (lower(username));

CREATE TABLE IF NOT EXISTS recovery_codes (
    account_id INT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code_hash CHAR(64) NOT NULL,
    PRIMARY KEY (account_id, code_hash)
);

-- only a hash of the token is kept, so a copy of this table signs nobody in
CREATE TABLE IF NOT EXISTS sessions (
    id SERIAL PRIMARY KEY,
    account_id INT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    address VARCHAR(64),
    agent VARCHAR(300),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions (account_id);

-- sign ins that had the right password, and then a wrong code or none
CREATE TABLE IF NOT EXISTS stopped_sign_ins (
    account_id INT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    address VARCHAR(64) NOT NULL,
    wrong_codes INT NOT NULL DEFAULT 0,
    first_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (account_id, address)
);

-- where new incidents are announced. most such addresses contain a token, so the whole address is encrypted like
-- the key the messages are signed with, both with a key made from AUTH_SECRET
CREATE TABLE IF NOT EXISTS webhooks (
    id SERIAL PRIMARY KEY,
    name VARCHAR(60) NOT NULL,
    host TEXT NOT NULL,                     -- the part of the address that is shown
    address TEXT NOT NULL,
    signing_key TEXT NOT NULL,
    format VARCHAR(10) NOT NULL CHECK (format IN ('json', 'chat')),
    min_severity VARCHAR(20) NOT NULL CHECK (min_severity IN ('medium', 'high', 'critical')),
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- one message holds everything there was to say at that moment. it is sent again until it arrives, with the same id
CREATE TABLE IF NOT EXISTS webhook_messages (
    id UUID PRIMARY KEY,
    webhook_id INT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    incidents INT NOT NULL,                 -- 0 for a test
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    attempts INT NOT NULL DEFAULT 0,
    next_try TIMESTAMP,                     -- null when it arrived or was given up, and always for a test
    sent_at TIMESTAMP,
    problem TEXT
);
CREATE INDEX IF NOT EXISTS idx_webhook_messages ON webhook_messages (webhook_id, created_at DESC);

-- what each of them was told or will be told. the topic makes sure that nothing is told twice
CREATE TABLE IF NOT EXISTS webhook_news (
    id BIGSERIAL PRIMARY KEY,
    webhook_id INT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    incident_id INT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    change VARCHAR(10) NOT NULL CHECK (change IN ('new', 'worse', 'reopened', 'back')),
    topic TEXT NOT NULL,
    told BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (webhook_id, topic)
);

-- the record: who did what. entries are numbered without gaps, and each has a seal made from itself and the
-- seal before it, so one that was changed or taken out later shows. the api can only add to it. whoever has the
-- password of the database can still remove the triggers, but not make the old seals fit
CREATE TABLE IF NOT EXISTS record_entries (
    id BIGINT PRIMARY KEY,
    at TIMESTAMP NOT NULL,
    who TEXT,                               -- null when nobody was signed in
    address VARCHAR(64),
    area VARCHAR(20) NOT NULL,
    what TEXT NOT NULL,
    seal CHAR(64) NOT NULL
);

CREATE OR REPLACE FUNCTION record_seal(before TEXT, id BIGINT, at TIMESTAMP, who TEXT, address TEXT, area TEXT, what TEXT)
RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(before, id, at, who, address, area, what)::text, 'UTF8')), 'hex')
$$;

CREATE OR REPLACE FUNCTION record_add() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    newest record_entries%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock(7270015);     -- one at a time, or two would follow the same entry
    SELECT * INTO newest FROM record_entries ORDER BY id DESC LIMIT 1;
    NEW.id := COALESCE(newest.id, 0) + 1;
    NEW.at := clock_timestamp() AT TIME ZONE 'UTC';
    NEW.seal := record_seal(newest.seal, NEW.id, NEW.at, NEW.who, NEW.address, NEW.area, NEW.what);
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION record_is_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'entries of the record cannot be changed or removed';
END;
$$;

DROP TRIGGER IF EXISTS record_add ON record_entries;
CREATE TRIGGER record_add BEFORE INSERT ON record_entries FOR EACH ROW EXECUTE FUNCTION record_add();
DROP TRIGGER IF EXISTS record_is_final ON record_entries;
CREATE TRIGGER record_is_final BEFORE UPDATE OR DELETE OR TRUNCATE ON record_entries
    FOR EACH STATEMENT EXECUTE FUNCTION record_is_final();
