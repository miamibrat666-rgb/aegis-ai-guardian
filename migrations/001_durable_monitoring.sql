-- AEGIS durable storage foundation (PostgreSQL 13+).
-- Apply manually in a reviewed migration window. This migration creates schema
-- only; it does not grant application roles or enable production traffic.
BEGIN;

CREATE TABLE IF NOT EXISTS aegis_schema_migrations (
    version         INTEGER PRIMARY KEY,
    applied_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    description     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS aegis_connectors (
    source_id       VARCHAR(64) PRIMARY KEY
                    CHECK (source_id ~ '^[A-Za-z0-9._:-]{2,64}$'),
    display_name    VARCHAR(120) NOT NULL,
    sector          VARCHAR(32) NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Store only SHA-256 digests of high-entropy, randomly generated bearer tokens.
-- A credential is independently revocable and can expire or be disabled.
CREATE TABLE IF NOT EXISTS aegis_connector_credentials (
    credential_id  UUID PRIMARY KEY,
    source_id      VARCHAR(64) NOT NULL REFERENCES aegis_connectors(source_id),
    token_hash     BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    not_before     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    last_used_at   TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ,
    CHECK (expires_at IS NULL OR expires_at > not_before)
);
CREATE INDEX IF NOT EXISTS aegis_credentials_source_idx
    ON aegis_connector_credentials(source_id);

-- Metadata only. No raw logs, credentials, personal records, or control payloads.
CREATE TABLE IF NOT EXISTS aegis_monitor_events (
    source_id       VARCHAR(64) NOT NULL REFERENCES aegis_connectors(source_id),
    event_id        VARCHAR(64) NOT NULL,
    sector          VARCHAR(32) NOT NULL,
    asset_ref       VARCHAR(64) NOT NULL,
    event_type      VARCHAR(48) NOT NULL,
    occurred_at     TIMESTAMPTZ NOT NULL,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, event_id)
);
CREATE INDEX IF NOT EXISTS aegis_monitor_events_recent_idx
    ON aegis_monitor_events(source_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS aegis_monitor_alerts (
    alert_id        VARCHAR(64) PRIMARY KEY,
    source_id       VARCHAR(64) NOT NULL REFERENCES aegis_connectors(source_id),
    severity        VARCHAR(16) NOT NULL
                    CHECK (severity IN ('LOW','ELEVATED','HIGH','CRITICAL')),
    confidence      DOUBLE PRECISION NOT NULL
                    CHECK (confidence >= 0 AND confidence <= 1),
    sector          VARCHAR(32) NOT NULL,
    asset_ref       VARCHAR(64) NOT NULL,
    category        VARCHAR(80) NOT NULL,
    summary         VARCHAR(500) NOT NULL,
    event_refs      JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    requires_human_review BOOLEAN NOT NULL DEFAULT TRUE
                    CHECK (requires_human_review = TRUE),
    automatic_action BOOLEAN NOT NULL DEFAULT FALSE
                    CHECK (automatic_action = FALSE)
);
CREATE INDEX IF NOT EXISTS aegis_monitor_alerts_recent_idx
    ON aegis_monitor_alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS aegis_monitor_alerts_source_idx
    ON aegis_monitor_alerts(source_id, created_at DESC);

-- Fixed-window counters are shared by all API instances. Use atomic UPSERTs.
CREATE TABLE IF NOT EXISTS aegis_rate_limit_windows (
    source_id       VARCHAR(64) NOT NULL REFERENCES aegis_connectors(source_id),
    window_start    TIMESTAMPTZ NOT NULL,
    request_count   INTEGER NOT NULL CHECK (request_count >= 0),
    PRIMARY KEY (source_id, window_start)
);

-- Durable delivery outbox; workers may retry delivery but cannot execute
-- infrastructure commands. Delivery destinations are configured separately.
CREATE TABLE IF NOT EXISTS aegis_alert_outbox (
    outbox_id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id        VARCHAR(64) NOT NULL REFERENCES aegis_monitor_alerts(alert_id),
    status          VARCHAR(16) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','leased','delivered','dead_letter')),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    leased_until    TIMESTAMPTZ,
    delivered_at    TIMESTAMPTZ,
    last_error_code VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS aegis_outbox_ready_idx
    ON aegis_alert_outbox(available_at, outbox_id)
    WHERE status IN ('pending','leased');

-- Append-only operational audit metadata. Never put bearer tokens or raw payloads here.
CREATE TABLE IF NOT EXISTS aegis_audit_events (
    audit_id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_source_id VARCHAR(64) REFERENCES aegis_connectors(source_id),
    action          VARCHAR(80) NOT NULL,
    object_ref      VARCHAR(128),
    outcome         VARCHAR(24) NOT NULL,
    request_id      VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS aegis_audit_events_recent_idx
    ON aegis_audit_events(occurred_at DESC);

INSERT INTO aegis_schema_migrations(version, description)
VALUES (1, 'Durable monitor storage and per-connector identity foundation')
ON CONFLICT (version) DO NOTHING;

COMMIT;
