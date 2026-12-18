-- AEGIS append-only hash-chained audit ledger (PostgreSQL 13+).
-- Schema only: no runtime integration, credentials, database, or deployment.
BEGIN;

CREATE TABLE IF NOT EXISTS aegis_audit_chain (
    sequence        BIGINT PRIMARY KEY CHECK (sequence > 0),
    occurred_at     TIMESTAMPTZ NOT NULL,
    actor_ref       VARCHAR(128),
    event_type      VARCHAR(128) NOT NULL
                    CHECK (event_type ~ '^[A-Za-z0-9._:-]{1,128}$'),
    object_ref      VARCHAR(128),
    outcome         VARCHAR(128) NOT NULL
                    CHECK (outcome ~ '^[A-Za-z0-9._:-]{1,128}$'),
    request_id      VARCHAR(128),
    previous_hash   CHAR(64) NOT NULL
                    CHECK (previous_hash ~ '^[0-9a-f]{64}$'),
    entry_hash      CHAR(64) NOT NULL UNIQUE
                    CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT aegis_audit_chain_actor_ref_check
        CHECK (actor_ref IS NULL OR actor_ref ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT aegis_audit_chain_object_ref_check
        CHECK (object_ref IS NULL OR object_ref ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT aegis_audit_chain_request_id_check
        CHECK (request_id IS NULL OR request_id ~ '^[A-Za-z0-9._:-]{1,128}$')
);

CREATE INDEX IF NOT EXISTS aegis_audit_chain_time_idx
    ON aegis_audit_chain(occurred_at DESC);

-- Prevent ordinary application roles from editing or deleting prior evidence.
-- A database owner/superuser can still bypass or alter triggers; externally
-- anchor periodic chain heads and protect backups to detect privileged tampering.
CREATE OR REPLACE FUNCTION aegis_reject_audit_chain_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'AEGIS audit chain is append-only';
END;
$$;

DROP TRIGGER IF EXISTS aegis_audit_chain_no_update ON aegis_audit_chain;
CREATE TRIGGER aegis_audit_chain_no_update
    BEFORE UPDATE ON aegis_audit_chain
    FOR EACH ROW EXECUTE FUNCTION aegis_reject_audit_chain_mutation();

DROP TRIGGER IF EXISTS aegis_audit_chain_no_delete ON aegis_audit_chain;
CREATE TRIGGER aegis_audit_chain_no_delete
    BEFORE DELETE ON aegis_audit_chain
    FOR EACH ROW EXECUTE FUNCTION aegis_reject_audit_chain_mutation();

COMMIT;
