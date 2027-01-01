BEGIN;
CREATE SCHEMA dc;
REVOKE ALL ON SCHEMA dc FROM PUBLIC;

CREATE TABLE dc.facility (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, facility_id)
);

CREATE TABLE dc.gateway_identity (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    fingerprint text NOT NULL UNIQUE CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, gateway_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

CREATE FUNCTION dc.resolve_gateway(cert_fingerprint text)
RETURNS TABLE (tenant_id uuid, facility_id uuid, gateway_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT g.tenant_id, g.facility_id, g.gateway_id
    FROM dc.gateway_identity AS g
    WHERE g.fingerprint = cert_fingerprint AND g.revoked_at IS NULL
    FOR SHARE
$$;
REVOKE ALL ON FUNCTION dc.resolve_gateway(text) FROM PUBLIC;

CREATE TABLE dc.assignment (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    active boolean NOT NULL,
    expected_sequence bigint NOT NULL DEFAULT 1 CHECK (expected_sequence > 0),
    PRIMARY KEY (tenant_id, assignment_id, generation),
    UNIQUE (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id, gateway_id) REFERENCES dc.gateway_identity
);
CREATE UNIQUE INDEX assignment_active_device ON dc.assignment (tenant_id, facility_id, device_id)
    WHERE active;
CREATE INDEX assignment_gateway ON dc.assignment (tenant_id, facility_id, gateway_id) WHERE active;

CREATE TABLE dc.raw_record (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_lock text NOT NULL,
    envelope jsonb NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 65536),
    PRIMARY KEY (tenant_id, raw_id),
    UNIQUE (tenant_id, facility_id, raw_id),
    UNIQUE (tenant_id, assignment_id, generation, sequence),
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
);

CREATE TABLE dc.receipt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    received_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, raw_id),
    UNIQUE (tenant_id, receipt_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.raw_record (tenant_id, facility_id, raw_id)
);

CREATE TABLE dc.parse_job (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'LEASED', 'DONE', 'HELD')),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_expires_at timestamptz,
    PRIMARY KEY (tenant_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.raw_record (tenant_id, facility_id, raw_id),
    CHECK ((state = 'LEASED') = (lease_token IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE INDEX parse_job_due ON dc.parse_job (tenant_id, facility_id, state, due_at);

CREATE TABLE dc.audit (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    audit_id uuid NOT NULL DEFAULT gen_random_uuid(),
    actor_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    code text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, audit_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

CREATE TABLE dc.heartbeat (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    safe_sample jsonb NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, gateway_id),
    FOREIGN KEY (tenant_id, facility_id, gateway_id) REFERENCES dc.gateway_identity
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['assignment', 'raw_record', 'receipt', 'parse_job', 'audit', 'heartbeat']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY tenant_facility ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
END $$;

GRANT USAGE ON SCHEMA dc TO dc_ingress;
GRANT EXECUTE ON FUNCTION dc.resolve_gateway(text) TO dc_ingress;
GRANT SELECT, UPDATE (expected_sequence) ON dc.assignment TO dc_ingress;
GRANT SELECT, INSERT ON dc.raw_record, dc.receipt TO dc_ingress;
GRANT INSERT ON dc.parse_job, dc.audit TO dc_ingress;
GRANT SELECT, INSERT, UPDATE ON dc.heartbeat TO dc_ingress;

COMMIT;
