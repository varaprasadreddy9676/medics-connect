BEGIN;

CREATE TABLE dc.destination (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    enabled boolean NOT NULL,
    idempotent boolean NOT NULL,
    approved_origin text NOT NULL,
    key_id text NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, destination_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);
CREATE UNIQUE INDEX destination_one_active ON dc.destination(tenant_id, facility_id) WHERE enabled;

CREATE TABLE dc.control_principal (
    issuer text NOT NULL,
    subject text NOT NULL,
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    actor_kind text NOT NULL CHECK (actor_kind IN ('HUMAN', 'CONTEXT_CLIENT', 'DESTINATION_CLIENT')),
    allowed_scopes text[] NOT NULL,
    destination_id uuid,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (issuer, subject, tenant_id, facility_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility,
    FOREIGN KEY (tenant_id, facility_id, destination_id) REFERENCES dc.destination,
    CHECK ((actor_kind = 'DESTINATION_CLIENT') = (destination_id IS NOT NULL))
);

CREATE FUNCTION dc.resolve_principal(token_issuer text, token_subject text)
RETURNS TABLE (tenant_id uuid, facility_id uuid, actor_id uuid, actor_kind text, allowed_scopes text[], destination_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT p.tenant_id, p.facility_id, p.actor_id, p.actor_kind, p.allowed_scopes, p.destination_id
    FROM dc.control_principal AS p
    WHERE p.issuer = token_issuer AND p.subject = token_subject AND p.active
    FOR SHARE
$$;
REVOKE ALL ON FUNCTION dc.resolve_principal(text,text) FROM PUBLIC;

CREATE FUNCTION dc.lock_approved_profile(scope_tenant uuid, scope_facility uuid, digest text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.profile_lock p
        WHERE scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
            AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
            AND p.tenant_id = scope_tenant AND p.facility_id = scope_facility
            AND p.profile_lock = digest AND p.revoked_at IS NULL
        FOR SHARE
    )
$$;
REVOKE ALL ON FUNCTION dc.lock_approved_profile(uuid,uuid,text) FROM PUBLIC;

CREATE TABLE dc.context_ref (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    context_id uuid NOT NULL,
    issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 256),
    identifier text COLLATE "C" NOT NULL CHECK (char_length(identifier) BETWEEN 1 AND 128),
    current_version integer NOT NULL CHECK (current_version > 0),
    PRIMARY KEY (tenant_id, facility_id, context_id),
    UNIQUE (tenant_id, facility_id, issuer, identifier),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

CREATE TABLE dc.context_version (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    context_id uuid NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    source_version bigint NOT NULL CHECK (source_version > 0),
    state text NOT NULL CHECK (state IN ('ACTIVE', 'CANCELLED')),
    reported_by uuid NOT NULL,
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, context_id, version),
    UNIQUE (tenant_id, facility_id, context_id, source_version),
    FOREIGN KEY (tenant_id, facility_id, context_id) REFERENCES dc.context_ref
);

ALTER TABLE dc.context_ref ADD FOREIGN KEY (tenant_id, facility_id, context_id, current_version)
    REFERENCES dc.context_version DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE dc.technical_decision (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    decision_id uuid NOT NULL,
    attempt_id uuid,
    context_id uuid,
    context_version integer,
    actor_id uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('ELIGIBLE', 'REJECTED')),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 512),
    decided_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, raw_id),
    UNIQUE (tenant_id, facility_id, decision_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.raw_record (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, context_id, context_version) REFERENCES dc.context_version,
    FOREIGN KEY (tenant_id, facility_id, raw_id, attempt_id) REFERENCES dc.parse_candidate,
    CHECK ((state = 'ELIGIBLE') = (context_id IS NOT NULL AND context_version IS NOT NULL AND attempt_id IS NOT NULL))
);

CREATE TABLE dc.result_revision (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision = 1),
    decision_id uuid NOT NULL,
    representation jsonb NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, result_id, revision),
    UNIQUE (tenant_id, facility_id, decision_id),
    FOREIGN KEY (tenant_id, facility_id, decision_id) REFERENCES dc.technical_decision (tenant_id, facility_id, decision_id)
);

CREATE TABLE dc.outbox (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    event_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL,
    event_type text NOT NULL,
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, event_id),
    UNIQUE (tenant_id, facility_id, result_id, revision, event_type),
    FOREIGN KEY (tenant_id, facility_id, result_id, revision) REFERENCES dc.result_revision
);

CREATE TABLE dc.delivery (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'LEASED', 'TRANSPORT_ACCEPTED',
        'APPLICATION_CONFIRMED', 'APPLICATION_REJECTED', 'UNCERTAIN', 'DEAD_LETTER')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_expires_at timestamptz,
    deadline_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '15 minutes',
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id) REFERENCES dc.destination,
    FOREIGN KEY (tenant_id, facility_id, event_id) REFERENCES dc.outbox,
    CHECK ((state = 'LEASED') = (lease_token IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE INDEX delivery_due ON dc.delivery(tenant_id, facility_id, state, due_at);

CREATE TABLE dc.consumer_receipt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('APPLICATION_CONFIRMED','APPLICATION_REJECTED','UNCERTAIN')),
    external_commit_ref text,
    reported_at timestamptz NOT NULL,
    received_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    body_digest text NOT NULL CHECK (body_digest ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id, receipt_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id) REFERENCES dc.delivery,
    CHECK (outcome <> 'APPLICATION_CONFIRMED' OR external_commit_ref IS NOT NULL)
);

CREATE TABLE dc.reprocess_request (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    request_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    previous_attempt_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    actor_id uuid NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 512),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, request_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id, previous_attempt_id) REFERENCES dc.parse_candidate,
    FOREIGN KEY (tenant_id, facility_id, profile_lock) REFERENCES dc.profile_lock
);

CREATE TABLE dc.mutation (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    operation text NOT NULL,
    idempotency_key text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 128),
    body_digest text NOT NULL CHECK (body_digest ~ '^[0-9a-f]{64}$'),
    response jsonb NOT NULL,
    response_status integer NOT NULL CHECK (response_status BETWEEN 200 AND 499),
    response_code text,
    CHECK ((response_status < 300) = (response_code IS NULL)),
    PRIMARY KEY (tenant_id, facility_id, actor_id, operation, idempotency_key),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['destination','context_ref','context_version','technical_decision',
        'result_revision','outbox','delivery','consumer_receipt','mutation','reprocess_request']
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

GRANT USAGE ON SCHEMA dc TO dc_control;
GRANT EXECUTE ON FUNCTION dc.resolve_principal(text,text), dc.lock_approved_profile(uuid,uuid,text) TO dc_control;
GRANT SELECT ON dc.raw_record, dc.receipt, dc.parse_job, dc.parse_candidate, dc.parse_attempt, dc.profile_lock, dc.destination TO dc_control;
GRANT INSERT ON dc.audit TO dc_control;
GRANT SELECT, INSERT ON dc.context_ref, dc.context_version, dc.technical_decision, dc.result_revision, dc.outbox,
    dc.delivery, dc.consumer_receipt, dc.mutation TO dc_control;
GRANT UPDATE (current_version) ON dc.context_ref TO dc_control;
GRANT UPDATE (state, due_at, failed_attempts) ON dc.parse_job TO dc_control;
GRANT INSERT ON dc.reprocess_request TO dc_control;
GRANT UPDATE (state, lease_token, lease_expires_at) ON dc.delivery TO dc_control;

COMMIT;
