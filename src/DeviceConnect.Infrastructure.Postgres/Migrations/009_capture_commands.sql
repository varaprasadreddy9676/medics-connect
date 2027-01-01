BEGIN;

CREATE TABLE dc.capture_capability_grant (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    profile_lock text NOT NULL,
    device_id uuid NOT NULL,
    capability text NOT NULL CHECK (capability IN ('REFERENCE_ACQUIRE','REFERENCE_RECEIVE')),
    disabled_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, profile_lock, device_id, capability),
    FOREIGN KEY (tenant_id, facility_id, profile_lock) REFERENCES dc.profile_lock
);

CREATE TABLE dc.capture_session (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    session_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL,
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_lock text NOT NULL,
    grant_sha256 text NOT NULL,
    lease_until timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, session_id),
    UNIQUE (tenant_id, facility_id, session_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id, grant_sha256) REFERENCES dc.authorized_ownership_grant (tenant_id, facility_id, grant_sha256)
);

CREATE TABLE dc.capture_command (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    command_id uuid NOT NULL,
    session_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL,
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_lock text NOT NULL,
    context_id uuid NOT NULL,
    context_version integer NOT NULL CHECK (context_version > 0),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8192),
    signature bytea NOT NULL CHECK (octet_length(signature) BETWEEN 256 AND 32768),
    requested_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL CHECK (deadline_at > requested_at AND deadline_at <= requested_at + interval '5 minutes'),
    state text NOT NULL CHECK (state IN ('REQUESTED','ACCEPTED','ARMED','EXECUTING','COMPLETED',
        'EXPIRED','FAILED','UNCERTAIN','CANCELLED')),
    version integer NOT NULL CHECK (version > 0),
    PRIMARY KEY (tenant_id, facility_id, command_id),
    FOREIGN KEY (tenant_id, facility_id, context_id, context_version) REFERENCES dc.context_issuance_version,
    FOREIGN KEY (tenant_id, facility_id, session_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.capture_session (tenant_id, facility_id, session_id, assignment_id, generation, gateway_id, device_id, profile_lock)
);
CREATE INDEX capture_session_pending ON dc.capture_command (tenant_id, facility_id, session_id, state, deadline_at);

CREATE TABLE dc.capture_command_event (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    command_id uuid NOT NULL,
    event_id uuid NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    state text NOT NULL CHECK (state IN ('REQUESTED','ACCEPTED','ARMED','EXECUTING','COMPLETED',
        'EXPIRED','FAILED','UNCERTAIN','CANCELLED')),
    reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    actor_id uuid NOT NULL,
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, facility_id, command_id, event_id),
    UNIQUE (tenant_id, facility_id, command_id, version, state),
    FOREIGN KEY (tenant_id, facility_id, command_id) REFERENCES dc.capture_command
);

ALTER TABLE dc.capture_command ADD FOREIGN KEY (tenant_id, facility_id, command_id, version, state)
    REFERENCES dc.capture_command_event (tenant_id, facility_id, command_id, version, state) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE dc.raw_evidence_identity DROP CONSTRAINT raw_evidence_identity_protocol_check;
ALTER TABLE dc.raw_evidence_identity ADD CHECK (protocol IN ('RAW_V1','ARTIFACT_V2','CAPTURE_V2'));

CREATE TABLE dc.captured_raw (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    command_id uuid,
    session_id uuid NOT NULL,
    context_id uuid NOT NULL,
    context_version integer NOT NULL,
    source_message_id text COLLATE "C" NOT NULL CHECK (source_message_id ~ '^[A-Z0-9._-]{1,64}$'),
    envelope jsonb NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 65536),
    receipt_id uuid NOT NULL,
    received_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, raw_id),
    UNIQUE (tenant_id, facility_id, receipt_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.raw_evidence_identity (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, command_id) REFERENCES dc.capture_command,
    FOREIGN KEY (tenant_id, facility_id, session_id) REFERENCES dc.capture_session,
    FOREIGN KEY (tenant_id, facility_id, context_id, context_version) REFERENCES dc.context_issuance_version
);
CREATE INDEX captured_raw_source ON dc.captured_raw (tenant_id, facility_id, session_id, source_message_id);

CREATE TABLE dc.capture_parse_job (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('PENDING','HELD')),
    outcome_code text CHECK (outcome_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.captured_raw
);

CREATE TABLE dc.capture_evidence (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    command_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    captured_at_utc text NOT NULL,
    correlation_sha256 text NOT NULL CHECK (correlation_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, facility_id, command_id),
    UNIQUE (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, command_id) REFERENCES dc.capture_command,
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.captured_raw (tenant_id, facility_id, raw_id)
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['capture_capability_grant','capture_session','capture_command',
        'capture_command_event','capture_evidence','captured_raw','capture_parse_job']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY capture_scope ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
END $$;

CREATE FUNCTION dc.capture_request_authority(scope_tenant uuid, scope_facility uuid, scoped_session uuid,
    scoped_assignment uuid, scoped_generation bigint, scoped_context uuid, scoped_issuance uuid, scoped_version integer)
RETURNS TABLE (gateway_id uuid, device_id uuid, profile_lock text, correlation_sha256 text,
    observed_at timestamptz, lease_deadline timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT s.gateway_id, s.device_id, s.profile_lock, c.correlation_sha256,
        clock_timestamp()::timestamptz(3), least(s.lease_until, owner.active_until)::timestamptz(3)
    FROM dc.capture_session s
    JOIN dc.assignment a ON (a.tenant_id, a.facility_id, a.assignment_id, a.generation) =
        (s.tenant_id, s.facility_id, s.assignment_id, s.generation)
    JOIN dc.authorized_ownership_grant owner ON (owner.tenant_id, owner.facility_id, owner.grant_sha256) =
        (s.tenant_id, s.facility_id, s.grant_sha256)
    JOIN dc.capture_capability_grant p ON (p.tenant_id, p.facility_id, p.profile_lock, p.device_id) =
        (s.tenant_id, s.facility_id, s.profile_lock, s.device_id)
    JOIN dc.profile_lock l ON (l.tenant_id, l.facility_id, l.profile_lock) =
        (s.tenant_id, s.facility_id, s.profile_lock)
    JOIN dc.context_issuance c ON (c.tenant_id,c.facility_id,c.context_id) = (s.tenant_id,s.facility_id,scoped_context)
    WHERE scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
        AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
        AND s.tenant_id = scope_tenant AND s.facility_id = scope_facility AND s.session_id = scoped_session
        AND s.assignment_id = scoped_assignment AND s.generation = scoped_generation
        AND a.active AND owner.revoked_at IS NULL AND l.revoked_at IS NULL
        AND owner.active_from <= clock_timestamp() AND owner.active_until > clock_timestamp()
        AND (owner.assignment_id, owner.generation, owner.gateway_id, owner.device_id, owner.profile_lock) =
            (s.assignment_id, s.generation, s.gateway_id, s.device_id, s.profile_lock)
        AND s.lease_until > clock_timestamp()
        AND p.disabled_at IS NULL AND p.capability = 'REFERENCE_ACQUIRE'
        AND c.issuance_id = scoped_issuance AND c.current_version = scoped_version AND c.current_state = 'ACTIVE'
    FOR SHARE OF s, a, owner, p, l, c
$$;
REVOKE ALL ON FUNCTION dc.capture_request_authority(uuid,uuid,uuid,uuid,bigint,uuid,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_approved_profile(uuid,uuid,text) TO dc_ingress;
GRANT EXECUTE ON FUNCTION dc.capture_request_authority(uuid,uuid,uuid,uuid,bigint,uuid,uuid,integer) TO dc_control;

GRANT SELECT ON dc.capture_capability_grant, dc.capture_session, dc.capture_evidence, dc.assignment,
    dc.captured_raw, dc.capture_parse_job TO dc_control;
GRANT SELECT, INSERT ON dc.capture_command, dc.capture_command_event TO dc_control;
GRANT SELECT ON dc.authorized_ownership_grant, dc.capture_capability_grant, dc.context_issuance,
    dc.context_issuance_version TO dc_ingress;
GRANT SELECT, INSERT ON dc.capture_session, dc.capture_command_event, dc.capture_evidence, dc.captured_raw,
    dc.capture_parse_job TO dc_ingress;
GRANT SELECT, UPDATE (state, version) ON dc.capture_command TO dc_ingress;
GRANT UPDATE (lease_until) ON dc.capture_session TO dc_ingress;

COMMIT;
