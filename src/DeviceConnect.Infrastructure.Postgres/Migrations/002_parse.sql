BEGIN;

CREATE TABLE dc.worker_scope_grant (
    worker_name name NOT NULL,
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    PRIMARY KEY (worker_name, tenant_id, facility_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

CREATE FUNCTION dc.worker_has_scope(scope_tenant uuid, scope_facility uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.worker_scope_grant
        WHERE worker_name = session_user
          AND tenant_id = scope_tenant AND facility_id = scope_facility
    )
$$;
REVOKE ALL ON FUNCTION dc.worker_has_scope(uuid, uuid) FROM PUBLIC;

CREATE TABLE dc.profile_lock (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    plugin_id text NOT NULL CHECK (plugin_id = 'dc.parser.sim-line'),
    package_version text NOT NULL CHECK (package_version ~ '^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'),
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    parser_package_sha256 text NOT NULL CHECK (parser_package_sha256 ~ '^[0-9a-f]{64}$'),
    mapping_version text NOT NULL CHECK (mapping_version = '1.0.0'),
    context_issuer text NOT NULL CHECK (context_issuer = 'urn:dc:demo:order'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

ALTER TABLE dc.parse_job
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    ADD COLUMN failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    ADD COLUMN lease_started_at timestamptz,
    ADD COLUMN outcome_code text CHECK (outcome_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    ADD COLUMN candidate_attempt_id uuid;
ALTER TABLE dc.parse_job
    ADD CONSTRAINT parse_job_lease_started CHECK ((state = 'LEASED') = (lease_started_at IS NOT NULL));

CREATE TABLE dc.parse_attempt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    attempt_number integer NOT NULL CHECK (attempt_number > 0),
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    manifest_sha256 text CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    parser_package_sha256 text CHECK (parser_package_sha256 ~ '^[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('PARSED', 'HELD', 'RETRY', 'EXPIRED')),
    reason text NOT NULL CHECK (reason ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    started_at timestamptz NOT NULL,
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, raw_id, attempt_id),
    UNIQUE (tenant_id, facility_id, raw_id, attempt_number),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.raw_record (tenant_id, facility_id, raw_id)
);

CREATE TABLE dc.parse_candidate (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    context_issuer text NOT NULL CHECK (context_issuer = 'urn:dc:demo:order'),
    context_identifier text COLLATE "C" NOT NULL CHECK (context_identifier ~ '^[A-Za-z0-9._-]{0,64}$'),
    source_message_id text COLLATE "C" NOT NULL CHECK (source_message_id ~ '^[A-Z0-9._-]{1,64}$'),
    source_status text NOT NULL CHECK (source_status = 'not-supplied'),
    right_value text NOT NULL CHECK (right_value ~ '^[0-9]{1,6}(\.[0-9]{1,6})?$'),
    left_value text NOT NULL CHECK (left_value ~ '^[0-9]{1,6}(\.[0-9]{1,6})?$'),
    output_sha256 text NOT NULL CHECK (output_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, facility_id, raw_id, attempt_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id, attempt_id) REFERENCES dc.parse_attempt
);

ALTER TABLE dc.parse_job ADD CONSTRAINT parse_job_current_candidate
    FOREIGN KEY (tenant_id, facility_id, raw_id, candidate_attempt_id) REFERENCES dc.parse_candidate;

ALTER TABLE dc.raw_record ADD CONSTRAINT raw_record_source_lane
    UNIQUE (tenant_id, facility_id, assignment_id, generation, raw_id);

CREATE TABLE dc.source_message (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    source_message_id text COLLATE "C" NOT NULL CHECK (source_message_id ~ '^[A-Z0-9._-]{1,64}$'),
    first_raw_id uuid NOT NULL,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    conflicted_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, assignment_id, generation, source_message_id),
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, first_raw_id)
        REFERENCES dc.raw_record (tenant_id, facility_id, assignment_id, generation, raw_id)
);

CREATE INDEX parse_job_expired
    ON dc.parse_job (tenant_id, facility_id, lease_expires_at) WHERE state = 'LEASED';

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['profile_lock', 'parse_attempt', 'parse_candidate', 'source_message']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY tenant_facility ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
    FOREACH scoped_table IN ARRAY ARRAY['raw_record', 'parse_job', 'audit', 'profile_lock', 'parse_attempt', 'parse_candidate', 'source_message']
    LOOP
        EXECUTE format(
            'CREATE POLICY worker_identity_scope ON dc.%I AS RESTRICTIVE TO dc_worker
             USING (dc.worker_has_scope(tenant_id, facility_id))', scoped_table);
    END LOOP;
END $$;

GRANT USAGE ON SCHEMA dc TO dc_worker;
GRANT EXECUTE ON FUNCTION dc.worker_has_scope(uuid, uuid) TO dc_worker;
GRANT SELECT ON dc.raw_record, dc.profile_lock TO dc_worker;
GRANT SELECT, UPDATE (state, due_at, lease_token, lease_expires_at, lease_started_at, attempt_count, failed_attempts,
    outcome_code, candidate_attempt_id) ON dc.parse_job TO dc_worker;
GRANT SELECT, INSERT ON dc.parse_attempt, dc.parse_candidate, dc.source_message TO dc_worker;
GRANT UPDATE (conflicted_at) ON dc.source_message TO dc_worker;
GRANT INSERT ON dc.audit TO dc_worker;

COMMIT;
