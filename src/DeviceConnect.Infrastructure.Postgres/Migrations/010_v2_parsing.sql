BEGIN;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dc_capture_worker') THEN
        CREATE ROLE dc_capture_worker NOLOGIN NOBYPASSRLS;
    END IF;
END $$;

ALTER TABLE dc.profile_lock
    DROP CONSTRAINT profile_lock_plugin_id_check,
    DROP CONSTRAINT profile_lock_mapping_version_check,
    DROP CONSTRAINT profile_lock_context_issuer_check,
    ADD CONSTRAINT profile_lock_approved_parser_kind CHECK (
        (plugin_id = 'dc.parser.sim-line' AND mapping_version = '1.0.0' AND context_issuer = 'urn:dc:demo:order')
        OR (plugin_id = 'dc.parser.sim-capture' AND mapping_version = '2.0.0'
            AND package_version ~ '^2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'
            AND length(context_issuer) BETWEEN 1 AND 256)
    );

CREATE TABLE dc.capture_parse_profile (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    plugin_id text NOT NULL CHECK (plugin_id = 'dc.parser.sim-capture'),
    package_version text NOT NULL CHECK (package_version ~ '^2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'),
    parser_manifest_sha256 text NOT NULL CHECK (parser_manifest_sha256 ~ '^[0-9a-f]{64}$'),
    parser_package_sha256 text NOT NULL CHECK (parser_package_sha256 ~ '^[0-9a-f]{64}$'),
    mapping_version text NOT NULL CHECK (mapping_version = '2.0.0'),
    context_issuer text COLLATE "C" NOT NULL CHECK (length(context_issuer) BETWEEN 1 AND 256),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id, profile_lock) REFERENCES dc.profile_lock
);

ALTER TABLE dc.capture_parse_job
    DROP CONSTRAINT capture_parse_job_state_check,
    ADD CONSTRAINT capture_parse_job_state_check CHECK (state IN ('PENDING','LEASED','DONE','HELD')),
    ADD COLUMN due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN lease_token uuid,
    ADD COLUMN lease_started_at timestamptz,
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN lease_manifest_sha256 text CHECK (lease_manifest_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN lease_package_sha256 text CHECK (lease_package_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN lease_mapping_version text CHECK (lease_mapping_version = '2.0.0'),
    ADD COLUMN lease_package_version text CHECK (lease_package_version ~ '^2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'),
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    ADD COLUMN failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    ADD COLUMN candidate_attempt_id uuid,
    ADD CONSTRAINT capture_parse_job_lease_check CHECK (
        (state = 'LEASED' AND lease_token IS NOT NULL AND lease_started_at IS NOT NULL AND lease_expires_at > lease_started_at
            AND lease_expires_at IS NOT NULL)
        OR (state <> 'LEASED' AND lease_token IS NULL AND lease_started_at IS NULL AND lease_expires_at IS NULL)
    ),
    ADD CONSTRAINT capture_parse_lease_package_check CHECK (
        (lease_manifest_sha256 IS NULL AND lease_package_sha256 IS NULL AND lease_mapping_version IS NULL AND lease_package_version IS NULL)
        OR (state = 'LEASED' AND lease_manifest_sha256 IS NOT NULL AND lease_package_sha256 IS NOT NULL
            AND lease_mapping_version IS NOT NULL AND lease_package_version IS NOT NULL)
    );

CREATE INDEX capture_parse_job_pending ON dc.capture_parse_job (tenant_id, facility_id, due_at, raw_id)
    WHERE state = 'PENDING';
CREATE INDEX capture_parse_job_leased ON dc.capture_parse_job (tenant_id, facility_id, lease_expires_at, raw_id)
    WHERE state = 'LEASED';

CREATE TABLE dc.capture_parse_attempt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    attempt_number integer NOT NULL CHECK (attempt_number > 0),
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    parser_manifest_sha256 text CHECK (parser_manifest_sha256 ~ '^[0-9a-f]{64}$'),
    parser_package_sha256 text CHECK (parser_package_sha256 ~ '^[0-9a-f]{64}$'),
    mapping_version text CHECK (mapping_version = '2.0.0'),
    parser_package_version text CHECK (parser_package_version ~ '^2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'),
    status text NOT NULL CHECK (status IN ('PARSED','HELD','RETRY','EXPIRED')),
    reason text NOT NULL CHECK (reason ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    started_at timestamptz NOT NULL,
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, raw_id, attempt_id),
    UNIQUE (tenant_id, facility_id, raw_id, attempt_number),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.captured_raw,
    CHECK ((parser_manifest_sha256 IS NULL AND parser_package_sha256 IS NULL AND mapping_version IS NULL AND parser_package_version IS NULL) OR
           (parser_manifest_sha256 IS NOT NULL AND parser_package_sha256 IS NOT NULL AND mapping_version IS NOT NULL
                AND parser_package_version IS NOT NULL))
);

CREATE TABLE dc.capture_parse_candidate (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    mode text NOT NULL CHECK (mode IN ('ON_DEMAND','UNSOLICITED')),
    command_id uuid,
    session_id uuid NOT NULL,
    context_id uuid NOT NULL,
    issuance_id uuid NOT NULL,
    context_version integer NOT NULL CHECK (context_version > 0),
    context_issuer text COLLATE "C" NOT NULL CHECK (length(context_issuer) BETWEEN 1 AND 256),
    correlation_sha256 text NOT NULL CHECK (correlation_sha256 ~ '^[0-9a-f]{64}$'),
    source_message_id text COLLATE "C" NOT NULL CHECK (source_message_id ~ '^[A-Z0-9._-]{1,64}$'),
    source_status text NOT NULL CHECK (source_status IN ('FINAL','PRELIMINARY','CORRECTED','QC')),
    right_lexeme text NOT NULL CHECK (right_lexeme ~ '^[0-9]{1,6}(\.[0-9]{1,6})?$'),
    left_lexeme text NOT NULL CHECK (left_lexeme ~ '^[0-9]{1,6}(\.[0-9]{1,6})?$'),
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    source_captured_at_utc text,
    gateway_received_at_utc text NOT NULL,
    cloud_received_at timestamptz NOT NULL,
    receipt_id uuid NOT NULL,
    output_sha256 text NOT NULL CHECK (output_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, facility_id, raw_id, attempt_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id, attempt_id) REFERENCES dc.capture_parse_attempt,
    FOREIGN KEY (tenant_id, facility_id, session_id) REFERENCES dc.capture_session,
    FOREIGN KEY (tenant_id, facility_id, context_id, context_version) REFERENCES dc.context_issuance_version,
    FOREIGN KEY (tenant_id, facility_id, command_id) REFERENCES dc.capture_command,
    CHECK ((mode = 'ON_DEMAND' AND command_id IS NOT NULL AND source_status = 'FINAL')
        OR (mode = 'UNSOLICITED' AND command_id IS NULL))
);

ALTER TABLE dc.capture_parse_job ADD CONSTRAINT capture_parse_job_current_candidate
    FOREIGN KEY (tenant_id, facility_id, raw_id, candidate_attempt_id) REFERENCES dc.capture_parse_candidate;

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['capture_parse_profile','capture_parse_attempt','capture_parse_candidate']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY capture_parse_scope ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;

    FOREACH scoped_table IN ARRAY ARRAY['capture_parse_profile','capture_parse_attempt','capture_parse_candidate',
        'capture_parse_job','profile_lock','captured_raw','raw_evidence_identity','context_issuance','context_issuance_version',
        'capture_evidence','capture_command','audit']
    LOOP
        EXECUTE format(
            'CREATE POLICY capture_worker_identity_scope ON dc.%I AS RESTRICTIVE TO dc_capture_worker
             USING (dc.worker_has_scope(tenant_id, facility_id))', scoped_table);
    END LOOP;
END $$;

GRANT USAGE ON SCHEMA dc TO dc_capture_worker;
GRANT EXECUTE ON FUNCTION dc.worker_has_scope(uuid, uuid) TO dc_capture_worker;
GRANT SELECT ON dc.raw_evidence_identity, dc.captured_raw, dc.capture_parse_profile, dc.profile_lock,
    dc.context_issuance, dc.context_issuance_version, dc.capture_evidence, dc.capture_command TO dc_capture_worker;
GRANT SELECT, UPDATE (state, outcome_code, due_at, lease_token, lease_started_at, lease_expires_at,
    lease_manifest_sha256, lease_package_sha256, lease_mapping_version, lease_package_version,
    attempt_count, failed_attempts, candidate_attempt_id) ON dc.capture_parse_job TO dc_capture_worker;
GRANT SELECT, INSERT ON dc.capture_parse_attempt, dc.capture_parse_candidate TO dc_capture_worker;
GRANT INSERT ON dc.audit TO dc_capture_worker;
GRANT SELECT ON dc.capture_parse_attempt, dc.capture_parse_candidate, dc.capture_parse_profile TO dc_control;

COMMIT;
