BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dc_artifact_worker') THEN
        CREATE ROLE dc_artifact_worker NOLOGIN NOBYPASSRLS;
    END IF;
END
$$;

CREATE TABLE dc.raw_evidence_identity (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    sequence bigint NOT NULL CHECK (sequence > 0),
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    protocol text NOT NULL CHECK (protocol IN ('RAW_V1', 'ARTIFACT_V2')),
    PRIMARY KEY (tenant_id, raw_id),
    UNIQUE (tenant_id, facility_id, raw_id),
    UNIQUE (tenant_id, assignment_id, generation, sequence),
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
);
LOCK TABLE dc.raw_record IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO dc.raw_evidence_identity (
    tenant_id, facility_id, raw_id, assignment_id, generation, sequence, gateway_id, device_id, profile_lock, protocol
)
SELECT tenant_id, facility_id, raw_id, assignment_id, generation, sequence, gateway_id, device_id, profile_lock, 'RAW_V1'
FROM dc.raw_record;

CREATE TABLE dc.artifact_quota (
    tenant_id uuid PRIMARY KEY,
    byte_limit bigint NOT NULL CHECK (byte_limit BETWEEN 1 AND 1099511627776),
    upload_limit integer NOT NULL CHECK (upload_limit BETWEEN 1 AND 64),
    reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    retained_bytes bigint NOT NULL DEFAULT 0 CHECK (retained_bytes >= 0),
    active_uploads integer NOT NULL DEFAULT 0 CHECK (active_uploads >= 0),
    CHECK (reserved_bytes + retained_bytes <= byte_limit),
    CHECK (active_uploads <= upload_limit)
);

CREATE TABLE dc.artifact_upload (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    upload_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    sequence bigint NOT NULL CHECK (sequence > 0),
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    envelope jsonb NOT NULL,
    byte_length bigint NOT NULL CHECK (byte_length BETWEEN 1 AND 268435456),
    artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    media_type text NOT NULL,
    object_epoch uuid NOT NULL,
    state text NOT NULL DEFAULT 'OPEN' CHECK (state IN ('OPEN', 'FINALIZING', 'COMMITTED', 'ABORTED', 'EXPIRED')),
    reserved_charge bigint NOT NULL CHECK (reserved_charge BETWEEN 0 AND 536870912),
    expires_at timestamptz(3) NOT NULL,
    completion_token uuid,
    completion_until timestamptz(3),
    manifest_sha256 text CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    cleaned_at timestamptz(3),
    PRIMARY KEY (tenant_id, facility_id, upload_id),
    UNIQUE (tenant_id, raw_id),
    UNIQUE (tenant_id, facility_id, raw_id, upload_id),
    FOREIGN KEY (tenant_id) REFERENCES dc.artifact_quota,
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    CHECK ((state = 'FINALIZING') = (completion_token IS NOT NULL AND completion_until IS NOT NULL)),
    CHECK (state NOT IN ('FINALIZING', 'COMMITTED') OR manifest_sha256 IS NOT NULL)
);
CREATE UNIQUE INDEX artifact_one_head_reservation ON dc.artifact_upload (tenant_id, assignment_id, generation)
    WHERE state IN ('OPEN', 'FINALIZING');
CREATE INDEX artifact_upload_expiry ON dc.artifact_upload (tenant_id, facility_id, expires_at)
    WHERE state IN ('OPEN', 'FINALIZING');

CREATE TABLE dc.artifact_part (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    upload_id uuid NOT NULL,
    object_epoch uuid NOT NULL,
    part_number integer NOT NULL CHECK (part_number BETWEEN 1 AND 52),
    byte_length integer NOT NULL CHECK (byte_length BETWEEN 1 AND 5242880),
    part_sha256 text NOT NULL CHECK (part_sha256 ~ '^[0-9a-f]{64}$'),
    object_version text CHECK (
        char_length(object_version) BETWEEN 1 AND 1024 AND object_version <> 'null'
    ),
    PRIMARY KEY (tenant_id, facility_id, upload_id, object_epoch, part_number),
    FOREIGN KEY (tenant_id, facility_id, upload_id) REFERENCES dc.artifact_upload
);

CREATE TABLE dc.artifact_raw (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    upload_id uuid NOT NULL,
    object_key text NOT NULL UNIQUE CHECK (char_length(object_key) BETWEEN 1 AND 1024),
    object_version text NOT NULL CHECK (char_length(object_version) BETWEEN 1 AND 1024 AND object_version <> 'null'),
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, raw_id),
    UNIQUE (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.raw_evidence_identity (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id, upload_id) REFERENCES dc.artifact_upload (tenant_id, facility_id, raw_id, upload_id)
);

CREATE TABLE dc.artifact_receipt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    received_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, raw_id),
    UNIQUE (tenant_id, receipt_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.artifact_raw (tenant_id, facility_id, raw_id)
);

CREATE TABLE dc.artifact_scan_job (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'LEASED', 'CLEAN', 'HELD')),
    outcome_code text NOT NULL DEFAULT 'SCAN_PENDING' CHECK (outcome_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_until timestamptz,
    PRIMARY KEY (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.artifact_raw (tenant_id, facility_id, raw_id),
    CHECK ((state = 'LEASED') = (lease_token IS NOT NULL AND lease_until IS NOT NULL))
);
CREATE INDEX artifact_scan_due ON dc.artifact_scan_job (tenant_id, facility_id, due_at)
    WHERE state IN ('PENDING', 'LEASED');

CREATE TABLE dc.artifact_access_grant (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, actor_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.artifact_raw (tenant_id, facility_id, raw_id)
);

CREATE TABLE dc.artifact_cleanup (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    upload_id uuid NOT NULL,
    object_epoch uuid NOT NULL,
    due_at timestamptz NOT NULL,
    lease_token uuid,
    lease_until timestamptz,
    cleaned_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, upload_id, object_epoch),
    FOREIGN KEY (tenant_id, facility_id, upload_id) REFERENCES dc.artifact_upload,
    CHECK ((lease_token IS NULL) = (lease_until IS NULL))
);
CREATE INDEX artifact_cleanup_due ON dc.artifact_cleanup (tenant_id, facility_id, due_at);

DO $$
DECLARE scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['raw_evidence_identity', 'artifact_upload', 'artifact_part', 'artifact_raw',
        'artifact_receipt', 'artifact_scan_job', 'artifact_access_grant', 'artifact_cleanup']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY tenant_facility ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid
                AND facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
    FOREACH scoped_table IN ARRAY ARRAY['artifact_upload', 'artifact_part', 'artifact_raw', 'artifact_receipt',
        'artifact_scan_job', 'artifact_cleanup', 'audit']
    LOOP
        EXECUTE format(
            'CREATE POLICY artifact_worker_scope ON dc.%I AS RESTRICTIVE TO dc_artifact_worker
                USING (dc.worker_has_scope(tenant_id, facility_id))', scoped_table);
    END LOOP;
END
$$;

ALTER TABLE dc.artifact_quota ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.artifact_quota FORCE ROW LEVEL SECURITY;
CREATE POLICY artifact_quota_tenant ON dc.artifact_quota USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid
);
CREATE POLICY artifact_quota_worker_scope ON dc.artifact_quota AS RESTRICTIVE TO dc_artifact_worker USING (
    dc.worker_has_scope(tenant_id, nullif(current_setting('dc.facility_id', true), '')::uuid)
);

CREATE FUNCTION dc.guard_v1_evidence()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM dc.artifact_upload u
        WHERE u.tenant_id = NEW.tenant_id AND u.facility_id = NEW.facility_id
            AND u.assignment_id = NEW.assignment_id AND u.generation = NEW.generation
            AND u.sequence = NEW.sequence AND u.state IN ('OPEN', 'FINALIZING') AND u.expires_at > clock_timestamp()
    ) THEN
        RAISE EXCEPTION 'Artifact upload reserves the acquisition head.' USING ERRCODE = 'DA001';
    END IF;

    IF EXISTS (
        SELECT 1 FROM dc.raw_evidence_identity e
        WHERE (e.tenant_id, e.facility_id, e.raw_id, e.gateway_id) =
            (NEW.tenant_id, NEW.facility_id, NEW.raw_id, NEW.gateway_id) AND e.protocol = 'ARTIFACT_V2'
    ) THEN
        RAISE EXCEPTION 'Raw identity already references a V2 artifact.' USING ERRCODE = 'DA002';
    END IF;

    INSERT INTO dc.raw_evidence_identity (
        tenant_id, facility_id, raw_id, assignment_id, generation, sequence, gateway_id, device_id, profile_lock, protocol
    ) VALUES (
        NEW.tenant_id, NEW.facility_id, NEW.raw_id, NEW.assignment_id, NEW.generation, NEW.sequence, NEW.gateway_id,
        NEW.device_id, NEW.profile_lock, 'RAW_V1'
    );
    RETURN NEW;
EXCEPTION WHEN unique_violation THEN
    -- Keep the existing V1 scoped lookup and its non-disclosure behavior for competing identities.
    RAISE EXCEPTION 'Raw identity already exists.' USING ERRCODE = '23505', CONSTRAINT = 'raw_record_pkey';
END
$$;
REVOKE ALL ON FUNCTION dc.guard_v1_evidence() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.guard_v1_evidence() TO dc_ingress;
CREATE TRIGGER guard_v1_evidence BEFORE INSERT ON dc.raw_record FOR EACH ROW EXECUTE FUNCTION dc.guard_v1_evidence();

GRANT SELECT, INSERT ON dc.raw_evidence_identity, dc.artifact_upload, dc.artifact_part,
    dc.artifact_raw, dc.artifact_receipt TO dc_ingress;
GRANT SELECT ON dc.artifact_quota TO dc_ingress;
GRANT UPDATE (reserved_bytes, retained_bytes, active_uploads) ON dc.artifact_quota TO dc_ingress;
GRANT UPDATE (object_epoch, state, reserved_charge, expires_at, completion_token, completion_until,
    manifest_sha256, cleaned_at) ON dc.artifact_upload TO dc_ingress;
GRANT UPDATE (object_version) ON dc.artifact_part TO dc_ingress;
GRANT INSERT ON dc.artifact_scan_job, dc.artifact_cleanup TO dc_ingress;

GRANT USAGE ON SCHEMA dc TO dc_artifact_worker;
GRANT EXECUTE ON FUNCTION dc.worker_has_scope(uuid, uuid) TO dc_artifact_worker;
GRANT SELECT ON dc.artifact_upload, dc.artifact_part, dc.artifact_raw, dc.artifact_receipt, dc.artifact_quota TO dc_artifact_worker;
GRANT SELECT, INSERT ON dc.artifact_cleanup TO dc_artifact_worker;
GRANT SELECT, UPDATE (state, outcome_code, attempt_count, due_at, lease_token, lease_until)
    ON dc.artifact_scan_job TO dc_artifact_worker;
GRANT UPDATE (state, reserved_charge, completion_token, completion_until, cleaned_at) ON dc.artifact_upload TO dc_artifact_worker;
GRANT UPDATE (lease_token, lease_until, cleaned_at, due_at) ON dc.artifact_cleanup TO dc_artifact_worker;
GRANT UPDATE (reserved_bytes, active_uploads) ON dc.artifact_quota TO dc_artifact_worker;
GRANT INSERT ON dc.audit TO dc_artifact_worker;

GRANT SELECT ON dc.artifact_raw, dc.artifact_upload, dc.artifact_scan_job, dc.artifact_access_grant TO dc_control;
COMMIT;
