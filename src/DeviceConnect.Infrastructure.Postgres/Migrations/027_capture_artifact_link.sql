BEGIN;

CREATE TABLE dc.capture_artifact_link (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    capture_raw_id uuid NOT NULL,
    command_id uuid NOT NULL,
    device_session_id uuid NOT NULL,
    issuance_id uuid NOT NULL,
    context_id uuid NOT NULL,
    context_version integer NOT NULL CHECK (context_version > 0),
    parse_attempt_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    device_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    artifact_raw_id uuid NOT NULL,
    upload_id uuid NOT NULL,
    artifact_receipt_id uuid NOT NULL,
    object_version text NOT NULL CHECK (char_length(object_version) BETWEEN 1 AND 1024 AND object_version <> 'null'),
    artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    artifact_manifest_sha256 text NOT NULL CHECK (artifact_manifest_sha256 ~ '^[0-9a-f]{64}$'),
    linked_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, capture_raw_id),
    UNIQUE (tenant_id, facility_id, artifact_raw_id),
    FOREIGN KEY (tenant_id, facility_id, capture_raw_id)
        REFERENCES dc.raw_evidence_identity (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, artifact_raw_id)
        REFERENCES dc.raw_evidence_identity (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, capture_raw_id)
        REFERENCES dc.captured_raw (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, command_id)
        REFERENCES dc.capture_command (tenant_id, facility_id, command_id),
    FOREIGN KEY (tenant_id, facility_id, device_session_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.capture_session (tenant_id, facility_id, session_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id, issuance_id)
        REFERENCES dc.context_issuance (tenant_id, facility_id, issuance_id),
    FOREIGN KEY (tenant_id, facility_id, context_id, context_version)
        REFERENCES dc.context_issuance_version (tenant_id, facility_id, context_id, version),
    FOREIGN KEY (tenant_id, facility_id, capture_raw_id, parse_attempt_id)
        REFERENCES dc.capture_parse_candidate (tenant_id, facility_id, raw_id, attempt_id),
    FOREIGN KEY (tenant_id, facility_id, artifact_raw_id, upload_id)
        REFERENCES dc.artifact_upload (tenant_id, facility_id, raw_id, upload_id),
    FOREIGN KEY (tenant_id, facility_id, artifact_raw_id)
        REFERENCES dc.artifact_raw (tenant_id, facility_id, raw_id),
    FOREIGN KEY (tenant_id, facility_id, artifact_raw_id)
        REFERENCES dc.artifact_receipt (tenant_id, facility_id, raw_id)
);

CREATE FUNCTION dc.keep_capture_artifact_link_immutable()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF OLD IS DISTINCT FROM NEW THEN
        RAISE EXCEPTION 'A captured artifact link is immutable.' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER capture_artifact_link_immutable
    BEFORE UPDATE ON dc.capture_artifact_link FOR EACH ROW
    EXECUTE FUNCTION dc.keep_capture_artifact_link_immutable();

ALTER TABLE dc.capture_artifact_link ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.capture_artifact_link FORCE ROW LEVEL SECURITY;
CREATE POLICY capture_artifact_link_scope ON dc.capture_artifact_link USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);

CREATE FUNCTION dc.link_capture_artifact(
    cert_fingerprint text,
    asserted_capture_raw uuid,
    asserted_command uuid,
    asserted_session uuid,
    asserted_issuance uuid,
    asserted_context uuid,
    asserted_context_version integer,
    asserted_gateway uuid,
    asserted_assignment uuid,
    asserted_generation bigint,
    asserted_device uuid,
    asserted_profile text,
    asserted_artifact_raw uuid,
    asserted_upload uuid,
    asserted_receipt uuid,
    asserted_artifact_sha256 text,
    asserted_manifest_sha256 text
)
RETURNS TABLE (outcome text, capture_raw_id uuid, artifact_raw_id uuid, linked_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    resolved_tenant uuid;
    resolved_facility uuid;
    resolved_gateway uuid;
    previous dc.capture_artifact_link%ROWTYPE;
    inserted_at timestamptz(3);
    selected_attempt uuid;
    selected_version text;
    collision_count integer;
    selected_attempt uuid;
    selected_version text;
BEGIN
    SELECT r.tenant_id, r.facility_id, r.gateway_id
    INTO resolved_tenant, resolved_facility, resolved_gateway
    FROM dc.resolve_gateway(cert_fingerprint) r;
    IF NOT FOUND OR resolved_tenant IS DISTINCT FROM nullif(current_setting('dc.tenant_id', true), '')::uuid
        OR resolved_facility IS DISTINCT FROM nullif(current_setting('dc.facility_id', true), '')::uuid
        OR resolved_gateway IS DISTINCT FROM asserted_gateway
        OR asserted_capture_raw IS NULL OR asserted_command IS NULL OR asserted_session IS NULL
        OR asserted_issuance IS NULL OR asserted_context IS NULL OR asserted_context_version <= 0
        OR asserted_assignment IS NULL OR asserted_generation <= 0 OR asserted_device IS NULL
        OR asserted_profile !~ '^[0-9a-f]{64}$' OR asserted_artifact_raw IS NULL OR asserted_upload IS NULL
        OR asserted_receipt IS NULL OR asserted_artifact_sha256 !~ '^[0-9a-f]{64}$'
        OR asserted_manifest_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN QUERY SELECT 'REFUSED'::text, asserted_capture_raw, asserted_artifact_raw, NULL::timestamptz;
        RETURN;
    END IF;

    SELECT * INTO previous FROM dc.capture_artifact_link link
    WHERE link.tenant_id = resolved_tenant AND link.facility_id = resolved_facility
        AND link.capture_raw_id = asserted_capture_raw
    FOR SHARE;
    IF FOUND THEN
        RETURN QUERY SELECT
            CASE WHEN ROW(previous.command_id, previous.device_session_id, previous.issuance_id,
                previous.context_id, previous.context_version, previous.gateway_id, previous.assignment_id,
                previous.generation, previous.device_id, previous.profile_lock, previous.artifact_raw_id,
                previous.upload_id, previous.artifact_receipt_id, previous.artifact_sha256,
                previous.artifact_manifest_sha256)
                IS NOT DISTINCT FROM ROW(asserted_command, asserted_session, asserted_issuance, asserted_context,
                asserted_context_version, asserted_gateway, asserted_assignment, asserted_generation, asserted_device,
                asserted_profile, asserted_artifact_raw, asserted_upload, asserted_receipt, asserted_artifact_sha256,
                asserted_manifest_sha256)
                THEN 'REPLAY' ELSE 'CONFLICT' END::text,
            previous.capture_raw_id, previous.artifact_raw_id, previous.linked_at;
        RETURN;
    END IF;

    SELECT candidate.attempt_id, artifact.object_version
    INTO selected_attempt, selected_version
    FROM dc.captured_raw captured
    JOIN dc.raw_evidence_identity capture_identity
        ON (capture_identity.tenant_id, capture_identity.facility_id, capture_identity.raw_id) =
           (captured.tenant_id, captured.facility_id, captured.raw_id)
    JOIN dc.capture_evidence evidence
        ON (evidence.tenant_id, evidence.facility_id, evidence.raw_id, evidence.command_id) =
           (captured.tenant_id, captured.facility_id, captured.raw_id, asserted_command)
    JOIN dc.capture_command command
        ON (command.tenant_id, command.facility_id, command.command_id) =
           (captured.tenant_id, captured.facility_id, asserted_command)
    JOIN dc.capture_session session
        ON (session.tenant_id, session.facility_id, session.session_id) =
           (captured.tenant_id, captured.facility_id, asserted_session)
    JOIN dc.capture_parse_job parse_job
        ON (parse_job.tenant_id, parse_job.facility_id, parse_job.raw_id) =
           (captured.tenant_id, captured.facility_id, captured.raw_id)
    JOIN dc.capture_parse_candidate candidate
        ON (candidate.tenant_id, candidate.facility_id, candidate.raw_id, candidate.attempt_id) =
           (parse_job.tenant_id, parse_job.facility_id, parse_job.raw_id, parse_job.candidate_attempt_id)
    JOIN dc.artifact_upload upload
        ON (upload.tenant_id, upload.facility_id, upload.upload_id, upload.raw_id) =
           (resolved_tenant, resolved_facility, asserted_upload, asserted_artifact_raw)
    JOIN dc.artifact_raw artifact
        ON (artifact.tenant_id, artifact.facility_id, artifact.raw_id, artifact.upload_id) =
           (upload.tenant_id, upload.facility_id, upload.raw_id, upload.upload_id)
    JOIN dc.raw_evidence_identity artifact_identity
        ON (artifact_identity.tenant_id, artifact_identity.facility_id, artifact_identity.raw_id) =
           (artifact.tenant_id, artifact.facility_id, artifact.raw_id)
    JOIN dc.artifact_receipt receipt
        ON (receipt.tenant_id, receipt.facility_id, receipt.raw_id) =
           (artifact.tenant_id, artifact.facility_id, artifact.raw_id)
    WHERE captured.tenant_id = resolved_tenant AND captured.facility_id = resolved_facility
        AND captured.raw_id = asserted_capture_raw AND captured.command_id = asserted_command
        AND captured.session_id = asserted_session AND captured.context_id = asserted_context
        AND captured.context_version = asserted_context_version
        AND capture_identity.protocol = 'CAPTURE_V2' AND capture_identity.gateway_id = resolved_gateway
        AND capture_identity.gateway_id = asserted_gateway AND capture_identity.assignment_id = asserted_assignment
        AND capture_identity.generation = asserted_generation AND capture_identity.device_id = asserted_device
        AND capture_identity.profile_lock = asserted_profile
        AND command.state = 'COMPLETED' AND command.session_id = asserted_session
        AND command.assignment_id = asserted_assignment AND command.generation = asserted_generation
        AND command.gateway_id = asserted_gateway AND command.device_id = asserted_device
        AND command.profile_lock = asserted_profile AND command.context_id = asserted_context
        AND command.context_version = asserted_context_version
        AND session.assignment_id = asserted_assignment AND session.generation = asserted_generation
        AND session.gateway_id = asserted_gateway AND session.device_id = asserted_device
        AND session.profile_lock = asserted_profile
        AND candidate.mode = 'ON_DEMAND' AND candidate.command_id = asserted_command
        AND candidate.session_id = asserted_session AND candidate.issuance_id = asserted_issuance
        AND candidate.context_id = asserted_context AND candidate.context_version = asserted_context_version
        AND parse_job.state = 'DONE' AND parse_job.candidate_attempt_id = candidate.attempt_id
        AND upload.state = 'COMMITTED' AND upload.assignment_id = asserted_assignment
        AND upload.generation = asserted_generation AND upload.gateway_id = resolved_gateway
        AND upload.device_id = asserted_device AND upload.profile_lock = asserted_profile
        AND upload.artifact_sha256 = asserted_artifact_sha256
        AND upload.manifest_sha256 = asserted_manifest_sha256
        AND upload.envelope->>'connectionEpoch' = asserted_session::text
        AND receipt.receipt_id = asserted_receipt AND artifact_identity.protocol = 'ARTIFACT_V2'
        AND artifact_identity.assignment_id = asserted_assignment AND artifact_identity.generation = asserted_generation
        AND artifact_identity.gateway_id = resolved_gateway AND artifact_identity.device_id = asserted_device
        AND artifact_identity.profile_lock = asserted_profile
    FOR SHARE OF captured, capture_identity, evidence, command, session, parse_job, candidate,
        upload, artifact, artifact_identity, receipt;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'REFUSED'::text, asserted_capture_raw, asserted_artifact_raw, NULL::timestamptz;
        RETURN;
    END IF;

    INSERT INTO dc.capture_artifact_link (
        tenant_id, facility_id, capture_raw_id, command_id, device_session_id, issuance_id, context_id,
        context_version, parse_attempt_id, gateway_id, assignment_id, generation, device_id, profile_lock,
        artifact_raw_id, upload_id, artifact_receipt_id, object_version, artifact_sha256, artifact_manifest_sha256
    ) VALUES (
        resolved_tenant, resolved_facility, asserted_capture_raw, asserted_command, asserted_session,
        asserted_issuance, asserted_context, asserted_context_version, selected_attempt, asserted_gateway,
        asserted_assignment, asserted_generation, asserted_device, asserted_profile, asserted_artifact_raw,
        asserted_upload, asserted_receipt, selected_version, asserted_artifact_sha256, asserted_manifest_sha256
    ) ON CONFLICT DO NOTHING RETURNING capture_artifact_link.linked_at INTO inserted_at;
    IF FOUND THEN
        RETURN QUERY SELECT 'LINKED'::text, asserted_capture_raw, asserted_artifact_raw, inserted_at;
        RETURN;
    END IF;

    SELECT count(*) INTO collision_count FROM dc.capture_artifact_link link
    WHERE link.tenant_id = resolved_tenant AND link.facility_id = resolved_facility
        AND (link.capture_raw_id = asserted_capture_raw OR link.artifact_raw_id = asserted_artifact_raw)
    ;
    IF collision_count <> 1 THEN
        RETURN QUERY SELECT 'CONFLICT'::text, asserted_capture_raw, asserted_artifact_raw, NULL::timestamptz;
        RETURN;
    END IF;
    SELECT * INTO previous FROM dc.capture_artifact_link link
    WHERE link.tenant_id = resolved_tenant AND link.facility_id = resolved_facility
        AND (link.capture_raw_id = asserted_capture_raw OR link.artifact_raw_id = asserted_artifact_raw)
    FOR SHARE;
    RETURN QUERY SELECT
        CASE WHEN previous.capture_raw_id = asserted_capture_raw AND previous.command_id = asserted_command
            AND previous.device_session_id = asserted_session AND previous.issuance_id = asserted_issuance
            AND previous.context_id = asserted_context AND previous.context_version = asserted_context_version
            AND previous.gateway_id = asserted_gateway AND previous.assignment_id = asserted_assignment
            AND previous.generation = asserted_generation AND previous.device_id = asserted_device
            AND previous.profile_lock = asserted_profile AND previous.artifact_raw_id = asserted_artifact_raw
            AND previous.upload_id = asserted_upload AND previous.artifact_receipt_id = asserted_receipt
            AND previous.artifact_sha256 = asserted_artifact_sha256
            AND previous.artifact_manifest_sha256 = asserted_manifest_sha256
            THEN 'REPLAY' ELSE 'CONFLICT' END::text,
        previous.capture_raw_id, previous.artifact_raw_id, previous.linked_at;
END;
$$;

REVOKE ALL ON FUNCTION dc.link_capture_artifact(text, uuid, uuid, uuid, uuid, uuid, integer, uuid, uuid, bigint, uuid, text, uuid, uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.link_capture_artifact(text, uuid, uuid, uuid, uuid, uuid, integer, uuid, uuid, bigint, uuid, text, uuid, uuid, uuid, text, text) TO dc_ingress;
GRANT SELECT ON dc.capture_artifact_link TO dc_control;

COMMIT;
