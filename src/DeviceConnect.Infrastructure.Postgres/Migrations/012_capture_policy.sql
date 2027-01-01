BEGIN;

CREATE TABLE dc.capture_technical_policy (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    device_id uuid NOT NULL,
    profile_lock text NOT NULL,
    mapping_version text NOT NULL CHECK (mapping_version = '2.0.0'),
    context_issuer text COLLATE "C" NOT NULL CHECK (length(context_issuer) BETWEEN 1 AND 256),
    destination_id uuid NOT NULL,
    mode text NOT NULL CHECK (mode IN ('MANUAL','VERIFIED_CONTEXT','EXCEPTION_REVIEW','ARTIFACT_ONLY')),
    effective_from timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > effective_from),
    approved_by uuid NOT NULL CHECK (approved_by <> '00000000-0000-0000-0000-000000000000'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, policy_id, version),
    UNIQUE (tenant_id, facility_id, policy_id, version, destination_id),
    FOREIGN KEY (tenant_id, facility_id, profile_lock) REFERENCES dc.capture_parse_profile,
    FOREIGN KEY (tenant_id, facility_id, destination_id) REFERENCES dc.destination
);

CREATE FUNCTION dc.preserve_capture_policy_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Approved capture policy versions are immutable';
    END IF;
    IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND
        (OLD.tenant_id,OLD.facility_id,OLD.policy_id,OLD.version,OLD.device_id,OLD.profile_lock,OLD.mapping_version,
            OLD.context_issuer,OLD.destination_id,OLD.mode,OLD.effective_from,OLD.expires_at,OLD.approved_by) =
        (NEW.tenant_id,NEW.facility_id,NEW.policy_id,NEW.version,NEW.device_id,NEW.profile_lock,NEW.mapping_version,
            NEW.context_issuer,NEW.destination_id,NEW.mode,NEW.effective_from,NEW.expires_at,NEW.approved_by) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'Approved capture policy versions are immutable';
END
$$;
CREATE TRIGGER preserve_capture_policy_version BEFORE UPDATE OR DELETE ON dc.capture_technical_policy
    FOR EACH ROW EXECUTE FUNCTION dc.preserve_capture_policy_version();

CREATE INDEX capture_policy_lookup ON dc.capture_technical_policy
    (tenant_id, facility_id, device_id, profile_lock, mapping_version, context_issuer, effective_from)
    WHERE revoked_at IS NULL;

CREATE TABLE dc.capture_technical_outcome (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal > 0),
    attempt_id uuid,
    evidence_sha256 text NOT NULL CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
    candidate_sha256 text CHECK (candidate_sha256 ~ '^[0-9a-f]{64}$'),
    policy_id uuid,
    policy_version integer,
    destination_id uuid,
    disposition text NOT NULL CHECK (disposition IN ('HELD','REVIEW_REQUIRED','REJECTED','ELIGIBLE')),
    reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    evaluator_id uuid NOT NULL,
    review_of_evaluation uuid,
    review_approved boolean,
    review_reason_code text CHECK (review_reason_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    observed_context_id uuid,
    observed_issuance_id uuid,
    observed_context_version integer,
    observed_context_issuer text COLLATE "C",
    observed_context_active boolean,
    recorded_at timestamptz(3) NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, raw_id, evaluation_id),
    UNIQUE (tenant_id, facility_id, raw_id, ordinal),
    UNIQUE (tenant_id, facility_id, raw_id, review_of_evaluation),
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.captured_raw,
    FOREIGN KEY (tenant_id, facility_id, raw_id, attempt_id) REFERENCES dc.capture_parse_candidate,
    FOREIGN KEY (tenant_id, facility_id, policy_id, policy_version, destination_id)
        REFERENCES dc.capture_technical_policy (tenant_id, facility_id, policy_id, version, destination_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id, review_of_evaluation) REFERENCES dc.capture_technical_outcome,
    FOREIGN KEY (tenant_id, facility_id, observed_context_id, observed_context_version) REFERENCES dc.context_issuance_version,
    CHECK (num_nonnulls(observed_context_id, observed_issuance_id, observed_context_version,
        observed_context_issuer, observed_context_active) IN (0, 5)),
    CHECK ((policy_id IS NULL AND policy_version IS NULL AND destination_id IS NULL)
        OR (policy_id IS NOT NULL AND policy_version IS NOT NULL AND destination_id IS NOT NULL)),
    CHECK (disposition = 'HELD' OR (attempt_id IS NOT NULL AND policy_id IS NOT NULL)),
    CHECK ((attempt_id IS NULL) = (candidate_sha256 IS NULL)),
    CHECK ((review_of_evaluation IS NULL AND review_approved IS NULL AND review_reason_code IS NULL)
        OR (review_of_evaluation IS NOT NULL AND review_approved IS NOT NULL AND review_reason_code IS NOT NULL))
);

CREATE UNIQUE INDEX capture_technical_one_terminal ON dc.capture_technical_outcome (tenant_id, facility_id, raw_id)
    WHERE disposition IN ('ELIGIBLE','REJECTED');

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['capture_technical_policy','capture_technical_outcome']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY capture_policy_scope ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
END $$;

-- Use the same assignment row lock as capture ingress before re-reading source MID evidence.
CREATE FUNCTION dc.lock_capture_policy_lane(scope_tenant uuid, scope_facility uuid, capture_raw uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1
        FROM dc.raw_evidence_identity i
        JOIN dc.assignment a ON (a.tenant_id,a.facility_id,a.assignment_id,a.generation,a.gateway_id,a.device_id,a.profile_lock) =
            (i.tenant_id,i.facility_id,i.assignment_id,i.generation,i.gateway_id,i.device_id,i.profile_lock)
        WHERE i.tenant_id = scope_tenant AND i.facility_id = scope_facility AND i.raw_id = capture_raw
            AND scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
            AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
            AND i.protocol = 'CAPTURE_V2'
        FOR NO KEY UPDATE OF a
    )
$$;

CREATE FUNCTION dc.lock_capture_policy_package(scope_tenant uuid, scope_facility uuid, capture_raw uuid, parse_attempt uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1
        FROM dc.capture_parse_attempt a
        JOIN dc.raw_evidence_identity i USING (tenant_id,facility_id,raw_id)
        JOIN dc.capture_parse_candidate c ON (c.tenant_id,c.facility_id,c.raw_id,c.attempt_id) =
            (a.tenant_id,a.facility_id,a.raw_id,a.attempt_id)
        JOIN dc.capture_parse_profile p ON (p.tenant_id,p.facility_id,p.profile_lock) =
            (a.tenant_id,a.facility_id,a.profile_lock)
        JOIN dc.profile_lock b ON (b.tenant_id,b.facility_id,b.profile_lock) =
            (p.tenant_id,p.facility_id,p.profile_lock)
        WHERE a.tenant_id = scope_tenant AND a.facility_id = scope_facility AND a.raw_id = capture_raw
            AND scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
            AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
            AND a.attempt_id = parse_attempt AND a.status = 'PARSED'
            AND a.profile_lock = i.profile_lock AND c.context_issuer = p.context_issuer AND b.revoked_at IS NULL AND p.revoked_at IS NULL
            AND (p.plugin_id,p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.mapping_version,p.context_issuer) =
                (b.plugin_id,b.package_version,b.manifest_sha256,b.parser_package_sha256,b.mapping_version,b.context_issuer)
            AND (a.parser_package_version,a.parser_manifest_sha256,a.parser_package_sha256,a.mapping_version) =
                (p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.mapping_version)
        FOR SHARE OF p,b
    )
$$;

CREATE FUNCTION dc.active_capture_technical_policy(scope_tenant uuid, scope_facility uuid, capture_device uuid,
    capture_profile text, capture_mapping text, capture_issuer text, observed_at timestamptz)
RETURNS TABLE (policy_id uuid, version integer, destination_id uuid, mode text, effective_from timestamptz, expires_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT p.policy_id,p.version,p.destination_id,p.mode,p.effective_from,p.expires_at
    FROM dc.capture_technical_policy p
    JOIN dc.destination d USING (tenant_id,facility_id,destination_id)
    WHERE p.tenant_id = scope_tenant AND p.facility_id = scope_facility
        AND scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
        AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
        AND p.device_id = capture_device AND p.profile_lock = capture_profile AND p.mapping_version = capture_mapping
        AND p.context_issuer = capture_issuer AND p.revoked_at IS NULL AND d.enabled AND d.idempotent
        AND p.effective_from <= observed_at AND p.expires_at > observed_at
    ORDER BY p.policy_id,p.version
    LIMIT 2
    FOR SHARE OF p,d
$$;

REVOKE ALL ON FUNCTION dc.lock_capture_policy_lane(uuid,uuid,uuid),
    dc.lock_capture_policy_package(uuid,uuid,uuid,uuid),
    dc.active_capture_technical_policy(uuid,uuid,uuid,text,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_capture_policy_lane(uuid,uuid,uuid),
    dc.lock_capture_policy_package(uuid,uuid,uuid,uuid),
    dc.active_capture_technical_policy(uuid,uuid,uuid,text,text,text,timestamptz) TO dc_control;
GRANT SELECT ON dc.raw_evidence_identity TO dc_control;
GRANT SELECT, INSERT ON dc.capture_technical_outcome TO dc_control;

COMMIT;
