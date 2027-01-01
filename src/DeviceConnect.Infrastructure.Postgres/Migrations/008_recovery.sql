BEGIN;

CREATE TABLE dc.recovery_principal (
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 256),
    client_id text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('REQUESTER','REVIEWER','IMPORTER')),
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, facility_id, issuer, subject, client_id, role),
    UNIQUE (tenant_id, facility_id, actor_id, role),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);
CREATE INDEX recovery_principal_identity ON dc.recovery_principal(issuer, subject, client_id) WHERE active;

CREATE FUNCTION dc.resolve_recovery_principal(token_issuer text, token_subject text, token_client text)
RETURNS TABLE (tenant_id uuid, facility_id uuid, actor_id uuid, role text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT r.tenant_id, r.facility_id, r.actor_id, r.role
    FROM dc.recovery_principal r
    WHERE r.issuer = token_issuer AND r.subject = token_subject AND r.client_id = token_client AND r.active
    FOR SHARE
$$;
REVOKE ALL ON FUNCTION dc.resolve_recovery_principal(text, text, text) FROM PUBLIC;

CREATE FUNCTION dc.recovery_importer_is_active(allowed_actor uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.recovery_principal r
        WHERE r.tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid
          AND r.facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
          AND r.actor_id = allowed_actor AND r.active AND r.role = 'IMPORTER'
        FOR SHARE
    )
$$;
REVOKE ALL ON FUNCTION dc.recovery_importer_is_active(uuid) FROM PUBLIC;

CREATE TABLE dc.recovery_recipient (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
    public_key_sha text NOT NULL CHECK (public_key_sha ~ '^[0-9a-f]{64}$'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, key_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

CREATE TABLE dc.recovery_origin (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    origin_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    device_id uuid NOT NULL,
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    original_assignment_sha text NOT NULL CHECK (original_assignment_sha ~ '^[0-9a-f]{64}$'),
    original_assignment bytea NOT NULL CHECK (octet_length(original_assignment) BETWEEN 1 AND 16384),
    assignment_signature bytea NOT NULL CHECK (octet_length(assignment_signature) BETWEEN 256 AND 32768),
    assignment_signer_sha text NOT NULL CHECK (assignment_signer_sha ~ '^[0-9a-f]{64}$'),
    assignment_verified_at timestamptz NOT NULL,
    assignment_trust_expires_at timestamptz NOT NULL,
    export_signer_sha text NOT NULL CHECK (export_signer_sha ~ '^[0-9a-f]{64}$' AND export_signer_sha <> assignment_signer_sha),
    export_trust_expires_at timestamptz NOT NULL,
    isolation_evidence_sha text NOT NULL CHECK (isolation_evidence_sha ~ '^[0-9a-f]{64}$'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, origin_id),
    UNIQUE (tenant_id, facility_id, assignment_id, generation),
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    CHECK (assignment_verified_at < assignment_trust_expires_at)
);

CREATE FUNCTION dc.recovery_origin_is_fenced(candidate_origin uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1
        FROM dc.recovery_origin o JOIN dc.assignment a
          ON a.tenant_id = o.tenant_id AND a.facility_id = o.facility_id
           AND a.assignment_id = o.assignment_id AND a.generation = o.generation
        WHERE o.tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid
          AND o.facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
          AND o.origin_id = candidate_origin AND o.revoked_at IS NULL AND a.active = false
        FOR SHARE OF o, a
    )
$$;
REVOKE ALL ON FUNCTION dc.recovery_origin_is_fenced(uuid) FROM PUBLIC;

CREATE FUNCTION dc.recovery_recipient_is_approved(expected_key text, expected_fingerprint text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.recovery_recipient r
        WHERE r.tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid
          AND r.facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
          AND r.key_id = expected_key AND r.public_key_sha = expected_fingerprint AND r.revoked_at IS NULL
        FOR SHARE
    )
$$;
REVOKE ALL ON FUNCTION dc.recovery_recipient_is_approved(text, text) FROM PUBLIC;

CREATE FUNCTION dc.recovery_lookup_immutable_ingress(candidate_origin uuid, candidate_raw uuid, candidate_sequence bigint)
RETURNS TABLE (scope_matches boolean, envelope jsonb, receipt_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT scope_match.exact,
        CASE WHEN scope_match.exact THEN r.envelope END,
        CASE WHEN scope_match.exact THEN p.receipt_id END
    FROM dc.recovery_origin o
    JOIN dc.raw_record r ON r.tenant_id = o.tenant_id
        AND (r.raw_id = candidate_raw OR (
            r.facility_id = o.facility_id AND r.assignment_id = o.assignment_id
            AND r.generation = o.generation AND r.sequence = candidate_sequence))
    CROSS JOIN LATERAL (SELECT r.facility_id = o.facility_id AND r.assignment_id = o.assignment_id
        AND r.gateway_id = o.gateway_id AND r.device_id = o.device_id AND r.profile_lock = o.profile_lock
        AND r.generation = o.generation AND r.sequence = candidate_sequence AND r.raw_id = candidate_raw AS exact) scope_match
    LEFT JOIN dc.receipt p ON p.tenant_id = r.tenant_id AND p.facility_id = r.facility_id AND p.raw_id = r.raw_id
    WHERE o.tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid
      AND o.facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
      AND o.origin_id = candidate_origin AND o.revoked_at IS NULL
$$;
REVOKE ALL ON FUNCTION dc.recovery_lookup_immutable_ingress(uuid, uuid, bigint) FROM PUBLIC;

CREATE TABLE dc.recovery_case (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    case_id uuid NOT NULL,
    origin_id uuid NOT NULL,
    recipient_key_id text NOT NULL,
    requester_id uuid NOT NULL,
    reviewer_id uuid,
    importer_id uuid NOT NULL CHECK (importer_id <> requester_id),
    approval_id uuid,
    state text NOT NULL CHECK (state IN ('REQUESTED','APPROVED','REVOKED')),
    version integer NOT NULL CHECK (version BETWEEN 1 AND 3),
    plan jsonb NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, case_id),
    FOREIGN KEY (tenant_id, facility_id, origin_id) REFERENCES dc.recovery_origin,
    FOREIGN KEY (tenant_id, facility_id, recipient_key_id) REFERENCES dc.recovery_recipient,
    CHECK ((state = 'REQUESTED' AND reviewer_id IS NULL AND approval_id IS NULL AND version = 1)
        OR (state IN ('APPROVED','REVOKED') AND reviewer_id IS NOT NULL AND reviewer_id <> requester_id
            AND reviewer_id <> importer_id AND approval_id IS NOT NULL
            AND version = CASE WHEN state = 'APPROVED' THEN 2 ELSE 3 END))
);

CREATE TABLE dc.historical_recovery_export (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    case_id uuid NOT NULL,
    export_id uuid NOT NULL,
    manifest_sha text NOT NULL CHECK (manifest_sha ~ '^[0-9a-f]{64}$'),
    original_signed_manifest bytea NOT NULL CHECK (octet_length(original_signed_manifest) BETWEEN 1 AND 24576),
    original_manifest_signature bytea NOT NULL CHECK (octet_length(original_manifest_signature) BETWEEN 256 AND 32768),
    quarantine_key_id text NOT NULL CHECK (quarantine_key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
    quarantine_ciphertext text NOT NULL CHECK (octet_length(quarantine_ciphertext) BETWEEN 256 AND 8388608),
    imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, case_id, export_id),
    FOREIGN KEY (tenant_id, facility_id, case_id) REFERENCES dc.recovery_case
);

CREATE TABLE dc.historical_recovery_receipt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    case_id uuid NOT NULL,
    export_id uuid NOT NULL,
    raw_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    original_gateway_id uuid NOT NULL,
    original_device_id uuid NOT NULL,
    original_assignment_id uuid NOT NULL,
    original_generation bigint NOT NULL CHECK (original_generation > 0),
    original_sequence bigint NOT NULL CHECK (original_sequence > 0),
    original_profile_lock text NOT NULL CHECK (original_profile_lock ~ '^[0-9a-f]{64}$'),
    envelope_sha text NOT NULL CHECK (envelope_sha ~ '^[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('QUARANTINED','RECONCILED_EXISTING')),
    prior_receipt_id uuid,
    PRIMARY KEY (tenant_id, raw_id),
    UNIQUE (tenant_id, facility_id, raw_id),
    UNIQUE (tenant_id, facility_id, original_assignment_id, original_generation, original_sequence),
    FOREIGN KEY (tenant_id, facility_id, case_id, export_id) REFERENCES dc.historical_recovery_export,
    CHECK ((status = 'RECONCILED_EXISTING') = (prior_receipt_id IS NOT NULL))
);

CREATE TABLE dc.historical_recovery_export_item (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    case_id uuid NOT NULL,
    export_id uuid NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    raw_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, case_id, export_id, position),
    FOREIGN KEY (tenant_id, facility_id, case_id, export_id) REFERENCES dc.historical_recovery_export,
    FOREIGN KEY (tenant_id, facility_id, raw_id) REFERENCES dc.historical_recovery_receipt (tenant_id, facility_id, raw_id)
);

CREATE TABLE dc.historical_recovery_audit (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    case_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    audit_id uuid NOT NULL DEFAULT gen_random_uuid(),
    code text NOT NULL CHECK (code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    event_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, case_id, audit_id),
    FOREIGN KEY (tenant_id, facility_id, case_id) REFERENCES dc.recovery_case
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['recovery_recipient', 'recovery_origin', 'recovery_case',
        'historical_recovery_export', 'historical_recovery_receipt', 'historical_recovery_export_item', 'historical_recovery_audit']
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

GRANT USAGE ON SCHEMA dc TO dc_recovery;
GRANT EXECUTE ON FUNCTION dc.resolve_recovery_principal(text, text, text), dc.recovery_importer_is_active(uuid),
    dc.recovery_origin_is_fenced(uuid), dc.recovery_recipient_is_approved(text, text),
    dc.recovery_lookup_immutable_ingress(uuid, uuid, bigint) TO dc_recovery;
GRANT SELECT ON dc.recovery_recipient, dc.recovery_origin TO dc_recovery;
GRANT SELECT, INSERT, UPDATE (reviewer_id, approval_id, state, version) ON dc.recovery_case TO dc_recovery;
GRANT SELECT, INSERT ON dc.historical_recovery_export, dc.historical_recovery_receipt, dc.historical_recovery_export_item TO dc_recovery;
GRANT INSERT ON dc.historical_recovery_audit TO dc_recovery;

COMMIT;
