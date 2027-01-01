BEGIN;

CREATE TABLE dc.relay_target_signer (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    route_id uuid NOT NULL,
    target_id uuid NOT NULL,
    certificate_sha256 text NOT NULL CHECK (certificate_sha256 ~ '^[0-9a-f]{64}$'),
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > starts_at),
    approved_by uuid NOT NULL CHECK (approved_by <> '00000000-0000-0000-0000-000000000000'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, route_id, target_id, certificate_sha256),
    FOREIGN KEY (tenant_id, facility_id, route_id) REFERENCES dc.relay_route
);

CREATE UNIQUE INDEX relay_route_one_target_signer
    ON dc.relay_target_signer (tenant_id, facility_id, route_id) WHERE revoked_at IS NULL;

ALTER TABLE dc.relay_handoff ADD CONSTRAINT relay_handoff_exact_grant
    UNIQUE (tenant_id,facility_id,route_id,destination_id,event_id,relay_id,grant_epoch,handoff_id);

ALTER TABLE dc.capture_result_event ADD CONSTRAINT capture_event_exact_revision
    UNIQUE (tenant_id,facility_id,destination_id,event_id,result_id,revision);

ALTER TABLE dc.capture_result_revision ADD CONSTRAINT capture_revision_exact_digest
    UNIQUE (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256);

CREATE TABLE dc.relay_application_receipt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    route_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    representation_sha256 text NOT NULL CHECK (representation_sha256 ~ '^[0-9a-f]{64}$'),
    relay_id uuid NOT NULL,
    grant_epoch bigint NOT NULL CHECK (grant_epoch > 0),
    handoff_id uuid NOT NULL,
    target_id uuid NOT NULL,
    target_certificate_sha256 text NOT NULL,
    application_receipt_id uuid NOT NULL,
    cloud_acceptance_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[0-9a-f]{64}$'),
    outcome text NOT NULL CHECK (outcome IN ('APPLICATION_CONFIRMED','APPLICATION_REJECTED')),
    external_commit_ref text NOT NULL CHECK (external_commit_ref ~ '^[A-Za-z0-9._/:-]{1,128}$'),
    observed_at timestamptz(3) NOT NULL,
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    evidence_sha256 text NOT NULL CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
    evidence_body bytea NOT NULL CHECK (octet_length(evidence_body) BETWEEN 1 AND 2048),
    evidence_signature bytea NOT NULL CHECK (octet_length(evidence_signature) BETWEEN 1 AND 3800),
    PRIMARY KEY (tenant_id,facility_id,route_id,event_id),
    UNIQUE (tenant_id,facility_id,route_id,application_receipt_id),
    UNIQUE (tenant_id,facility_id,route_id,cloud_acceptance_id),
    FOREIGN KEY (tenant_id,facility_id,route_id,destination_id,event_id,relay_id,grant_epoch,handoff_id)
        REFERENCES dc.relay_handoff (tenant_id,facility_id,route_id,destination_id,event_id,relay_id,grant_epoch,handoff_id),
    FOREIGN KEY (tenant_id,facility_id,destination_id,event_id,result_id,revision)
        REFERENCES dc.capture_result_event (tenant_id,facility_id,destination_id,event_id,result_id,revision),
    FOREIGN KEY (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256)
        REFERENCES dc.capture_result_revision (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256),
    FOREIGN KEY (tenant_id,facility_id,route_id,target_id,target_certificate_sha256)
        REFERENCES dc.relay_target_signer (tenant_id,facility_id,route_id,target_id,certificate_sha256),
    CHECK (observed_at <= recorded_at)
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['relay_target_signer','relay_application_receipt']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY scoped_relay_application ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
END $$;

CREATE FUNCTION dc.lock_relay_target_signer(scope_tenant uuid, scope_facility uuid, scoped_route uuid)
RETURNS TABLE (target_id uuid, certificate_sha256 text, starts_at timestamptz, expires_at timestamptz, checked_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT s.target_id,s.certificate_sha256,s.starts_at,s.expires_at,statement_timestamp()
    FROM dc.relay_target_signer s
    WHERE s.tenant_id=scope_tenant AND s.facility_id=scope_facility AND s.route_id=scoped_route
        AND scope_tenant=nullif(current_setting('dc.tenant_id', true), '')::uuid
        AND scope_facility=nullif(current_setting('dc.facility_id', true), '')::uuid
        AND s.revoked_at IS NULL AND s.starts_at<=statement_timestamp() AND s.expires_at>statement_timestamp()
        AND NOT EXISTS (SELECT 1 FROM dc.relay_certificate c WHERE c.fingerprint=s.certificate_sha256)
    FOR SHARE OF s
$$;
REVOKE ALL ON FUNCTION dc.lock_relay_target_signer(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_relay_target_signer(uuid,uuid,uuid) TO dc_relay;
GRANT SELECT, INSERT ON dc.relay_application_receipt TO dc_relay;

COMMIT;
