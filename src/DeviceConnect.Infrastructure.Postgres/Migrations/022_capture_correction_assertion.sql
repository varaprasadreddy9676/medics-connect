BEGIN;

-- Read only the minimal additional binding digests from the previously verified signed receipt.
GRANT SELECT (representation_sha256, evidence_sha256) ON dc.relay_application_receipt TO dc_control;

CREATE TABLE dc.capture_correction_assertion (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    assertion_id uuid NOT NULL,
    asserted_by uuid NOT NULL,
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    issuer text COLLATE "C" NOT NULL CHECK (length(issuer) BETWEEN 1 AND 256),
    context_id uuid NOT NULL,
    issuance_id uuid NOT NULL,
    context_version integer NOT NULL CHECK (context_version > 0),
    correlation_sha256 text NOT NULL CHECK (correlation_sha256 ~ '^[0-9a-f]{64}$'),
    raw_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    candidate_sha256 text NOT NULL CHECK (candidate_sha256 ~ '^[0-9a-f]{64}$'),
    source_evidence_sha256 text NOT NULL CHECK (source_evidence_sha256 ~ '^[0-9a-f]{64}$'),
    route_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision = 1),
    representation_sha256 text NOT NULL CHECK (representation_sha256 ~ '^[0-9a-f]{64}$'),
    handoff_id uuid NOT NULL,
    application_receipt_id uuid NOT NULL,
    cloud_acceptance_id uuid NOT NULL,
    application_evidence_sha256 text NOT NULL CHECK (application_evidence_sha256 ~ '^[0-9a-f]{64}$'),
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,facility_id,assertion_id),
    UNIQUE (tenant_id,facility_id,raw_id),
    UNIQUE (tenant_id,facility_id,route_id,event_id),
    FOREIGN KEY (tenant_id,facility_id,asserted_by) REFERENCES dc.control_principal (tenant_id,facility_id,actor_id),
    FOREIGN KEY (tenant_id,facility_id,context_id,context_version) REFERENCES dc.context_issuance_version,
    FOREIGN KEY (tenant_id,facility_id,issuance_id) REFERENCES dc.context_issuance (tenant_id,facility_id,issuance_id),
    FOREIGN KEY (tenant_id,facility_id,raw_id,attempt_id) REFERENCES dc.capture_parse_candidate,
    FOREIGN KEY (tenant_id,facility_id,route_id,event_id) REFERENCES dc.relay_application_receipt,
    FOREIGN KEY (tenant_id,facility_id,route_id,application_receipt_id)
        REFERENCES dc.relay_application_receipt (tenant_id,facility_id,route_id,application_receipt_id),
    FOREIGN KEY (tenant_id,facility_id,route_id,cloud_acceptance_id)
        REFERENCES dc.relay_application_receipt (tenant_id,facility_id,route_id,cloud_acceptance_id),
    FOREIGN KEY (tenant_id,facility_id,route_id,handoff_id)
        REFERENCES dc.relay_handoff (tenant_id,facility_id,route_id,handoff_id),
    FOREIGN KEY (tenant_id,facility_id,destination_id,event_id,result_id,revision)
        REFERENCES dc.capture_result_event (tenant_id,facility_id,destination_id,event_id,result_id,revision),
    FOREIGN KEY (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256)
        REFERENCES dc.capture_result_revision (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256)
);
ALTER TABLE dc.capture_correction_assertion ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.capture_correction_assertion FORCE ROW LEVEL SECURITY;
CREATE POLICY capture_correction_scope ON dc.capture_correction_assertion USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);
GRANT SELECT, INSERT ON dc.capture_correction_assertion TO dc_control;

COMMIT;
