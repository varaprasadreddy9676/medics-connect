BEGIN;

CREATE TABLE dc.capture_direct_receipt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    cloud_acceptance_id uuid NOT NULL,
    external_commit_id uuid NOT NULL,
    observed_at timestamptz(3) NOT NULL,
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    evidence bytea NOT NULL CHECK (octet_length(evidence) BETWEEN 1 AND 8192),
    evidence_sha256 text NOT NULL CHECK (evidence_sha256 = encode(sha256(evidence), 'hex')),
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id),
    UNIQUE (tenant_id, facility_id, destination_id, receipt_id),
    UNIQUE (tenant_id, facility_id, destination_id, external_commit_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id, attempt_id) REFERENCES dc.capture_direct_attempt
);

ALTER TABLE dc.capture_direct_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.capture_direct_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY capture_direct_receipt_scope ON dc.capture_direct_receipt USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);
GRANT SELECT, INSERT ON dc.capture_direct_receipt TO dc_control;
GRANT UPDATE (state, lease_token, lease_expires_at, last_error) ON dc.capture_direct_delivery TO dc_control;

COMMIT;
