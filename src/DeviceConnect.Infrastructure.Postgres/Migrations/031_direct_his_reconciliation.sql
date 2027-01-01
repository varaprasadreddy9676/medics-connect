BEGIN;

CREATE TABLE dc.capture_direct_reconciliation (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    route_id uuid NOT NULL,
    event_id uuid NOT NULL,
    case_id uuid NOT NULL,
    operator_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL,
    representation_sha256 text NOT NULL CHECK (representation_sha256 ~ '^[0-9a-f]{64}$'),
    observed_delivery_state text NOT NULL,
    application_receipt_id uuid,
    action text NOT NULL,
    site_evidence_sha256 text NOT NULL CHECK (site_evidence_sha256 ~ '^[0-9a-f]{64}$'),
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,facility_id,case_id),
    FOREIGN KEY (tenant_id,facility_id,operator_id) REFERENCES dc.control_principal (tenant_id,facility_id,actor_id),
    FOREIGN KEY (tenant_id,facility_id,destination_id,event_id) REFERENCES dc.capture_direct_delivery,
    FOREIGN KEY (tenant_id,facility_id,route_id,destination_id)
        REFERENCES dc.capture_direct_route (tenant_id,facility_id,route_id,destination_id),
    FOREIGN KEY (tenant_id,facility_id,destination_id,event_id,result_id,revision)
        REFERENCES dc.capture_result_event (tenant_id,facility_id,destination_id,event_id,result_id,revision),
    FOREIGN KEY (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256)
        REFERENCES dc.capture_result_revision (tenant_id,facility_id,destination_id,result_id,revision,representation_sha256),
    FOREIGN KEY (tenant_id,facility_id,destination_id,application_receipt_id)
        REFERENCES dc.capture_direct_receipt (tenant_id,facility_id,destination_id,receipt_id),
    CHECK ((action = 'UNCERTAIN_REVIEWED' AND observed_delivery_state = 'UNCERTAIN' AND application_receipt_id IS NULL)
        OR (action IN ('HIS_CORRECTION_RECORDED','HIS_WITHDRAWAL_RECORDED')
            AND observed_delivery_state = 'APPLICATION_CONFIRMED' AND application_receipt_id IS NOT NULL))
);
ALTER TABLE dc.capture_direct_reconciliation ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.capture_direct_reconciliation FORCE ROW LEVEL SECURITY;
CREATE POLICY capture_direct_reconciliation_scope ON dc.capture_direct_reconciliation USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);
GRANT SELECT, INSERT ON dc.capture_direct_reconciliation TO dc_control;

COMMIT;
