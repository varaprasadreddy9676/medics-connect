BEGIN;

ALTER TABLE dc.capture_result_revision
    DROP CONSTRAINT capture_result_revision_revision_check,
    ADD COLUMN correction_assertion_id uuid,
    ADD CONSTRAINT capture_result_revision_revision_check CHECK (revision IN (1, 2)),
    ADD CONSTRAINT capture_result_revision_correction_binding CHECK (
        (revision = 1 AND correction_assertion_id IS NULL) OR
        (revision = 2 AND correction_assertion_id IS NOT NULL)
    ),
    ADD CONSTRAINT capture_result_revision_correction_assertion
        FOREIGN KEY (tenant_id, facility_id, correction_assertion_id)
        REFERENCES dc.capture_correction_assertion (tenant_id, facility_id, assertion_id),
    ADD CONSTRAINT capture_result_revision_one_assertion UNIQUE (tenant_id, facility_id, correction_assertion_id);

CREATE TABLE dc.capture_correction_publication (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    assertion_id uuid NOT NULL,
    approver_id uuid NOT NULL,
    assertion_sha256 text NOT NULL CHECK (assertion_sha256 ~ '^[0-9a-f]{64}$'),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 512),
    raw_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL DEFAULT 2 CHECK (revision = 2),
    event_id uuid NOT NULL,
    cursor bigint NOT NULL CHECK (cursor > 0),
    published_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, assertion_id),
    UNIQUE (tenant_id, facility_id, destination_id, result_id, revision),
    UNIQUE (tenant_id, facility_id, destination_id, event_id),
    FOREIGN KEY (tenant_id, facility_id, assertion_id)
        REFERENCES dc.capture_correction_assertion (tenant_id, facility_id, assertion_id),
    FOREIGN KEY (tenant_id, facility_id, approver_id)
        REFERENCES dc.control_principal (tenant_id, facility_id, actor_id),
    FOREIGN KEY (tenant_id, facility_id, raw_id, evaluation_id)
        REFERENCES dc.capture_technical_outcome (tenant_id, facility_id, raw_id, evaluation_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, result_id, revision)
        REFERENCES dc.capture_result_revision (tenant_id, facility_id, destination_id, result_id, revision),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id, result_id, revision)
        REFERENCES dc.capture_result_event (tenant_id, facility_id, destination_id, event_id, result_id, revision)
);

ALTER TABLE dc.capture_correction_publication ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.capture_correction_publication FORCE ROW LEVEL SECURITY;
CREATE POLICY capture_correction_publication_scope ON dc.capture_correction_publication USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);
GRANT SELECT, INSERT ON dc.capture_correction_publication TO dc_control;

COMMIT;
