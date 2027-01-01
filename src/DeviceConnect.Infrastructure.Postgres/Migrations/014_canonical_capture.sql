BEGIN;

CREATE TABLE dc.capture_result_revision (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision = 1),
    raw_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    representation bytea NOT NULL CHECK (octet_length(representation) BETWEEN 1 AND 32768),
    representation_sha256 text NOT NULL CHECK (representation_sha256 = encode(sha256(representation), 'hex')),
    PRIMARY KEY (tenant_id, facility_id, result_id, revision),
    UNIQUE (tenant_id, facility_id, raw_id, evaluation_id),
    UNIQUE (tenant_id, facility_id, destination_id, result_id, revision),
    FOREIGN KEY (tenant_id, facility_id, raw_id, evaluation_id) REFERENCES dc.capture_technical_outcome,
    FOREIGN KEY (tenant_id, facility_id, destination_id) REFERENCES dc.destination
);

CREATE TABLE dc.capture_result_event (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    cursor bigint NOT NULL CHECK (cursor > 0),
    event_id uuid NOT NULL,
    result_id uuid NOT NULL,
    revision integer NOT NULL,
    created_at timestamptz(3) NOT NULL,
    PRIMARY KEY (tenant_id, facility_id, destination_id, cursor),
    UNIQUE (tenant_id, facility_id, event_id),
    UNIQUE (tenant_id, facility_id, destination_id, result_id, revision),
    FOREIGN KEY (tenant_id, facility_id, destination_id, result_id, revision)
        REFERENCES dc.capture_result_revision (tenant_id, facility_id, destination_id, result_id, revision)
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['capture_result_revision', 'capture_result_event']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY canonical_capture_scope ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
END $$;

GRANT SELECT, INSERT ON dc.capture_result_revision, dc.capture_result_event TO dc_control;

COMMIT;
