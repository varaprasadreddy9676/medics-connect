BEGIN;

ALTER TABLE dc.control_principal ADD UNIQUE (tenant_id, facility_id, actor_id);

CREATE TABLE dc.context_issuer_grant (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 256),
    PRIMARY KEY (tenant_id, facility_id, actor_id, issuer),
    FOREIGN KEY (tenant_id, facility_id, actor_id) REFERENCES dc.control_principal (tenant_id, facility_id, actor_id)
);

CREATE TABLE dc.context_issuance (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    context_id uuid NOT NULL,
    issuance_id uuid NOT NULL,
    issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 256),
    identifier_type text NOT NULL CHECK (identifier_type IN ('ORDER','ACCESSION','SPECIMEN','ENCOUNTER','PATIENT','CAPTURE')),
    external_identifier text COLLATE "C" NOT NULL CHECK (char_length(external_identifier) BETWEEN 1 AND 128),
    subject_issuer text COLLATE "C" CHECK (char_length(subject_issuer) BETWEEN 1 AND 256),
    subject_identifier text COLLATE "C" CHECK (char_length(subject_identifier) BETWEEN 1 AND 128),
    correlation_sha256 text NOT NULL CHECK (correlation_sha256 ~ '^[0-9a-f]{64}$'),
    current_version integer NOT NULL CHECK (current_version > 0),
    current_state text NOT NULL CHECK (current_state IN ('ACTIVE','CANCELLED','EXPIRED','SUPERSEDED')),
    CHECK ((subject_issuer IS NULL) = (subject_identifier IS NULL)),
    PRIMARY KEY (tenant_id, facility_id, context_id),
    UNIQUE (tenant_id, facility_id, issuance_id),
    UNIQUE (tenant_id, facility_id, correlation_sha256),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);
CREATE UNIQUE INDEX context_issuance_one_active
    ON dc.context_issuance (tenant_id, facility_id, issuer, identifier_type, external_identifier)
    WHERE current_state = 'ACTIVE';

CREATE TABLE dc.context_issuance_version (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    context_id uuid NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    source_version bigint NOT NULL CHECK (source_version > 0),
    state text NOT NULL CHECK (state IN ('ACTIVE','CANCELLED','EXPIRED','SUPERSEDED')),
    source_evidence_sha256 text NOT NULL CHECK (source_evidence_sha256 ~ '^[0-9a-f]{64}$'),
    reported_by uuid NOT NULL,
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, context_id, version),
    UNIQUE (tenant_id, facility_id, context_id, version, state),
    UNIQUE (tenant_id, facility_id, context_id, source_version),
    FOREIGN KEY (tenant_id, facility_id, context_id) REFERENCES dc.context_issuance
);

ALTER TABLE dc.context_issuance ADD FOREIGN KEY (tenant_id, facility_id, context_id, current_version, current_state)
    REFERENCES dc.context_issuance_version (tenant_id, facility_id, context_id, version, state) DEFERRABLE INITIALLY DEFERRED;

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['context_issuer_grant','context_issuance','context_issuance_version']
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

CREATE FUNCTION dc.lock_context_issuer_grant(scope_tenant uuid, scope_facility uuid, grant_actor uuid, grant_issuer text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.context_issuer_grant AS g
        WHERE scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
            AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
            AND g.tenant_id = scope_tenant AND g.facility_id = scope_facility
            AND g.actor_id = grant_actor AND g.issuer = grant_issuer
        FOR SHARE
    )
$$;
REVOKE ALL ON FUNCTION dc.lock_context_issuer_grant(uuid,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_context_issuer_grant(uuid,uuid,uuid,text) TO dc_control;
GRANT SELECT, INSERT ON dc.context_issuance, dc.context_issuance_version TO dc_control;
GRANT UPDATE (current_version, current_state) ON dc.context_issuance TO dc_control;

COMMIT;
