BEGIN;

DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_catalog') THEN
        CREATE ROLE dc_catalog NOLOGIN NOBYPASSRLS;
    END IF;
END $$;

CREATE TABLE dc.catalog_publisher (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    publisher_id text COLLATE "C" NOT NULL CHECK (publisher_id ~ '^[a-z][a-z0-9.-]{0,63}$'),
    uploader_actor uuid NOT NULL,
    signer_digest text NOT NULL CHECK (signer_digest ~ '^[0-9a-f]{64}$'),
    issuer_der bytea NOT NULL CHECK (octet_length(issuer_der) BETWEEN 256 AND 8192),
    valid_until timestamptz NOT NULL,
    snapshot_until timestamptz NOT NULL,
    revoked_digests text[] NOT NULL DEFAULT '{}',
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, publisher_id, signer_digest),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility,
    CHECK (cardinality(revoked_digests) <= 1024)
);

CREATE TABLE dc.catalog_package (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    package_id text COLLATE "C" NOT NULL,
    package_version text COLLATE "C" NOT NULL,
    platform text COLLATE "C" NOT NULL CHECK (platform IN ('linux-x64','linux-arm64')),
    archive_digest text NOT NULL CHECK (archive_digest ~ '^[0-9a-f]{64}$'),
    manifest_digest text NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
    publisher_id text NOT NULL,
    signer_digest text NOT NULL,
    signer_valid_until timestamptz NOT NULL,
    trust_anchor_digest text NOT NULL CHECK (trust_anchor_digest ~ '^[0-9a-f]{64}$'),
    chain_digests text[] NOT NULL CHECK (cardinality(chain_digests) BETWEEN 1 AND 8),
    submitter_id uuid NOT NULL,
    metadata jsonb NOT NULL,
    descriptor bytea NOT NULL CHECK (octet_length(descriptor) BETWEEN 1 AND 8192),
    descriptor_signature bytea NOT NULL CHECK (octet_length(descriptor_signature) BETWEEN 256 AND 32768),
    archive bytea NOT NULL CHECK (octet_length(archive) BETWEEN 1 AND 67108864),
    state text NOT NULL DEFAULT 'DRAFT' CHECK (state IN
        ('DRAFT','SCANNED','TESTED','APPROVED','PUBLISHED','QUARANTINED','REVOKED','RETIRED')),
    revision integer NOT NULL DEFAULT 1,
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, package_id, package_version, platform),
    UNIQUE (tenant_id, facility_id, archive_digest),
    FOREIGN KEY (tenant_id, facility_id, publisher_id, signer_digest)
        REFERENCES dc.catalog_publisher(tenant_id, facility_id, publisher_id, signer_digest)
);

CREATE INDEX catalog_packages_published ON dc.catalog_package
    (tenant_id, facility_id, package_id, package_version, platform) WHERE state='PUBLISHED';

CREATE TABLE dc.catalog_event (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    package_id text COLLATE "C" NOT NULL,
    package_version text COLLATE "C" NOT NULL,
    platform text COLLATE "C" NOT NULL,
    event_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    revision integer NOT NULL,
    kind text NOT NULL,
    evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, event_id),
    UNIQUE (tenant_id, facility_id, package_id, package_version, platform, revision),
    FOREIGN KEY (tenant_id, facility_id, package_id, package_version, platform)
        REFERENCES dc.catalog_package
);

CREATE TABLE dc.catalog_gateway_download (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    archive_digest text NOT NULL CHECK (archive_digest ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, gateway_id, archive_digest),
    FOREIGN KEY (tenant_id, facility_id, gateway_id) REFERENCES dc.gateway_identity,
    FOREIGN KEY (tenant_id, facility_id, archive_digest)
        REFERENCES dc.catalog_package (tenant_id, facility_id, archive_digest)
);

DO $$ DECLARE table_name text; BEGIN
    FOREACH table_name IN ARRAY ARRAY['catalog_publisher','catalog_package','catalog_event','catalog_gateway_download'] LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY',table_name);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY',table_name);
        EXECUTE format($policy$
            CREATE POLICY scoped_catalog ON dc.%I TO dc_catalog USING (
                tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid
                AND facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
            )$policy$,table_name);
    END LOOP;
END $$;

GRANT USAGE ON SCHEMA dc TO dc_catalog;
GRANT EXECUTE ON FUNCTION dc.resolve_principal(text,text) TO dc_catalog;
GRANT EXECUTE ON FUNCTION dc.resolve_gateway(text) TO dc_catalog;
GRANT SELECT ON dc.catalog_publisher, dc.catalog_package, dc.catalog_event, dc.catalog_gateway_download TO dc_catalog;
GRANT INSERT ON dc.catalog_package, dc.catalog_event TO dc_catalog;
GRANT UPDATE (state,revision,published_at) ON dc.catalog_package TO dc_catalog;
COMMIT;
