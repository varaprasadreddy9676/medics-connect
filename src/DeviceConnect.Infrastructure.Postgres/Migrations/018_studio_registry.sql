BEGIN;

CREATE TABLE dc.studio_profile_version (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    version_id uuid NOT NULL,
    profile_id text NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 80),
    reference_profile_lock text NOT NULL,
    draft_lock bytea NOT NULL CHECK (octet_length(draft_lock) BETWEEN 1 AND 4096),
    draft_sha256 text NOT NULL CHECK (draft_sha256 = encode(sha256(draft_lock),'hex')),
    fixture_set bytea NOT NULL CHECK (octet_length(fixture_set) BETWEEN 1 AND 65536),
    fixture_sha256 text NOT NULL CHECK (fixture_sha256 = encode(sha256(fixture_set),'hex')),
    preview bytea NOT NULL CHECK (octet_length(preview) BETWEEN 1 AND 65536),
    preview_sha256 text NOT NULL CHECK (preview_sha256 = encode(sha256(preview),'hex')),
    authored_by uuid NOT NULL,
    created_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,facility_id,version_id),
    UNIQUE (tenant_id,facility_id,version_id,authored_by),
    FOREIGN KEY (tenant_id,facility_id,reference_profile_lock) REFERENCES dc.capture_parse_profile,
    FOREIGN KEY (tenant_id,facility_id,authored_by) REFERENCES dc.control_principal (tenant_id,facility_id,actor_id)
);

CREATE TABLE dc.studio_profile_review (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    version_id uuid NOT NULL,
    review_id uuid NOT NULL,
    authored_by uuid NOT NULL,
    reviewed_by uuid NOT NULL CHECK (reviewed_by<>authored_by),
    approved boolean NOT NULL,
    reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    reviewed_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,facility_id,version_id),
    UNIQUE (tenant_id,facility_id,version_id,review_id,authored_by,reviewed_by,approved),
    FOREIGN KEY (tenant_id,facility_id,version_id,authored_by) REFERENCES dc.studio_profile_version
        (tenant_id,facility_id,version_id,authored_by),
    FOREIGN KEY (tenant_id,facility_id,reviewed_by) REFERENCES dc.control_principal (tenant_id,facility_id,actor_id)
);

CREATE TABLE dc.studio_signer_grant (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    signer_sha256 text NOT NULL CHECK (signer_sha256 ~ '^[0-9a-f]{64}$'),
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>starts_at),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id,facility_id,signer_sha256),
    FOREIGN KEY (tenant_id,facility_id) REFERENCES dc.facility
);

CREATE TABLE dc.studio_profile_publication (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    version_id uuid NOT NULL,
    publication_id uuid NOT NULL,
    review_id uuid NOT NULL,
    authored_by uuid NOT NULL,
    reviewed_by uuid NOT NULL,
    approved boolean NOT NULL DEFAULT true CHECK (approved),
    published_by uuid NOT NULL CHECK (published_by<>authored_by AND published_by<>reviewed_by),
    signer_sha256 text NOT NULL,
    manifest bytea NOT NULL CHECK (octet_length(manifest) BETWEEN 1 AND 4096),
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 = encode(sha256(manifest),'hex')),
    lock_signature bytea NOT NULL CHECK (octet_length(lock_signature) BETWEEN 1 AND 8192),
    manifest_signature bytea NOT NULL CHECK (octet_length(manifest_signature) BETWEEN 1 AND 8192),
    published_at timestamptz(3) NOT NULL,
    PRIMARY KEY (tenant_id,facility_id,version_id),
    UNIQUE (tenant_id,facility_id,version_id,publication_id,manifest_sha256),
    FOREIGN KEY (tenant_id,facility_id,version_id,review_id,authored_by,reviewed_by,approved)
        REFERENCES dc.studio_profile_review (tenant_id,facility_id,version_id,review_id,authored_by,reviewed_by,approved),
    FOREIGN KEY (tenant_id,facility_id,signer_sha256) REFERENCES dc.studio_signer_grant,
    FOREIGN KEY (tenant_id,facility_id,published_by) REFERENCES dc.control_principal (tenant_id,facility_id,actor_id)
);

CREATE TABLE dc.studio_deployment_handoff (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    version_id uuid NOT NULL,
    handoff_id uuid NOT NULL,
    publication_id uuid NOT NULL,
    manifest_sha256 text NOT NULL,
    requested_by uuid NOT NULL,
    created_at timestamptz(3) NOT NULL,
    expires_at timestamptz(3) NOT NULL CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes'),
    PRIMARY KEY (tenant_id,facility_id,handoff_id),
    FOREIGN KEY (tenant_id,facility_id,version_id,publication_id,manifest_sha256)
        REFERENCES dc.studio_profile_publication (tenant_id,facility_id,version_id,publication_id,manifest_sha256),
    FOREIGN KEY (tenant_id,facility_id,requested_by) REFERENCES dc.control_principal (tenant_id,facility_id,actor_id)
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['studio_profile_version','studio_profile_review','studio_signer_grant',
        'studio_profile_publication','studio_deployment_handoff']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('CREATE POLICY studio_scope ON dc.%I USING (
            tenant_id = nullif(current_setting(''dc.tenant_id'',true),'''')::uuid AND
            facility_id = nullif(current_setting(''dc.facility_id'',true),'''')::uuid
        )', scoped_table);
    END LOOP;
END $$;

CREATE FUNCTION dc.lock_studio_reference(scope_tenant uuid,scope_facility uuid,reference_lock text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.capture_parse_profile p JOIN dc.profile_lock l USING (tenant_id,facility_id,profile_lock)
        WHERE p.tenant_id=scope_tenant AND p.facility_id=scope_facility AND p.profile_lock=reference_lock
            AND scope_tenant=nullif(current_setting('dc.tenant_id',true),'')::uuid
            AND scope_facility=nullif(current_setting('dc.facility_id',true),'')::uuid
            AND p.revoked_at IS NULL AND l.revoked_at IS NULL
            AND (l.plugin_id,l.package_version,l.manifest_sha256,l.parser_package_sha256,l.mapping_version,l.context_issuer)=
                (p.plugin_id,p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.mapping_version,p.context_issuer)
        FOR SHARE OF p,l
    )
$$;

CREATE FUNCTION dc.lock_studio_signer(scope_tenant uuid,scope_facility uuid,certificate_sha text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.studio_signer_grant g
        WHERE g.tenant_id=scope_tenant AND g.facility_id=scope_facility AND g.signer_sha256=certificate_sha
            AND scope_tenant=nullif(current_setting('dc.tenant_id',true),'')::uuid
            AND scope_facility=nullif(current_setting('dc.facility_id',true),'')::uuid
            AND g.revoked_at IS NULL AND g.starts_at<=clock_timestamp() AND g.expires_at>clock_timestamp()
        FOR SHARE OF g
    )
$$;

REVOKE ALL ON FUNCTION dc.lock_studio_reference(uuid,uuid,text),dc.lock_studio_signer(uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_studio_reference(uuid,uuid,text),dc.lock_studio_signer(uuid,uuid,text) TO dc_control;
GRANT SELECT, INSERT ON dc.studio_profile_version,dc.studio_profile_review,dc.studio_profile_publication,
    dc.studio_deployment_handoff TO dc_control;

COMMIT;
