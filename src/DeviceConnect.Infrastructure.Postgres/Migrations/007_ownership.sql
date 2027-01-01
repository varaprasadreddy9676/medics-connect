BEGIN;

CREATE TABLE dc.authorized_ownership_grant (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    gateway_id uuid NOT NULL,
    device_id uuid NOT NULL,
    gateway_cert_sha256 text NOT NULL CHECK (gateway_cert_sha256 ~ '^[0-9a-f]{64}$'),
    profile_lock text NOT NULL CHECK (profile_lock ~ '^[0-9a-f]{64}$'),
    grant_sha256 text NOT NULL CHECK (grant_sha256 ~ '^[0-9a-f]{64}$'),
    trust_epoch bigint NOT NULL CHECK (trust_epoch > 0),
    active_from timestamptz NOT NULL,
    active_until timestamptz NOT NULL CHECK (active_until > active_from AND active_until <= active_from + interval '7 days'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, assignment_id, generation),
    UNIQUE (tenant_id, facility_id, grant_sha256),
    FOREIGN KEY (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock)
        REFERENCES dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock),
    FOREIGN KEY (tenant_id, facility_id, profile_lock) REFERENCES dc.profile_lock
);

ALTER TABLE dc.authorized_ownership_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.authorized_ownership_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY ownership_scope ON dc.authorized_ownership_grant USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);

CREATE FUNCTION dc.current_ownership_grant(scope_tenant uuid, scope_facility uuid, bound_gateway uuid,
    certificate text, grant_digest text)
RETURNS TABLE (trust_epoch bigint, trusted_utc timestamptz, trust_expires_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT g.trust_epoch, clock_timestamp()::timestamptz(3),
        least(g.active_until, clock_timestamp() + interval '10 minutes')::timestamptz(3)
    FROM dc.authorized_ownership_grant g
    JOIN dc.assignment a ON (a.tenant_id, a.facility_id, a.assignment_id, a.generation) =
        (g.tenant_id, g.facility_id, g.assignment_id, g.generation)
    JOIN dc.profile_lock l ON (l.tenant_id, l.facility_id, l.profile_lock) =
        (g.tenant_id, g.facility_id, g.profile_lock)
    WHERE scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
        AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
        AND g.tenant_id = scope_tenant AND g.facility_id = scope_facility AND g.gateway_id = bound_gateway
        AND g.gateway_cert_sha256 = certificate AND g.grant_sha256 = grant_digest
        AND g.revoked_at IS NULL AND a.active AND l.revoked_at IS NULL
        AND g.active_from <= clock_timestamp() AND g.active_until > clock_timestamp()
    FOR SHARE OF g, a, l
$$;
REVOKE ALL ON FUNCTION dc.current_ownership_grant(uuid,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.current_ownership_grant(uuid,uuid,uuid,text,text) TO dc_ingress;

COMMIT;
