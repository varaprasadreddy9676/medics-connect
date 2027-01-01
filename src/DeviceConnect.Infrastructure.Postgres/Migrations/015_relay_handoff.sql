BEGIN;

DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_relay') THEN
        CREATE ROLE dc_relay NOLOGIN NOBYPASSRLS;
    END IF;
END $$;

CREATE TABLE dc.relay_route (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    route_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, facility_id, route_id),
    UNIQUE (tenant_id, facility_id, destination_id),
    UNIQUE (tenant_id, facility_id, route_id, destination_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id) REFERENCES dc.destination
);

CREATE TABLE dc.relay_identity (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    relay_id uuid NOT NULL,
    active boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, facility_id, relay_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

CREATE TABLE dc.relay_certificate (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    relay_id uuid NOT NULL,
    fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > starts_at),
    revoked_at timestamptz,
    FOREIGN KEY (tenant_id, facility_id, relay_id) REFERENCES dc.relay_identity
);

CREATE TABLE dc.relay_route_grant (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    route_id uuid NOT NULL,
    relay_id uuid NOT NULL,
    grant_epoch bigint NOT NULL CHECK (grant_epoch > 0),
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > starts_at),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, facility_id, route_id, grant_epoch),
    UNIQUE (tenant_id, facility_id, route_id, grant_epoch, relay_id),
    FOREIGN KEY (tenant_id, facility_id, route_id) REFERENCES dc.relay_route,
    FOREIGN KEY (tenant_id, facility_id, relay_id) REFERENCES dc.relay_identity
);
CREATE UNIQUE INDEX relay_one_route_owner
    ON dc.relay_route_grant (tenant_id, facility_id, route_id) WHERE revoked_at IS NULL;

ALTER TABLE dc.capture_result_event ADD UNIQUE (tenant_id, facility_id, destination_id, event_id);
CREATE TABLE dc.relay_handoff (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    route_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    relay_id uuid NOT NULL,
    grant_epoch bigint NOT NULL,
    handoff_id uuid NOT NULL,
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    recorded_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, route_id, event_id),
    UNIQUE (tenant_id, facility_id, route_id, handoff_id),
    FOREIGN KEY (tenant_id, facility_id, route_id, destination_id)
        REFERENCES dc.relay_route (tenant_id, facility_id, route_id, destination_id),
    FOREIGN KEY (tenant_id, facility_id, route_id, grant_epoch, relay_id)
        REFERENCES dc.relay_route_grant (tenant_id, facility_id, route_id, grant_epoch, relay_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id)
        REFERENCES dc.capture_result_event (tenant_id, facility_id, destination_id, event_id)
);

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['relay_route','relay_identity','relay_certificate','relay_route_grant','relay_handoff']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY scoped_relay ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
END $$;

CREATE FUNCTION dc.resolve_relay_route(cert_fingerprint text, wanted_route uuid)
RETURNS TABLE (tenant_id uuid, facility_id uuid, route_id uuid, relay_id uuid, destination_id uuid, grant_epoch bigint)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT r.tenant_id,r.facility_id,r.route_id,i.relay_id,r.destination_id,g.grant_epoch
    FROM dc.relay_certificate c
    JOIN dc.relay_identity i USING (tenant_id,facility_id,relay_id)
    JOIN dc.relay_route_grant g USING (tenant_id,facility_id,relay_id)
    JOIN dc.relay_route r USING (tenant_id,facility_id,route_id)
    JOIN dc.destination d USING (tenant_id,facility_id,destination_id)
    WHERE c.fingerprint=cert_fingerprint AND c.revoked_at IS NULL
        AND c.starts_at<=clock_timestamp() AND c.expires_at>clock_timestamp()
        AND i.active AND g.revoked_at IS NULL AND g.starts_at<=clock_timestamp() AND g.expires_at>clock_timestamp()
        AND r.enabled AND d.enabled AND r.route_id=wanted_route
    FOR SHARE OF c,i,g,r,d
$$;
REVOKE ALL ON FUNCTION dc.resolve_relay_route(text,uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA dc TO dc_relay;
GRANT EXECUTE ON FUNCTION dc.resolve_relay_route(text,uuid) TO dc_relay;
GRANT SELECT ON dc.capture_result_revision, dc.capture_result_event TO dc_relay;
GRANT SELECT, INSERT ON dc.relay_handoff TO dc_relay;

COMMIT;
