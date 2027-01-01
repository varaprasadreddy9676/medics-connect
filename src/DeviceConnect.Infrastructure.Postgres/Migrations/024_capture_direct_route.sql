BEGIN;

ALTER TABLE dc.destination
    ADD COLUMN capture_transport text NOT NULL DEFAULT 'PRIVATE_RELAY'
        CHECK (capture_transport IN ('PRIVATE_RELAY','DIRECT')),
    ADD CONSTRAINT destination_capture_transport_binding
        UNIQUE (tenant_id, facility_id, destination_id, capture_transport);

CREATE OR REPLACE FUNCTION dc.keep_destination_binding()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF ROW(OLD.tenant_id, OLD.facility_id, OLD.destination_id, OLD.approved_origin, OLD.key_id, OLD.idempotent,
        OLD.capture_transport) IS DISTINCT FROM
       ROW(NEW.tenant_id, NEW.facility_id, NEW.destination_id, NEW.approved_origin, NEW.key_id, NEW.idempotent,
        NEW.capture_transport) THEN
        RAISE EXCEPTION 'A route binding requires a new destination.'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

ALTER TABLE dc.relay_route
    ADD COLUMN capture_transport text NOT NULL DEFAULT 'PRIVATE_RELAY' CHECK (capture_transport = 'PRIVATE_RELAY'),
    DROP CONSTRAINT relay_route_tenant_id_facility_id_destination_id_fkey,
    ADD CONSTRAINT relay_route_private_capture_destination
        FOREIGN KEY (tenant_id, facility_id, destination_id, capture_transport)
        REFERENCES dc.destination (tenant_id, facility_id, destination_id, capture_transport);

CREATE TABLE dc.capture_direct_route (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    route_id uuid NOT NULL CHECK (route_id <> '00000000-0000-0000-0000-000000000000'),
    destination_id uuid NOT NULL,
    capture_transport text NOT NULL DEFAULT 'DIRECT' CHECK (capture_transport = 'DIRECT'),
    application_signer_certificate bytea NOT NULL CHECK (octet_length(application_signer_certificate) BETWEEN 1 AND 8192),
    application_signer_sha256 text NOT NULL CHECK (
        application_signer_sha256 = encode(sha256(application_signer_certificate), 'hex')
    ),
    enabled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, facility_id, route_id),
    UNIQUE (tenant_id, facility_id, destination_id),
    UNIQUE (tenant_id, facility_id, route_id, destination_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, capture_transport)
        REFERENCES dc.destination (tenant_id, facility_id, destination_id, capture_transport)
);

CREATE FUNCTION dc.keep_capture_direct_route_binding()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF ROW(OLD.tenant_id, OLD.facility_id, OLD.route_id, OLD.destination_id, OLD.application_signer_certificate,
        OLD.application_signer_sha256) IS DISTINCT FROM
       ROW(NEW.tenant_id, NEW.facility_id, NEW.route_id, NEW.destination_id, NEW.application_signer_certificate,
        NEW.application_signer_sha256) THEN
        RAISE EXCEPTION 'A direct capture route binding requires a new destination.'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER capture_direct_route_binding_immutable
    BEFORE UPDATE ON dc.capture_direct_route FOR EACH ROW EXECUTE FUNCTION dc.keep_capture_direct_route_binding();

ALTER TABLE dc.capture_direct_route ENABLE ROW LEVEL SECURITY;
ALTER TABLE dc.capture_direct_route FORCE ROW LEVEL SECURITY;
CREATE POLICY capture_direct_route_scope ON dc.capture_direct_route USING (
    tenant_id = nullif(current_setting('dc.tenant_id', true), '')::uuid AND
    facility_id = nullif(current_setting('dc.facility_id', true), '')::uuid
);
CREATE POLICY capture_direct_route_dispatcher_scope ON dc.capture_direct_route AS RESTRICTIVE TO dc_dispatcher
    USING (dc.worker_has_scope(tenant_id, facility_id));

GRANT SELECT ON dc.capture_direct_route TO dc_control;
GRANT SELECT (tenant_id, facility_id, destination_id, route_id, enabled) ON dc.capture_direct_route TO dc_dispatcher;

COMMIT;
