BEGIN;

-- V1 keeps its existing destinations. A V2 direct-only destination accepts no V1 delivery rows.
ALTER TABLE dc.delivery
    ADD COLUMN capture_transport text NOT NULL DEFAULT 'PRIVATE_RELAY' CHECK (capture_transport = 'PRIVATE_RELAY'),
    DROP CONSTRAINT delivery_tenant_id_facility_id_destination_id_fkey,
    ADD CONSTRAINT delivery_private_capture_destination
        FOREIGN KEY (tenant_id, facility_id, destination_id, capture_transport)
        REFERENCES dc.destination (tenant_id, facility_id, destination_id, capture_transport);

CREATE TABLE dc.capture_direct_delivery (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    route_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'LEASED', 'TRANSPORT_ACCEPTED',
        'APPLICATION_CONFIRMED', 'APPLICATION_REJECTED', 'UNCERTAIN', 'DEAD_LETTER')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    attempt_limit integer NOT NULL DEFAULT 5 CHECK (attempt_limit BETWEEN 1 AND 10000),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_expires_at timestamptz,
    deadline_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '15 minutes',
    ambiguous_attempt boolean NOT NULL DEFAULT false,
    last_error text CHECK (last_error ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    event_body bytea NOT NULL CHECK (octet_length(event_body) BETWEEN 1 AND 8192),
    event_body_sha256 text NOT NULL CHECK (
        event_body_sha256 = encode(sha256(event_body), 'hex')
    ),
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id),
    FOREIGN KEY (tenant_id, facility_id, route_id, destination_id)
        REFERENCES dc.capture_direct_route (tenant_id, facility_id, route_id, destination_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id)
        REFERENCES dc.capture_result_event (tenant_id, facility_id, destination_id, event_id),
    CHECK ((state = 'LEASED') = (lease_token IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE INDEX capture_direct_delivery_route_due
    ON dc.capture_direct_delivery (tenant_id, facility_id, route_id, state, due_at);
CREATE INDEX capture_direct_delivery_route_deadline
    ON dc.capture_direct_delivery (tenant_id, facility_id, route_id, deadline_at)
    WHERE state IN ('PENDING', 'LEASED', 'TRANSPORT_ACCEPTED');

CREATE FUNCTION dc.keep_capture_direct_delivery_binding()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF ROW(OLD.tenant_id, OLD.facility_id, OLD.destination_id, OLD.event_id, OLD.route_id,
        OLD.event_body, OLD.event_body_sha256) IS DISTINCT FROM
       ROW(NEW.tenant_id, NEW.facility_id, NEW.destination_id, NEW.event_id, NEW.route_id,
        NEW.event_body, NEW.event_body_sha256) THEN
        RAISE EXCEPTION 'A direct capture delivery requires a new event.'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER capture_direct_delivery_binding_immutable
    BEFORE UPDATE ON dc.capture_direct_delivery FOR EACH ROW
    EXECUTE FUNCTION dc.keep_capture_direct_delivery_binding();

-- A direct event must commit together with its queue entry even if the API's direct feature flag was misconfigured.
CREATE FUNCTION dc.require_capture_direct_delivery()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM dc.destination d
        WHERE (d.tenant_id, d.facility_id, d.destination_id) = (NEW.tenant_id, NEW.facility_id, NEW.destination_id)
            AND d.capture_transport = 'DIRECT'
    ) AND NOT EXISTS (
        SELECT 1 FROM dc.capture_direct_delivery q
        WHERE (q.tenant_id, q.facility_id, q.destination_id, q.event_id) =
            (NEW.tenant_id, NEW.facility_id, NEW.destination_id, NEW.event_id)
    ) THEN
        RAISE EXCEPTION 'Direct capture publication requires its durable delivery entry.' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE CONSTRAINT TRIGGER capture_direct_publication_has_delivery
    AFTER INSERT ON dc.capture_result_event DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION dc.require_capture_direct_delivery();

CREATE TABLE dc.capture_direct_attempt (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    attempt_number integer NOT NULL CHECK (attempt_number > 0),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id, attempt_id),
    UNIQUE (tenant_id, facility_id, destination_id, event_id, attempt_number),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id)
        REFERENCES dc.capture_direct_delivery (tenant_id, facility_id, destination_id, event_id)
);

CREATE TABLE dc.capture_direct_attempt_outcome (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    code text NOT NULL CHECK (code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    http_status integer CHECK (http_status BETWEEN 100 AND 599),
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id, attempt_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id, attempt_id)
        REFERENCES dc.capture_direct_attempt (tenant_id, facility_id, destination_id, event_id, attempt_id)
);

DO $$
DECLARE scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['capture_direct_delivery', 'capture_direct_attempt', 'capture_direct_attempt_outcome']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY capture_direct_tenant_facility ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
    FOREACH scoped_table IN ARRAY ARRAY['capture_direct_delivery', 'capture_direct_attempt', 'capture_direct_attempt_outcome']
    LOOP
        EXECUTE format(
            'CREATE POLICY capture_direct_dispatcher_scope ON dc.%I AS RESTRICTIVE TO dc_dispatcher
             USING (dc.worker_has_scope(tenant_id, facility_id))', scoped_table);
    END LOOP;
END $$;

GRANT SELECT, INSERT ON dc.capture_direct_delivery TO dc_control;
GRANT SELECT, UPDATE (state, attempt_count, due_at, lease_token, lease_expires_at, ambiguous_attempt, last_error)
    ON dc.capture_direct_delivery TO dc_dispatcher;
GRANT SELECT, INSERT ON dc.capture_direct_attempt, dc.capture_direct_attempt_outcome TO dc_dispatcher;
GRANT SELECT ON dc.capture_direct_attempt, dc.capture_direct_attempt_outcome TO dc_control;
GRANT SELECT (tenant_id, facility_id, destination_id, route_id, enabled) ON dc.capture_direct_route TO dc_dispatcher;
GRANT SELECT (tenant_id, facility_id, destination_id, event_id, result_id, revision)
    ON dc.capture_result_event TO dc_dispatcher;
CREATE POLICY capture_direct_event_dispatcher_scope ON dc.capture_result_event AS RESTRICTIVE TO dc_dispatcher USING (
    dc.worker_has_scope(tenant_id, facility_id) AND EXISTS (
        SELECT 1 FROM dc.capture_direct_route r
        WHERE r.tenant_id = capture_result_event.tenant_id AND r.facility_id = capture_result_event.facility_id
            AND r.destination_id = capture_result_event.destination_id
    )
);

COMMIT;
