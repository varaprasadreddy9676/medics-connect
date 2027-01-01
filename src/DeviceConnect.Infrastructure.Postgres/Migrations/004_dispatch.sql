BEGIN;

ALTER TABLE dc.delivery
    ADD COLUMN ambiguous_attempt boolean NOT NULL DEFAULT false,
    ADD COLUMN attempt_limit integer NOT NULL DEFAULT 5 CHECK (attempt_limit BETWEEN 1 AND 10000),
    ADD COLUMN last_error text CHECK (last_error ~ '^[A-Z][A-Z0-9_]{0,63}$');

ALTER TABLE dc.destination
    ADD CONSTRAINT destination_key_id CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$');

CREATE FUNCTION dc.keep_destination_binding()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    IF ROW(OLD.tenant_id, OLD.facility_id, OLD.destination_id, OLD.approved_origin, OLD.key_id, OLD.idempotent)
        IS DISTINCT FROM
       ROW(NEW.tenant_id, NEW.facility_id, NEW.destination_id, NEW.approved_origin, NEW.key_id, NEW.idempotent) THEN
        RAISE EXCEPTION 'A route binding requires a new destination.'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER destination_binding_immutable
    BEFORE UPDATE ON dc.destination FOR EACH ROW EXECUTE FUNCTION dc.keep_destination_binding();

CREATE TABLE dc.delivery_attempt (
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
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id) REFERENCES dc.delivery
);

CREATE TABLE dc.delivery_attempt_outcome (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    code text NOT NULL CHECK (code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    http_status integer CHECK (http_status BETWEEN 100 AND 599),
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, destination_id, event_id, attempt_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id, attempt_id) REFERENCES dc.delivery_attempt
);

CREATE TABLE dc.delivery_retry_request (
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    destination_id uuid NOT NULL,
    event_id uuid NOT NULL,
    requested_by uuid NOT NULL,
    request_id uuid NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 512),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, facility_id, requested_by, request_id),
    FOREIGN KEY (tenant_id, facility_id, destination_id, event_id) REFERENCES dc.delivery
);

CREATE INDEX delivery_route_due ON dc.delivery (tenant_id, facility_id, destination_id, state, due_at);
CREATE INDEX delivery_route_deadline ON dc.delivery (tenant_id, facility_id, destination_id, deadline_at)
    WHERE state IN ('PENDING', 'LEASED', 'TRANSPORT_ACCEPTED');

DO $$
DECLARE
    scoped_table text;
BEGIN
    FOREACH scoped_table IN ARRAY ARRAY['delivery_attempt', 'delivery_attempt_outcome', 'delivery_retry_request']
    LOOP
        EXECUTE format('ALTER TABLE dc.%I ENABLE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format('ALTER TABLE dc.%I FORCE ROW LEVEL SECURITY', scoped_table);
        EXECUTE format(
            'CREATE POLICY tenant_facility ON dc.%I USING (
                tenant_id = nullif(current_setting(''dc.tenant_id'', true), '''')::uuid AND
                facility_id = nullif(current_setting(''dc.facility_id'', true), '''')::uuid
            )', scoped_table);
    END LOOP;
    FOREACH scoped_table IN ARRAY ARRAY['destination', 'outbox', 'delivery', 'delivery_attempt', 'delivery_attempt_outcome', 'audit']
    LOOP
        EXECUTE format(
            'CREATE POLICY dispatcher_identity_scope ON dc.%I AS RESTRICTIVE TO dc_dispatcher
             USING (dc.worker_has_scope(tenant_id, facility_id))', scoped_table);
    END LOOP;
END $$;

GRANT USAGE ON SCHEMA dc TO dc_dispatcher;
GRANT EXECUTE ON FUNCTION dc.worker_has_scope(uuid, uuid) TO dc_dispatcher;
GRANT SELECT ON dc.destination, dc.outbox, dc.delivery TO dc_dispatcher;
GRANT UPDATE (state, attempt_count, due_at, lease_token, lease_expires_at, ambiguous_attempt, last_error)
    ON dc.delivery TO dc_dispatcher;
GRANT SELECT, INSERT ON dc.delivery_attempt, dc.delivery_attempt_outcome TO dc_dispatcher;
GRANT INSERT ON dc.audit TO dc_dispatcher;

GRANT SELECT ON dc.delivery_attempt, dc.delivery_attempt_outcome TO dc_control;
GRANT SELECT, INSERT ON dc.delivery_retry_request TO dc_control;
GRANT UPDATE (attempt_limit, due_at, deadline_at, last_error, ambiguous_attempt) ON dc.delivery TO dc_control;

CREATE FUNCTION dc.request_delivery_retry(
    scope_tenant uuid, scope_facility uuid, route_id uuid, target_event uuid,
    retry_actor uuid, retry_request uuid, retry_reason text
)
RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
DECLARE
    existing dc.delivery_retry_request%ROWTYPE;
BEGIN
    IF retry_reason IS NULL OR char_length(retry_reason) NOT BETWEEN 1 AND 512
        OR nullif(btrim(retry_reason), '') IS NULL
        OR scope_tenant IS DISTINCT FROM nullif(current_setting('dc.tenant_id', true), '')::uuid
        OR scope_facility IS DISTINCT FROM nullif(current_setting('dc.facility_id', true), '')::uuid THEN
        RETURN 'REFUSED';
    END IF;

    SELECT * INTO existing FROM dc.delivery_retry_request
    WHERE tenant_id = scope_tenant AND facility_id = scope_facility
        AND requested_by = retry_actor AND request_id = retry_request;
    IF FOUND THEN
        IF ROW(existing.destination_id, existing.event_id, existing.reason)
            IS NOT DISTINCT FROM ROW(route_id, target_event, retry_reason) THEN
            RETURN 'REPLAY';
        END IF;
        RETURN 'CONFLICT';
    END IF;

    UPDATE dc.delivery AS delivery
    SET state = 'PENDING', lease_token = NULL, lease_expires_at = NULL, last_error = NULL,
        ambiguous_attempt = delivery.ambiguous_attempt OR delivery.state IN ('TRANSPORT_ACCEPTED', 'UNCERTAIN'),
        due_at = clock_timestamp(), deadline_at = clock_timestamp() + interval '15 minutes',
        attempt_limit = delivery.attempt_count + 5
    FROM dc.destination AS destination
    WHERE delivery.tenant_id = scope_tenant AND delivery.facility_id = scope_facility
        AND delivery.destination_id = route_id AND delivery.event_id = target_event
        AND delivery.state IN ('TRANSPORT_ACCEPTED', 'UNCERTAIN', 'DEAD_LETTER') AND delivery.attempt_count <= 9995
        AND (destination.tenant_id, destination.facility_id, destination.destination_id) =
            (scope_tenant, scope_facility, route_id) AND destination.enabled AND destination.idempotent;
    IF NOT FOUND THEN
        SELECT * INTO existing FROM dc.delivery_retry_request
        WHERE tenant_id = scope_tenant AND facility_id = scope_facility
            AND requested_by = retry_actor AND request_id = retry_request;
        IF FOUND THEN
            IF ROW(existing.destination_id, existing.event_id, existing.reason)
                IS NOT DISTINCT FROM ROW(route_id, target_event, retry_reason) THEN
                RETURN 'REPLAY';
            END IF;
            RETURN 'CONFLICT';
        END IF;
        RETURN 'REFUSED';
    END IF;

    INSERT INTO dc.delivery_retry_request (
        tenant_id, facility_id, destination_id, event_id, requested_by, request_id, reason
    ) VALUES (scope_tenant, scope_facility, route_id, target_event, retry_actor, retry_request, retry_reason);
    INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
    VALUES (scope_tenant, scope_facility, retry_actor, target_event, 'DELIVERY_RETRY_REQUESTED');
    RETURN 'REQUEUED';
EXCEPTION WHEN unique_violation THEN
    RETURN 'CONFLICT';
END;
$$;
REVOKE ALL ON FUNCTION dc.request_delivery_retry(uuid, uuid, uuid, uuid, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.request_delivery_retry(uuid, uuid, uuid, uuid, uuid, uuid, text) TO dc_control;

COMMIT;
