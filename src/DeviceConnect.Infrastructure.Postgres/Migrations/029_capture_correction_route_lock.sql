BEGIN;

-- Control may lock the approved route for this transaction without gaining write permissions.
CREATE FUNCTION dc.lock_private_correction_route(scope_tenant uuid, scope_facility uuid, wanted_route uuid,
    wanted_destination uuid)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM dc.relay_route route
        WHERE route.tenant_id = scope_tenant AND route.facility_id = scope_facility
            AND scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
            AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
            AND route.route_id = wanted_route AND route.destination_id = wanted_destination
            AND route.enabled AND route.capture_transport = 'PRIVATE_RELAY'
        FOR SHARE OF route
    )
$$;
REVOKE ALL ON FUNCTION dc.lock_private_correction_route(uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_private_correction_route(uuid,uuid,uuid,uuid) TO dc_control;

COMMIT;
