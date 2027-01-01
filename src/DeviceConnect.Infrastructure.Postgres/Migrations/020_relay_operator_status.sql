BEGIN;

-- The control operator view reads evidence identifiers and times under existing
-- forced tenant/facility RLS. Signed bodies, external references and keys stay private.
GRANT SELECT (tenant_id, facility_id, route_id, destination_id, enabled) ON dc.relay_route TO dc_control;
GRANT SELECT (tenant_id, facility_id, relay_id, active) ON dc.relay_identity TO dc_control;
GRANT SELECT (tenant_id, facility_id, route_id, relay_id, grant_epoch, starts_at, expires_at, revoked_at)
    ON dc.relay_route_grant TO dc_control;
GRANT SELECT (tenant_id, facility_id, route_id, destination_id, event_id, relay_id, grant_epoch, handoff_id, recorded_at)
    ON dc.relay_handoff TO dc_control;
GRANT SELECT (tenant_id, facility_id, route_id, destination_id, event_id, relay_id, grant_epoch, handoff_id,
    result_id, revision, outcome, application_receipt_id, cloud_acceptance_id, observed_at, recorded_at)
    ON dc.relay_application_receipt TO dc_control;

COMMIT;
