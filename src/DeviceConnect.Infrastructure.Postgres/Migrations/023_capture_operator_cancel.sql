BEGIN;

CREATE FUNCTION dc.cancel_requested_capture(scope_tenant uuid, scope_facility uuid, scoped_actor uuid,
    scoped_command uuid, expected_version integer, cancellation_event uuid, cancellation_digest text)
RETURNS TABLE (command_version integer, deadline_utc timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    WITH target AS MATERIALIZED (
        SELECT command.tenant_id,command.facility_id,command.command_id,command.deadline_at
        FROM dc.capture_command command
        WHERE scope_tenant = nullif(current_setting('dc.tenant_id', true), '')::uuid
            AND scope_facility = nullif(current_setting('dc.facility_id', true), '')::uuid
            AND (command.tenant_id,command.facility_id,command.command_id) = (scope_tenant,scope_facility,scoped_command)
            AND command.version = expected_version AND command.version < 2147483647
            AND command.state = 'REQUESTED'
            AND EXISTS (
                SELECT 1 FROM dc.capture_command_event issued
                JOIN dc.control_principal actor USING (tenant_id,facility_id,actor_id)
                WHERE (issued.tenant_id,issued.facility_id,issued.command_id) =
                    (command.tenant_id,command.facility_id,command.command_id)
                    AND issued.event_id = command.command_id AND issued.version = 1 AND issued.state = 'REQUESTED'
                    AND issued.reason_code = 'OPERATOR_REQUEST' AND issued.actor_id = scoped_actor
                    AND actor.active AND actor.actor_kind = 'HUMAN' AND 'capture:request' = ANY(actor.allowed_scopes)
            )
        FOR UPDATE OF command
    ), changed AS (
        UPDATE dc.capture_command command SET state = 'CANCELLED', version = command.version + 1
        FROM target
        WHERE (command.tenant_id,command.facility_id,command.command_id) = (target.tenant_id,target.facility_id,target.command_id)
            AND target.deadline_at > clock_timestamp()
        RETURNING command.version, command.deadline_at
    ), recorded AS (
        INSERT INTO dc.capture_command_event (tenant_id,facility_id,command_id,event_id,version,state,
            reason_code,actor_id,request_digest)
        SELECT scope_tenant,scope_facility,scoped_command,cancellation_event,version,'CANCELLED',
            'OPERATOR_CANCEL_BEFORE_ACCEPTANCE',scoped_actor,cancellation_digest FROM changed
        RETURNING version
    )
    SELECT changed.version, changed.deadline_at FROM changed JOIN recorded USING (version)
$$;
REVOKE ALL ON FUNCTION dc.cancel_requested_capture(uuid,uuid,uuid,uuid,integer,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.cancel_requested_capture(uuid,uuid,uuid,uuid,integer,uuid,text) TO dc_control;

COMMIT;
