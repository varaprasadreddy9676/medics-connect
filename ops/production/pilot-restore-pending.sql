-- Called inside the exact-event reconciliation transaction, after setting site scope.
-- BEGIN DIRECT
WITH unresolved_direct AS (
    SELECT q.* FROM dc.capture_direct_delivery q
    WHERE q.tenant_id=:'tenant'::uuid AND q.facility_id=:'facility'::uuid
        AND q.route_id=:'route'::uuid AND q.state <> 'APPLICATION_CONFIRMED'
),
route_records AS (
    SELECT to_jsonb(q) - 'event_body' AS row_value FROM unresolved_direct q
    UNION ALL
    SELECT to_jsonb(a) FROM unresolved_direct q
    JOIN dc.capture_direct_attempt a USING (tenant_id,facility_id,destination_id,event_id)
    UNION ALL
    SELECT to_jsonb(o) FROM unresolved_direct q
    JOIN dc.capture_direct_attempt_outcome o USING (tenant_id,facility_id,destination_id,event_id)
)
-- BEGIN RELAY
WITH route_records AS (
    SELECT jsonb_build_object('event',to_jsonb(e),'handoff',to_jsonb(h),
        'application',to_jsonb(p) - 'evidence_body' - 'evidence_signature') AS row_value
    FROM dc.relay_route route
    JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id)
    LEFT JOIN dc.relay_handoff h USING (tenant_id,facility_id,destination_id,route_id,event_id)
    LEFT JOIN dc.relay_application_receipt p
        USING (tenant_id,facility_id,destination_id,route_id,event_id,handoff_id,relay_id,grant_epoch)
    WHERE route.tenant_id=:'tenant'::uuid AND route.facility_id=:'facility'::uuid AND route.route_id=:'route'::uuid
        AND p.outcome IS DISTINCT FROM 'APPLICATION_CONFIRMED'
    UNION ALL
    SELECT to_jsonb(g) FROM dc.relay_route_grant g
    WHERE g.tenant_id=:'tenant'::uuid AND g.facility_id=:'facility'::uuid AND g.route_id=:'route'::uuid
)
-- END ROUTE
, scoped_rows AS (
    SELECT 'captureParser' AS category, to_jsonb(j) AS row_value
    FROM dc.capture_parse_job j
    WHERE j.tenant_id=:'tenant'::uuid AND j.facility_id=:'facility'::uuid AND j.state <> 'DONE'
    UNION ALL
    SELECT 'captureCommand', jsonb_build_object('command',to_jsonb(c) - 'payload' - 'signature',
        'signedBodySha256',encode(sha256(c.payload),'hex'),'signatureSha256',encode(sha256(c.signature),'hex'))
    FROM dc.capture_command c
    WHERE c.tenant_id=:'tenant'::uuid AND c.facility_id=:'facility'::uuid
        AND c.state IN ('REQUESTED','ACCEPTED','ARMED','EXECUTING','UNCERTAIN')
    UNION ALL
    SELECT 'legacyParser', to_jsonb(j)
    FROM dc.parse_job j
    WHERE j.tenant_id=:'tenant'::uuid AND j.facility_id=:'facility'::uuid AND j.state <> 'DONE'
    UNION ALL
    SELECT 'legacyDelivery', to_jsonb(d)
    FROM dc.delivery d
    WHERE d.tenant_id=:'tenant'::uuid AND d.facility_id=:'facility'::uuid AND d.state <> 'APPLICATION_CONFIRMED'
    UNION ALL
    SELECT 'ownershipGrant', to_jsonb(g)
    FROM dc.authorized_ownership_grant g
    WHERE g.tenant_id=:'tenant'::uuid AND g.facility_id=:'facility'::uuid
    UNION ALL
    SELECT 'assignmentFence', to_jsonb(a)
    FROM dc.assignment a
    WHERE a.tenant_id=:'tenant'::uuid AND a.facility_id=:'facility'::uuid
    UNION ALL
    SELECT 'selectedRoute', row_value FROM route_records
), fingerprints AS (
    SELECT category, encode(sha256(convert_to(row_value::text,'UTF8')),'hex') AS row_digest
    FROM scoped_rows
), totals AS (
    SELECT category, count(*) AS row_count,
        encode(sha256(convert_to(string_agg(row_digest,'' ORDER BY row_digest COLLATE "C"),'UTF8')),'hex') AS digest
    FROM fingerprints GROUP BY category
)
SELECT json_object_agg(category, json_build_object('rowCount',COALESCE(row_count,0),
    'sha256',COALESCE(digest,encode(sha256(''::bytea),'hex'))))
FROM unnest(ARRAY['captureParser','captureCommand','legacyParser','legacyDelivery',
                 'ownershipGrant','assignmentFence','selectedRoute']) AS expected(category)
LEFT JOIN totals USING (category);
