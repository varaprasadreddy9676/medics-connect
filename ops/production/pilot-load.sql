BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '8s';
SET LOCAL TIME ZONE 'UTC';
SELECT set_config('dc.tenant_id', :'tenant', true) AS tenant_scope,
       set_config('dc.facility_id', :'facility', true) AS facility_scope
\gset

WITH cohort AS (
    SELECT raw.tenant_id,raw.facility_id,raw.raw_id,raw.received_at
    FROM dc.raw_evidence_identity lane
    JOIN dc.captured_raw raw USING (tenant_id,facility_id,raw_id)
    WHERE lane.tenant_id=:'tenant'::uuid AND lane.facility_id=:'facility'::uuid
        AND lane.assignment_id=:'assignment'::uuid AND lane.generation=:'generation'::bigint
        AND lane.protocol='CAPTURE_V2' AND raw.received_at>=:'window_start'::timestamptz
        AND raw.received_at<:'window_end'::timestamptz
)
-- BEGIN DIRECT
, selected_route AS (
    SELECT tenant_id,facility_id,destination_id,route_id FROM dc.capture_direct_route
    WHERE tenant_id=:'tenant'::uuid AND facility_id=:'facility'::uuid AND route_id=:'route'::uuid AND enabled
), outcomes AS (
    SELECT raw.raw_id,e.event_id,e.revision,p.outcome,p.recorded_at
    FROM cohort raw
    JOIN dc.capture_result_revision v USING (tenant_id,facility_id,raw_id)
    JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,result_id,revision)
    JOIN selected_route r USING (tenant_id,facility_id,destination_id)
    LEFT JOIN dc.capture_direct_delivery q USING (tenant_id,facility_id,destination_id,route_id,event_id)
    LEFT JOIN dc.capture_direct_receipt p
        ON (p.tenant_id,p.facility_id,p.destination_id,p.event_id)=(q.tenant_id,q.facility_id,q.destination_id,q.event_id)
        AND p.outcome=q.state
)
-- BEGIN RELAY
, selected_route AS (
    SELECT tenant_id,facility_id,destination_id,route_id FROM dc.relay_route
    WHERE tenant_id=:'tenant'::uuid AND facility_id=:'facility'::uuid AND route_id=:'route'::uuid AND enabled
), outcomes AS (
    SELECT raw.raw_id,e.event_id,e.revision,p.outcome,p.recorded_at
    FROM cohort raw
    JOIN dc.capture_result_revision v USING (tenant_id,facility_id,raw_id)
    JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,result_id,revision)
    JOIN selected_route r USING (tenant_id,facility_id,destination_id)
    LEFT JOIN dc.relay_handoff h USING (tenant_id,facility_id,destination_id,route_id,event_id)
    LEFT JOIN dc.relay_application_receipt p
        USING (tenant_id,facility_id,destination_id,route_id,event_id,relay_id,grant_epoch,handoff_id)
)
-- END ROUTE
, per_capture AS (
    SELECT c.raw_id, c.received_at, count(o.event_id) AS event_count,
        count(*) FILTER (WHERE o.revision=1 AND o.outcome='APPLICATION_CONFIRMED') AS confirmed_count,
        min(o.recorded_at) FILTER (WHERE o.revision=1 AND o.outcome='APPLICATION_CONFIRMED') AS confirmed_at
    FROM cohort c LEFT JOIN outcomes o USING (raw_id)
    GROUP BY c.raw_id,c.received_at
), measured AS (
    SELECT *, CASE WHEN event_count=1 AND confirmed_count=1 AND confirmed_at>=received_at
        THEN ceil(extract(epoch FROM confirmed_at-received_at)*1000)::bigint END AS receipt_ms
    FROM per_capture
)
SELECT json_build_object(
    'routeEnabled', EXISTS(SELECT 1 FROM selected_route),
    'windowEnded', :'window_end'::timestamptz<=statement_timestamp(),
    'capturedCount', count(*),
    'confirmedCount', count(receipt_ms),
    'missingOrUnconfirmedCount', count(*) FILTER (WHERE event_count<=1 AND confirmed_count=0),
    'multipleEventCount', count(*) FILTER (WHERE event_count>1),
    'invalidTimingCount', count(*) FILTER (WHERE event_count=1 AND confirmed_count=1 AND confirmed_at<received_at),
    'p50ReceiptMs', percentile_disc(0.5) WITHIN GROUP (ORDER BY receipt_ms),
    'p95ReceiptMs', percentile_disc(0.95) WITHIN GROUP (ORDER BY receipt_ms),
    'p99ReceiptMs', percentile_disc(0.99) WITHIN GROUP (ORDER BY receipt_ms),
    'maxReceiptMs', max(receipt_ms)
)
FROM measured;
ROLLBACK;
