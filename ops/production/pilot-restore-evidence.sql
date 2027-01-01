BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '8s';
SET LOCAL TIME ZONE 'UTC';
SET LOCAL bytea_output = 'hex';
SELECT set_config('dc.tenant_id', :'tenant', true) AS tenant_scope,
       set_config('dc.facility_id', :'facility', true) AS facility_scope
\gset

-- BEGIN DIRECT
WITH receiving AS (
    SELECT q.tenant_id,q.facility_id,q.destination_id,q.route_id,q.event_id,
        p.receipt_id AS application_receipt_id,p.cloud_acceptance_id,p.attempt_id,p.outcome,
        p.evidence_sha256,encode(sha256(p.evidence),'hex') AS signed_material_sha256,
        NULL::uuid AS handoff_id,NULL::text AS handoff_sha256
    FROM dc.capture_direct_delivery q
    JOIN dc.capture_direct_receipt p USING (tenant_id,facility_id,destination_id,event_id)
    WHERE q.tenant_id=:'tenant'::uuid AND q.facility_id=:'facility'::uuid
        AND q.route_id=:'route'::uuid AND q.event_id=:'event'::uuid
        AND q.state='APPLICATION_CONFIRMED' AND p.outcome='APPLICATION_CONFIRMED'
        AND p.evidence_sha256=encode(sha256(p.evidence),'hex')
)
-- BEGIN RELAY
WITH receiving AS (
    SELECT h.tenant_id,h.facility_id,h.destination_id,h.route_id,h.event_id,
        p.application_receipt_id,p.cloud_acceptance_id,p.attempt_id,p.outcome,
        p.evidence_sha256,encode(sha256(p.evidence_body || sha256(p.evidence_signature)),'hex') AS signed_material_sha256,
        h.handoff_id,h.request_sha256 AS handoff_sha256
    FROM dc.relay_handoff h
    JOIN dc.relay_application_receipt p USING
        (tenant_id,facility_id,destination_id,route_id,event_id,relay_id,grant_epoch,handoff_id)
    WHERE h.tenant_id=:'tenant'::uuid AND h.facility_id=:'facility'::uuid
        AND h.route_id=:'route'::uuid AND h.event_id=:'event'::uuid
        AND p.outcome='APPLICATION_CONFIRMED'
)
-- END ROUTE
SELECT json_build_object(
    'schemaVersion','1.0','route',:'route_kind','tenantId',e.tenant_id,'facilityId',e.facility_id,
    'destinationId',e.destination_id,'routeId',p.route_id,'eventId',e.event_id,
    'resultId',e.result_id,'revision',e.revision,'cursor',e.cursor::text,'rawId',raw.raw_id,
    'rawReceiptId',raw.receipt_id,'profileLockSha256',lane.profile_lock,
    'representationSha256',v.representation_sha256,'payloadSha256',encode(sha256(raw.payload),'hex'),
    'outcome',p.outcome,'applicationReceiptId',p.application_receipt_id,'cloudAcceptanceId',p.cloud_acceptance_id,
    'attemptId',p.attempt_id,'applicationEvidenceSha256',p.evidence_sha256,
    'signedMaterialSha256',p.signed_material_sha256,'handoffId',p.handoff_id,'handoffSha256',p.handoff_sha256
)
FROM receiving p
JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
JOIN dc.capture_result_revision v USING (tenant_id,facility_id,destination_id,result_id,revision)
JOIN dc.captured_raw raw USING (tenant_id,facility_id,raw_id)
JOIN dc.raw_evidence_identity lane USING (tenant_id,facility_id,raw_id)
WHERE lane.protocol='CAPTURE_V2'
    AND v.representation_sha256=encode(sha256(v.representation),'hex')
    AND raw.envelope->>'payloadSha256'=encode(sha256(raw.payload),'hex');
