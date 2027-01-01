BEGIN;

INSERT INTO dc.facility (tenant_id,facility_id) VALUES (@tenant,@facility);
INSERT INTO dc.destination (tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id)
VALUES (@tenant,@facility,@destination,true,true,'https://relay-target.example.invalid','fixture-key');
INSERT INTO dc.gateway_identity(tenant_id,facility_id,gateway_id,fingerprint) VALUES (@tenant,@facility,@gateway,@gateway_cert);
INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@profile,true);
INSERT INTO dc.profile_lock (tenant_id,facility_id,profile_lock,plugin_id,package_version,manifest_sha256,
    parser_package_sha256,mapping_version,context_issuer)
VALUES (@tenant,@facility,@profile,'dc.parser.sim-capture','2.0.0',@manifest,@package,'2.0.0','urn:dc:demo:order');
INSERT INTO dc.capture_parse_profile (tenant_id,facility_id,profile_lock,plugin_id,package_version,parser_manifest_sha256,
    parser_package_sha256,mapping_version,context_issuer)
VALUES (@tenant,@facility,@profile,'dc.parser.sim-capture','2.0.0',@manifest,@package,'2.0.0','urn:dc:demo:order');
INSERT INTO dc.context_issuance (tenant_id,facility_id,context_id,issuance_id,issuer,identifier_type,external_identifier,
    correlation_sha256,current_version,current_state)
VALUES (@tenant,@facility,@context,@issuance,'urn:dc:demo:order','ORDER','TEST-RELAY-RECEIPT',@correlation,1,'ACTIVE');
INSERT INTO dc.context_issuance_version (tenant_id,facility_id,context_id,version,source_version,state,
    source_evidence_sha256,reported_by) VALUES (@tenant,@facility,@context,1,1,'ACTIVE',@correlation,@actor);
INSERT INTO dc.authorized_ownership_grant (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,
    gateway_cert_sha256,profile_lock,grant_sha256,trust_epoch,active_from,active_until)
VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@gateway_cert,@profile,@grant,1,
    clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour');
INSERT INTO dc.capture_session (tenant_id,facility_id,session_id,assignment_id,generation,gateway_id,device_id,
    profile_lock,grant_sha256,lease_until)
VALUES (@tenant,@facility,@session,@assignment,1,@gateway,@device,@profile,@grant,clock_timestamp()+interval '1 hour');
INSERT INTO dc.raw_evidence_identity
    (tenant_id,facility_id,raw_id,assignment_id,generation,sequence,gateway_id,device_id,profile_lock,protocol)
VALUES (@tenant,@facility,@raw,@assignment,1,1,@gateway,@device,@profile,'CAPTURE_V2');
INSERT INTO dc.captured_raw (tenant_id,facility_id,raw_id,session_id,context_id,context_version,source_message_id,
    envelope,payload,receipt_id)
VALUES (@tenant,@facility,@raw,@session,@context,1,'TEST-MID','{}',decode('aa','hex'),@raw_receipt);
INSERT INTO dc.capture_parse_job (tenant_id,facility_id,raw_id,state,created_at)
VALUES (@tenant,@facility,@raw,'PENDING',clock_timestamp()-interval '2 minutes');
INSERT INTO dc.capture_parse_attempt (tenant_id,facility_id,raw_id,attempt_id,attempt_number,profile_lock,
    parser_manifest_sha256,parser_package_sha256,mapping_version,parser_package_version,status,reason,started_at)
VALUES (@tenant,@facility,@raw,@parse_attempt,1,@profile,@manifest,@package,'2.0.0','2.0.0',
    'PARSED','AWAITING_POLICY',clock_timestamp());
INSERT INTO dc.capture_parse_candidate (tenant_id,facility_id,raw_id,attempt_id,mode,session_id,context_id,issuance_id,
    context_version,context_issuer,correlation_sha256,source_message_id,source_status,right_lexeme,left_lexeme,payload_sha256,
    gateway_received_at_utc,cloud_received_at,receipt_id,output_sha256)
VALUES (@tenant,@facility,@raw,@parse_attempt,'UNSOLICITED',@session,@context,@issuance,1,'urn:dc:demo:order',@correlation,
    'TEST-MID','FINAL','15.0','16.00',@raw_digest,'2026-12-10T09:30:17.200Z',clock_timestamp(),@raw_receipt,@candidate);
INSERT INTO dc.capture_technical_policy (tenant_id,facility_id,policy_id,version,device_id,profile_lock,mapping_version,
    context_issuer,destination_id,mode,effective_from,expires_at,approved_by)
VALUES (@tenant,@facility,@policy,1,@device,@profile,'2.0.0','urn:dc:demo:order',@destination,'VERIFIED_CONTEXT',
    clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',@actor);
INSERT INTO dc.capture_technical_outcome (tenant_id,facility_id,raw_id,evaluation_id,ordinal,attempt_id,evidence_sha256,
    candidate_sha256,policy_id,policy_version,destination_id,disposition,reason_code,evaluator_id,recorded_at)
VALUES (@tenant,@facility,@raw,@evaluation,1,@parse_attempt,@raw_digest,@candidate,@policy,1,@destination,'ELIGIBLE',
    'VERIFIED_CONTEXT_POLICY',@actor,clock_timestamp());
INSERT INTO dc.capture_result_revision (tenant_id,facility_id,result_id,revision,raw_id,evaluation_id,destination_id,
    representation,representation_sha256)
VALUES (@tenant,@facility,@result,1,@raw,@evaluation,@destination,@body,@body_digest);
INSERT INTO dc.capture_result_event (tenant_id,facility_id,destination_id,cursor,event_id,result_id,revision,created_at)
VALUES (@tenant,@facility,@destination,1,@event,@result,1,clock_timestamp());
INSERT INTO dc.relay_route (tenant_id,facility_id,route_id,destination_id,enabled) VALUES (@tenant,@facility,@route,@destination,true);
INSERT INTO dc.relay_identity (tenant_id,facility_id,relay_id,active) VALUES (@tenant,@facility,@relay,true);
INSERT INTO dc.relay_certificate (tenant_id,facility_id,relay_id,fingerprint,starts_at,expires_at)
VALUES (@tenant,@facility,@relay,@fingerprint,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour');
INSERT INTO dc.relay_route_grant (tenant_id,facility_id,route_id,relay_id,grant_epoch,starts_at,expires_at)
VALUES (@tenant,@facility,@route,@relay,7,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour');
INSERT INTO dc.relay_target_signer (tenant_id,facility_id,route_id,target_id,certificate_sha256,starts_at,expires_at,approved_by)
VALUES (@tenant,@facility,@route,@target,@target_cert,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',@actor);

COMMIT;
