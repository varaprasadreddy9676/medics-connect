\set ON_ERROR_STOP on
DO $$ BEGIN
    IF current_database()<>'dc_history_fixture' OR current_setting('dc.history_fixture',true) IS DISTINCT FROM 'on'
       OR current_setting('server_version_num')::int/10000<>18 THEN
        RAISE EXCEPTION 'An isolated PostgreSQL 18 history fixture is required';
    END IF;
END $$;
SET statement_timeout = 0;
SET TIME ZONE 'UTC';

CREATE SCHEMA history_fixture;
CREATE FUNCTION history_fixture.id(label text, n bigint) RETURNS uuid
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$ SELECT overlay(overlay(substr(encode(sha256(convert_to('dc-history-v1:'||label||':'||n,'UTF8')),'hex'),1,32) placing '4' from 13) placing 'a' from 17)::uuid $$;

CREATE TEMP TABLE fixture_lane AS
SELECT site, lane, history_fixture.id('tenant',site) tenant_id, history_fixture.id('facility',site) facility_id,
    history_fixture.id('assignment',site*16+lane) assignment_id, history_fixture.id('device',site*16+lane) device_id,
    history_fixture.id('gateway',site) gateway_id, history_fixture.id('destination',site) destination_id,
    history_fixture.id('profile-context',site) context_id, history_fixture.id('operator',site) actor_id,
    encode(sha256(convert_to('dc-history-profile:'||site,'UTF8')),'hex') profile_lock
FROM generate_series(0,3) site CROSS JOIN generate_series(0,15) lane;

BEGIN;
INSERT INTO dc.facility SELECT tenant_id,facility_id FROM fixture_lane WHERE lane=0;
INSERT INTO dc.gateway_identity(tenant_id,facility_id,gateway_id,fingerprint)
SELECT tenant_id,facility_id,gateway_id,encode(sha256(convert_to('dc-history-gateway:'||site,'UTF8')),'hex')
FROM fixture_lane WHERE lane=0;
INSERT INTO dc.destination(tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id)
SELECT tenant_id,facility_id,destination_id,true,true,'https://history-fixture.invalid/','history-fixture'
FROM fixture_lane WHERE lane=0;
INSERT INTO dc.assignment(tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
SELECT tenant_id,facility_id,assignment_id,1,gateway_id,device_id,profile_lock,true FROM fixture_lane;
INSERT INTO dc.profile_lock(tenant_id,facility_id,profile_lock,plugin_id,package_version,manifest_sha256,parser_package_sha256,mapping_version,context_issuer)
SELECT tenant_id,facility_id,profile_lock,'dc.parser.sim-line','1.0.0',repeat('1',64),repeat('2',64),'1.0.0','urn:dc:demo:order'
FROM fixture_lane WHERE lane=0;
INSERT INTO dc.context_ref (tenant_id,facility_id,context_id,issuer,identifier,current_version)
SELECT tenant_id,facility_id,context_id,'urn:dc:demo:order','SYNTHETIC-HISTORY-'||repeat('X',site*8),1
FROM fixture_lane WHERE lane=0;
INSERT INTO dc.context_version(tenant_id,facility_id,context_id,version,source_version,state,reported_by)
SELECT tenant_id,facility_id,context_id,1,1,'ACTIVE',actor_id FROM fixture_lane WHERE lane=0;
COMMIT;

CREATE PROCEDURE history_fixture.seed(total bigint, chunk integer)
LANGUAGE plpgsql AS $$
DECLARE
    tail bigint := 0;
BEGIN
    IF total<100 OR total>20000000 OR chunk<100 OR chunk>100000 THEN
        RAISE EXCEPTION 'Synthetic fixture row or batch bound exceeded';
    END IF;
    WHILE tail<total LOOP
        CREATE TEMP TABLE batch ON COMMIT DROP AS
        WITH source AS (
            SELECT i,((i-1)/100)%16 lane,CASE WHEN (i-1)%100<75 THEN 0 WHEN (i-1)%100<90 THEN 1
                WHEN (i-1)%100<98 THEN 2 ELSE 3 END site
            FROM generate_series(tail+1,least(tail+chunk,total)) i
        ), typed AS (
            SELECT s.i, f.*,
                a.expected_sequence + row_number() over(partition by f.site,f.lane order by i)-1 seq,
                history_fixture.id('raw',i) raw_id,history_fixture.id('receipt',i) receipt_id,
                '2026-01-01T00:00:00Z'::timestamptz + i*interval '1 second' received,
                'SYNTHETIC-HISTORY-'||repeat('X',s.site*8) context_value,
                'HISTORY-'||i mid, (10+i%19)::text||CASE WHEN i%3=0 THEN '.00' ELSE '.0' END right_value,
                (10+i%17)::text||CASE WHEN i%4=0 THEN '.125' ELSE '.00' END left_value
            FROM source s JOIN fixture_lane f USING (site,lane)
            JOIN dc.assignment a USING (tenant_id,facility_id,assignment_id)
            WHERE a.generation=1
        ), original AS (
            SELECT *, convert_to('DC1|MID='||mid||'|CTX='||context_value||'|R='||right_value||'|L='||left_value||chr(10),'UTF8') payload,
                to_char(received,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') utc
            FROM typed
        )
        SELECT *,encode(sha256(payload),'hex') digest, history_fixture.id('attempt',i) attempt_id,
            history_fixture.id('decision',i) decision_id,history_fixture.id('result',i) result_id,history_fixture.id('event',i) event_id
        FROM original;

        INSERT INTO dc.raw_record (tenant_id,facility_id,raw_id,assignment_id,generation,sequence,gateway_id,device_id,profile_lock,envelope,payload)
        SELECT tenant_id,facility_id,raw_id,assignment_id,1,seq,gateway_id,device_id,profile_lock,
            jsonb_build_object('schemaVersion','1.0','rawId',raw_id,'gatewayId',gateway_id,'deviceId',device_id,
                'assignmentId',assignment_id,'generation','1','sequence',seq::text,'profileLockSha256',profile_lock,
                'connectionEpoch',history_fixture.id('session',site*16+lane),
                'receivedAtUtc',utc,'protocol','dc.sim.line.v1','mediaType','text/plain','sourceMessageId',mid,
                'byteLength',octet_length(payload),'payloadSha256',digest,'payloadBase64',replace(encode(payload,'base64'),chr(10),'')),payload
        FROM batch;
        INSERT INTO dc.receipt(tenant_id,facility_id,raw_id,receipt_id,received_at)
        SELECT tenant_id,facility_id,raw_id,receipt_id,received FROM batch;

        INSERT INTO dc.parse_attempt(tenant_id,facility_id,raw_id,attempt_id,attempt_number,profile_lock,manifest_sha256,
            parser_package_sha256,status,reason,started_at,completed_at)
        SELECT tenant_id,facility_id,raw_id,attempt_id,1,profile_lock,repeat('1',64),repeat('2',64),
            CASE WHEN i%20=18 THEN 'HELD' ELSE 'PARSED' END,'SYNTHETIC_HISTORY',received,received FROM batch WHERE i%20<>19;
        INSERT INTO dc.parse_candidate (tenant_id,facility_id,raw_id,attempt_id,context_issuer,context_identifier,source_message_id,
            source_status,right_value,left_value,output_sha256)
        SELECT tenant_id,facility_id,raw_id,attempt_id,'urn:dc:demo:order',context_value,mid,'not-supplied',right_value,left_value,
            encode(sha256(convert_to(jsonb_build_array(mid,context_value,right_value,left_value)::text,'UTF8')),'hex')
        FROM batch WHERE i%20<18;
        INSERT INTO dc.source_message(tenant_id,facility_id,assignment_id,generation,source_message_id,first_raw_id,payload_sha256)
        SELECT tenant_id,facility_id,assignment_id,1,mid,raw_id,digest FROM batch WHERE i%20<18;
        INSERT INTO dc.parse_job(tenant_id,facility_id,raw_id,state,due_at,attempt_count,candidate_attempt_id)
        SELECT tenant_id,facility_id,raw_id,CASE WHEN i%20=19 THEN 'PENDING' WHEN i%20=18 THEN 'HELD' ELSE 'DONE' END,
            received,CASE WHEN i%20=19 THEN 0 ELSE 1 END,CASE WHEN i%20<18 THEN attempt_id END FROM batch;

        INSERT INTO dc.technical_decision(tenant_id,facility_id,raw_id,decision_id,attempt_id,context_id,context_version,actor_id,state,reason,decided_at)
        SELECT tenant_id,facility_id,raw_id,decision_id,attempt_id,context_id,1,actor_id,'ELIGIBLE','Generated history fixture',received
        FROM batch WHERE i%20<6;
        INSERT INTO dc.result_revision (tenant_id,facility_id,result_id,revision,decision_id,representation)
        SELECT tenant_id,facility_id,result_id,1,decision_id,jsonb_build_object(
            'schemaVersion','1.0','resultId',result_id,'revision',1,'technicalStatus','ELIGIBLE','sourceStatus','not-supplied',
            'context',jsonb_build_object('contextId',context_id,'contextVersion',1,'system','urn:dc:demo:order',
                'value',context_value,'match','EXACT_VERIFIED'),
            'observations',jsonb_build_array(
                jsonb_build_object('code','iop.right','laterality','right','sourceField','R','valueOriginal',right_value,
                    'valueDecimal',right_value,'unitOriginal',null,'unitProfileDeclared','mmHg'),
                jsonb_build_object('code','iop.left','laterality','left','sourceField','L','valueOriginal',left_value,
                    'valueDecimal',left_value,'unitOriginal',null,'unitProfileDeclared','mmHg')),
            'provenance',jsonb_build_object('rawId',raw_id,'receiptId',receipt_id,'profileLockSha256',profile_lock,
                'parserPackageSha256',repeat('2',64),'mappingVersion','1.0.0','sourceObservedAt',null,
                'timeQuality','device-time-not-provided','gatewayReceivedAtUtc',utc,'cloudReceivedAtUtc',utc,
                'gatewayId',gateway_id,'deviceId',device_id,'parseAttemptId',attempt_id,'technicalApprovalId',decision_id,
                'technicalApprovedAtUtc',utc,'rawPayloadSha256',digest))
        FROM batch WHERE i%20<6;
        INSERT INTO dc.outbox(tenant_id,facility_id,event_id,result_id,revision,event_type,body,created_at)
        SELECT tenant_id,facility_id,event_id,result_id,1,'deviceconnect.result.eligible.v1',
            convert_to(jsonb_build_object('specversion','1.0','id',event_id,'source','urn:deviceconnect:demo',
                'type','deviceconnect.result.eligible.v1','subject','results/'||result_id,'time',utc,
                'datacontenttype','application/json','data',jsonb_build_object('resultId',result_id,'revision',1,
                'resourcePath','/api/v1/results/'||result_id||'/revisions/1'))::text,'UTF8'),received
        FROM batch WHERE i%20<6;
        INSERT INTO dc.delivery(tenant_id,facility_id,destination_id,event_id,state,attempt_count,due_at,deadline_at,ambiguous_attempt)
        SELECT tenant_id,facility_id,destination_id,event_id,
            CASE WHEN i%20=0 THEN 'PENDING' WHEN i%20=1 THEN 'UNCERTAIN' ELSE 'APPLICATION_CONFIRMED' END,
            CASE WHEN i%20=0 THEN 0 WHEN i%20=1 THEN 2 ELSE 1 END,received,received+interval '15 minutes',i%20=1
        FROM batch WHERE i%20<6;
        INSERT INTO dc.delivery_attempt(tenant_id,facility_id,destination_id,event_id,attempt_id,attempt_number,started_at,key_id)
        SELECT tenant_id,facility_id,destination_id,event_id,history_fixture.id('delivery-attempt',i*2+n),n,received,'history-fixture'
        FROM batch CROSS JOIN generate_series(1,2) n WHERE i%20 BETWEEN 1 AND 5 AND (n=1 OR i%20=1);
        INSERT INTO dc.delivery_attempt_outcome(tenant_id,facility_id,destination_id,event_id,attempt_id,code,http_status,completed_at)
        SELECT tenant_id,facility_id,destination_id,event_id,history_fixture.id('delivery-attempt',i*2+n),
            CASE WHEN i%20=1 THEN 'TARGET_OUTCOME_UNKNOWN' ELSE 'HTTP_ACCEPTED' END,
            CASE WHEN i%20<>1 THEN 202 END,received
        FROM batch CROSS JOIN generate_series(1,2) n WHERE i%20 BETWEEN 1 AND 5 AND (n=1 OR i%20=1);
        INSERT INTO dc.consumer_receipt(tenant_id,facility_id,destination_id,event_id,receipt_id,outcome,external_commit_ref,reported_at,received_at,body_digest)
        SELECT tenant_id,facility_id,destination_id,event_id,history_fixture.id('app-receipt',i),'APPLICATION_CONFIRMED',
            'history-fixture:'||event_id,received,received,encode(sha256(convert_to('history-fixture:'||event_id,'UTF8')),'hex')
        FROM batch WHERE i%20 BETWEEN 2 AND 5;

        UPDATE dc.assignment a SET expected_sequence=x.next
        FROM (SELECT tenant_id,assignment_id,max(seq)+1 next FROM batch GROUP BY tenant_id,assignment_id) x
        WHERE a.tenant_id=x.tenant_id AND a.assignment_id=x.assignment_id AND a.generation=1;
        tail := least(tail+chunk,total);
        COMMIT;
    END LOOP;
END $$;
CALL history_fixture.seed(:rows,:batch);
ANALYZE;
