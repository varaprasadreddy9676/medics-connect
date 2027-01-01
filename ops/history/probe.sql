\set ON_ERROR_STOP on
DO $$ BEGIN
    IF current_database()<>'dc_history_fixture' OR current_setting('dc.history_fixture',true) IS DISTINCT FROM 'on'
       OR current_setting('server_version_num')::int/10000<>18 THEN
        RAISE EXCEPTION 'An isolated PostgreSQL 18 history fixture is required';
    END IF;
END $$;
SET TIME ZONE 'UTC';
CREATE SCHEMA history_probe;
CREATE FUNCTION history_probe.measure(statement text, repetitions integer) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
    started timestamptz;
    elapsed double precision[] := '{}';
    observation text;
    plan json;
    materialized text := 'SELECT jsonb_agg(to_jsonb(observed))::text FROM ('||statement||') observed';
BEGIN
    FOR sample IN 0..repetitions LOOP
        started := clock_timestamp();
        EXECUTE materialized INTO observation;
        IF sample>0 THEN
            elapsed := array_append(elapsed,1000*extract(epoch FROM clock_timestamp()-started));
        END IF;
    END LOOP;
    EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) '||materialized INTO plan;
    RETURN (SELECT jsonb_build_object('repetitions',repetitions,'p50Ms',percentile_cont(.5) within group(order by ms),
        'p95Ms',percentile_cont(.95) within group(order by ms),'p99Ms',percentile_cont(.99) within group(order by ms),
        'explain',plan) FROM unnest(elapsed) ms);
END $$;

CREATE TEMP TABLE probe_queries(name text, statement text);
INSERT INTO probe_queries VALUES
    ('noisyTenantLaneNewest100',format($q$
        SELECT raw_id, sequence FROM dc.raw_record WHERE tenant_id=%L AND assignment_id=%L AND generation=1
        ORDER BY sequence DESC LIMIT 100
        $q$,history_fixture.id('tenant',0),history_fixture.id('assignment',0))),
    ('smallTenantLaneNewest100',format($q$
        SELECT raw_id, sequence FROM dc.raw_record WHERE tenant_id=%L AND assignment_id=%L AND generation=1
        ORDER BY sequence DESC LIMIT 100
        $q$,history_fixture.id('tenant',3),history_fixture.id('assignment',48))),
    ('pendingDeliveryPage100',format($q$
        SELECT event_id,due_at FROM dc.delivery WHERE tenant_id=%L AND facility_id=%L AND destination_id=%L AND state='PENDING'
        ORDER BY due_at LIMIT 100
        $q$,history_fixture.id('tenant',0),history_fixture.id('facility',0),history_fixture.id('destination',0))),
    ('exactReceiptReconciliation',format($q$
        SELECT r.raw_id,r.payload,a.receipt_id FROM dc.raw_record r JOIN dc.receipt a USING (tenant_id,facility_id,raw_id)
        WHERE r.tenant_id=%L AND r.facility_id=%L AND r.raw_id=%L
        $q$,history_fixture.id('tenant',0),history_fixture.id('facility',0),history_fixture.id('raw',1))),
    ('exactResultRevision',format($q$
        SELECT representation FROM dc.result_revision WHERE tenant_id=%L AND facility_id=%L AND result_id=%L AND revision=1
        $q$,history_fixture.id('tenant',0),history_fixture.id('facility',0),history_fixture.id('result',4)));

DO $$
DECLARE accepted bigint;
BEGIN
    SELECT count(*) INTO accepted FROM dc.raw_record;
    IF accepted<>(SELECT count(*) FROM dc.receipt) OR accepted<>(SELECT count(*) FROM dc.parse_job) THEN
        RAISE EXCEPTION 'No accepted raw row may lack its receipt or job';
    END IF;
    IF EXISTS (
        SELECT 1 FROM dc.assignment a LEFT JOIN (
            SELECT tenant_id,assignment_id,generation,count(*) n,min(sequence) low,max(sequence) high
            FROM dc.raw_record GROUP BY tenant_id,assignment_id,generation
        ) r USING (tenant_id,assignment_id,generation)
        WHERE a.expected_sequence IS DISTINCT FROM coalesce(r.high,0)+1 OR (r.n IS NOT NULL AND (r.low<>1 OR r.high<>r.n))
    ) THEN RAISE EXCEPTION 'The fixture contains noncontiguous lanes'; END IF;
    IF EXISTS (SELECT 1 FROM dc.raw_record WHERE (envelope->>'payloadSha256') IS DISTINCT FROM encode(sha256(payload),'hex')
        OR decode(envelope->>'payloadBase64','base64') IS DISTINCT FROM payload OR (envelope->>'byteLength')::int IS DISTINCT FROM octet_length(payload)) THEN
        RAISE EXCEPTION 'Original byte digest or length differs from staged metadata';
    END IF;
    IF EXISTS (
        SELECT 1 FROM dc.source_message m JOIN dc.raw_record r
        ON (m.tenant_id,m.facility_id,m.assignment_id,m.generation,m.first_raw_id)=
           (r.tenant_id,r.facility_id,r.assignment_id,r.generation,r.raw_id)
        WHERE m.payload_sha256 IS DISTINCT FROM (r.envelope->>'payloadSha256')
           OR m.source_message_id IS DISTINCT FROM (r.envelope->>'sourceMessageId')
    ) THEN RAISE EXCEPTION 'Source identity failed reconciliation'; END IF;
    IF EXISTS (
        SELECT 1 FROM dc.delivery d LEFT JOIN (
           SELECT tenant_id,facility_id,destination_id,event_id,count(*) AS n FROM dc.delivery_attempt GROUP BY 1,2,3,4
        ) a USING(tenant_id,facility_id,destination_id,event_id)
        WHERE d.attempt_count<>coalesce(a.n,0)
    ) THEN RAISE EXCEPTION 'Delivery attempts failed reconciliation'; END IF;
END $$;

WITH sizes AS (
    SELECT c.oid,c.relname,pg_table_size(c.oid) table_bytes,pg_indexes_size(c.oid) index_bytes
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='dc' AND c.relkind='r'
), counts AS (
    SELECT 'raw_record' name,count(*) n FROM dc.raw_record UNION ALL SELECT 'receipt',count(*) FROM dc.receipt
    UNION ALL SELECT 'parse_job',count(*) FROM dc.parse_job UNION ALL SELECT 'parse_attempt',count(*) FROM dc.parse_attempt
    UNION ALL SELECT 'parse_candidate',count(*) FROM dc.parse_candidate UNION ALL SELECT 'result_revision',count(*) FROM dc.result_revision
    UNION ALL SELECT 'outbox',count(*) FROM dc.outbox UNION ALL SELECT 'delivery',count(*) FROM dc.delivery
    UNION ALL SELECT 'delivery_attempt',count(*) FROM dc.delivery_attempt
    UNION ALL SELECT 'consumer_receipt',count(*) FROM dc.consumer_receipt
)
SELECT jsonb_build_object('postgresVersion',version(),'fixture','SYNTHETIC_HISTORY_V1',
    'properties',jsonb_build_object('seededRowCount',:rows,'chunk',:batch,'seedAndAnalyzeElapsedSeconds',:seed_seconds,
        'synchronousCommit',current_setting('synchronous_commit'),'sharedBuffers',current_setting('shared_buffers'),
        'historyStartUtc','2026-01-01T00:00:01Z'),
    'counts',(SELECT jsonb_object_agg(name,n) FROM counts),
    'sizes',(SELECT jsonb_object_agg(relname,jsonb_build_object('tableBytes',table_bytes,'indexBytes',index_bytes,
            'totalBytes',table_bytes+index_bytes)) FROM sizes),
    'storage',(SELECT jsonb_build_object('databaseBytes',pg_database_size(current_database()),
        'applicationTableBytes',sum(table_bytes),'applicationIndexBytes',sum(index_bytes),
        'applicationBytesPerRaw',round(sum(table_bytes+index_bytes)/:rows,2)) FROM sizes),
    'tenantRows',(SELECT jsonb_object_agg(tenant_id,n) FROM (SELECT tenant_id,count(*) n FROM dc.raw_record GROUP BY 1) counts_by_tenant),
    'reconciliation',jsonb_build_object('equalRawReceiptJobCounts',true,'contiguousLaneHeads',true,
            'allOriginalBytesVerified',true,'exactSourceLedger',true,'deliveryAttemptCountsMatch',true),
    'queries',(SELECT jsonb_object_agg(name,history_probe.measure(statement,:repetitions)) FROM probe_queries)
);
