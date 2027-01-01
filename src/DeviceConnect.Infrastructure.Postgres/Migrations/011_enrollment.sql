BEGIN;

DO $role$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_enrollment') THEN
        CREATE ROLE dc_enrollment NOLOGIN NOBYPASSRLS;
    END IF;
END
$role$;

CREATE TABLE dc.enrollment_provisioner (
    issuer text NOT NULL,
    subject_id text NOT NULL,
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    can_issue boolean NOT NULL DEFAULT false,
    can_revoke boolean NOT NULL DEFAULT false,
    revoked_at timestamptz,
    PRIMARY KEY (issuer, subject_id, tenant_id, facility_id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility,
    CHECK (length(issuer) BETWEEN 9 AND 256 AND length(subject_id) BETWEEN 1 AND 256)
);

CREATE TABLE dc.gateway_certificate (
    fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    valid_until timestamptz NOT NULL,
    overlap_until timestamptz,
    is_current boolean NOT NULL,
    revoked_at timestamptz,
    FOREIGN KEY (tenant_id, facility_id, gateway_id) REFERENCES dc.gateway_identity,
    CHECK (overlap_until IS NULL OR overlap_until <= valid_until)
);
CREATE UNIQUE INDEX one_current_gateway_certificate ON dc.gateway_certificate (tenant_id, facility_id, gateway_id)
    WHERE is_current AND revoked_at IS NULL;

CREATE TABLE dc.enrollment_grant (
    grant_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    issuer text NOT NULL,
    subject_id text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('ENROLL','RENEW')),
    prior_fingerprint text CHECK (prior_fingerprint ~ '^[0-9a-f]{64}$'),
    code_digest bytea NOT NULL UNIQUE CHECK (octet_length(code_digest) = 32),
    nonce text NOT NULL CHECK (nonce ~ '^[A-Za-z0-9_-]{43}$'),
    expires_at timestamptz NOT NULL,
    redeemed_at timestamptz,
    redeem_digest bytea CHECK (octet_length(redeem_digest) = 32),
    response jsonb,
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility,
    CHECK ((mode = 'RENEW') = (prior_fingerprint IS NOT NULL)),
    CHECK ((redeemed_at IS NULL) = (response IS NULL) AND (response IS NULL) = (redeem_digest IS NULL))
);

CREATE TABLE dc.enrollment_audit (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    facility_id uuid NOT NULL,
    gateway_id uuid NOT NULL,
    issuer text NOT NULL,
    subject_id text NOT NULL,
    event_kind text NOT NULL CHECK (event_kind IN ('GRANT_ISSUED','CERTIFICATE_ISSUED','CERTIFICATE_REVOKED')),
    grant_id uuid REFERENCES dc.enrollment_grant,
    certificate_fingerprint text CHECK (certificate_fingerprint ~ '^[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES dc.facility
);

REVOKE ALL ON dc.enrollment_provisioner, dc.gateway_certificate, dc.enrollment_grant, dc.enrollment_audit
    FROM PUBLIC, dc_enrollment;

-- Keep V1 static identities working only while a gateway has no managed certificate history.
CREATE OR REPLACE FUNCTION dc.resolve_gateway(cert_fingerprint text)
RETURNS TABLE (tenant_id uuid, facility_id uuid, gateway_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    RETURN QUERY
    SELECT g.tenant_id, g.facility_id, g.gateway_id
    FROM dc.gateway_identity g JOIN dc.gateway_certificate c
      ON (g.tenant_id,g.facility_id,g.gateway_id) = (c.tenant_id,c.facility_id,c.gateway_id)
    WHERE c.fingerprint = cert_fingerprint AND g.revoked_at IS NULL AND c.revoked_at IS NULL
      AND c.valid_until > clock_timestamp() AND (c.is_current OR c.overlap_until > clock_timestamp())
    FOR SHARE OF g, c;
    IF FOUND THEN RETURN; END IF;

    RETURN QUERY
    SELECT g.tenant_id, g.facility_id, g.gateway_id
    FROM dc.gateway_identity g
    WHERE g.fingerprint = cert_fingerprint AND g.revoked_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM dc.gateway_certificate c
                       WHERE (c.tenant_id,c.facility_id,c.gateway_id) = (g.tenant_id,g.facility_id,g.gateway_id))
      AND NOT EXISTS (SELECT 1 FROM dc.gateway_certificate c WHERE c.fingerprint = cert_fingerprint)
    FOR SHARE OF g;
END
$$;

CREATE FUNCTION dc.enrollment_current_certificate(p_tenant uuid, p_site uuid, p_gateway uuid, p_fingerprint text)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT 1 FROM dc.gateway_identity g
        WHERE (g.tenant_id,g.facility_id,g.gateway_id) = (p_tenant,p_site,p_gateway) AND g.revoked_at IS NULL
          AND (
            EXISTS (
                SELECT 1 FROM dc.gateway_certificate c
                WHERE (c.tenant_id,c.facility_id,c.gateway_id) = (p_tenant,p_site,p_gateway)
                  AND c.fingerprint = p_fingerprint AND c.is_current AND c.revoked_at IS NULL
                  AND c.valid_until > clock_timestamp()
            )
            OR (g.fingerprint = p_fingerprint AND NOT EXISTS (
                SELECT 1 FROM dc.gateway_certificate c
                WHERE (c.tenant_id,c.facility_id,c.gateway_id) = (p_tenant,p_site,p_gateway)
            ))
          )
    )
$$;

CREATE FUNCTION dc.issue_enrollment_grant(
    p_issuer text,p_subject text,p_tenant uuid,p_site uuid,p_gateway uuid,p_mode text,p_prior text,
    p_id uuid,p_digest bytea,p_nonce text)
RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE until_time timestamptz := date_trunc('milliseconds', clock_timestamp() + interval '5 minutes');
BEGIN
    PERFORM 1 FROM dc.enrollment_provisioner p
      WHERE (p.issuer,p.subject_id,p.tenant_id,p.facility_id) = (p_issuer,p_subject,p_tenant,p_site)
        AND p.can_issue AND p.revoked_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;

    IF p_mode = 'ENROLL' AND p_prior IS NULL THEN
        IF EXISTS(SELECT 1 FROM dc.gateway_identity g WHERE g.gateway_id = p_gateway) THEN RETURN NULL; END IF;
    ELSIF p_mode = 'RENEW' AND p_prior IS NOT NULL THEN
        IF NOT dc.enrollment_current_certificate(p_tenant,p_site,p_gateway,p_prior) THEN RETURN NULL; END IF;
    ELSE
        RETURN NULL;
    END IF;

    INSERT INTO dc.enrollment_grant(grant_id,tenant_id,facility_id,gateway_id,issuer,subject_id,mode,
        prior_fingerprint,code_digest,nonce,expires_at)
      VALUES (p_id,p_tenant,p_site,p_gateway,p_issuer,p_subject,p_mode,p_prior,p_digest,p_nonce,until_time);
    INSERT INTO dc.enrollment_audit(tenant_id,facility_id,gateway_id,issuer,subject_id,event_kind,grant_id)
      VALUES (p_tenant,p_site,p_gateway,p_issuer,p_subject,'GRANT_ISSUED',p_id);
    RETURN until_time;
END
$$;

CREATE FUNCTION dc.lock_enrollment_grant(p_id uuid,p_digest bytea,p_request bytea,p_presented text)
RETURNS TABLE (result text, tenant uuid, facility uuid, gateway uuid, nonce text, mode text, replay jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE record_row dc.enrollment_grant%ROWTYPE;
BEGIN
    SELECT * INTO record_row FROM dc.enrollment_grant g
     WHERE g.grant_id = p_id AND g.code_digest = p_digest FOR UPDATE;
    IF NOT FOUND OR p_presented IS DISTINCT FROM record_row.prior_fingerprint THEN RETURN; END IF;

    IF record_row.redeemed_at IS NOT NULL THEN
        IF clock_timestamp() > record_row.redeemed_at + interval '10 minutes' THEN RETURN; END IF;
        IF record_row.redeem_digest <> p_request THEN
            RETURN QUERY SELECT 'CONFLICT'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text, NULL::text, NULL::jsonb;
        ELSE
            RETURN QUERY SELECT 'REPLAY'::text, record_row.tenant_id, record_row.facility_id,
                record_row.gateway_id, NULL::text, record_row.mode, record_row.response;
        END IF;
        RETURN;
    END IF;
    IF record_row.expires_at <= clock_timestamp() THEN RETURN; END IF;

    PERFORM 1 FROM dc.enrollment_provisioner p
      WHERE (p.issuer,p.subject_id,p.tenant_id,p.facility_id) =
          (record_row.issuer,record_row.subject_id,record_row.tenant_id,record_row.facility_id)
        AND p.can_issue AND p.revoked_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RETURN; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('dc-enroll:' || record_row.gateway_id::text, 0));
    IF record_row.mode = 'ENROLL' AND EXISTS(SELECT 1 FROM dc.gateway_identity g WHERE g.gateway_id = record_row.gateway_id) THEN
        RETURN;
    END IF;
    IF record_row.mode = 'RENEW' AND NOT dc.enrollment_current_certificate(
        record_row.tenant_id,record_row.facility_id,record_row.gateway_id,record_row.prior_fingerprint) THEN
        RETURN;
    END IF;
    RETURN QUERY SELECT 'AVAILABLE'::text, record_row.tenant_id, record_row.facility_id, record_row.gateway_id,
        record_row.nonce, record_row.mode, NULL::jsonb;
END
$$;

CREATE FUNCTION dc.finish_enrollment(
    p_grant uuid,p_code bytea,p_request bytea,p_prior text,p_prior_until timestamptz,
    p_cert text,p_cert_until timestamptz,p_response jsonb)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE record_row dc.enrollment_grant%ROWTYPE;
DECLARE overlap_time timestamptz;
BEGIN
    IF NOT EXISTS(SELECT 1 FROM dc.lock_enrollment_grant(p_grant,p_code,p_request,p_prior) l WHERE l.result = 'AVAILABLE') THEN
        RETURN NULL;
    END IF;
    SELECT * INTO STRICT record_row FROM dc.enrollment_grant g WHERE g.grant_id = p_grant;
    IF p_cert_until <= clock_timestamp() OR p_cert_until > clock_timestamp() + interval '31 days'
        OR p_cert = record_row.prior_fingerprint OR jsonb_typeof(p_response) <> 'object'
        OR p_response->>'certificateSha256' IS DISTINCT FROM p_cert THEN
        RETURN NULL;
    END IF;
    IF EXISTS(SELECT 1 FROM dc.gateway_identity g WHERE g.fingerprint = p_cert) THEN RETURN NULL; END IF;

    IF record_row.mode = 'ENROLL' THEN
        INSERT INTO dc.gateway_identity(tenant_id,facility_id,gateway_id,fingerprint)
          VALUES (record_row.tenant_id,record_row.facility_id,record_row.gateway_id,p_cert);
    ELSE
        IF p_prior_until IS NULL OR p_prior_until <= clock_timestamp() THEN RETURN NULL; END IF;

        overlap_time := date_trunc('milliseconds', least(p_prior_until, clock_timestamp() + interval '15 minutes'));
        -- A legacy certificate moves into the managed registry on its first renewal.
        INSERT INTO dc.gateway_certificate(fingerprint,tenant_id,facility_id,gateway_id,valid_until,is_current,overlap_until)
          VALUES (p_prior,record_row.tenant_id,record_row.facility_id,record_row.gateway_id,p_prior_until,false,overlap_time)
          ON CONFLICT (fingerprint) DO NOTHING;
        UPDATE dc.gateway_certificate c SET is_current=false,
            overlap_until=least(c.valid_until,overlap_time)
          WHERE c.fingerprint=p_prior AND (c.tenant_id,c.facility_id,c.gateway_id)=
            (record_row.tenant_id,record_row.facility_id,record_row.gateway_id)
          RETURNING c.overlap_until INTO STRICT overlap_time;
        -- Do not stack overlap windows across successful rapid rotations.
        UPDATE dc.gateway_certificate c SET overlap_until=NULL
          WHERE (c.tenant_id,c.facility_id,c.gateway_id)=(record_row.tenant_id,record_row.facility_id,record_row.gateway_id)
            AND c.fingerprint<>p_prior AND NOT c.is_current AND c.overlap_until IS NOT NULL;
    END IF;

    INSERT INTO dc.gateway_certificate(fingerprint,tenant_id,facility_id,gateway_id,valid_until,is_current)
      VALUES (p_cert,record_row.tenant_id,record_row.facility_id,record_row.gateway_id,p_cert_until,true);
    p_response := p_response || jsonb_build_object('priorOverlapUntilUtc', overlap_time);
    UPDATE dc.enrollment_grant g SET redeemed_at=clock_timestamp(),redeem_digest=p_request,response=p_response
      WHERE g.grant_id=p_grant;
    INSERT INTO dc.enrollment_audit(tenant_id,facility_id,gateway_id,issuer,subject_id,event_kind,grant_id,certificate_fingerprint)
      VALUES (record_row.tenant_id,record_row.facility_id,record_row.gateway_id,record_row.issuer,
        record_row.subject_id,'CERTIFICATE_ISSUED',p_grant,p_cert);
    RETURN p_response;
END
$$;

CREATE FUNCTION dc.revoke_enrollment_certificate(
    p_issuer text,p_subject text,p_tenant uuid,p_site uuid,p_gateway uuid,p_certificate text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    PERFORM 1 FROM dc.enrollment_provisioner p
      WHERE (p.issuer,p.subject_id,p.tenant_id,p.facility_id) = (p_issuer,p_subject,p_tenant,p_site)
        AND p.can_revoke AND p.revoked_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('dc-enroll:' || p_gateway::text, 0));

    UPDATE dc.gateway_certificate c SET revoked_at=clock_timestamp()
      WHERE (c.tenant_id,c.facility_id,c.gateway_id,c.fingerprint)=(p_tenant,p_site,p_gateway,p_certificate)
        AND c.revoked_at IS NULL;
    IF FOUND THEN
        INSERT INTO dc.enrollment_audit(tenant_id,facility_id,gateway_id,issuer,subject_id,event_kind,certificate_fingerprint)
          VALUES (p_tenant,p_site,p_gateway,p_issuer,p_subject,'CERTIFICATE_REVOKED',p_certificate);
        RETURN true;
    END IF;
    RETURN EXISTS(SELECT 1 FROM dc.gateway_certificate c
      WHERE (c.tenant_id,c.facility_id,c.gateway_id,c.fingerprint)=(p_tenant,p_site,p_gateway,p_certificate)
        AND c.revoked_at IS NOT NULL);
END
$$;

REVOKE ALL ON FUNCTION dc.enrollment_current_certificate(uuid,uuid,uuid,text),
    dc.issue_enrollment_grant(text,text,uuid,uuid,uuid,text,text,uuid,bytea,text),
    dc.lock_enrollment_grant(uuid,bytea,bytea,text),
    dc.finish_enrollment(uuid,bytea,bytea,text,timestamptz,text,timestamptz,jsonb),
    dc.revoke_enrollment_certificate(text,text,uuid,uuid,uuid,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA dc TO dc_enrollment;
GRANT EXECUTE ON FUNCTION dc.issue_enrollment_grant(text,text,uuid,uuid,uuid,text,text,uuid,bytea,text),
    dc.lock_enrollment_grant(uuid,bytea,bytea,text),
    dc.finish_enrollment(uuid,bytea,bytea,text,timestamptz,text,timestamptz,jsonb),
    dc.revoke_enrollment_certificate(text,text,uuid,uuid,uuid,text) TO dc_enrollment;

COMMIT;
