BEGIN;

CREATE FUNCTION dc.lock_scoped_enrollment_grant(p_id uuid,p_digest bytea,p_request bytea,p_presented text,
    p_tenant uuid,p_facility uuid,p_gateway uuid)
RETURNS TABLE (result text, tenant uuid, facility uuid, gateway uuid, nonce text, mode text, replay jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    -- Match the exact grant, credential and installed binding under the same row lock
    -- before any fresh issuance or prior replay outcome is visible to the caller.
    PERFORM 1 FROM dc.enrollment_grant g
    WHERE g.grant_id = p_id AND g.code_digest = p_digest
      AND g.prior_fingerprint IS NOT DISTINCT FROM p_presented
      AND g.tenant_id = p_tenant AND g.facility_id = p_facility AND g.gateway_id = p_gateway
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    RETURN QUERY SELECT * FROM dc.lock_enrollment_grant(p_id,p_digest,p_request,p_presented);
END
$$;

REVOKE ALL ON FUNCTION dc.lock_scoped_enrollment_grant(uuid,bytea,bytea,text,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dc.lock_scoped_enrollment_grant(uuid,bytea,bytea,text,uuid,uuid,uuid) TO dc_enrollment;

COMMIT;
