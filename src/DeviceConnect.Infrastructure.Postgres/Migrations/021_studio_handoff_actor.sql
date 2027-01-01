BEGIN;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM dc.studio_deployment_handoff h
        JOIN dc.studio_profile_publication p USING (tenant_id,facility_id,version_id,publication_id,manifest_sha256)
        WHERE h.requested_by IN (p.authored_by,p.reviewed_by,p.published_by)
    ) THEN
        RAISE EXCEPTION 'Existing Studio handoff violates actor separation';
    END IF;
END $$;

CREATE FUNCTION dc.check_studio_handoff_actor() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM dc.studio_profile_publication p
        WHERE (p.tenant_id,p.facility_id,p.version_id,p.publication_id,p.manifest_sha256) =
              (NEW.tenant_id,NEW.facility_id,NEW.version_id,NEW.publication_id,NEW.manifest_sha256)
            AND NEW.requested_by NOT IN (p.authored_by,p.reviewed_by,p.published_by)
    ) THEN
        RAISE EXCEPTION 'Studio handoff requires a matching publication and independent actor'
            USING ERRCODE='check_violation', CONSTRAINT='studio_handoff_independent_actor';
    END IF;
    RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION dc.check_studio_handoff_actor() FROM PUBLIC;
CREATE TRIGGER studio_handoff_independent_actor BEFORE INSERT OR UPDATE ON dc.studio_deployment_handoff
FOR EACH ROW EXECUTE FUNCTION dc.check_studio_handoff_actor();

COMMIT;
