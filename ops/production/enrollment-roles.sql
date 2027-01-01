-- Run after the enrollment migration. The site provisions the login secret and
-- enables this dedicated account separately from operator grant assignment.
BEGIN;
DO $$
BEGIN
    IF current_database() <> 'device_connect' THEN
        RAISE EXCEPTION 'Expected the dedicated device_connect database.';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_enrollment_login') THEN
        CREATE ROLE dc_enrollment_login NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6;
    END IF;
END
$$;
GRANT CONNECT ON DATABASE device_connect TO dc_enrollment_login;
GRANT dc_enrollment TO dc_enrollment_login;
COMMIT;
