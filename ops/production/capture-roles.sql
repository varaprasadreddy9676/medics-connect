-- Apply after the capture worker migration has created and granted dc_capture_worker.
BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_capture_worker_login') THEN
        CREATE ROLE dc_capture_worker_login NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE device_connect TO dc_capture_worker_login;
GRANT dc_capture_worker TO dc_capture_worker_login;

COMMIT;
