-- Provision one disabled login for the private dispatcher. The site enables
-- it after installing credentials and granting its exact facility scope.
BEGIN;
DO $$
BEGIN
    IF current_database() <> 'device_connect' THEN
        RAISE EXCEPTION 'Expected the dedicated device_connect database.';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_dispatcher_login') THEN
        CREATE ROLE dc_dispatcher_login NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6;
    END IF;
END
$$;
GRANT CONNECT ON DATABASE device_connect TO dc_dispatcher_login;
GRANT dc_dispatcher TO dc_dispatcher_login;
COMMIT;
