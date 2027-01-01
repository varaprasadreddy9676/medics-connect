-- Apply once, by the DBA, after baseline relay migrations on the dedicated database.
BEGIN;

DO $$
BEGIN
    IF current_database() <> 'device_connect' THEN
        RAISE EXCEPTION 'Expected the dedicated device_connect database.';
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dc_relay_login') THEN
        CREATE ROLE dc_relay_login NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 12;
    END IF;
END
$$;

GRANT dc_relay TO dc_relay_login;
GRANT CONNECT ON DATABASE device_connect TO dc_relay_login;

COMMIT;
