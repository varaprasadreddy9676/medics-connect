"""Apply only optional recovery DDL using the reference database's checksum ledger."""
import hashlib
from pathlib import Path

entry = "008_recovery.sql"
source = (Path("src/DeviceConnect.Infrastructure.Postgres/Migrations") / entry).read_bytes()
migration = source.decode().strip()
if not migration.startswith("BEGIN;") or not migration.endswith("COMMIT;"):
    raise SystemExit("Invalid recovery migration envelope.")
digest = hashlib.sha256(source).hexdigest()
print("BEGIN;\nSELECT pg_advisory_xact_lock(43676, 6101);")
print(Path(".dev/recovery/role.sql").read_text())
print(fr"""DO $check$
BEGIN
    IF EXISTS (SELECT 1 FROM public.dc_schema_migration WHERE name = '{entry}' AND sha256 <> '{digest}') THEN
        RAISE EXCEPTION 'Applied migration checksum mismatch for {entry}';
    END IF;
END
$check$;
SELECT NOT EXISTS (SELECT 1 FROM public.dc_schema_migration WHERE name = '{entry}') AS pending \gset
\if :pending
{migration[len('BEGIN;'):-len('COMMIT;')].strip()}
INSERT INTO public.dc_schema_migration(name, sha256) VALUES ('{entry}', '{digest}');
\endif
COMMIT;""")
