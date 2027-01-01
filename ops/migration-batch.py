"""Apply the selected migration set and checksum ledger in one PostgreSQL transaction."""
import hashlib
import json
import sys
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parent.parent / "src/DeviceConnect.Infrastructure.Postgres/Migrations"
FILES = ("001_ingress.sql", "002_parse.sql", "003_review.sql", "004_dispatch.sql")
selection = sys.argv[1:]
manifest = "--manifest" in selection
if manifest:
    selection.remove("--manifest")
phases = {"--build-02": 2, "--private-capture": 2, "--private-direct": 4, "--private-relay": 4, "--build-03": 3, "--build-04": 4, "--build-05": 5,
          "--build-04-correction-intake": 4, "--build-04-his-capture": 4, "--build-04-his-direct": 4,
          "--build-04-his-artifact": 4, "--build-04-correction-publication": 4}
phase = phases.get(selection[0]) if len(selection) == 1 else None
if phase is not None:
    FILES = (*FILES, "005_issuance.sql", "006_artifacts.sql", "007_ownership.sql",
             "009_capture_commands.sql", "010_v2_parsing.sql", "011_enrollment.sql", "012_capture_policy.sql",
             "014_canonical_capture.sql")
    if phase >= 3:
        FILES = (*FILES, "013_catalog.sql", "016_enrollment_scope.sql")
    elif selection == ["--private-capture"]:
        FILES = (*FILES, "016_enrollment_scope.sql")
    if phase >= 4:
        FILES = (*FILES, "015_relay_handoff.sql", "017_relay_application_receipt.sql",
                 "019_relay_receipt_skew.sql", "020_relay_operator_status.sql")
    if selection == ["--build-04-correction-intake"]:
        FILES = (*FILES, "022_capture_correction_assertion.sql")
    if selection[0] in {"--build-04-correction-publication", "--private-relay"}:
        FILES = (*FILES, "022_capture_correction_assertion.sql", "024_capture_direct_route.sql",
                 "028_capture_correction_publication.sql", "029_capture_correction_route_lock.sql")
    if selection[0] in {"--private-capture", "--private-direct", "--private-relay", "--build-04-his-capture", "--build-04-his-direct", "--build-04-his-artifact"}:
        FILES = (*FILES, "023_capture_operator_cancel.sql")
    if selection[0] in {"--private-direct", "--build-04-his-direct"}:
        FILES = (*FILES, "024_capture_direct_route.sql", "025_capture_direct_delivery.sql",
                      "026_capture_direct_receipt.sql", "030_direct_receipt_outcome.sql", "031_direct_his_reconciliation.sql")
    if selection == ["--build-04-his-artifact"]:
        FILES = (*FILES, "027_capture_artifact_link.sql")
    if phase >= 5:
        FILES = (*FILES, "018_studio_registry.sql", "021_studio_handoff_actor.sql")
elif selection:
    raise SystemExit("Usage: ./scripts/migrate.sh [--build-02|--private-capture|--private-direct|--private-relay|--build-03|--build-04|--build-05|"
                     "--build-04-correction-intake|--build-04-correction-publication|--build-04-his-capture|"
                     "--build-04-his-direct|--build-04-his-artifact]")
if manifest:
    print(json.dumps({name: hashlib.sha256((MIGRATIONS / name).read_bytes()).hexdigest() for name in FILES}))
    sys.exit(0)

print("""BEGIN;
SELECT pg_advisory_xact_lock(43676, 6101);
CREATE TABLE IF NOT EXISTS public.dc_schema_migration (
    name text PRIMARY KEY,
    sha256 text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON public.dc_schema_migration FROM PUBLIC;""")
for name in FILES:
    raw = (MIGRATIONS / name).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    sql = raw.decode().strip()
    if not sql.startswith("BEGIN;") or not sql.endswith("COMMIT;"):
        raise SystemExit("Every migration must retain its transaction wrapper.")
    print(fr"""DO $check$
BEGIN
    IF EXISTS (SELECT 1 FROM public.dc_schema_migration WHERE name = '{name}' AND sha256 <> '{digest}') THEN
        RAISE EXCEPTION 'Applied migration checksum mismatch for {name}';
    END IF;
END
$check$;
SELECT NOT EXISTS (SELECT 1 FROM public.dc_schema_migration WHERE name = '{name}') AS pending \gset
\if :pending
{sql[len('BEGIN;'):-len('COMMIT;')].strip()}
INSERT INTO public.dc_schema_migration(name, sha256) VALUES ('{name}', '{digest}');
\endif""")
print("COMMIT;")
