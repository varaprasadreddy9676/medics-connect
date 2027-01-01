"""Check scoped synthetic fixture databases and manage a stopped relay backup."""

import base64
import hashlib
import json
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

stage, scratch = sys.argv[1:3]
base = Path(scratch)
expected = json.loads((base / "expected.json").read_bytes())


def database(relative):
    target = base / relative
    return sqlite3.connect(target.as_uri() + "?mode=ro", uri=True, timeout=2)


try:
    if stage == "verify-backup":
        backup = base / "relay-backup/older-inbox.sqlite"
        if backup.stat().st_mode & 0o077 or any(backup.parent.glob(backup.name + "-*")):
            raise ValueError("The stopped relay backup must be a private standalone file.")
        with closing(database("relay-backup/older-inbox.sqlite")) as relay:
            rows = relay.execute("""
                SELECT event_id,state,attempt_count,cloud_handoff IS NOT NULL,
                    application_evidence IS NULL,application_notification IS NULL
                FROM relay_inbox_event
                """).fetchall()
            if rows != [(expected["eventId"], 4, 1, 1, 1, 1)]:
                raise ValueError("The stopped relay backup lacks the pre-application transport checkpoint.")
        sys.exit(0)
    if stage == "restore":
        relay_dir = base / "relay-state"
        prior = base / "completed-inbox"
        prior.mkdir()
        backup = base / "relay-backup/older-inbox.sqlite"
        replacement = relay_dir / "restored-inbox.sqlite"
        shutil.copyfile(backup, replacement)
        for name in ("relay.sqlite", "relay.sqlite-wal", "relay.sqlite-shm"):
            candidate = relay_dir / name
            if candidate.exists():
                candidate.rename(prior / name)
        replacement.rename(relay_dir / "relay.sqlite")
        sys.exit(0)

    with closing(database("target-state/receiver.sqlite")) as target:
        transits = target.execute("SELECT event_id,representation,transport_count FROM transit").fetchall()
        applications = target.execute("SELECT event_id,receipt_id,representation,signed_receipt,receipt_digest FROM application").fetchall()
    if len(transits) != 1:
        raise ValueError("The receiver has no exact single transport.")
    event, original, sends = transits[0]
    if event != expected["eventId"] or hashlib.sha256(original).hexdigest() != expected["representationSha256"] or sends != 1:
        raise ValueError("The receiver observed changed bytes or duplicate transport.")
    if stage == "staged":
        with closing(database("relay-state/relay.sqlite")) as relay:
            rows = relay.execute("SELECT event_id,state,attempt_count FROM relay_inbox_event").fetchall()
        if rows != [(event, 4, 1)] or applications:
            raise ValueError("Transport acceptance is not yet independently established.")
        sys.exit(0)

    if len(applications) != 1:
        raise ValueError("The receiver has no exact single application row.")
    app_event, receipt, stored, wrapper, stored_digest = applications[0]
    if app_event != event or original != stored or hashlib.sha256(wrapper).hexdigest() != stored_digest:
        raise ValueError("Durable application evidence changed.")
    decoded = json.loads(base64.b64decode(json.loads(wrapper)["bodyBase64"], validate=True))
    if decoded["eventId"] != event or decoded["applicationReceiptId"] != receipt or decoded["outcome"] != "APPLICATION_CONFIRMED":
        raise ValueError("Signed receipt does not match the actual application row.")
    if stage == "committed":
        sys.exit(0)

    if stage not in ("reported", "restored", "recovered"):
        raise ValueError("Unexpected fixture assertion.")
    with closing(database("relay-state/relay.sqlite")) as relay:
        rows = relay.execute("""
            SELECT event_id,state,attempt_count,application_receipt_id,application_digest,application_notification IS NOT NULL
            FROM relay_inbox_event
            """).fetchall()
        if stage != "reported":
            attempts = relay.execute("""
                SELECT attempt_id,transition FROM relay_inbox_attempt_log WHERE event_id=? ORDER BY rowid
                """, (event,)).fetchall()
            if attempts.count((decoded["attemptId"], 3)) != 1 or any(
                attempt_id != decoded["attemptId"] for attempt_id, _ in attempts
            ):
                raise ValueError("The relay did not preserve exactly one original send intent.")
            binding = relay.execute("""
                SELECT attempt_id,handoff_id,representation_digest,cloud_handoff IS NOT NULL
                FROM relay_inbox_event WHERE event_id=?
                """, (event,)).fetchone()
            if binding != (decoded["attemptId"], decoded["handoffId"], expected["representationSha256"], 1):
                raise ValueError("The restored relay changed the exact target attempt or handoff.")
    if stage == "restored":
        if rows != [(event, 4, 1, None, None, 0)]:
            raise ValueError("The restored snapshot does not predate application evidence.")
        sys.exit(0)
    if rows != [(event, 6, 1, receipt, stored_digest, 1)]:
        raise ValueError("The relay has not durably acknowledged the application outcome.")
    print(f"{event}|{receipt}|{stored_digest}")
except (sqlite3.Error, KeyError, OSError, ValueError):
    sys.exit(1)
