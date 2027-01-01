"""Read only scoped synthetic fixture databases during the relay integration probe."""

import base64
import hashlib
import json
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

    if stage != "reported":
        raise ValueError("Unexpected fixture assertion.")
    with closing(database("relay-state/relay.sqlite")) as relay:
        rows = relay.execute("""
            SELECT event_id,state,attempt_count,application_receipt_id,application_digest,application_notification IS NOT NULL
            FROM relay_inbox_event
            """).fetchall()
    if rows != [(event, 6, 1, receipt, stored_digest, 1)]:
        raise ValueError("The relay has not durably acknowledged the application outcome.")
    print(f"{event}|{receipt}|{stored_digest}")
except (sqlite3.Error, KeyError, OSError, ValueError):
    sys.exit(1)
