#!/usr/bin/env python3
"""Record and read back an authorized site decision for an exact direct HIS event."""

import argparse
import getpass
import json
import re
import ssl
import sys
import warnings
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID


class RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def uuid_text(value):
    parsed = UUID(value)
    if not parsed.int or str(parsed) != value:
        raise ValueError
    return value


def json_response(opener, endpoint, headers, body=None):
    with opener.open(Request(endpoint, headers=headers, data=body), timeout=15) as response:
        payload = response.read(8193)
        if len(payload) > 8192:
            raise ValueError
        return response.status, json.loads(payload)


def record(args):
    origin = urlsplit(args.origin)
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None or origin.password is not None or
            args.origin != f"https://{origin.netloc}"):
        raise ValueError
    with args.case_file.open("rb") as case_file:
        content = case_file.read(4097)
    if len(content) > 4096:
        raise ValueError
    case = json.loads(content)
    facility, route, event = (uuid_text(case.pop(key)) for key in ("facilityId", "routeId", "eventId"))
    case_id = uuid_text(case["caseId"])
    if case["schemaVersion"] != "2.0" or not all(re.fullmatch(r"[a-f0-9]{64}", case[field]) for field in (
            "siteEvidenceSha256", "expectedRepresentationSha256")):
        raise ValueError
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        token = getpass.getpass("Scoped delivery reconciliation bearer token: ")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,8192}", token):
        raise ValueError
    base = f"{args.origin}/api/v2/direct-capture/routes/{route}/events/{event}/reconciliations"
    scope = f"?facilityId={facility}"
    authorization = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    headers = {**authorization, "Content-Type": "application/json", "Idempotency-Key": case_id}
    payload = json.dumps(case, separators=(",", ":")).encode()
    opener = build_opener(
        ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=args.ca)), RefuseRedirect(),
    )
    status, posted = json_response(opener, base + scope, headers, payload)
    if status not in (200, 201):
        raise ValueError
    if args.check_replay:
        repeated_status, repeated = json_response(opener, base + scope, headers, payload)
        if repeated_status != 200 or repeated != posted:
            raise ValueError
    status, read = json_response(opener, f"{base}/{case_id}{scope}", authorization)
    if (status != 200 or read.get("caseId") != case_id or read.get("routeId") != route or read.get("eventId") != event or
            read.get("action") != case["action"] or read.get("deliveryState") != case["expectedState"] or
            read.get("recordedAtUtc") != posted.get("recordedAtUtc") or
            read.get("siteEvidenceSha256") != case["siteEvidenceSha256"] or
            read.get("representationSha256") != case["expectedRepresentationSha256"] or
            read.get("applicationReceiptId") != case.get("expectedApplicationReceiptId")):
        raise ValueError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="Approved HTTPS operator origin")
    parser.add_argument("--ca", required=True, help="Approved site CA PEM file")
    parser.add_argument("--case-file", required=True, type=Path, help="Authorized site reconciliation JSON")
    parser.add_argument("--check-replay", action="store_true", help="Verify the original case is returned on an exact retry")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        parser.error("Use an interactive terminal to enter the operator token without echo.")
    try:
        record(args)
    except HTTPError as error:
        parser.exit(1, f"Reconciliation API returned HTTP {error.code}.\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, URLError, getpass.GetPassWarning):
        parser.exit(1, "The site reconciliation record could not be verified. Preserve the case ID for an exact retry.\n")
    print("Direct HIS reconciliation recorded and checked against the original site case.")


if __name__ == "__main__":
    main()
