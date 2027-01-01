#!/usr/bin/env python3
"""Reconcile a pilot direct delivery lookup with independent receiving evidence."""

import argparse
import getpass
import json
import re
import ssl
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID


class RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def identifier(value):
    parsed = UUID(value)
    if not parsed.int or str(parsed) != value:
        raise ValueError
    return value


def digest(value):
    if not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError
    return value


def verify(args):
    url = urlsplit(args.origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or
            args.origin != f"https://{url.netloc}"):
        raise ValueError
    expected = json.loads(args.expected.read_text(encoding="utf-8"))
    route, event, facility, destination, result, receipt, acceptance = (
        identifier(expected[key]) for key in ("routeId", "eventId", "facilityId", "destinationId", "resultId",
                                               "applicationReceiptId", "cloudAcceptanceId")
    )
    revision = expected["revision"]
    if type(revision) is not int or revision < 1:
        raise ValueError
    outcome = expected.get("applicationOutcome", "APPLICATION_CONFIRMED")
    rejection = expected.get("rejectionCode")
    if not (outcome == "APPLICATION_CONFIRMED" and rejection is None or
            outcome == "APPLICATION_REJECTED" and rejection in (
                "TARGET_REJECTED", "TARGET_CONTEXT_INVALID", "TARGET_VALIDATION_FAILED",
            )):
        raise ValueError
    representation = digest(expected["representationSha256"])
    evidence = digest(expected["evidenceSha256"])
    token = getpass.getpass("Scoped operator bearer token: ")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,8192}", token):
        raise ValueError

    endpoint = f"{args.origin}/api/v2/direct-capture/routes/{route}/events/{event}?facilityId={facility}"
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=args.ca)), RefuseRedirect())
    with opener.open(Request(endpoint, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}),
                     timeout=15) as response:
        body = response.read(16385)
        if response.status != 200 or len(body) > 16384:
            raise ValueError
        status = json.loads(body)
    delivery = status["delivery"]
    application = delivery["applicationReceipt"]
    if (status["schemaVersion"], status["routeId"], status["eventId"], delivery["state"], delivery["destinationId"],
        delivery["resultId"], delivery["revision"], delivery["representationSha256"], application["applicationReceiptId"],
        application["cloudAcceptanceId"], application["evidenceSha256"], application["outcome"],
        application["rejectionCode"]) != (
        "2.0", route, event, outcome, destination, result, revision, representation, receipt, acceptance, evidence,
        outcome, rejection
    ):
        raise ValueError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="Approved HTTPS operator origin")
    parser.add_argument("--ca", required=True, help="Approved site CA PEM file")
    parser.add_argument("--expected", required=True, type=Path, help="Independent site evidence JSON")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        parser.error("Use an interactive terminal to enter the operator token without echo.")
    try:
        verify(args)
    except HTTPError as error:
        parser.exit(1, f"Direct delivery lookup returned HTTP {error.code}.\n")
    except (KeyError, OSError, TypeError, ValueError, URLError):
        parser.exit(1, "Direct delivery evidence could not be verified against the expected receipt.\n")
    print("Direct delivery matched the independent application receipt and exact result revision.")


if __name__ == "__main__":
    main()
