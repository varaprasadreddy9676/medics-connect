#!/usr/bin/env python3
"""Generate the matched browser and Nginx configuration for one private console."""

import argparse
import json
import re
import uuid
from pathlib import Path
from urllib.parse import urlsplit


DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
OIDC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
IDENTIFIER = r"[A-Za-z0-9_-]+"
TEMPLATE = Path(__file__).with_name("operator-nginx.conf.in")


def dns_name(value):
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or labels[-1].isdigit() or not all(
        DNS_LABEL.fullmatch(label) for label in labels
    ):
        raise ValueError("Use a lowercase, fully qualified DNS name.")
    return value


def issuer_settings(issuer):
    parts = urlsplit(issuer)
    host = dns_name(parts.hostname or "")
    port = parts.port
    if port == 0:
        raise ValueError("Use a valid HTTPS port.")
    origin = f"https://{host}" + (f":{port}" if port is not None else "")
    prefix, separator, realm = parts.path.rpartition("/realms/")
    if not separator or not OIDC_NAME.fullmatch(realm) or len(realm) > 64:
        raise ValueError("Use an exact Keycloak issuer ending in /realms/<realm>.")
    if prefix and not all(OIDC_NAME.fullmatch(segment) for segment in prefix[1:].split("/")):
        raise ValueError("Use an unambiguous Keycloak path.")
    authority = origin + prefix
    if issuer != f"{authority}/realms/{realm}":
        raise ValueError("Use the canonical HTTPS issuer URL without credentials or URL parameters.")
    return authority, realm, origin


def location(path, method):
    return (
        f'        location {path} {{\n'
        f'            if ($request_method != {method}) {{ return 405; }}\n'
        '            set $control https://control:8444;\n'
        '            proxy_pass $control$uri$is_args$args;\n'
        '        }'
    )


def configurations(args):
    operator_host = dns_name(args.operator_host)
    control_tls_name = dns_name(args.control_tls_name)
    authority, realm, oidc_origin = issuer_settings(args.issuer)
    if not OIDC_NAME.fullmatch(args.client_id) or len(args.client_id) > 100:
        raise ValueError("Use the approved public OIDC browser client ID.")
    facility = uuid.UUID(args.facility_id)
    if not facility.int or str(facility) != args.facility_id:
        raise ValueError("Use the facility's canonical, nonzero UUID.")
    config = dict(
        authority=authority, realm=realm, clientId=args.client_id, name="Device Connect",
        facilityId=str(facility), captureReview=args.capture_review, relayStatus=args.relay_status,
        directDeliveryStatus=args.direct_delivery_status,
    )
    for name, limit in (("maxPendingAgeSeconds", args.max_pending_age_seconds),
                        ("maxDeliveryAgeSeconds", args.max_delivery_age_seconds)):
        if limit is not None:
            if not 1 <= limit <= 86400:
                raise ValueError("Each alert threshold must be between 1 and 86400 seconds.")
            config[name] = limit
    routes = [
        location("= /api/v1/operations/health", "GET"),
        location("= /api/v1/review-items", "GET"),
        location(f"~ ^/api/v1/review-items/{IDENTIFIER}$", "GET"),
        location(f"~ ^/api/v1/review-items/{IDENTIFIER}/(approve|reject)$", "POST"),
        location(f"~ ^/api/v1/deliveries/{IDENTIFIER}$", "GET"),
        location(f"~ ^/api/v1/deliveries/{IDENTIFIER}/retry$", "POST"),
    ]
    if args.capture_review:
        routes += [
            location("= /api/v2/capture-review-items", "GET"),
            location(f"~ ^/api/v2/capture-review-items/{IDENTIFIER}$", "GET"),
            location(f"~ ^/api/v2/capture-review-items/{IDENTIFIER}/(evaluate|decision)$", "POST"),
        ]
    if args.direct_delivery_status:
        direct = f"/api/v2/direct-capture/routes/{IDENTIFIER}/events/{IDENTIFIER}"
        routes += [
            location(f"~ ^{direct}$", "GET"),
            location(f"~ ^{direct}/reconciliations$", "POST"),
            location(f"~ ^{direct}/reconciliations/{IDENTIFIER}$", "GET"),
        ]
    if args.relay_status:
        routes.append(location(f"~ ^/api/v2/relay/routes/{IDENTIFIER}/events$", "GET"))
    nginx = TEMPLATE.read_text(encoding="utf-8")
    for marker, value in {
        "@CONTROL_TLS_NAME@": control_tls_name, "@OPERATOR_HOST@": operator_host,
        "@OIDC_ORIGIN@": oidc_origin, "@PROXY_LOCATIONS@": "\n".join(routes),
    }.items():
        nginx = nginx.replace(marker, value)
    return config, nginx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operator-host", required=True)
    parser.add_argument("--control-tls-name", required=True)
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--facility-id", required=True)
    parser.add_argument("--capture-review", action="store_true")
    parser.add_argument("--relay-status", action="store_true")
    parser.add_argument("--direct-delivery-status", action="store_true")
    parser.add_argument("--max-pending-age-seconds", type=int)
    parser.add_argument("--max-delivery-age-seconds", type=int)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        config, nginx = configurations(args)
        args.output.mkdir(mode=0o750)
        (args.output / "nginx.conf").write_text(nginx, encoding="utf-8")
        (args.output / "runtime-config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
