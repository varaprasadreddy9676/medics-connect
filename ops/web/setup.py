"""Prepare the optional web console before the synthetic realm is imported."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bootstrap

ORIGIN = "https://localhost:8448"
AUTHORITY = "https://localhost:8543"
CLIENT_ID = "dc-web"
CAPTURE_PREVIEW_CLIENT_ID = "dc-web-his-capture-preview"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", action="store_true", help="Expose the optional private catalog to enabled actors.")
    parser.add_argument("--capture-review", action="store_true", help="Enable the capture review workspace when its APIs are deployed.")
    parser.add_argument("--his-capture", action="store_true", help="Enable the synthetic Reference HIS capture view.")
    parser.add_argument("--his-artifact-preview", action="store_true", help="Enable artifact preview for the disposable Reference HIS capture operator.")
    parser.add_argument("--studio", action="store_true", help="Enable the approved synthetic Studio workspace.")
    parser.add_argument("--relay-status", action="store_true", help="Expose read-only relay status for provisioned operators.")
    parser.add_argument("--direct-delivery-status", action="store_true", help="Expose direct capture delivery evidence.")
    args = parser.parse_args()
    if args.his_artifact_preview and not args.his_capture:
        parser.error("--his-artifact-preview requires --his-capture")
    dev = bootstrap.DEV
    output = dev / "web"
    if not (dev / ".bootstrap-complete").is_file() or output.exists():
        raise SystemExit("Start with a freshly bootstrapped synthetic workspace.")
    os.umask(0o077)

    if args.his_artifact_preview and (
        os.environ.get("COMPOSE_PROJECT_NAME") != "device-connect-capture-smoke" or
        os.environ.get("DC_HIS_CAPTURE_DIRECT_FIXTURE") != "1"
    ):
        raise SystemExit("Artifact preview requires explicit opt-in in the disposable capture smoke project.")

    realm_file = dev / "auth/device-connect-realm.json"
    realm = json.loads(realm_file.read_text())
    operator = next(client for client in realm["clients"] if client["clientId"] == "dc-operator")
    scopes = [scope for scope in operator["defaultClientScopes"] if scope in bootstrap.HUMAN_SCOPES]
    if args.his_capture:
        if not (dev / "capture/fixture.json").is_file() or "capture:request" not in operator["defaultClientScopes"]:
            raise SystemExit("Run the existing synthetic capture setup before enabling the HIS capture view.")
        scopes.append("capture:request")
    if args.his_artifact_preview:
        capture = json.loads((dev / "capture/fixture.json").read_text())
        configured_operator = capture.get("site", {}).get("operatorId")
        if configured_operator not in {user.get("id") for user in realm.get("users", [])}:
            raise SystemExit("The configured synthetic capture operator is missing from the realm.")
        if not any(scope["name"] == "artifact:read" for scope in realm["clientScopes"]):
            realm["clientScopes"].append(dict(name="artifact:read", protocol="openid-connect",
                                               attributes={"include.in.token.scope": "true"}))
    if args.catalog:
        if not any(scope["name"] == "catalog:read" for scope in realm["clientScopes"]):
            realm["clientScopes"].append(dict(name="catalog:read", protocol="openid-connect",
                                               attributes={"include.in.token.scope": "true"}))
        scopes.append("catalog:read")

    if args.studio:
        studio_scopes = ["studio:preview", "studio:draft", "studio:review", "studio:publish", "studio:deploy"]
        for scope in studio_scopes:
            if not any(existing["name"] == scope for existing in realm["clientScopes"]):
                realm["clientScopes"].append(dict(name=scope, protocol="openid-connect",
                                                   attributes={"include.in.token.scope": "true"}))
        scopes.extend(studio_scopes)

    if args.relay_status:
        if not any(scope["name"] == "relay:read" for scope in realm["clientScopes"]):
            realm["clientScopes"].append(dict(name="relay:read", protocol="openid-connect",
                                               attributes={"include.in.token.scope": "true"}))
        scopes.append("relay:read")

    client = bootstrap.client(CLIENT_ID, scopes)
    client.update(standardFlowEnabled=True, implicitFlowEnabled=False, redirectUris=[ORIGIN + "/"],
                  webOrigins=[ORIGIN], attributes={
                      "pkce.code.challenge.method": "S256",
                      "oauth2.device.authorization.grant.enabled": "false",
                      "post.logout.redirect.uris": ORIGIN + "/",
                  })
    realm["clients"].append(client)

    preview_client_id = CLIENT_ID
    if args.his_artifact_preview:
        preview_client_id = CAPTURE_PREVIEW_CLIENT_ID
        preview_client = bootstrap.client(preview_client_id, [*scopes, "artifact:read"])
        preview_client.update(standardFlowEnabled=True, implicitFlowEnabled=False, redirectUris=[ORIGIN + "/"],
                              webOrigins=[ORIGIN], attributes={
                                  "pkce.code.challenge.method": "S256",
                                  "oauth2.device.authorization.grant.enabled": "false",
                                  "post.logout.redirect.uris": ORIGIN + "/",
                              })
        realm["clients"].append(preview_client)

    output.mkdir(mode=0o700)
    ca = (dev / "pki/tls-ca.key", dev / "pki/tls-ca.pem")
    bootstrap.leaf(output / "server", "web console", ca, "serverAuth", ["localhost"])
    shutil.copyfile(ca[1], output / "tls-ca.pem")
    bootstrap.write_json(output / "runtime-config.json", dict(authority=AUTHORITY, realm=realm["realm"],
                                                                   name="Device Connect", clientId=preview_client_id,
                                                                   catalog=args.catalog, captureReview=args.capture_review, hisCapture=args.his_capture,
                                                                   hisCaptureArtifactPreview=args.his_artifact_preview,
                                                                   studio=args.studio, relayStatus=args.relay_status,
                                                                   directDeliveryStatus=args.direct_delivery_status))
    staged = realm_file.with_name(".web-realm.json")
    bootstrap.write_json(staged, realm, 0o444)
    staged.replace(realm_file)
    print(f"Prepared the synthetic web console on {ORIGIN}.")


if __name__ == "__main__":
    main()
