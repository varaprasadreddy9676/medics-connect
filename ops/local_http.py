"""HTTPS helpers limited to the synthetic reference runtime."""
import base64
import json
import ssl
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from bootstrap import AUDIENCE, DEV, ISSUER

MAX_BYTES = 96 * 1024
CONTROL = "https://localhost:8444"
AUTH = "https://localhost:8543"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


class HttpRefusal(RuntimeError):
    def __init__(self, status, code):
        super().__init__(f"HTTP {status} ({code})")
        self.status, self.code = status, code


def request(url, form=None, body=None, token=None, key=None, gateway=None):
    parts = urlsplit(url)
    allowed = ("localhost:8543", "localhost:8444") if gateway is None else ("localhost:8443",)
    if parts.scheme != "https" or parts.netloc not in allowed:
        raise ValueError("Only the local synthetic HTTPS endpoints are permitted.")
    context = ssl.create_default_context(cafile=DEV / "pki/tls-ca.pem")
    if gateway is not None:
        if gateway not in ("a", "b") or not parts.path.startswith("/api/v1/edge/raw-records/"):
            raise ValueError("The synthetic mTLS check requires an explicit fixture receipt path.")
        pair = DEV / "pki" / f"gateway-{gateway}"
        context.load_cert_chain(pair.with_suffix(".pem"), pair.with_suffix(".key"))
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))
    headers = {"Accept": "application/json"}
    data = None
    if form is not None:
        data = urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode()
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    try:
        with opener.open(Request(url, data, headers), timeout=5) as response:
            result = response.read(MAX_BYTES + 1)
            if len(result) > MAX_BYTES:
                raise RuntimeError("The synthetic HTTPS response exceeded its limit.")
            return json.loads(result)
    except HTTPError as error:
        try:
            body = json.loads(error.read(4096))
            code = body.get("code") or body.get("error") or "REQUEST_REFUSED"
            if not isinstance(code, str) or not code.replace("_", "").replace("-", "").isalnum() or len(code) > 64:
                code = "REQUEST_REFUSED"
        except (ValueError, AttributeError):
            code = "REQUEST_REFUSED"
        raise HttpRefusal(error.code, code) from None


def wait_for_idp():
    until = time.monotonic() + 180
    while time.monotonic() < until:
        try:
            metadata = request(ISSUER + "/.well-known/openid-configuration")
        except (URLError, HttpRefusal, TimeoutError):
            time.sleep(2)
            continue
        if (metadata.get("issuer") != ISSUER or
            metadata.get("token_endpoint") != ISSUER + "/protocol/openid-connect/token" or
            metadata.get("device_authorization_endpoint") != ISSUER + "/protocol/openid-connect/auth/device"):
            raise RuntimeError("The synthetic identity discovery endpoints do not match the configured issuer.")
        return metadata
    raise RuntimeError("Keycloak did not become ready on the local TLS endpoint.")


def claims_for_bootstrap(token, client, scopes):
    # Claims are used to seed identity bindings from a token freshly returned by the trusted HTTPS IdP.
    pieces = token.split(".")
    if len(pieces) != 3 or len(pieces[1]) > 24_000:
        raise RuntimeError("The local identity provider returned an invalid token envelope.")
    payload = json.loads(base64.urlsafe_b64decode(pieces[1] + "=" * (-len(pieces[1]) % 4)))
    aud = payload.get("aud")
    if payload.get("iss") != ISSUER or payload.get("azp") != client or not (
        aud == AUDIENCE or (isinstance(aud, list) and AUDIENCE in aud)
    ) or not set(scopes).issubset(payload.get("scope", "").split()):
        raise RuntimeError("A synthetic client token lacks its configured issuer, audience, or scopes.")
    subject = payload.get("sub")
    if not isinstance(subject, str) or str(uuid.UUID(subject)) != subject:
        raise RuntimeError("The synthetic identity token must name an exact authenticated subject.")
    return payload


def service_token(client, file, scopes):
    result = request(ISSUER + "/protocol/openid-connect/token", form={
        "grant_type": "client_credentials", "client_id": client, "client_secret": file.read_text().strip()
    })
    token = result["access_token"]
    return token, claims_for_bootstrap(token, client, scopes)
