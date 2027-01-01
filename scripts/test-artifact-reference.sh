#!/usr/bin/env bash
set -euo pipefail
set +x
cd "$(dirname "$0")/.."
umask 077

if [[ "$(uname -s)" != Linux || "$(id -u)" == 0 ]]; then
    printf '%s\n' 'Run the full artifact probe as a non-root user on a disposable Linux runner.' >&2
    exit 2
fi
for dependency in aws curl docker openssl python3 timeout; do
    command -v "$dependency" >/dev/null || { printf 'Required command missing %s\n' "$dependency" >&2; exit 2; }
done
if [[ -n "${DOCKER_CONTEXT:-}" || -z "${DOCKER_HOST:-}" ]]; then
    docker_endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
else
    docker_endpoint=$DOCKER_HOST
fi
[[ "$docker_endpoint" == unix://* ]] || { printf '%s\n' 'The probe requires a local Docker Unix socket.' >&2; exit 2; }
unset DOCKER_CONTEXT
export DOCKER_HOST="$docker_endpoint"
docker info >/dev/null
curl --help all | grep -- '--aws-sigv4' >/dev/null || { printf '%s\n' 'curl with AWS SigV4 support is required.' >&2; exit 2; }

dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
postgres_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
[[ -x "$postgres_bin/initdb" && -x "$postgres_bin/postgres" && -x "$postgres_bin/pg_ctl" ]] ||
    { printf '%s\n' 'Set DC_TEST_POSTGRES_BIN to the PostgreSQL server binary directory.' >&2; exit 2; }
export DC_TEST_POSTGRES_BIN="$postgres_bin"
export DOTNET_HOST_PATH="$dotnet_bin"
"$dotnet_bin" build tests/Artifact.Smoke -c Release -p:RestoreLockedMode=true

rustfs_image=rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c
clam_image=clamav/clamav:1.5.4@sha256:7054e3f34308c384ea43cd786ea17abf899bd44af40af9f1b099853d7a5c214e
scratch=$(mktemp -d /tmp/dc-artifact-live.XXXXXX)
network=
step=prepare
cleanup() {
    local result=$?
    trap - EXIT
    local role
    for role in scanner signatures seed rustfs; do
        if [[ -s "$scratch/$role.cid" ]]; then
            docker rm -fv "$(cat "$scratch/$role.cid")" >/dev/null 2>&1 || true
        fi
    done
    if [[ -n "$network" ]]; then
        docker network rm "$network" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$scratch"
    if (( result != 0 )); then
        printf 'Artifact reference failed during %s (exit %s).\n' "$step" "$result" >&2
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

step=pull-images
timeout 180 docker pull "$rustfs_image"
timeout 180 docker pull "$clam_image"
step=prepare
mkdir -m 700 "$scratch/tls" "$scratch/objects" "$scratch/kms" "$scratch/logs" "$scratch/signatures" "$scratch/socket"
container_user="$(id -u):$(id -g)"
contained=(--user "$container_user" --cap-drop ALL --security-opt no-new-privileges --no-healthcheck)
network=$(docker network create "dc-artifact-${scratch##*.}")
openssl req -new -x509 -newkey rsa:3072 -nodes -sha256 -days 2 -subj '/CN=Device Connect Artifact Test CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$scratch/ca.key" -out "$scratch/ca.pem" >"$scratch/pki.log" 2>&1
openssl req -new -newkey rsa:3072 -nodes -sha256 -subj '/CN=localhost' \
    -keyout "$scratch/tls/rustfs_key.pem" -out "$scratch/server.csr" >>"$scratch/pki.log" 2>&1
cat > "$scratch/server.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
openssl x509 -req -in "$scratch/server.csr" -CA "$scratch/ca.pem" -CAkey "$scratch/ca.key" -CAcreateserial \
    -days 1 -sha256 -extfile "$scratch/server.ext" -out "$scratch/tls/rustfs_cert.pem" >>"$scratch/pki.log" 2>&1
openssl verify -purpose sslserver -verify_ip 127.0.0.1 -CAfile "$scratch/ca.pem" "$scratch/tls/rustfs_cert.pem" >/dev/null
rm -f "$scratch/ca.key"

openssl rand -hex 16 > "$scratch/access"
openssl rand -hex 32 > "$scratch/secret"
{
    printf '%s\n' 'RUSTFS_CONSOLE_ENABLE=false' 'RUSTFS_ADMIN_LEGACY_ON_S3=true' 'RUSTFS_REGION=us-east-1' 'RUSTFS_CHECK_UPDATE=false' \
        'RUSTFS_TLS_PATH=/tls' 'RUSTFS_KMS_ENABLE=true' 'RUSTFS_KMS_BACKEND=local' 'RUSTFS_KMS_KEY_DIR=/kms'
    printf 'RUSTFS_KMS_LOCAL_MASTER_KEY=%s\n' "$(openssl rand -hex 32)"
    printf '%s\n' 'RUSTFS_ACCESS_KEY_FILE=/credentials/access' 'RUSTFS_SECRET_KEY_FILE=/credentials/secret'
} > "$scratch/rustfs.env"

step=rustfs-start
docker run -d --cidfile "$scratch/rustfs.cid" "${contained[@]}" --read-only --tmpfs /tmp:rw,nosuid,nodev \
    --network "$network" --publish '127.0.0.1::9000/tcp' --env-file "$scratch/rustfs.env" \
    --mount "type=bind,src=$scratch/tls,dst=/tls,readonly" \
    --mount "type=bind,src=$scratch/objects,dst=/data" \
    --mount "type=bind,src=$scratch/kms,dst=/kms" \
    --mount "type=bind,src=$scratch/logs,dst=/logs" \
    --mount "type=bind,src=$scratch/access,dst=/credentials/access,readonly" \
    --mount "type=bind,src=$scratch/secret,dst=/credentials/secret,readonly" \
    --entrypoint /usr/bin/rustfs "$rustfs_image" /data >/dev/null
rustfs_id=$(cat "$scratch/rustfs.cid")
binding=$(docker port "$rustfs_id" 9000/tcp)
[[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
origin="https://$binding"

# Every provisioning command receives an explicit local HTTPS endpoint and the generated CA.
# Keep ephemeral signing credentials out of command arguments and diagnostic output.
{
    printf 'user = "%s:%s"\n' "$(cat "$scratch/access")" "$(cat "$scratch/secret")"
    printf '%s\n' 'aws-sigv4 = "aws:amz:us-east-1:s3"'
} > "$scratch/curl.conf"
local_curl() {
    curl --disable --silent --show-error --fail --noproxy '*' --proto '=https' --connect-timeout 3 --max-time 12 \
        --cacert "$scratch/ca.pem" "$@"
}
s3() (
    unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_ROLE_ARN AWS_WEB_IDENTITY_TOKEN_FILE \
        AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_ENDPOINT_URL AWS_ENDPOINT_URL_S3
    export AWS_CONFIG_FILE="$scratch/aws.config" AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
    AWS_ACCESS_KEY_ID=$(cat "$scratch/access")
    AWS_SECRET_ACCESS_KEY=$(cat "$scratch/secret")
    export AWS_REQUEST_CHECKSUM_CALCULATION=WHEN_REQUIRED AWS_RESPONSE_CHECKSUM_VALIDATION=WHEN_REQUIRED AWS_MAX_ATTEMPTS=2
    export AWS_PAGER= AWS_CLI_AUTO_PROMPT=off no_proxy=127.0.0.1 NO_PROXY=127.0.0.1
    aws --no-cli-pager --region us-east-1 --cli-connect-timeout 4 --cli-read-timeout 20 --endpoint-url "$origin" \
        --ca-bundle "$scratch/ca.pem" s3api "$@"
)
cat > "$scratch/aws.config" <<'AWS'
[default]
s3 =
    addressing_style = path
AWS

step=rustfs-readiness
ready_until=$((SECONDS + 100))
while (( SECONDS < ready_until )); do
    if s3 list-buckets > /dev/null 2>"$scratch/readiness.log"; then
        ready_until=0
        break
    fi
    [[ "$(docker inspect --format '{{.State.Running}}' "$rustfs_id")" == true ]]
    sleep 2
done
(( ready_until == 0 ))

step=rustfs-local-kms
# With KMS live and no named key on the request, SSE-S3 resolves the KMS key named "default".
# Create it through the native authenticated admin API and check for its protected local record.
if [[ ! -s "$scratch/kms/default.key" ]]; then
    local_curl --config "$scratch/curl.conf" -H 'Content-Type: application/json' --data '{"tags":{"name":"default"}}' \
        "$origin/rustfs/admin/v3/kms/keys" > "$scratch/key-result.json"
fi
[[ -s "$scratch/kms/default.key" ]]

step=rustfs-encryption-versioning
bucket=dc-artifact-smoke
s3 create-bucket --bucket "$bucket" >/dev/null
s3 put-bucket-versioning --bucket "$bucket" --versioning-configuration Status=Enabled
s3 put-bucket-encryption --bucket "$bucket" \
    --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
[[ "$(s3 get-bucket-versioning --bucket "$bucket" --query Status --output text)" == Enabled ]]
[[ "$(s3 get-bucket-encryption --bucket "$bucket" \
    --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' --output text)" == AES256 ]]
printf '%s\n' 'Device Connect synthetic object storage probe.' > "$scratch/plain"
version=$(s3 put-object --bucket "$bucket" --key preflight/version --body "$scratch/plain" --query VersionId --output text)
[[ -n "$version" && "$version" != None && "$version" != null ]]
[[ "$(s3 head-object --bucket "$bucket" --key preflight/version --version-id "$version" \
    --query ServerSideEncryption --output text)" == AES256 ]]
s3 get-object --bucket "$bucket" --key preflight/version --version-id "$version" "$scratch/restored" >/dev/null
cmp "$scratch/plain" "$scratch/restored"
printf '%s\n' 'PASS RustFS pinned HTTPS, local KMS, SSE-S3 and exact object version readback.'

step=clamav-signatures
# Copy the image's bundled official databases into the private writable scratch mount first.
# The one-shot FreshClam updater can then use small incremental updates.
docker run --rm --cidfile "$scratch/seed.cid" "${contained[@]}" --network none \
    --mount "type=bind,src=$scratch/signatures,dst=/signatures" --entrypoint /bin/sh "$clam_image" -eu -c \
    'for file in /var/lib/clamav/*.cvd /var/lib/clamav/*.cld /var/lib/clamav/*.sign; do
        if [ -f "$file" ]; then cp "$file" /signatures/; fi
    done'
cat > "$scratch/freshclam.conf" <<'CLAM'
DatabaseDirectory /signatures
DatabaseMirror database.clamav.net
ConnectTimeout 12
ReceiveTimeout 40
MaxAttempts 2
TestDatabases yes
CLAM
docker run -d --cidfile "$scratch/signatures.cid" "${contained[@]}" --read-only --tmpfs /tmp:rw,nosuid,nodev \
    --mount "type=bind,src=$scratch/signatures,dst=/signatures" \
    --mount "type=bind,src=$scratch/freshclam.conf,dst=/fixture.conf,readonly" \
    --entrypoint freshclam "$clam_image" --config-file=/fixture.conf --stdout >/dev/null
update_id=$(cat "$scratch/signatures.cid")
refresh_exit=$(timeout 180 docker wait "$update_id" || true)
if [[ "$refresh_exit" != 0 ]]; then
    printf '%s\n' 'FreshClam update did not complete. The scanner still enforces the official database age limit.'
    docker stop -t 2 "$update_id" >/dev/null 2>&1 || true
fi

step=clamav-unix-socket
cat > "$scratch/clamd.conf" <<'CLAM'
DatabaseDirectory /signatures
OfficialDatabaseOnly yes
FailIfCvdOlderThan 7
LocalSocket /scan/clamd.sock
LocalSocketMode 0600
Foreground yes
StreamMaxLength 256M
MaxFileSize 256M
MaxScanSize 384M
CLAM
docker run -d --cidfile "$scratch/scanner.cid" "${contained[@]}" --read-only --tmpfs /tmp:rw,nosuid,nodev --network none \
    --mount "type=bind,src=$scratch/signatures,dst=/signatures,readonly" \
    --mount "type=bind,src=$scratch/socket,dst=/scan" \
    --mount "type=bind,src=$scratch/clamd.conf,dst=/fixture.conf,readonly" \
    --entrypoint clamd "$clam_image" --config-file=/fixture.conf >/dev/null
scanner_id=$(cat "$scratch/scanner.cid")
export DC_ARTIFACT_TEST_CLAMD_SOCKET="$scratch/socket/clamd.sock"
for ((attempt=0; attempt<60; attempt++)); do
    [[ "$(docker inspect --format '{{.State.Running}}' "$scanner_id")" == true ]]
    if [[ -S "$DC_ARTIFACT_TEST_CLAMD_SOCKET" ]]; then
        break
    fi
    sleep 2
done
(( attempt < 60 ))
python3 - "$DC_ARTIFACT_TEST_CLAMD_SOCKET" <<'PY'
import re
import socket
import sys

with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(5)
    client.connect(sys.argv[1])
    client.sendall(b"zVERSION\0")
    reply = b""
    while b"\0" not in reply and len(reply) < 256:
        chunk = client.recv(256)
        if not chunk:
            break
        reply += chunk
if not re.fullmatch(rb"ClamAV 1\.5\.4/[1-9][0-9]*/[^\x00\r\n]{1,80}\x00", reply):
    raise SystemExit("ClamAV did not report the expected engine and loaded official signature revision.")
print("PASS ClamAV 1.5.4 Unix socket with official signatures loaded.")
PY

step=full-artifact-smoke
export DC_ARTIFACT_S3_ORIGIN="$origin/" DC_ARTIFACT_S3_IP=127.0.0.1 DC_ARTIFACT_S3_BUCKET="$bucket"
export DC_ARTIFACT_S3_ROOT="$scratch/ca.pem" DC_ARTIFACT_S3_ACCESS_FILE="$scratch/access" DC_ARTIFACT_S3_SECRET_FILE="$scratch/secret"
tests/Artifact.Smoke/run.sh
