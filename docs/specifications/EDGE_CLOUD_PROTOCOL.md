# Device Connect — Normative Edge–Cloud Protocol

**Document:** DC-WIRE-001 · **Contract:** 1.0 (unchanged initial wire major/minor) · **Document edition:** 6.1 · **Date:** 1 January 2027  
**Status:** Normative initial contract (synthetic data reference only). Later stages must extend it through explicit, backward-compatible versioned contracts and tests; do not silently alter V1. The separate historic 31 December Device Agent wire spec was not available; this contract is newly defined and must be reconciled with any existing implementation before integration.  
**Normative terms:** MUST / MUST NOT are mandatory; SHOULD requires documented justification; MAY optional. See SAFETY_AND_SECURITY.md for overriding safety controls.

## 1. Scope and invariants

One configured Windows gateway receives synthetic reference device messages, durably journals encrypted bytes, uploads in fenced per-assignment sequence lanes, receives a durable cloud receipt, and retains evidence until eligible cleanup. Cloud verifies identity, digest, scope and sequence, commits raw bytes/receipt/job atomically, parses by immutable profile/plugin lock and delivers technically eligible, versioned data to authorized consumers. No actual device support implied. No clinical release, chart writes, therapy commands, large document uploads, cloud command polling, auto enrollment or ICP in Build 01.

- One active authorized assignment per physical inventory device; one receiver per connection and uploader per lane. A device may retransmit; legitimate independent samples can have identical measurements. Raw ID plus digest and immutable envelope are idempotency boundary; raw hash alone is never universal deduplication.
- ACK to device and cloud, parse success, identity exact match, technical approval, remote HTTP OK and application commit are independent facts. Never acknowledge what has not been durably persisted. A raw cloud receipt certifies stored bytes+metadata/job, not clinical correctness.
- Kernel retains original values/status and evidence; parser outputs candidates only. No inferred patient ID from session, time, open chart or device name.
- Outbound-only HTTPS from gateway; no cloud-initiated connection into hospital. Agent authenticates server CA/hostname; server validates client cert chain/validity/revocation and database assignment. No tenant ID trusted from body or headers.
- Cloud receipt and records immutable; retries use original raw ID, exact envelope and bytes. A new parser/profile lock never reinterprets old record silently. Credential revocation/assignment fence may stop acceptance, never cause local purge.

## 2. Wire conventions and authentication

- HTTPS TLS 1.2+ with current secure ciphers, TLS 1.3 preferred; strict hostname/certificate chain validation, no insecure skip flags. Gateway endpoint has mandatory mTLS. Public consumer/operator endpoints use OIDC JWT bearer (issuer, audience, signature, expiry, actual tenant/facility memberships and scoped claims). Keycloak in local demo; gateway identity is not OAuth consumer identity. Development PKI is separate from production. API groups may share code, but ingress auth policies and permissions are distinct.
- Base path /api/v1. Media type application/json, UTF-8, no comments, duplicate keys or ambiguous numeric coercion. RFC 3339 UTC timestamps normalized to YYYY-MM-DDTHH:mm:ss.fffZ for generated values; source timestamps kept as original text later, no offset guess. UUID lowercase canonical strings, UUIDv4 for raw ID persisted before ACK; use consistent UUID variant. Unsigned integers representing lane generation/sequence encoded as decimal strings (no leading zero; sequence starts at 1); bounded to signed 64-bit positive max 9223372036854775807, never wrap. JSON integer length and schema version within safe JS integer range.
- Digest representation lowercase 64-character hex SHA-256 of exact bytes; standard base64 per RFC 4648 with padding required, no whitespace, decode canonical and length/hash verify. Raw bytes max 65,536; entire JSON request max 100 KiB (102,400 bytes; permits base64 and metadata). Reject oversized or decompression/content encoding other than identity in Build 01. Message line max 4,096 bytes for simulator. Field lengths validated. Null required when optional field not present. Unknown extra properties rejected in V1. New incompatible wire changes require new major route/schema; compatible extensions negotiated by explicitly versioned schema, not silently accepted.
- All server errors use application/problem+json with traceId, stable code and safe details, no raw data, source IDs, token, SQL or clinical context. Set Cache-Control: no-store for scoped data and receipt responses. Rate limits per gateway/principal/site, bounded request read/processing timeout. Never cache raw PHI in shared proxies.

## 3. Synthetic device-to-edge reference session

No proprietary instrument behavior is asserted. TCP line simulator sends exact ASCII bytes ending LF:

~~~text
DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00
~~~

Reference grammar: DC1 prefix, literal ordered fields MID, CTX, R, L separated by vertical bars, newline LF. MID: ASCII [A-Z0-9._-]{1,64}, simulator message ID stable across retransmission; CTX: ASCII [A-Za-z0-9._-]{0,64}, empty allowed for unidentified fixture; R/L decimal lexemes [0-9]{1,6}(\.[0-9]{1,6})?, preserve exact strings, do not infer normality. Units for this synthetic mapping are fixed profile metadata mmHg (original unit is profile-declared, not present in wire). No actual patient, no device time. Unknown fields or malformed complete lines still retained as raw; deterministic parser flags them. For simulator reference only, a minimal framing/MID precheck supports acknowledgement; message acceptance ACK indicates durable frame, not parse success:
- Valid framing/MID and durable record committed: ASCII ACK|MID + LF.
- Identical retransmission of same MID + exact bytes for the lane/profile epoch: same ACK and reference same original durable raw ID; do not create duplicate sequence.
- Same MID with different bytes: persist new raw evidence and collision flag if injection fits bound, refuse with NAK|MID|CONFLICT + LF; quarantine on cloud, no eligible result. Retransmission of that conflicting exact record returns same NAK, no duplicate sequence. Maintain persistent dedup entries for all journal records through Build 01; if source messages cannot be unambiguously identified in real device profiles, retain evidence and route ambiguity for review rather than applying MID semantics.
- Missing/invalid MID or malformed/unrecognized line with complete bounded frame: persist disposition and no positive ACK; send NAK||BAD_FRAME + LF when safe. Valid MID but unknown clinical fields may receive durable frame ACK; parser failure visible separately. Overlong/partial timeout: bounded quarantine/incident evidence of captured partial/frame rejection (do not pretend complete), NAK if safe, no positive ACK; no sequence consumed unless a complete raw record is persisted for upload.
- Storage limit, failure, lost lease, service shutdown or write error: no positive ACK; NAK|MID|STORAGE or close connection according to documented simulator policy; send redacted operational alert. Never ACK based on memory.
- Simulator timeout/retry configurable (default 2s, backoff and max attempts), test ack loss/disconnect/fragmented/multiple lines/duplicate/conflict. One configured outbound TCP client on agent connects to simulator server in isolated local/test network. Reading unsolicited lines is reference acquisition. Simulator order/context ID is externally provided fixture, not a new device command. Serial adapter uses same grammar for loopback test; no real device support.

Edge stores the captured bytes INCLUDING LF. Compute payload hash over bytes exactly as received, not a trim/decoded string/re-encoded line. Each lane is bound to one approved profile lock and serial/TCP connection policy; a changed profile requires explicit deployment/generation. Buffer bounded by frame limit, use durable SQLite commit FULL and test actual persistence. The local ACK writer executes only after commit; crash after commit before ACK leads to stable retransmission. Persist connection epoch for diagnostic only, not reset sequence on reconnect.

## 4. Provisioning and lane ownership

### 4.1 Manual Build 01 provisioning

A platform admin uses scoped operator command/API to create tenant/facility demo records, gateway identity, device inventory, approved profile lock and one gateway-device assignment. Dev CA issues gateway X.509 cert with unique gateway identity; server database binds expected issuer, serial/thumbprint (or public key hash) and gateway ID, tenant/facility. Gateway cert/private key protected by Windows certificate store. Cert subject alone insufficient. Dev CA files excluded from source control. Admin provides signed config/lock via approved local provisioning script; agent validates exact signature/hash, scope, validity and permissions. Bootstrap never disables TLS/auth. Separate tenant B, gateway B and consumer B created for negative tests.

### 4.2 Lane tuple and sequencing

A lane = (tenantId, assignmentId, generation), with gatewayId/deviceId/profileLockHash bound in assignment history. Generation is positive monotonically increasing per device assignment and represents a fence; in Build 01 device reassignment creates new generation with sequence reset to 1; no two active assignments for same device. Cloud stores expectedNextSequence in a locked lane row; SQLite allocates sequence in the same transaction that commits complete rawSpool. If transaction rolls back, sequence not consumed.

One in-flight upload per lane; other lanes may run independently. Upload head only, never skip pending record or fabricate success to advance. When cloud accepted sequence 1 but response lost, retry identical rawId/sequence receives same 200 receipt; when sequence gap or digest conflict occurs, lane stops and alerts. On a transport connection restart, same lane sequence persists. Device source retransmit does not generate new raw ID/sequence if exact dedup rules hold.

Fencing policy: normal reassignment/profile change requires drain old lane, confirm all prior committed local records have cloud receipts, close/reconcile device session, mark old generation inactive and activate a new signed generation atomically. Old generation must not accept new raw submissions after fencing. Revocation/emergency cutover may leave old unreceipted bytes; preserve/quarantine on edge and report possible outstanding evidence. Build 01 does not automatically replay stale-generation data under another identity or generation; secure authorized recovery/export/reconciliation is a mandatory Build 02 extension (see §9.2), a production gate. Already accepted exact duplicates may return historical receipt ONLY to same non-revoked gateway authorized for that historical lane; revoked/foreign identities are rejected first. An unauthorized old gateway cannot use existence probes. Cloud checks current generation and assignment in same DB transaction as insertion. Never advance lane if verification or persistence fails. If sequence exhausted stop and provision new generation after safe drain.

## 5. Gateway endpoints

| HTTP | Endpoint | Request/response |
|---|---|---|
| GET | /api/v1/edge/assignments | mTLS-authorized assigned identity/config summary: array of active scoped lane records, generation, profileLockHash, endpoint metadata if authorized, expectedSequence; status 200. Signed offline config supplied by admin, not arbitrary server address. |
| POST | /api/v1/edge/raw-records | Envelope below; 201 new durable receipt, 200 exact existing receipt, or refusal. No 202 for raw acceptance. |
| GET | /api/v1/edge/raw-records/{rawId}/receipt | Exact authorized durable receipt; 200 or 404. Does not create anything. |
| POST | /api/v1/edge/heartbeat | Bounded safe schema below, 204 accepted; state summary only, not data receipt. |

### 5.1 Normative envelope schema (JSON Schema 2020-12)

~~~json
{
  "$schema":"https://json-schema.org/draft/2020-12/schema",
  "$id":"urn:deviceconnect:edge:raw:1",
  "type":"object",
  "additionalProperties":false,
  "required":["schemaVersion","rawId","gatewayId","assignmentId","generation","sequence","deviceId","profileLockSha256","connectionEpoch","receivedAtUtc","protocol","mediaType","sourceMessageId","byteLength","payloadSha256","payloadBase64"],
  "properties":{
    "schemaVersion":{"const":"1.0"},
    "rawId":{"$ref":"#/$defs/uuid"},
    "gatewayId":{"$ref":"#/$defs/uuid"},
    "assignmentId":{"$ref":"#/$defs/uuid"},
    "generation":{"$ref":"#/$defs/laneInt"},
    "sequence":{"$ref":"#/$defs/laneInt"},
    "deviceId":{"$ref":"#/$defs/uuid"},
    "profileLockSha256":{"$ref":"#/$defs/sha"},
    "connectionEpoch":{"$ref":"#/$defs/uuid"},
    "receivedAtUtc":{"type":"string","format":"date-time","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"},
    "protocol":{"const":"dc.sim.line.v1"},
    "mediaType":{"const":"text/plain"},
    "sourceMessageId":{"type":["string","null"],"maxLength":64,"pattern":"^[A-Z0-9._-]+$"},
    "byteLength":{"type":"integer","minimum":1,"maximum":65536},
    "payloadSha256":{"$ref":"#/$defs/sha"},
    "payloadBase64":{"type":"string","minLength":4,"maxLength":87384,"contentEncoding":"base64","pattern":"^[A-Za-z0-9+/]+={0,2}$"}
  },
  "$defs":{
    "uuid":{"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
    "sha":{"type":"string","pattern":"^[0-9a-f]{64}$"},
    "laneInt":{"type":"string","pattern":"^[1-9][0-9]{0,18}$"}
  }
}
~~~

Semantic validation beyond schema MUST enforce non-nil UUID, generation/sequence numeric bounds, strict date validity, canonical base64, decoded byte length and independently computed SHA-256, header size, assigned protocol/profile/digest/device/gateway/tenant scopes, and signed active generation. metadata timestamp is edge-reported not trusted clinical time; cloud records its own receivedAtUtc and time-quality warning, no refusal solely for delayed offline record. Raw record identity uniqueness tenant+rawId; lane uniqueness tenant+assignmentId+generation+sequence. Compare all immutable envelope fields (decoded payload bytes/hash, IDs, profile, original UTC canonical string, epoch, protocol, mediaType, sourceMessageId, byteLength, schema version) on retry; ignore JSON property ordering/whitespace as parsed structure, reject duplicates; do not use raw JSON serialization hash as only evidence. Persist exact envelope field set and raw bytes.

### 5.2 Example request (synthetic)

The example digest and base64 below are generated from the literal ASCII sample including LF by the documentation generator. Profile lock digest is illustrative, not an actual production signed lock.

~~~json
{
  "schemaVersion": "1.0",
  "rawId": "018f0d01-0000-4000-8000-000000000001",
  "gatewayId": "018f0d01-0000-4000-8000-000000000002",
  "assignmentId": "018f0d01-0000-4000-8000-000000000003",
  "generation": "1",
  "sequence": "1",
  "deviceId": "018f0d01-0000-4000-8000-000000000004",
  "profileLockSha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "connectionEpoch": "018f0d01-0000-4000-8000-000000000005",
  "receivedAtUtc": "2027-01-01T03:25:05.000Z",
  "protocol": "dc.sim.line.v1",
  "mediaType": "text/plain",
  "sourceMessageId": "SIM-0001",
  "byteLength": 52,
  "payloadSha256": "b8e946039384de9f74754ed30757d0469a6f9a4487308939f8ea11f1542f3e83",
  "payloadBase64": "REMxfE1JRD1TSU0tMDAwMXxDVFg9VEVTVC1PUkRFUi0xMDAxfFI9MTUuMHxMPTE2LjAwCg=="
}
~~~

### 5.3 Durable receipt schema

~~~json
{
  "$schema":"https://json-schema.org/draft/2020-12/schema",
  "$id":"urn:deviceconnect:edge:receipt:1",
  "type":"object",
  "additionalProperties":false,
  "required":["schemaVersion","receiptId","rawId","assignmentId","generation","sequence","status","payloadSha256","byteLength","profileLockSha256","cloudReceivedAtUtc"],
  "properties":{
    "schemaVersion":{"const":"1.0"},
    "receiptId":{"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
    "rawId":{"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
    "assignmentId":{"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
    "generation":{"type":"string","pattern":"^[1-9][0-9]{0,18}$"},
    "sequence":{"type":"string","pattern":"^[1-9][0-9]{0,18}$"},
    "status":{"const":"DURABLE_RECEIVED"},
    "payloadSha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
    "byteLength":{"type":"integer","minimum":1,"maximum":65536},
    "profileLockSha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
    "cloudReceivedAtUtc":{"type":"string","format":"date-time","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"}
  }
}
~~~

Server generates stable receiptId and timestamp at initial commit, returns identical receipt fields on exact retry and receipt query. Agent verifies every ID, lane, digest, size, lock, version and status against persisted row and authenticated TLS server response before marking CLOUD_RECEIPTED; if mismatch retain spool and raise integrity incident. Receipt itself provides no clinical assertion. Store receipt durable in SQLite before eligible data cleanup. Build 01 does not auto-delete receipt-confirmed rows; capacity never silently purges unreceipted records. Test disk pressure and explicit stop/recovery; production retention policy later.

### 5.4 HTTP status/refusal contract

| HTTP | Code | Edge/client action |
|---|---|---|
| 201 | DURABLE_RECEIVED | Verify/store receipt, advance local uploader. |
| 200 | DURABLE_RECEIVED | Identical retry or authorized reconciliation GET; verify/store same receipt. |
| 400 | INVALID_ENVELOPE / UNSUPPORTED_SCHEMA | Permanent until correction by approved procedure; hold exact bytes, no retry loop or regenerate ID. |
| 401 | AUTH_REQUIRED / INVALID_IDENTITY | Invalid/revoked client identity; TLS handshake may abort without HTTP. Stop attempts, alert; never bypass TLS. |
| 403 | ASSIGNMENT_FORBIDDEN | Authenticated but disallowed assignment/scope; hold, alert, no automatic rewrite. Use non-disclosing 404 where appropriate. |
| 404 | NOT_FOUND | Receipt query only if authorized; retry same original request if active and allowed. Unauthorized resource not distinguishable. |
| 409 | RAW_ID_CONFLICT | Same authorized rawId with changed immutable fields/bytes; original unchanged, audit, stop lane quarantine. |
| 409 | SEQUENCE_CONFLICT | Sequence already bound to different rawId or lower sequence absent exact receipt; hold and reconcile. |
| 409 | SEQUENCE_GAP | Submitted sequence greater than expected; return safe expectedSequence for authenticated lane only, stop/repair head. |
| 409 | STALE_GENERATION | Lane fenced/inactive; hold pending data, no reassign/relabel retries. |
| 413 | PAYLOAD_TOO_LARGE | Reject before commit, hold local evidence/refusal, no auto truncation. |
| 415 | MEDIA_TYPE_NOT_SUPPORTED | Reject incompatible encoding/transport content type. |
| 422 | HASH_OR_LENGTH_MISMATCH / PROFILE_LOCK_MISMATCH | No receipt, data/config integrity incident; hold. |
| 429 | RATE_LIMITED | Transient backoff, respect Retry-After. |
| 503 | TEMPORARY_UNAVAILABLE / STORAGE_UNAVAILABLE | Transient backoff; retry exact bytes/ID. |
| timeout / connection loss | NO_RESPONSE | Outcome may have committed; receipt lookup or repeat same rawId/envelope. Never create fresh ID. |

Other 5xx considered transient until bounded alert policy; retain data and retry same ID where permitted. No automatic retry for permanent errors. Exponential backoff full jitter (initial 1s, cap 60s, respect Retry-After); transient loops continue within spool policy with alert if age threshold exceeded; do not silently drop. One in-flight per lane; transient blocked lane does not prevent others. Keep safe error code and correlation, not patient data.

Problem example:
~~~json
{"type":"urn:deviceconnect:problem:sequence-gap","title":"Lane sequence gap","status":409,"code":"SEQUENCE_GAP","traceId":"demo-trace","expectedSequence":"4"}
~~~

### 5.5 Transaction algorithm (normative)

1. TLS/authenticate gateway, validate envelope, compute digest; enforce assigned scope and rate/size. Resolve authorized assignment history without leaking other scopes.
2. Begin DB transaction. Lock assignment/device row and lane counter. If existing tenant+rawId, authorize exact historical binding and compare immutable fields/bytes. If identical, return original receipt after transaction; conflict elsewhere refuse without rewriting original. Revoked credentials checked before lookup. Otherwise check active generation and exact assigned device/gateway/profile lock.
3. Require sequence equals expectedNextSequence and unique lane. Insert immutable raw bytes/envelope, receipt, job and audit acceptance in same commit; update expectedNextSequence = sequence+1 with overflow guard. Database UNIQUE constraints protect rawId/sequence. On concurrent request lock/constraint race, reload authorized row and apply same idempotency checks; never return 500 for ordinary exact retry. Return 201 only after commit. If storage/write/commit fails, rollback/no receipt.
4. Source MID collision across distinct raw records: preserve both raw envelopes; raw receipt still valid for acquired evidence. Worker verifies MID against parsed bytes, uses assigned lane/profile semantics to identify exact retransmission vs conflict. A duplicate unique source ID with changed bytes is QUARANTINED technically; if earlier result already eligible/delivered, flag incident and do not silently retract chart. If matching exact source replay appears under a different rawId due to faulty client, retain evidence, mark potential duplicate, suppress auto result/require explicit reconciliation. Do not equate equal data with different MID.
5. Worker claims committed jobs with lease token and expiry; load raw bytes, verify hash, exact profile lock/package digest; invoke isolated parser. Validate returned candidate against schema/source evidence and mapping. Record attempt immutable, create draft or HELD, no delivery until manual technical approval. Stale lease completion cannot create a second revision or event. Workers use explicit idempotent unique job/revision keys and retries.

### 5.6 Heartbeat

JSON object required fields gatewayId UUID (matches mTLS), agentVersion bounded string, observedAtUtc, totalPendingRecords integer >=0, pendingBytes integer >=0, oldestPendingAgeSeconds integer or null, availableSpoolBytes integer >=0, assignments array of max 100 {assignmentId, generation, connectionState enum CONNECTED/DISCONNECTED/UNKNOWN, pendingCount, lastReceiptAtUtc nullable, lastErrorCode nullable}. Omit raw IDs, patient context, raw values, file paths, IPs/secrets from health. Default interval 20s, offline threshold three missed periods (status means gateway heartbeat freshness, not device identity). 204 indicates receipt of health sample only. Invalid schema 400; other errors per auth/rate rules. Retention and operational projection separate from clinical data.

## 6. Exact context and technical approval API

Consumer/site provisions externally assigned synthetic context, not a patient MPI.

| Endpoint | Contract summary |
|---|---|
| POST /api/v1/contexts | Authorized context:write scoped client; immutable versioned external issuer+order identifier (contextId returned), optional subject reference with issuer, facility, sourceVersion, state ACTIVE/CANCELLED. Build 01 synthetic contexts only. Idempotency-Key required. |
| GET /api/v1/review-items | Operator scope technical:review, tenant/facility filtered, stable cursor/limit; states/IDs and reasons, no other facility. |
| GET /api/v1/review-items/{id} | Evidence/parsed original fields, matching candidate and exact context version, block reasons, expectedVersion; access audited. |
| POST /api/v1/review-items/{id}/approve | Human technical approver with technical:approve; body expectedVersion, contextId/contextVersion, reason (1–512 chars), idempotency key. Only exact unique externally supplied active context and no blocking warning. Reject unknown/mismatch/ambiguous/expired context (409/422). Cannot create or alter patient identity. |
| POST /api/v1/review-items/{id}/reject | Human technical verifier, expectedVersion/reason/idempotency, retain raw/candidate. No release event. |
| GET /api/v1/results/{resultId}/revisions/{revision} | OAuth results:read with destination/site entitlement; immutable technically eligible representation and lineage only. Draft/held/rejected not in consumer API. |
| POST /api/v1/results/{resultId}/reprocess | Authorized technical:reprocess, reason, expectedVersion, explicit approved lock and request ID; immutable new parse attempt. Build 01 original lock only; changing lock is new explicitly reviewed technical revision in later build. No override/clinical retraction. |
| POST /api/v1/consumer-receipts | OAuth receipts:write, assigned consumer only; exact event/result revision, commit evidence. See §7. |

Context records use exact issuer+external identifier namespace; simulator profile maps CTX to urn:dc:demo:order. Site fixture creates that context via authorized client and active version. Multiple matches → AMBIGUOUS, absent → UNMATCHED, cancelled/wrong context → HELD/MISMATCH. Approval requires exact match and compare current context version in transaction. No manual reassignment to another patient in Build 01; HIS supplies corrected context and operator reprocesses under policy; conflicting identifier not ignored. No patient names in fixture or result. Preserve source patient fields if verified profile later supports them, not in Build 01.

Technical approval is idempotent and optimistic-lock guarded. One atomic DB commit records immutable technical approval with actor/time/reason/context evidence, eligible result revision, outbox event and delivery row. Do not label it clinical release. The previous result and raw bytes never overwritten by reparse. Build 01 reprocessing exact lock produces immutable attempt and deterministic output hash; if identical eligible revision already exists, no new outbox; if output unexpectedly differs hold drift and investigate rather than mutate. Later explicit approved technical revisions/source amendments have new immutable revision/events/lineage separate from clinical chart retraction.

#### 6.0.1 Operator/consumer write contract details

Operator and context mutation requests in §6.0.1 require an Idempotency-Key header (opaque UUID recommended, max 128 ASCII safe characters); the consumer receipt uses the event plus stable consumer receipt ID idempotency contract specified in §7. Raw ingest and heartbeat follow their own §5 generation/sequence/status contracts. Scope by tenant, authenticated principal and endpoint/operation; store semantic request fields or canonical typed digest and first outcome atomically. Return 201 for new context/version or approval, 200 same exact replay, 409 changed payload under same key/concurrent expected-version conflict, 422 nonmatching or cancelled context/blocked validation, 403 wrong scope; 404 for non-disclosing unauthorized resource lookup. Reprocessing returns 202 and job ID, repeat returns same job. System-generated approval and event IDs are stable. Conditional updates use numeric positive version (DB concurrency token, never browser clock). Reject unknown keys, oversized identifiers, empty reason or malformed schema. No source patient-ID edit endpoint.

Context request (no patient identity beyond synthetic issuer-qualified order):
~~~json
{
  "schemaVersion":"1.0",
  "facilityId":"018f0d01-0000-4000-8000-000000000102",
  "identifier":{"system":"urn:dc:demo:order","value":"TEST-ORDER-1001"},
  "subjectRef":null,
  "sourceVersion":"1",
  "state":"ACTIVE"
}
~~~
Required object fields as shown; facilityId UUID and authorization verified from token/membership, identifier.system max 256 URI/URN, value max 128 nonempty ordinal text, sourceVersion positive canonical decimal string, state ACTIVE or CANCELLED, subjectRef null or object with system/value same bounds. Build 01 fixture subjectRef null. Enforce source monotonic version per issuer + identifier in scoped facility; identical version/fields idempotent, same version changed body or stale version rejected. Do not infer missing issuer or normalize opaque identifiers (no case fold/trim unless a future certified profile explicitly defines it). Return contextId UUID, contextVersion integer, exact identifier/sourceVersion/state and updatedAtUtc. Context source is authorized HIS client, not gateway or parser.

Approval request:
~~~json
{
  "schemaVersion":"1.0",
  "expectedVersion":1,
  "contextId":"018f0d01-0000-4000-8000-000000000121",
  "contextVersion":1,
  "reason":"Synthetic source order identifier verified against authorized context."
}
~~~
All fields required; expectedVersion/contextVersion positive integer up to 2^31-1, valid context UUID, reason 1–512 Unicode characters with limits and redacted operational logging. Return reviewId, technicalApprovalId, resultId, revision, technicalStatus ELIGIBLE, eventId and approvedAtUtc. Human actor derived from authenticated scoped membership, not supplied in body. Reject request similarly requires schemaVersion, expectedVersion and reason, produces immutable rejection decision and technicalStatus REJECTED; no event. Reprocess takes schemaVersion, expectedVersion, reason and original approved profileLockSha256 and reports jobId/status. It cannot change clinical identity, profile or prior revision.

### 6.1 Example canonical representation (invented)

~~~json
{
  "schemaVersion":"1.0",
  "resultId":"018f0d01-0000-4000-8000-000000000111",
  "revision":1,
  "technicalStatus":"ELIGIBLE",
  "sourceStatus":"not-supplied",
  "context":{"system":"urn:dc:demo:order","value":"TEST-ORDER-1001","match":"EXACT_VERIFIED"},
  "observations":[
    {"code":"iop.right","laterality":"right","sourceField":"R","valueOriginal":"15.0","valueDecimal":"15.0","unitOriginal":null,"unitProfileDeclared":"mmHg"},
    {"code":"iop.left","laterality":"left","sourceField":"L","valueOriginal":"16.00","valueDecimal":"16.00","unitOriginal":null,"unitProfileDeclared":"mmHg"}
  ],
  "provenance":{
    "rawId":"018f0d01-0000-4000-8000-000000000001",
    "profileLockSha256":"1111111111111111111111111111111111111111111111111111111111111111",
    "parserPackageSha256":"2222222222222222222222222222222222222222222222222222222222222222",
    "mappingVersion":"1.0.0",
    "sourceObservedAt":null,
    "timeQuality":"device-time-not-provided",
    "gatewayReceivedAtUtc":"2027-01-01T03:25:05.000Z",
    "technicalApprovedAtUtc":"2027-01-01T03:25:30.000Z"
  }
}
~~~

Actual response includes context ID/version, receipt ID, device/gateway IDs, cloud received timestamp, parse attempt ID, technical approval ID and raw digest scoped to consumer's authorization; package/lock digests in example are illustrative. No clinical chart status or diagnosis. Build typed schema/OpenAPI and automated field tests. Decimal values are JSON strings, not floating-point number. Source original precision, laterality, original units vs profile-declared units never conflated.

## 7. Outbound direct event and consumer commit contract

The primary channel is signed HTTPS webhook notification and authorized result fetch; no PHI in default event. Build 01 config exactly one idempotent synthetic destination per test tenant, verified fixed HTTPS URI via explicit approved local development network; no user-supplied arbitrary URL/redirect, production private address exceptions require scoped approval. OAuth for fetching result and reporting application commit; HMAC for webhook sender authenticity. Key reference kept in protected secret file/vault; not in DB plaintext or logs.

Event (structured stable JSON, CloudEvents-inspired, not full conformance claim):
~~~json
{
  "specversion":"1.0",
  "id":"018f0d01-0000-4000-8000-000000000333",
  "source":"urn:deviceconnect:demo",
  "type":"deviceconnect.result.eligible.v1",
  "subject":"results/018f0d01-0000-4000-8000-000000000111",
  "time":"2027-01-01T03:25:30.000Z",
  "datacontenttype":"application/json",
  "data":{"resultId":"018f0d01-0000-4000-8000-000000000111","revision":1,"resourcePath":"/api/v1/results/018f0d01-0000-4000-8000-000000000111/revisions/1"}
}
~~~

Serialize body once when outbox event created; persist exact UTF-8 bytes, stable event ID and revision. Delivery uniqueness tenant+logical destination+event ID, immutable route config. Event ID never regenerated per retry; attempt ID new UUID per real attempt. Signature headers:
- X-DC-Event-Id: event UUID; X-DC-Attempt-Id: attempt UUID; X-DC-Timestamp: decimal UNIX seconds UTC; X-DC-Key-Id: configured key ID; X-DC-Signature: v1= plus lowercase hex HMAC-SHA256.
- Signing input UTF-8 string exactly five lines separated by LF (no trailing LF): literal dc-v1, timestamp, event ID, attempt ID, lowercase SHA256(body bytes). HMAC key at least 32 random bytes, use standard crypto library and constant-time verification. Receiver computes digest on exact received bytes before parsing, verifies header eventId matches body id, expected issuer/route, key ID, time skew <=300s, expected TLS, limits. Store event ID/digest with application idempotency; same ID different bytes reject/conflict. A retry has new signed timestamp/attempt ID but same event body/ID; receiver repeats commit acknowledgement for existing digest. Use rotation overlap and audit; never log auth headers.

Core records HTTP outcome; 2xx → TRANSPORT_ACCEPTED, **not** APPLICATION_CONFIRMED. Application receiver obtains exact revision from resourcePath using configured trusted DC base URL (not arbitrary URL), verifies authorized scope, commits its synthetic result row and event inbox in a durable transaction, then sends authenticated application receipt. HTTP 2xx can occur before receipt; pending application remains visible. Consumer receiver idempotent by event ID and revision, same key/digest returns existing commit reference; never overwrite newer version with old. Make commit and receipt reporting durable at synthetic receiver (SQLite transaction + persisted receipt outbox/retry). If receipt before HTTP status return due to asynchronous ordering, DB transitions must not downgrade APPLICATION_CONFIRMED.

Consumer receipt request:
~~~json
{
  "schemaVersion":"1.0",
  "eventId":"018f0d01-0000-4000-8000-000000000333",
  "resultId":"018f0d01-0000-4000-8000-000000000111",
  "revision":1,
  "receiptId":"018f0d01-0000-4000-8000-000000000444",
  "outcome":"APPLICATION_CONFIRMED",
  "externalCommitRef":"synthetic-commit-001",
  "committedAtUtc":"2027-01-01T03:25:31.000Z"
}
~~~

OAuth principal assigned destination and correct event/revision only; body cannot select another destination. Idempotency by event+consumer receipt ID; same digest 200 same receipt; distinct contradictory outcomes 409, audit and reconcile. Consumer report may be APPLICATION_CONFIRMED, APPLICATION_REJECTED or UNCERTAIN; externalCommitRef required for confirmed, bounded opaque string, no patient name. Store receivedAtUTC and source-reported time separately. Application_REJECTED enters visible dead-letter/hold, not transport retry. Validate app receipt schema, safe reason if rejected, no chart clinical approval assertion.

Delivery algorithm: claim one due delivery with expiry/fence, persist attempt prior to send (overlapping workers possible after crash, design idempotent). 429/5xx bounded backoff on documented idempotent routes; 4xx permanent except policy. Timeout/drop after transmission is ambiguous: default UNCERTAIN; safe idempotent synthetic route may retry same event only under explicitly configured contract, no fresh event. Missing ack after 2xx remains TRANSPORT_ACCEPTED until timeout window then UNCERTAIN, not false confirm; reconcile via consumer receipt or safe idempotent re-notification. Max configured 5 attempts, backoff 2s–60s full jitter; deadline 15m synthetic test/default adjustable, then dead-letter or UNCERTAIN depending known outcome. Do not automatically retry non-idempotent ambiguous route. Authorized operator technical retry/reconciliation requires specific intent and recorded proof; Build 01 operator can retry only known safe idempotent route with same event or view uncertainty; non-idempotent manual recovery is deferred. Core route worker cannot block raw ingestion. Claims use DB time + fencing; stale completion cannot overwrite newer outcome.

### 7.1 Golden HMAC vector (test only, not a secret)

Use these exact compact JSON UTF-8 body bytes without trailing newline. Key is public synthetic test bytes 00 through 1f; never use it for a deployed route. Test signature using fixed test clock rather than real replay window.
~~~json
{"specversion":"1.0","id":"018f0d01-0000-4000-8000-000000000333","source":"urn:deviceconnect:demo","type":"deviceconnect.result.eligible.v1","subject":"results/018f0d01-0000-4000-8000-000000000111","time":"2027-01-01T03:25:30.000Z","datacontenttype":"application/json","data":{"resultId":"018f0d01-0000-4000-8000-000000000111","revision":1,"resourcePath":"/api/v1/results/018f0d01-0000-4000-8000-000000000111/revisions/1"}}
~~~
~~~text
X-DC-Event-Id: 018f0d01-0000-4000-8000-000000000333
X-DC-Attempt-Id: 018f0d01-0000-4000-8000-000000000555
X-DC-Timestamp: 1798773930
X-DC-Key-Id: synthetic-vector-only
KeyBase64: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
BodySha256: 4a1a7bf67b9e48c5958f22b13f69ffdaf7c8daa4c566bb8620ce73057cef60f7
X-DC-Signature: v1=bcb3a9302f43f5a20b01dfc20ab3fc4c65353a729e2afc5d4ad48f171c81051f
~~~
Signature input is the five-line construction above, no trailing LF; this vector is generated from exact bytes using standard HMAC-SHA256. Negative tests flip one byte and alter event/attempt/timestamp independently. Never use this fixed key in production or a real demo route.

## 8. Contract tests and future versions

Implement checked-in JSON schemas for raw envelope, receipt, heartbeat, context, canonical result, event/receipt and errors; generate OpenAPI 3.x (actual pinned framework support), typed models, source fixture and golden signature vectors. Test byte-level hash/base64 including LF, sequence gaps, conflicting immutable metadata, replay/ACK loss, old generation, stale claim, auth/tenant leakage, corrupted signature/time window, event/revision mismatch and application receipt versus HTTP 2xx. Treat the example digest and §7.1 signature as test vectors. Test any true content encoding or format extension only after new versioned contract and explicit approvals. Future resumable file upload, signed config polling, capture/worklist commands, certificate renewal, model protocols, Kafka/ICP bridge and artifact APIs are mandatory separately versioned engineering extensions in Builds 02–06 when in scope; none are silently implied by V1 endpoints.

## 9. Target protocol extensions — mandatory engineering contract requirements (Builds 02–06, not V1)

The following semantic contracts are binding minimum requirements for later stages. Before implementing each, commit OpenAPI/JSON Schema/Protobuf and conformance fixtures, concrete structs/fields, limits/status and error/refusal tables, auth/tenant scopes, transaction and lease behavior, retry/idempotency, version compatibility/negative testing and ADR. Use precise typed formats and stable IDs; no unstated “latest” behavior. Keep original V1 envelope/receipt/signature vectors on its own version unchanged. The corrected numerical 100 KiB bound in §2 is a clarification of the stated unit (102,400 bytes). Add extensions in negotiated explicit versions/routes; V1 still works in the full platform. These requirements do not prescribe undocumented manufacturer protocols.

### 9.1 Context issuance and immutable acquisition correlation (Build 02)

- Define an authoritative scoped context key using tenant, facility, issuer, identifier type (order, accession, specimen, encounter, patient, capture) and immutable issuance identifier/epoch. External identifier value alone can be reused and is not immutable identity. Separate stable context ID, monotonically versioned immutable revisions, authorized source version, lifecycle ACTIVE/CANCELLED/EXPIRED/SUPERSEDED, non-reused issuance ID/correlation token, and source evidence. Subject references are issuer-namespaced; do not infer identifier normalization or identity. Use source-qualified timestamps for audit only, not as unique or primary identity. No patient MPI or generic edit/reassignment. Require exact, authenticated source context evidence and appropriate capability/profile manifest for automatic technical eligibility.
- Where device/interface can carry issuance/capture correlation, persist token, source identifiers, device/session/assignment generation and context snapshot at original acquisition; include evidence in new raw metadata/envelope version bound to digest/idempotency and immutable source provenance. On-demand capture requires authenticated command/capture ID, assignment generation, finite signed validity and barrier, arming status and device session. It is not proof of patient identity on an identifier-less instrument; require independently verified context under approved operator/HIS evidence policy. No time-only association, next-result promise or late-result guessing.
- Unsolicited messages: exact authenticated accession/order/specimen issuance source where supported; for legacy equipment that only echoes a reusable external identifier, require site contract proving non-reuse or independent disambiguating source evidence, otherwise hold ambiguous historical results. Cancellation/reissue while gateway offline or context version changes after raw ingestion MUST NOT silently bind old raw to a new issuance even if visible order number is identical. Explicitly compare snapshot and current context in the eligibility transaction; preserve both. Active obsolete versions are rejected/held as policy requires; correction needs immutable audit and lineage, not in-place rematching of a previously delivered record. No exact association based only on timestamp, device identity or a stale/desired current context.
- Test delayed previous patient, repeated sample value, source ID collision, same external ID reissued, cancellation/reissue while offline, wrong subject/issuer/facility, clock drift, expired capture, fresh valid issuance, correction across version and legitimate repeat after exact identity. Expose reason codes and review evidence. QC/nonpatient never maps into a patient route.

### 9.2 Local ownership, offline behavior, historical recovery (Build 02)

Generation fencing on cloud ingest is necessary but not sufficient to stop a disconnected prior physical reader. Signed assignment config grants specific device/transport/session/profile lock and operation capabilities, local exclusivity, activation/expiration and monotonic generation. Maintain a locally durable last-applied generation and trust freshness; fail closed on rollback or expired authorization for new capture/order/write; bounded receive-only offline operation of an already authorized owner may continue only under approved site policy and local exclusive lock within validity (no new patient association guesses). Use OS exclusive COM access or supported network/vendor ownership evidence; prove actual behavior. No instant remote revocation guarantee for disconnected devices. Record local receipt/ACK capability, manual fallback and physical operator escalation. Reassignment requires drain/completion and local disconnect evidence or authorized verified physical isolation of old owner before new activation; emergency transfer records incident/remaining evidence. New owner must not bind old bytes to its lane.

Historical recovery is separate from active upload: authenticated, tenant/site-scoped recovery case with reason, approval by authorized recovery operator and independent approver for cross-agent recovery, old original signed assignment, immutable rawId, sequence, generation, acquisition metadata, encrypted evidence, original lock/digests, custody manifest and verified historical authorization. Directly from still authorized original gateway via scoped recovery endpoint or controlled authorized encrypted export/import after device revocation; no revoked/foreign gateway regains active authorization. Store immutable quarantine/recovery evidence and receipt atomically; preserve old lane and dedup identity, record recovery ID/provenance and potential sequence gaps without advancing the active lane. Exact existing raw+metadata return an appropriate historical recovery outcome; conflicting bytes/IDs or unverifiable provenance fail closed. Do not auto-release/auto-deliver recovered records; require documented identity check, technical review, receiving workflow reconciliation, revision ordering and appropriate authorization before any eligibility. Reconcile outstanding source/edge/cloud receipt IDs and close case with evidence; unresolved gap stays visible. Retain old raw keys/lock/package subject to approved governed retention. Test old offline reader, expiry and clock rollback, forced generation change, stale active upload, authentic historical recovery, cross-site/forged recovery denial, repeated manifest, already accepted duplicate, and lost reply/restart.

### 9.3 Identity, config, package, commands and uploads (Builds 02–03)

- Enrollment/renewal/decommission: one-use short-lived grant, proof of certificate key possession, server-authoritative scoped gateway/relay identity and binding, trust version/expiry, rotation overlap and revoke/refusal, no secrets in URLs/logs, safe bootstrap and retry. Distinguish cert from service client/role credentials; use explicit audience/resource scope and trusted key storage. Do not share gateway identity with relay or publisher. Define bounded offline trust/rotation policy and documented manual isolation for revoked unreachable devices.
- Signed configuration desired/applied versions, monotonically fenced assignment, immutable profile lock/digest, supported package compatibility and capability grants. Poll returns scoped desired state and only permitted command types; agent reports observed/applied/status and errors with matching version, no pretending config applied. Signed package download manifests/checksum and scoped artifacts, staged install and health/rollback report; exact package identity and dependency lock with authorization. No arbitrary command, URL, shell, file read, driver or software install just because cloud text requests it.
- Capture/worklist coordination: finite command ID with idempotency key and assignment+session generation, context issuance, operation capability, deadline and replay rules; accepted/armed/executing/completed/expired/failed/uncertain/cancelled states explicit. Validate current signed profile/site policy and lease at execution; duplicate must not create repeated device action, ambiguous worklist/ACK outcome must hold/reconcile. Local exclusive session and read-only/offline restrictions. No therapy, generic command channel or unsafe capability. Only verified device support, synthetic session otherwise.
- Artifact upload contract: initialize with rawId, original lane/seq/lock, declared bounded size/content metadata, expected SHA-256; grants constrained to exact staging key/parts/expiry; idempotent part numbers/manifest hashes, part integrity, resume, abort, final complete digest/byte count and generation fencing. Final object immutability/version verified before atomic cloud receipt/metadata/job; no receipt for mere upload initialization, incomplete object or stale generation. Explicit limits, storage quotas, fair scheduling, orphan cleanup grace/reconcile, safe content access and scan status. Never auto-decode unsupported binary or active documents. Retention must preserve receipt recovery assurances.

### 9.4 Canonical representation and technical eligibility (Builds 02–04)

Version canonical JSON schemas (no one catch-all untyped map); include logical result ID, revision, source record IDs/digests, source observation/message ID and issuance context, original and normalized identifiers, acquisition vs device-asserted timestamp with timezone/precision/unknown provenance plus edge and cloud receiving time, gateway/device/assignment/profile/parser/map versions, subject/order/specimen/encounter issuer references, panel/groups and observation order, source status (including preliminary/final/amended/corrected/retracted/nonpatient/QC), original lexical values and validated typed representation (decimal string with precision, text, coded, comparator/range, null/absent reason as applicable), original vs approved normalized units/codes, laterality, source flags/reference ranges as source-only, artifact refs/hash/content type/size, per-field evidence location/quality warnings, decision provenance and supersedes/source-retracts relationship. No rounding/guessing, invented units, medical interpretation or unlicensed terminology lookup. Explicit unsupported states; separate source status, technical eligibility and destination application status. Preserve logical identity and prevent ordering confusion for corrected/partially delivered panels; unknown grouping held rather than silently merged.

Technical policy dimensions: manual, verified-context pass-through, exception-review and raw-artifact-only. Manual required V1; later pass-through requires approved immutable policy version bound to tenant/facility/device/profile/map/issuers/destination, trusted correlation evidence, safe source status and no blocking warning/ambiguity, tested workflow and role authorization. Exceptions held; no automatic policy enablement from plugin, AI, context writer or install. Artifact-only does not permit unverified patient association, raw exposure or OCR. A default deny policy applies absent explicit approval. Kernel evaluates in a transaction against exact current context/policy/record and stores immutable typed decision with human actor or policy evaluator identity+version/hash/reason/evidence. Outbox and revision/delivery state atomic; reevaluating same event cannot duplicate or overwrite. If policy changes before approval, evaluate against new approved inputs with traceable hold/review; never silently change previously delivered revision. Verify clinical approval remains exclusively in receiving system. Distinguish eligibility evidence from receiving application evidence. Reject unsupported retraction, stale version and unknown identity; correction/tombstone events carry explicit link, stable IDs and prior revision dependency.

### 9.5 Private-network Local Integration Relay (Build 04)

Define an authenticated route-scoped pull contract with independent relay enrollment, service identity, certificate/key lifecycle and scopes. Relay initiates connections to trusted cloud endpoint over HTTPS/mTLS; no inbound internet port or relay arbitrary network tunnel. Cloud grants only approved route's immutable eligible revision/event and narrowly scoped artifact, with authorization rechecked on each read/renewal. Poll uses bounded pagination and opaque gap-safe committed publication cursor (no sequence allocator before commit treated as publication ordering); scoped cursor is not authentication. Cloud tracks durable relay acceptance separately from transport/application confirmation. Delivery claim/lease/attempt and replay are fenced with stable route/event IDs and expected revision; relay commits inbox and affected cursor atomically BEFORE claiming durable handoff. Duplicate or redeployed relay re-fetch yields same identity; if inbox commit succeeded but response lost, repeat safe durable acceptance. Cursor cannot skip unpersisted work; reconcile gaps before advancing and permit scoped replay of retained events across restart/restore. Preserve per logical result/destination correction dependencies (later revision cannot silently overwrite older commits or erase unresolved uncertain predecessor); receiver must reconcile before unsafe reorder. Independent lanes/tenants must not block each other.

Relay owns local destination I/O only after handoff, encrypted inbox/spool, local retries and reconciliation; explicit bounded failure/reassignment recovery and stale-lease protection. The cloud is not a duplicate sender for the same route/event. Store stable receiver idempotency key per event, immutable revision, attempts and independently authenticated target application evidence; transport success or file drop alone never equals application confirmation. If ambiguous outcome on non-idempotent target, persist UNCERTAIN, no blind resend, report evidence/reconcile via approved receiving contract; authenticated downstream confirmation/rejection reports exact event/result/revision/route/receipt and stable application evidence. Cloud must validate role, binding and monotonic state before marking confirmed; same exact receipt idempotent, conflicting receipt rejected. Relay/local target outages buffer only within quota/policy; visible delayed/held state and manual fallback. Test target accessible only on private subnet with cloud connection denied, no inbound hospital ports, relay crash before/after inbox commit and target commit, lost ACK, replay, cursor gaps, expired scope/revoked identity, wrong tenant/route, unknown target outcome, correction ordering and independent direct path.

Direct and relay destinations have equal immutable result/receipt semantics. Approved local context upload/worklist exchange uses separate issuer-scoped operations, never arbitrary relay endpoint tunneling. Local HTTP/HL7/file target routes restricted to explicitly reviewed endpoint/path/protocol, role grants and credentials; no generic DB write or arbitrary URL/server-provided command.

### 9.6 Partner event signing, revision ordering and compatibility (Build 04)

Retain V1 exact signature golden vectors. For subsequent webhook version, define signed domain/version, timestamp/skew/replay, route/destination audience identifier, key ID (unique per route, explicit rotation overlap and revocation), stable event ID, attempt ID and byte digest; test tenant/route/key substitution and replay. API credential/route scope must also be verified, signature alone not authorization. Only construct/fetch known trusted relative result resource paths for exact authorized ID/revision; never accept arbitrary event reference URLs or redirects. Outbox publication cursor stable under concurrent commits, safe paging/replay, delivery claim and cursor semantics require executable fault and compatibility tests. Apply per-destination logical-result revision ordering with explicit lineage, no gap silently applied, no overwriting corrected record via old replay; uncertain predecessor requires verified target state and policy, not unilateral blind resend. Pin exact ICP bridge version/contract later with handoff receipt distinct from final partner application confirmation; direct and relay paths remain operational without it. Verify error/refusal/status, schema compatibility, signature and old-version fixtures independently. Schema/document examples are not a substitute for executed integration tests.

## 10. Desktop management and graphical operations protocol — Builds 02–06

The V1 raw wire contract and original golden vectors remain unchanged. These binding minimum semantic contracts are separate from raw ingestion and plugin IPC; create checked-in versioned Protobuf/gRPC (local), OpenAPI/JSON Schema (cloud), actual generated typed clients and compatibility/refusal fixtures before implementing. Desktop and web use the same cloud resource IDs, authorization, version and state semantics. See TARGET_ARCHITECTURE.md §8, SAFETY_AND_SECURITY.md §6.2. No generic function invocation, script/command execution, file/registry editor, public localhost browser API or raw database access.

### 10.1 Local management endpoint and durable operation model

Authenticated local-only ACL-protected named pipe, server identity/expected install, caller OS principal + scoped user role/authorization, session nonce/challenge where applicable, explicit scope/domain. Separate local UI status/management endpoint from plugin IPC. A local admin/UAC grant is not cloud site role and vice versa. Desktop cannot read spool keys, service credentials or unrestricted state; all access through bounded typed APIs, role/tenant/gateway/device/route check. Offline operations only within previously approved signed capability/expiry, UI visualizes stale; no new policy/assignment authority offline. Fixed lifecycle helper uses separate OS-authorized fixed service/package operations if service unavailable; no generic elevation or URL-driven executable endpoint.

Define GetCapabilities/GetServiceStatus/GetDeviceList/GetDevice/GetInstalledPlugins/GetSpoolSummary/GetNetworkDiagnostics/GetOperation/GetRecentRecords/GetEvents as paged/filterable appropriately scoped typed reads. No raw record view without explicit evidence role and audit, bounded payload/stream, no secrets in default view. Use durable operation command envelope for all state-changing requests where appropriate: schemaVersion, opaque operationId/idempotencyKey, authorized principal/grant bound to resource and gateway/site, operationType enum, typed parameters (bounded schema), target resource and expected revision/generation, reason for consequential action, created/expiry, correlationId, request digest and authorized approval where required. Same key+same semantic request returns prior durable operation state; conflicting digest rejects. No arbitrary argument string or executable path. Service records request/acceptance before performing action; local operation statuses REQUESTED, VALIDATING, WAITING_APPROVAL, ACCEPTED, QUEUED, RUNNING, DRAINING, WAITING_RESTART, SUCCEEDED, FAILED, CANCELLED, UNCERTAIN, EXPIRED plus explicit refusal reason and observed completed evidence. Do not mark success when job accepted or process called. Include started/updated/completed, step/status, optional measured progress/total, retryable, rollback/recovery guidance, expected/applied version, actor/role and redacted result. Cancellation only where operation is safely cancelable; unknown result reconciled with stable operation identity instead of blind re-execution. Operation journal survives UI closing and service restart. Actual SCM status, component version/health verify service start/stop/restart completion; bounded drain and risk warning, preserve journals, authorized emergency force only explicit safe handling/incident process. Stopped or unreachable service still permits narrowly scoped OS status/recovery helper operation; locally audit that result and reconcile on startup. Reject replay, unauthorized callers, expired permits and wrong target. Security and install decisions recorded even if cloud offline.

Minimum typed allowed operations (capability-gated): connection proposal/test/cancel, activate approved assignment/profile, pause/drain/reconnect/disconnect selected device, query health and read permitted metadata; safe retry of eligible upload/reconciliation request; plugin catalog/resolution/stage/install/import/activate/update/rollback/retire/remove; fleet approved signed release check/stage/install/verify/rollback/repair/revoke; trusted enrollment/renew/decommission; scoped config proposal/approval/apply/refresh; support snapshot/diagnostic bundle; approved backup/export/restore/historical quarantine recovery. Fixed SCM lifecycle helper handles defined service(s)/signed installed package only. No unsupported arbitrary reset, delete pending evidence, generic database write, therapy/device commands or executing source code via production API. User-visible UI state and typed evidence are the same in both surfaces.

### 10.2 Versioned configuration, marketplace, enrollment and update

Desktop user OIDC Authorization Code + PKCE using supported external system browser where IdP requires (or narrowly scoped approved enrollment flow), secure credential storage and user session expiry/logout; service uses separate mTLS identity. Bootstrap short-lived single use code/grant, proof-of-possession, endpoint and CA trust validation, role/site grants, enrollment progress and actual applied state. First-run guided graphical network/proxy checks, error reason and cancellation/resume. No user manually handling cert private keys or bearer tokens. Trusted private CA import requires explicitly approved trust and validation, cannot disable TLS validation.

Desired config and observed applied config: resource version, expectedVersion/conditional write, signed generation/profile lock, idempotency, owner/approval, desired diff, appliedVersion/time, submitted/approval/applying/applied/failed/conflict/blocked/expired/pending offline, typed refusal and scope. Local connection proposals use reviewed endpoint/driver and capability schema, approvals and immutable profile lock where applicable; no silent local override, cross-site transfer or stale overwrite. Two concurrent desktop/web writers: reject stale request with current version/diff, allow explicit reviewed resubmit, tests for cancellation/reissue/scope. Offline edit as local non-effective draft/queued proposal (clearly distinguish pending), signed preauthorized local-only action where allowed; never manufacture cloud activation/approval or stale receipt. Changes to credentials/trust/endpoint safely verify before atomically switching, no sending previous site PHI to new endpoint. GUI displays actual desired/applied distinction and sync failure.

Catalog endpoints: scoped search/filter/paging model/firmware/protocol/SDK/host OS/arch/role/version; cached snapshot signed/authorized with freshness, evidence statuses; package details immutable digests/manifest/signer/license/permissions/dependencies/certification/test/compatibility; resolution preview and explicit install plan, approval, signed package grants/bounded download/hash/resume; staged/installed/approved/not active/active with per-assignment version lock; activation/health/rollback/revocation/disable/remove operation state. Offline import of approved signed portable bundle plus scoped grant/lock/dependency manifests, freshness valid only within policy; arbitrary zip/unsigned developer package cannot enter clinical host. Separate dev sandbox workflow. Prevent deletion of package version referenced by active/pending or historical locks. Package operations don't require core update; health evidence for unaffected lanes. Release channel update contract separate for Desktop, service, relay and plugin versions, signed exact artifact/version/compatibility/expiry/grant, staged install plan, maintenance window, expected current version and journal migration/backup, bounded retry, actual health/rollback verification. Helper can only act on approved exact installed package identities, allowlisted file locations and signatures, no arbitrary downloaded EXE or command arguments. UI shows progress, failure/refusal and actual version state, relaunch reconciliation after interrupted update.

### 10.3 Status and diagnostics stream

Use typed local snapshot/query and bounded deltas (monotonic seq/cursor + source/gateway/tenant/site/resource; reconnect/replay with versioned snapshot, coalesce/backpressure, staleAt and sampledAt). Fields: status category and state (service, device/session, plugin, local spool, gateway sync, raw/parse/match/technical/delivery, relay and actual application receipt); separate operational timestamps/last seen/last good; measured/error phase, structured error code, severity, retryable, last attempt and next retry/backoff, bounded sanitized message/action/operationId, permitted correlation/event/raw ID; observed config version and source. UNKNOWN/NOT_MEASURED/STALE distinct from zero or false healthy; age and source evidence visible. Receiving raw data is not same as successfully delivering to chart. Diagnostic details authorized and redacted by default, masked evidence under scoped role. Emit bounded rolling summary (window, sample count, p50/p95, monotonic measured duration, timestamp, source/method); DNS/proxy/connect/TLS/HTTP RTT includes local and server effects, do not infer link latency by subtracting cross-host clocks. Queue age/processing/transport/app receipt times separate. Offline snapshot age explicit, bounded disk/log retention, UI reconnect/cancel/timeout, no heartbeat-only fabricated device health. Graphical diagnostic tests use configured endpoints and approved non-invasive operations only; no wild network scanning/sending arbitrary live commands. Show next steps and state, not copy-paste terminal commands.

### 10.4 Studio and consumer configuration contracts

Shared profile recipe/AST, schema-driven forms, deterministic mapping/framing and fixture/evidence diff tested offline or in scoped authorized sandbox; submit draft with version, test report/digest and grants, approve/sign separate actor, deploy only exact approved lock. Graphical SDK template/export/build/test/package operations call fixed sandbox tooling in developer mode; no arbitrary commands/real PHI/privileged production runtime. Optional AI API returns validated draft, cannot publish/run. GUI typed forms for scoped supported destination/relay config, test in approved reference/sandbox endpoint, validate credentials (protected storage never returned) and route ownership, review+activate after appropriate role; preserve policy/identity and version. No client direct DB configuration. View pending/actual cloud status through shared APIs. GUI-specific operations do not change V1 raw semantics.

Conformance tests: actual local named-pipe unauthorized process/remote pipe/default ACL/role and helper denial, duplicate/conflicting/expired operation, crash/restart before/after status, canceled UAC/elevation denial, offline/stale config and conflicting web/Desktop writes, signed import/install/corrupt/untrusted/refused versions, plugin update/rollback and unchanged core, unavailable cloud/low bandwidth status, actual timestamps and no phantom success, status stream bounds and reconnection, raw permission and log redaction. Execute UI journeys and management/contract tests in PRODUCT_ROADMAP.md §10; no direct CLI/registry/JSON substitute for final UI proof.

## 11. V6 enterprise management contracts (mandatory Builds 02–06)

These requirements extend §9–10; do not change original V1 raw wire, receipt schema or signature vectors. Commit versioned Protobuf/OpenAPI/JSON Schema, typed clients, stable status/refusal/idempotency and authorization tests before implementation. Durable kernel-owned operation state and explicit observed evidence, not generic arbitrary command RPC. Scoped resource/expected version, actor/grant, expiry, signed intent/manifest, deterministic request digest, stable operation IDs, retry/fence, audit and actual outcome. Any cloud-to-host control remains host-initiated pull; no inbound hospital internet ports.

### 11.1 Integration Bundle install operation

Immutable signed IntegrationBundleVersion references exact role/host/OS/arch/SDK compatibility, package IDs/versions/digests/dependencies, profile/semantic lock, required fixture IDs/digests and evidence tier, required vs optional capabilities, typed config schema and permission/approval requirements. Separate resolution plan ID/digest, target tenant/site/device/gateway/cloud/relay scope, expected installed/applied version, exact target component and grant, dependency order, maintenance and approved activation policy. Resolution cannot silently choose latest. Operation orchestrator persists state PREVIEWED, AWAITING_APPROVAL, STAGING, VALIDATING, READY, DRAINING, ACTIVATING, VERIFYING, ACTIVE, PARTIAL_FAILED, QUARANTINED, ROLLBACK_PENDING, ROLLED_BACK, CANCELLED, EXPIRED, UNCERTAIN; each component has stable step ID, target host, expected digest and status, actual verified observed digest/health, last error, per-host progress/stale age. Idempotent step retries, stale plan/generation/conflict/expired grants refused, scoped/verified artifacts only. All required capabilities ready with actual proof before new approved profile activation; prior active lock retained during stage, per-lane cutover uses existing fencing/immutable evidence. No distributed atomicity fiction. Partial failure before activation leaves prior working deployment; after potential activation reconcile observed state, hold affected paths, compensate via new authorized operation/generation when compatible; do not roll back counter/rebind historical records or remove old pinned evidence. Unrelated device and delivery lanes remain operational. UI operation history and stage errors persist restart/reconnect. Offline imported bundle only signed preapproved scope/expiry/trust, no fake cloud readiness.

### 11.2 Gateway replacement and portable historical recovery

Replacement case ID/expected revision, mode PLANNED or EMERGENCY, authorized source/target tenant/site/gateway/relay and reason, old signed assignment IDs/generations, immutable configuration references/digests (no credentials), old physical session closure/verified isolation evidence, outstanding raw IDs/counts/receipts and uncertainties, new unique proof-of-possession identity, signed grant and new generation, old credential revocation proof, explicit operator validation and closure. States PLAN, APPROVAL, OLD_OWNER_DRAIN_OR_ISOLATE, NEW_ENROLL, QUARANTINE_IMPORT, RECONCILE, VALIDATE, ACTIVATE, COMPLETE, HELD, FAILED; per component evidence and idempotent changes. No old active credentials, certificate private key, DPAPI master key, tenant copy, device rebinding or reset generation. If old unavailable, cloud fence plus authorized verified local physical isolation before new session; old return denied active auth. Incomplete receipt evidence explicit.

Portable export: scoped recovery manifest schema includes version, exportId, original tenant/site/gateway/assignment/generation, raw IDs, sequence, original envelope/digest/source/lock, receipt references, cursor/attempt evidence and counts, custody/created time, encryption/wrapping algorithm/version and recovery recipient key ID, signed integrity/authentic provenance, encrypted content digest/size and retention expiry. Use authenticated encryption with fresh per-export key wrapped to authorized scoped recovery recipient; protect signing keys, plaintext staging, backup access and key rotation (per TARGET_ARCHITECTURE §10.2 / SAFETY_AND_SECURITY §6.3). No active key export. Verify signature, recipient/scope/case approvals, integrity/size/limits/manifest before import, safe staging and re-encryption; unknown/unverifiable denied/quarantine, no PHI in logs. Repeat export/import safe with stable IDs, conflict/digest mismatch refusal; old evidence imported via §9.2 historical recovery, never sent as new active sequence. Receipt already exists returns historical evidence; downstream uncertain states require receiver reconciliation before retry. Record restored/accepted/quarantined/unavailable counts; damaged/missing source or expired/irrecoverable key explicitly incident, no fabricated recovery. Test cross-site/tenant, old gateway replay, wrong recipient/key and tamper, duplicate recovery and actual portable restore across distinct Windows identities/VMs, relay cursor and uncertain commit.

### 11.3 Recovery policy and physical lifecycle

Versioned scoped recovery policy with failure class, eligible typed action, authorization/capability constraints, bounded max attempts/window/jitter/rate, circuit state/open-until/probe, maintenance, explicit intervention condition and escalation. Persist retry count, due/expiry, operation ID and original failure/attempt evidence across restart. Observe actual health before resolved; no resetting retry indefinitely with UI, no unsafe automatic command or uncertain non-idempotent replay. Recovery state separate from raw/result/delivery; prior acknowledgement immutable. OS physical interface events and probe records include device/port metadata source, observed identity descriptors/reliability, configured fingerprint/reference and comparison, expected assignment/generation/session, last measured/observed state, reason (REMOVED/REATTACHED/PORT_CHANGED/IDENTITY_UNKNOWN/MISMATCH/DRIVER_UNSUPPORTED/BUSY etc.) and permission/capability. COM/IP alone never proof. Non-invasive test request is idempotent, scoped capability with deadline/timeout, uses already authorized session observation or explicit safe drain + exclusive lease; no competing session/unsafe arbitrary writes. Pending/unknown physical identity suspends affected activation or writes with reviewed fallback. Test reboot/sleep/replug and stale grants/clock rollback, identity mismatch, busy port, duplicate probe and safe reconnect.

### 11.4 Templates, batch rollout, incidents and graphical partner reference

TemplateVersion typed approved config schema/parameter constraints/default/reference hashes and policy, allowed overrides, no credential/identity/context/history. Dry-run target plan immutable with resource IDs/expected versions/current vs desired diff, grants and approval, per-target unique fresh enrollment token and proof-of-possession; per-target operation ID/ring and bounded concurrency/failure policy, observed applied version/error, drift state, pause/cancel/rollback safely under new signed intent. No batch plaintext shared secrets or silent last-write-wins. Tenant/site scoping per target before acceptance and execution. IncidentEpisode scoped ID/stable stage/resource/reason fingerprint, severity, source, first/last/sample age/count, observed evidence and recovery operation, acknowledgement/assignee/action/maintenance expiry/escalation and resolution evidence; typed compare-and-set mutations/audit, safe bounded notification/redaction, no clinical alarm/auto approval. Actual healthy evidence or authorized manual resolution needed, ack not resolution; duplicate observations grouped, new distinct cause separate, offline reconciliation with immutable events. Separate scopes for template approve, fleet rollout, incident management and recovery. Notification failure must not alter evidence or result delivery.

For Reference HIS Sandbox, actual scoped synthetic context issuance/order entry, request/cancel/status and existing receipt/webhook/feed/artifact APIs through real public interfaces, reference receiver commits Save on held-free eligible exact revision and event inbox/receipt outbox transaction, emits application receipt; independently displays transport vs commit. Unsolicited laboratory and correction/retraction ordering tests; no direct DC database access, real PHI or clinical inference. All V6 conformance tests check duplicate/partial/crash/denial/cross-tenant and actual Desktop/web operations under fixed new roadmap gates.

## 12. Cross-platform contract execution and evidence (V6.1 document edition; no wire change)

The development host is macOS; the wire contract is host-independent. Preserve every existing V1 schema, status, envelope/receipt field, exact digest/sequence/fence rule, signed byte convention and golden fixture. V1 remains version 1.0. Reuse the same literal fixture bytes and test vectors across portable Mac tests and actual Linux/Windows target jobs; do not introduce OS-dependent serialization, path/line-ending, culture, time zone or locale changes to signed data. Verify Windows-only IPC and management/identity/permission behavior on actual Windows targets, Linux UDS/worker behavior on Linux. Host-only tests and cross-compilation cannot prove the other OS runtime. Treat CI artifacts as synthetic and record exact test OS/architecture/commit and results; no live PHI or secrets. See TARGET_ARCHITECTURE.md §11 and AI_AGENT_PROMPT.md §11. No new endpoint, protocol field, version increment or acceptance relaxation is introduced by this development clarification.
