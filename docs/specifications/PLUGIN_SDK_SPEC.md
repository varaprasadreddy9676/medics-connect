# Device Connect — Plugin SDK & Extension Runtime

**Document:** DC-SDK-001 · **Version:** 1.3 (V6.1 document edition; initial V1 runtime contracts unchanged) · **Date:** 1 January 2027  
**Status:** Normative Build 01 parser contract plus explicit target extension roadmap  
**Authority:** Build 01 must prove a real independent parser package; full registry, edge plugin runtime, private marketplace and additional roles must be built in subsequent stages under the autonomous full-product mandate. See BUILD_01_SPEC.md and PRODUCT_ROADMAP.md. Security constraints in SAFETY_AND_SECURITY.md override convenience.

## 1. Design principles

A plugin offers one bounded, reusable capability; a profile composes exact plugin versions and mapping recipe; a device assignment binds an approved profile lock to a local endpoint and fenced generation. No plugin is the authoritative source of tenant membership, clinical identity, technical approval, raw receipt, storage, retry or delivery state. Host validates all plugin output and makes durable state transitions. No general-purpose scripting, arbitrary code upload via studio, dynamic DLL loading into privileged service, unrestricted host/DB access, browser extension JS or cloud command execution.

**Build 01 proof:** an independently built .NET parser executable with signed offline package is run in an isolated Linux process/container over local Unix domain socket; cloud worker invokes typed contract and stores candidate. A separately built version may be staged and selected in a new profile lock without changing core binary, using explicit operator setup. Retain previous digest to finish original jobs. No registry/marketplace, dynamic download/activation or third-party production claims. Windows named-pipe gRPC/ACL spike validates IPC feasibility for future isolated edge extensions; actual Windows containment/installer certification is separate.

## 2. Extension roles

| Role | Host | Contract target | First build? |
|---|---|---|---|
| Transport | Edge | Open/read/write/close approved physical/logical endpoint under ownership; serial, TCP, file, SDK | Trusted static TCP/serial reference, not external plugin yet. |
| Protocol session | Edge | Frame, ACK requirements, handshake/timeouts, source identifier and allowed commands | Trusted static synthetic line only. |
| Compound/vendor SDK | Edge | Reviewed native dependency wrapping transport/session, explicit capabilities | Deferred. |
| Discovery | Edge | Safe scoped enumeration, suggestion not authority | Deferred. |
| Parser | Cloud isolate | Exact raw bytes + profile digest/config → bounded candidate fields, identifiers, warnings | **Mandatory external parser proof.** |
| Mapping | Core trusted declarative engine initially, isolated extension later | Approved field recipe, preserve source value/units, no inference | Simple deterministic mapping required. No general DSL in Build 01. |
| Export | Cloud isolate | Render approved structured representation to target format | Future FHIR/HL7/document adapter. |
| Destination | Cloud delivery or separate Local Integration Relay host | Deliver immutable authorized event/ref with stable ID, return typed transport/application outcome; hosting kernel owns route claims, retries and reconciliation. | Trusted basic webhook in Build 01; external destination/relay/ICP later. |
| Simulator | Test | Synthetic protocol byte streams and fault scenarios | Required reference simulator, no runtime vendor/physiology claim. |
| Authoring extension | Studio only | Versioned deterministic authoring/validation tooling and optional AI-assisted drafts from sanitized approved material; no runtime data access or publish authority | Deferred until Build 05. |
| Notifications | Operations | Redacted operational alerts | Metrics/logs Build 01; approved channels later. |

Future .NET first-party SDK uses publicly documented interfaces, and gRPC/Protobuf is language-neutral process boundary; third-party languages require actual runtime/compatibility/security testing. Do not represent UDS/named pipes support by a given client/runtime without running tests. No extension can bypass kernel invariants. No hard dependency on third-party registry or AI.

## 3. Profile vs package vs assignment

- **Package**: signed immutable manifest, executable/files, exact file tree digests, plugin ID/version/role/platform, API major/minor, limits, capabilities, publisher/signature, license, test/SBOM evidence. Build and package outside the core. Do not embed secrets, PHI or mutable site settings.
- **Profile**: declarative manufacturer/model/firmware/simulator identity, transport/session, parser package, mapping recipe, identity namespace, ACK semantics and capabilities; no arbitrary code or dynamic network target. In Build 01 only one synthetic NCT profile with parser plus fixed mapping and exact order namespace.
- **Profile lock**: signed canonical/immutable file pinning profile version, exact package manifest digest/file hashes, contract version, mapping version/config, site/grants and generation policy. Store SHA-256 exact lock bytes in edge envelope, cloud approved lock tables, parse attempt and delivered result provenance. Cloud must resolve original locked digest or mark BLOCKED_VERSION; cannot substitute latest.
- **Assignment**: tenant/facility/gateway/device/lane generation, approved lock hash, actual scoped endpoint (TCP host/port or serial settings), operator approval and provisioning expiry. Separate from global profile; no arbitrary credentials in config, separate secret references. Use same generation/sequence/fence rules in EDGE_CLOUD_PROTOCOL.md.

Example V1 synthetic profile lock payload (before detached signature, example digests illustrative only):

~~~json
{
  "lockVersion":1,
  "profileId":"dc.sim.nct",
  "profileVersion":"1.0.0",
  "certification":"SIMULATOR_ONLY",
  "transport":"tcp-line-v1",
  "protocol":"dc.sim.line.v1",
  "parser":{"pluginId":"dc.parser.sim-line","packageVersion":"1.0.0","manifestSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","contractMajor":1,"contractMinor":0},
  "mapping":{"id":"sim-nct-r-l","version":"1.0.0","contextIssuer":"urn:dc:demo:order","unitProfileDeclared":"mmHg"},
  "capabilities":{"receive":true,"patientIdentifier":false,"orderIdentifier":true,"worklist":false,"captureCommand":false},
  "limits":{"maxInputBytes":65536,"deadlineMs":2000},
  "scope":{"tenantId":"018f0d01-0000-4000-8000-000000000101","facilityId":"018f0d01-0000-4000-8000-000000000102"}
}
~~~

Compute SHA256 over exact signed lock file bytes (UTF-8, no BOM). Use stable serializer for generated artifacts and retain exact bytes; no reserialization before signature verification. Detached CMS signature validates original bytes. Scope binding is authorized by core; assignment generation separately signed, not a claim that lock reused cross-tenant. Example values not production approved. Config expiry/permission explicit in assignment signed manifest. In Build 01 new parser package version can be applied to a new synthetic assignment/lock after draining existing lane; old records still pinned. No need for cloud-issued dynamic config or hot fleet rollout.

## 4. Normative parser IPC protocol (Build 01)

### 4.1 Runtime deployment contract

Use gRPC/Protobuf v1 over Linux Unix domain socket (UDS). Plugin is a separate independently built executable; launch via approved operator-controlled container/service process with non-root dedicated identity, no network access, read-only package mount, dedicated scratch if necessary, no DB or secret mounts. A host-managed socket directory/IPC volume has restricted ACL/group allowing only authorized cloud worker and exact plugin process; no public TCP route, never mount Docker socket. Plugin host/runner verifies signed exact package manifest and file digests before exec, and core verifies lock/expected manifest from trusted configuration. Container/process bound to one assigned package version with a specific socket identity and launch nonce delivered securely to core/runner (not logs or arbitrary user inputs). Do not treat handshake self-claim as attestation; trust comes from verified launcher, OS identity/permissions and deployment controls. Separate tenant workload/worker policy where required; synthetic Build 01 can share trusted parser process across fixtures but host never exposes another record or credentials and enforces bounds.

Windows future runtime uses ACL-restricted local named pipes, peer/token enforcement, dedicated service/plugin account and Windows resource/permission controls. Spike actual Windows gRPC round trip (trusted host/authorized client and unauthorized peer rejected) with supported .NET 10 APIs; no anonymous localhost fallback. If host environment cannot execute Windows, provide Windows CI and exact commands/status; not a passed check.

### 4.2 Concrete proto baseline

Check in proto/dc/parser/v1/parser.proto. Code generation via pinned Grpc.Tools; generated stubs published in SDK. All fields below authoritative for Build 01. No reflection-based arbitrary methods. Unknown fields tolerated only within protobuf wire semantics; returned semantic candidate validated strictly. Bytes contain original sample as supplied by immutable host raw storage (Build 01 max 65536).

~~~proto
syntax = "proto3";
package dc.parser.v1;
option csharp_namespace = "DeviceConnect.Plugin.Contracts.Parser.V1";

service ParserPlugin {
  rpc Handshake(HandshakeRequest) returns (HandshakeReply);
  rpc Parse(ParseRequest) returns (ParseReply);
  rpc Health(HealthRequest) returns (HealthReply);
}
message HandshakeRequest {
  string contract_id = 1;        // "dc.parser.v1"
  uint32 major = 2;              // 1
  uint32 minor = 3;              // 0
  string expected_plugin_id = 4;
  string expected_package_version = 5;
  string manifest_sha256 = 6;
  bytes launch_nonce = 7;        // per-run random 32 bytes, no log
}
message HandshakeReply {
  string contract_id = 1;
  uint32 major = 2;
  uint32 minor = 3;
  string plugin_id = 4;
  string package_version = 5;
  string manifest_sha256 = 6;
  bytes launch_nonce = 7;
  repeated string capabilities = 8; // "parse"
  bool ready = 9;
}
message ParseRequest {
  string attempt_id = 1;         // opaque UUID, stable for this job attempt
  string raw_id = 2;             // authorized opaque UUID
  string profile_lock_sha256 = 3;
  string payload_sha256 = 4;
  bytes payload = 5;
  string mapping_version = 6;    // "1.0.0"; config is already approved
}
enum ParseStatus {
  PARSE_STATUS_UNSPECIFIED = 0;
  PARSED = 1;
  INVALID_INPUT = 2;
  UNSUPPORTED = 3;
  TRANSIENT = 4;
  RESOURCE_EXHAUSTED = 5;
  SECURITY_REJECTED = 6;
}
message CandidateField {
  string source_field = 1;       // R or L for simulator
  string original_value = 2;     // exact lexeme
  string value_kind = 3;         // "decimal"
  string decimal_lexeme = 4;     // exact validated string, no numeric coercion
}
message ParseWarning {
  string code = 1;               // bounded enumerated reason code
  string source_field = 2;       // optional safe field name only
  bool blocking = 3;
}
message ParseReply {
  string attempt_id = 1;
  string raw_id = 2;
  string payload_sha256 = 3;
  ParseStatus status = 4;
  string source_message_id = 5;
  string source_context_identifier = 6; // source CTX text, not authoritative patient
  repeated CandidateField fields = 7;
  repeated ParseWarning warnings = 8;
  string source_status = 9;      // "not-supplied" for reference
}
message HealthRequest {}
message HealthReply {
  bool ready = 1;
  string status_code = 2;        // safe bounded code, no payload
}
~~~

### 4.3 Validation and failure outcomes

Host computes payload digest from raw object and passes exact bytes and approved lock. Parser independently checks length/hash, strict ASCII, LF and grammar from EDGE_CLOUD_PROTOCOL.md. Return original R/L lexemes and MID/CTX as source candidates. Empty CTX → blocking/unmatched reason; malformed field, unknown encoding, unknown source format or wrong number of fields → INVALID_INPUT/UNSUPPORTED or explicit blocking warnings; never fabricate value. Unknown fields do not silently succeed. Parser doesn't receive patient name/order context lookup table, external destination, DB, credential or gateway trust chain; it has only raw bytes and minimum profile metadata. Parser is deterministic and side-effect-free for same exact bytes/profile/package. No clock/network/random input affects output. Host validates attempt/raw/digest equality, approved role/version, UTF-8 bounds, exact field count/type/source value grammar, original representation and source MID consistency with envelope; do not trust parser-proposed statuses as authorizations. Core mapping assigns R → iop.right, L → iop.left, laterality and profile-declared mmHg, no conversion or rounding. Store output canonicalized for deterministic comparison, original bytes and parse attempt metadata. Ensure maximum 2 candidate observations and 16 warnings for simulator. No candidate becoming eligible without exact context approval.

gRPC limits: max receive/send 128 KiB; exact application payload <=64 KiB; response <=16 KiB; deadline initial 2s, max concurrency 4 per plugin instance, bounded worker claim, cancellation. Host handshake timeout <=5s, health check and circuit breaker after repeated failures, safe cooldown/backoff. Linux reference process memory 256MiB soft target / hard configured limit and one CPU quota; tune measured runtime startup and record ADR if needed. Use OS/container quota and timeout; no in-process plugin code. Parser failure doesn't kill core or affect unrelated records; durable job retry with lease/fencing, max 5 tries for transient, permanent/unsupported/invalid to held queue, no silent drop. On transport/timeout during parse, safe retry same raw/lock because no external side effects; new attempt ID as separate attempt, final database effect idempotent by job/revision. No duplicate outbox from parse. Security failure (bad handshake, mismatched raw ID, digest or invalid schema) quarantine/alert; never route around verification or call arbitrary endpoint.

### 4.4 Version policy

SDK contract semantic major/minor; major 1 minor 0. Additive new optional fields with preserved numbers in newer minor, reserve removed fields, never change field meaning. Core rejects unsupported major/required capability. Manifest declares min/max supported host versions and exact contract. Build 01 supports only 1.0; CI uses generated stubs and breaking schema check (compare descriptor or Buf-compatible tool). Package versions immutable; same plugin ID/version with changed manifest/digest refused. Package can be independently rebuilt with new version + approved lock; current core binary digest remains unchanged. No latest resolution. Explicit compatibility matrix, historical version preservation and rollback with new generation. Later support other roles with separate proto services, not arbitrary command RPC.

## 5. Offline signed reference package (Build 01)

Use controlled ZIP archive dcplugin built from separate SDK sample project, detached CMS signature (System.Security.Cryptography.Pkcs SignedCms) over exact manifest.json bytes containing file list and SHA256 of each executable/config file. Archive includes manifest.json and detached manifest.p7s; manifest signs all payload files, never its own signature. Registry later stores package archive digest and signed manifest digest; Build 01 manually import archive and record both. Signature chain anchored to explicit publisher CA/leaf trust, verify allowed publisher, purpose, timestamp/validity and policy; reject expired/untrusted/revoked/digest mismatch. Dev publisher key locally generated and explicitly dev only; ordinary tenant/user cannot grant trust. Sign lock separately with approved configuration signing identity; trust policy distinct from publisher role. Archive extraction rejects absolute/parent paths, symlinks/reparse, case collisions, unlisted files, zip bombs, excessive files/size and unsafe entry points. Use no pre/post-install scripts. Version directory immutable/read-only to runtime, verify bytes before launch. Never grant plugin process primary DB, DPAPI, identity store, raw spool, other plugin scratch, secret mounts or arbitrary network.

Example manifest:
~~~json
{
  "manifestVersion":1,
  "id":"dc.parser.sim-line",
  "version":"1.0.0",
  "publisherId":"synthetic-dev-publisher",
  "contract":{"id":"dc.parser.v1","major":1,"minor":0,"minHost":"1.0.0","maxHostExclusive":"2.0.0"},
  "platform":"linux-x64",
  "role":"parser",
  "entryPoint":"bin/Dc.SimParser",
  "capabilities":["parse"],
  "permissions":{"network":"none","filesystem":"private-scratch","secrets":[],"access":"assigned-raw-read-only"},
  "limits":{"maxInputBytes":65536,"deadlineMs":2000,"maxConcurrency":4,"memoryMiB":256},
  "files":[{"path":"bin/Dc.SimParser","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
  "license":"reference-synthetic-license",
  "testManifestSha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "certification":"SIMULATOR_ONLY"
}
~~~
Example digests illustrative only. Actual package includes every file/digest required to execute, generated test report, SBOM/scan result and manifest, immutable version. Verify role, platform/architecture, contract, max grants and allowed file names. No dependency resolution in Build 01 except bundled approved dependencies; later signed catalog can resolve locked acyclic dependencies and grants.

### 5.1 SDK proof and lifecycle test

1. Build/version kernel and record API/worker/agent binary/image digests.
2. From SDK reference plugin project, independently build v1.0.0, package/sign with local dev signer, verify before extraction and launch isolated worker. Import/approve synthetic profile lock with exact digest and assignment. Run full raw→parse→technical approval→consumer commit.
3. Build v1.0.1 as independent package with equivalent deterministic parser behavior and new manifest/version; no kernel source modification/recompile. Stage and verify, launch new isolated process/socket, make a new approved lock/generation after safe drain; operator selects by exact digest. Old job resolves previous version if still pending; otherwise report BLOCKED_VERSION, do not silently switch.
4. Trigger plugin failure, timeout, bad signature, tampered file or incompatible contract. Kernel refuses unsafe package; unrelated queue continues; raw durable evidence retained. Rollback by selecting previous still-approved digest under new scoped generation, not by overwriting active file. Core digests unchanged.
5. Keep fixture tests, exact signature/digest evidence, compatibility report and explicit SIMULATOR_ONLY status. No physical device claim.

Manual operator deployment is acceptable in Build 01. No need to implement registry, dependency resolver, automatic rollback supervisor or live dynamic plugin download. The proof requires actual runtime isolation, not simply multiple statically linked parser implementations.

## 6. Later plugin platform requirements (not Build 01)

Phase 2+ adds private signed catalog, publisher roles, package search, artifact storage, schema-generated configuration forms, compatibility/SDK testing, dependency graph locks, exact version pinning, license and scans, approvals/revocation and canary rollout. State machine: DRAFT→SCANNED→TESTED→APPROVED→PUBLISHED, REVOKED/RETIRED/QUARANTINED. Clinical model/site certification is separate from package security/SDK and simulator tests. Device rollout: preflight→stage→drain/fence prior owner→activate→verify health→healthy/rollback/quarantine; signed monotonic generation and immutable historical digests. Offline retains last approved lock only within safe policy; revoked unreachable gateway cannot instantly receive revocation—document and require local action. Never purge versions referenced by pending raw/replay or routes without approved policy. No untrusted dynamic code in core.

Windows execution: restricted process identity and ACLs, AppContainer/restricted token when compatible, job-object resource containment (not a security sandbox), explicit firewall/endpoint grants, no other device/spool/keys; vendor driver may need dedicated isolated approved machine. Linux workers: non-root read-only files, private scratch, dropped capabilities, network disabled for parser, scoped secrets/egress only for destination, bounded resource. Process/container isolation alone does not imply hostile-code sandbox; review actual guarantees and reject when required controls not enforceable.

Studio: authorized sanitized manual/samples, reusable profile components, deterministic fixture replay and expected-output diff; optional AI proposes schema-valid drafts with provenance/evidence and uncertainty, no provider required for authoring. Source code exported to controlled build/review/scan/sign pipeline, never executed by studio/runtime. Digital twins are protocol simulation only, not physiology or actual vendor certification. SDK templates for transport/protocol/parser/export/destination, independently buildable cross-language examples after actual IPC verification, public developer docs/sandbox; public marketplace commerce/third-party distribution policy separate. See PRODUCT_ROADMAP.md.

### 6.1 SDK contract and runtime implementation bar

All eight capability categories must have usable documented versioned extension interfaces and at least one independently built working role-appropriate reference implementation by Build 05/06: transport (include vendor SDK wrapper seam), protocol/session (including bounded supported ACK behavior), parser, declarative mapping/profile, destination/export (cloud and relay), discovery, deterministic simulator and authoring extension. The same package format/host compatibility mechanism applies where roles permit; authoring/simulator run in dedicated build/test environments, not privileged production service. Implement .NET SDK and one independently executed compatible cross-language package using the public contract. Do not require every role to use identical permissions or runtime. Notification extension is optional if needed for operational channel, with redacted contents. Profile composition prefers configuration over code; approved mapping/plugin may propose candidates, never change original source or clinical authority.

Define role-specific Protobuf/gRPC contracts or explicitly documented typed deterministic recipe/schema for non-code roles. Provide checked-in manifest/config/lock JSON Schema, size/time/concurrency and lifecycle contract, errors, supported capabilities, ABI/host/OS/architecture/SDK major-minor compatibility, dependency digests, per-role least-privilege permission schema, install/activate/stop/health/drain/fault/revoke/rollback semantics. Plugin host supplies only necessary payload and brokered scoped grants; no direct production database/spool/tenant credentials, unrestricted filesystem, arbitrary endpoint access, ambient device commands or eligibility policy authority. Destination output is bounded typed transport/commit evidence; relay/core owns durable state. External native SDK needs authorized vendor license, supported bitness and grant, isolated helper or dedicated approved machine. Unsupported rights/OS containment = fail closed, not weakening isolation.

Signing trust: separate publisher signing, platform config/assignment signing, Windows binary publisher signing and gateway/relay identities. Maintain role-constrained trust anchors, expiry, revocation, key rotation overlap and audit. Verify exact artifact and all dependencies before stage/activation; same package version+different bytes reject. Trust version and exact package/profile lock pinned to raw/attempt. Retain referenced immutable versions for historical reproducibility under approved retention; if a package is compromised/revoked, block new activation and unsafe execution even for old evidence. Preserve raw and historical attempt/result, record BLOCKED_VERSION/quarantine and reviewed alternative reproduction/reprocessing with new technical revision and lineage (never silent replacement). Offline policy must bound expiry and revocation freshness; unreachable revocation requires local action. No signature alone is proof of secure code, device correctness or model certification.

Actual isolation evidence: default deny network for parser/authoring guests and tenant-specific grants for other roles as needed; ACL-protected local-only IPC, tests for foreign client/process, oversized messages, timeouts, crash, resource denial, unauthorized path/device/network/secret, malicious package archive/dependency traversal, stale lock and stdout/log redaction. Verify actual host/platform egress and IPC boundaries, including container/task networking and Windows named-pipe ACLs. Job Objects and ordinary process/container boundaries alone are not proof of hostile-code sandboxing. Choose restricted identities, supported OS/container mechanisms or refuse unsafe install; no magic sandbox claim. Plugin health/resource limits must isolate failure from other lanes/devices/routes.

### 6.2 Mandatory no-core-change proof

Independent developer exercises are Build 03/04/05 engineering gates, not future aspirations:
- Freeze and hash core binaries/images, SDK and current reference integration. Using only documented SDK, create a new synthetic device family (distinct transport/session or parser and profile) in a separate package project; install from signed private catalog, assign to a different device/tenant under explicit capability grants, receive real framed simulator bytes and deliver preserved result end to end. Demonstrate reusable profile-only change as well as a new code extension.
- Implement and install an independently built destination adapter targeting a new reference HIS/relay endpoint; authenticated route configuration, event/revision and receipt semantics, duplicate/uncertain and destination denial tests. No kernel rebuild, source modification, hard-coded per-vendor condition or new core endpoint. Use stable public extension contracts. Reference direct/relay paths still work with optional ICP disabled.
- Independently install two valid versions and select exact approved locks across separate lanes; activate/canary/drain/rollback/revoke; old raw/parse remains reproducible using permitted historical version, and security-revoked version is held rather than secretly rerun. Test one broken or malicious package without blocking unrelated devices or leaking data.
- Demonstrate SDK-compatible cross-language reference project and independently executable fixture certification CLI with actual invocation, package manifest, generated examples and reproducible tests. Discovery/simulator/authoring extension operate within respective restricted contexts; adding them does not change core clinical/reliability invariants. Reference package signature/test/cert status does not imply actual manufacturer model/site evidence.
- Preserve before/after binary/image hashes, actual package digests independently built, host logs, end-to-end test results and version compatibility proof in acceptance evidence. If public interface cannot express a required extension, autonomously design a compatible SDK extension/migration and fix the kernel *before* freezing it again, then repeat independent no-change proof. No pretend support via unimplemented interface definitions.

### 6.3 Fleet compatibility and upgrades

Registry stores supported host OS/arch/agent/relay/SDK versions and explicit package/profile compatibility. Agent/relay self-update lifecycle is independent of plugin version: signed publisher manifest and binary, staged rings/preflight, approved maintenance policy, safe drain/journal migration, health and rollback, downgrade refusal. Keep last-good version and retained evidence readable; preserve journal/keys, never reset local ownership generation to bypass failure. Support reviewable diagnostic bundle, revocation and decommission. No arbitrary remote command channel or blind driver install. Tests include incompatible x86 dependency, interrupted update, corrupt signature, unauthorized profile, old host refusal, package revoke while offline, isolation test on actual intended platform and developer onboarding from fresh checkout.

## 7. References

[Microsoft gRPC IPC](https://learn.microsoft.com/aspnet/core/grpc/interprocess), [.NET Windows named-pipe gRPC](https://learn.microsoft.com/aspnet/core/grpc/interprocess-namedpipes?view=aspnetcore-10.0), Protocol Buffers official language guidance, and standard .NET cryptographic libraries. Verify supported package versions and OS permission behavior at implementation. No claims of security/certification without executed evidence.

## 8. Native desktop marketplace and extension developer workbench — mandatory

### 8.1 Install once, integrate repeatedly

Device Connect Desktop and web share the private registry and exact manifests, SDK/ABI/OS/arch/driver and host compatibility, profile/dependency locks, role/site grants and publisher trust. Default marketplace is approved private/tenant product catalog, not arbitrary public executable marketplace/payment service. Scope search by manufacturer/model/firmware/protocol/capability, author, tags and version; show compatible/incompatible with why, installation target (edge/cloud/relay vs sandbox), signed publisher, signature/digest, license/source/evidence tiers (synthetic fixture, actual model/firmware validation, approved site), dependency tree and impact, exact installed/latest compatible/active versions, assigned device, required capabilities, update/revoked/outdated/unsupported state. Include sample packages with real functionality. No claim that a generic protocol package supports all devices. Catalog result/cache has last-sync and freshness, do not show stale entry as newly approved.

Desktop marketplace actual workflow: search/filter/details, resolve and review install plan & grants, request approval if lacking, download/resume authorized exact artifacts, verify all signature/hash/lock/dependencies/host/version and explicit grants, stage, install, optionally assign to approved device/profile and activate only after compatibility/capability review and successful preflight/fixture as applicable. Progress per operation, cancel where safely possible, explain actual error and next step, audit; no arbitrary downloaded executable, in-process privilege sharing or unsupported auto driver install. Installed page lists active/inactive versions and assignments, update check/release notes/dependencies, explicit update target/version, canary/defer/drain health, disable/rollback/uninstall and whether referenced by pending evidence. New package may install side-by-side; activation affects its bound session only (if device needs reconnect show it), other lanes running core binary unchanged. Never purge pinned version required for pending raw/queued commands/valid historical reprocessing without controlled policy (compromised version still restricted). Refuse deleting active/in-use deps; preserve evidence on disable/remove. No routine user reinstall of application, registry edit, CLI building, or manually copying DLL. Cloud admin can manage catalog centrally; Desktop offers scoped install/update/rollback with no web visit for ordinary work. Cloud-only plugin deploy through same authorized API to its host, not fabricated local activation. Differences between desired, installed, staged and actively used version explicit.

Signed portable offline import supported for valid preapproved exact package+dependency lock+scope/trust grant within expiry and offline policy, with manifest preview and complete verification. Cache metadata clearly stale; no unsigned/unapproved live activation, autofetch untrusted code, or offline self-approval; request approval/sync when needed. Distinguish fixture-only/dev sandbox packages from production-approved versions. Plugin config forms generated from versioned typed manifest schema using host-controlled inputs/validation, labels/help, constraints, secrets through brokered reference, safe path/address/capability scope. No arbitrary WPF/browser scripts or plug-in UI code running in trusted UI to render forms. Custom authoring extensions run restricted, return bounded schema-validated drafts only. Exactly pinned manifest+lock control runtime and data provenance.

### 8.2 Three extension paths and graphical authoring

1. Configuration-only: existing transport/protocol/parser profile components, known documented device/profile, configure schema, test exact versioned fixtures and activate. New configured device model/input should be expressible without a new binary where supported.
2. Low-code deterministic recipe: profile composer/framing/mapping editor and simulator in both Desktop and web; structured declarative bounded language/AST with validation, preview original bytes/candidates, precision/units/laterality/status/identity, test errors and fixture diff, immutable profile version, approval/signing and rollout. No arbitrary evaluation/scripting or clinical derivation.
3. Custom SDK: Developer Studio in Desktop creates template/project, exposes contracts, imports project/source under authorization, supports controlled SDK build/test/package/certification flow in distinct isolated dev toolchain/sandbox (no production credentials, service keys, patient data, unauthorized vendor dependency/execute arbitrary elevated commands). Build output/test evidence shown in UI, draft exported/submitted to publisher approval pipeline. Reference plugin code may be created by authorized developer in external IDE for sophisticated vendor SDKs; finished signed package installation and configuration must be entirely graphical. Support dev-only test trust separate from production trust; unknown/unreviewed binary may not run against real equipment. Do not build general remote IDE/shell or promise no coding for undocumented proprietary models. At least one genuinely custom reference plugin and one profile-only integration installed from Desktop marketplace independently, no core changes.

The byte/message inspector supports read-only bounded authorized serial/TCP capture metadata, HEX/ASCII/structured HL7/XML/JSON/PDF artifact metadata as applicable; source lexemes and evidence offsets, masking and permission checks, no generic live send console. Simulator uses synthetic exact bytes/faults and isolated test endpoints; dry-run/bounded safe capability tests only on permitted device. Preserve evidence and avoid flooding active acquisition sessions. The independent SDK proof §6.2 must go through the graphical install/configure/verify/update/rollback/uninstall journey with unchanged hash+other device lane healthy and actual connected service test; not only CLI install. New plugin/destination active version updates independent of Desktop/core release. No marketplace action is "completed" until actual verified status reported; show logs/correlation/error reason. Native/web UI developer workbench uses common APIs and design system; optional AI drafts only from authorized sanitized inputs and never required for profile editing or installing plugins.

## 9. Customer-installable Integration Bundles (V6 mandatory)

An Integration Bundle is a signed immutable recipe composed of independently built and reusable role packages, exact profile/map and fixture references, required target edge/cloud/relay host capabilities, supported interface/model/firmware/evidence scope, dependency and compatibility constraints, parameter schema, grants/approval and deployment/validation requirements. It is **not** a monolithic plugin/installer, new executable trust boundary, or mandatory dependency on every role: a configuration-only bundle can reuse all existing components. Individual packages remain independently built, signed, versioned, tested, installable and usable by multiple bundles. No secret, credential, active device identity, patient context, arbitrary script or privilege embedded. Use versioned manifest/schema, exact component digests and dependency lock; immutable bundle version rejects changed bytes. Expose signed marketplace bundle details, publisher/resolved compatibility/permission diffs, fixtures and exact evidence tiers; distinguish compatible fixture package from specific actual device certification.

Desktop and web guide one approved installation operation (select bundle, compatible plan, configure target parameters, review permissions, stage required components on correct hosts, validate, safe activate). Orchestrate durable per-host operations using §11 EDGE_CLOUD_PROTOCOL.md, not atomic distributed installation claim. Cloud-only parts deployed via cloud control plane, relay parts only to enrolled relay, Windows roles through approved agent pull/isolated host; never execute arbitrary installer/driver or grant cloud admin credentials. Stage prerequisites and resolve exact dependency graph; actual readiness of all required components and approved immutable lock precede activation. Existing approved deployment untouched during staging, drain only affected lane for cutover. On failure preserve current lock, then compensate/reconcile if activated with new authorized generations; old raw/jobs retain original versions; revoke compromised component and hold affected paths rather than unsafe rollback. Per-host actual progress/observed digest/status, dependency failure and rollback visible; no success if only one host installed. Valid portable offline bundle scoped signed manifests/grants and expiry; if cloud required, offline activation waits for actual readiness unless explicitly preapproved and verified under existing policy. No hidden second CLI or reinstall workflow.

Test new independent edge transport/session plus cloud parser/map composition and optional relay reference target with unchanged core binary hashes, two active unrelated devices, profile-only recipe; reject bad signature/digest/missing dependencies/unapproved role/unsupported host and revoked version, cloud component unavailable mid-stage, lost response/restart, partially activated/uncertain and safe rollback/compensation. Unrelated lanes continue. Graphical authoring from existing packages or controlled developer sandbox: build/test packages separately, compose bundle, fixture and permissions preview, sign/approve using existing roles, publish and install via one GUI flow. No arbitrary code in privileged host, no promise every manufacturer has a supported interface. Maintain independent SDK proof and prior acceptance gates.

## 10. Cross-platform plugin authoring and native-target validation (V6.1)

The autonomous engineering host is macOS. Portable SDK contracts, generated Protobuf bindings, reference parsers, synthetic fixtures, deterministic mapping and package manifest/lock validation may be developed and tested there. Build and test platform-specific plugin runtimes independently on their declared OS/architecture, using Linux and Windows CI as applicable (and real Windows client for GUI/driver/OS-specific capabilities). Do not treat Apple Silicon/ARM64 success, cross-targeted .NET assemblies or a mock transport as proof for Windows x64 native vendor libraries, named-pipe ACL/isolation, Windows loader behavior or local desktop marketplace install/upgrade/rollback. Use appropriate OS/architecture metadata, pinned dependencies and package compatibility checks; legacy locked artifacts must remain verifiable and replayable as previously specified.

Build actual Windows-targeted packages on Windows where required, Linux packages on target-compatible runner, and exercise independent build/sign/stage/install/reject/rollback with the exact declared target. Test wrong OS/architecture and bad signature rejection. Keep synthetic dev signing/fixtures separate from trusted release signing; public GitHub hygiene in SAFETY_AND_SECURITY.md §9 applies. If hardware/vendor library is unavailable, use authorized mock/reference fixture for the generic contract and report the precise missing target evidence. Preserve all V1 SDK contracts and existing plugin gates. See AI_AGENT_PROMPT.md §11.
