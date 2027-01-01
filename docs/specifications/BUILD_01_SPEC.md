# Device Connect — Build 01: Reliable Connectivity Kernel

**Document:** DC-BUILD-001 · **Version:** 1.3 (V6.1 document edition; initial V1 runtime contracts unchanged) · **Date:** 1 January 2027  
**Status:** First stage of the authorized full-product implementation. All Build 01 gates remain mandatory for a full Build 01 pass; the agent continues through Builds 02–06 without waiting for owner approval at each stage. If a platform-specific gate is unrun, mark it UNVERIFIED (or BLOCKED_EXTERNAL with exact test dependency) and advance independent engineering only; do not claim full Build 01 or affected target pass.  
**Deliverable:** Working integrated, simulator-tested engineering baseline; not a live clinical product or real-device certification.

Read PRODUCT_VISION.md for purpose/boundaries, TARGET_ARCHITECTURE.md for stack, EDGE_CLOUD_PROTOCOL.md for normative wire contract, PLUGIN_SDK_SPEC.md for external parser contract, and SAFETY_AND_SECURITY.md for risk/permission controls. PRODUCT_ROADMAP.md is deferred from Build 01 only and supplies the subsequent mandatory product stages under AI_AGENT_PROMPT.md. Follow the autonomous mandate to implement.

## 1. Goal, scope and explicit non-goals

The first build demonstrates the smallest vertical slice that proves reliable portable device connectivity and extensibility across all major trust/durability boundaries:

**synthetic TCP device → Windows agent encrypted SQLite journal → mTLS cloud ingress → atomic raw/receipt/job in PostgreSQL → one independently packaged isolated parser → exact representation/context verification → manual technical approval → immutable result + outbox → signed webhook → synthetic HIS durable application commit → authenticated receipt.**

Build actual executable code and failure recovery, not a mock demo. No clinical release, diagnosis, automatic patient association or chart write. Simulator-only data and identities throughout. No mandatory medics, ICP, Kafka, S3, Redis, web UI, discovery, package registry/marketplace, automated provisioning/updates, general DSL, AI provider, FHIR/HL7/ASTM/DICOM, large file processing, native vendor SDK, continuous monitoring or IaC. Those belong to later roadmap. No new actual device integration promised. An engineering CLI/API walkthrough is sufficient for the INTERNAL Build 01 kernel milestone only; it is never the customer product. From Build 02 onward, deliver the graphical setup EXE and full native Desktop application along with the later web console; the final product must require no routine CLI/registry/config-file editing. Optional CLI stays for automation, diagnostics development and CI. Windows service publish/install scripts and test CI rather than signed production MSI. New extension proof manually signed packaged parser; no remote plugin downloads or generalized host yet.

**V6 boundary clarification:** Build 01 deliberately retains human technical approval, the exact original V1 wire schema and one external parser; later policy-based eligibility, identity issuance/capture correlation, historical recovery, fleet agent update, Local Integration Relay, multi-deployment profiles, expanded SDK, native Desktop workbench, in-app marketplace, graphical installation/maintenance, modern desktop+web design and UX benchmarks are mandatory later engineering stages, not added to the first-stage pass criteria. Do not implement them as mock success in Build 01. Design extension seams without needless early infrastructure. All later phases use fixed minimum gates in PRODUCT_ROADMAP.md, and no live device/PHI/partner approval is required to start safe reference engineering. Build 01 request limit is 100 KiB = 102,400 bytes; envelope raw payload max remains 65,536 bytes.

Build 01 implementation must preserve stable local IPC/management seams so the Build 02 Desktop can query real service status and control only approved lifecycle/config operations. Do not expose a browser-accessible localhost API or general CLI/remote shell as an operator configuration mechanism. Windows provider/target tests remain mandatory as specified. No need to implement the full Desktop in Build 01, but do not hard-code command-line-only configuration pathways as the final solution. Build 02–06 GUI gates and acceptance are fixed in PRODUCT_ROADMAP.md; the agent continues automatically.

V6 additions are later mandatory stages, not scope expansion of the original kernel milestone: coordinated integration bundles (multi-host readiness and exact locks), graphical gateway replacement and portable encrypted historical recovery, bounded automatic recovery, peripheral identity/connection testing, fleet templates/batch rollout/incidents, Reference HIS Sandbox, measured task usability and long-duration historical-scale proof. Keep initial raw V1 envelope/receipt/HMAC, idempotency and 16 gates intact; design durable operation/recovery/bundle orchestration seams, physical ownership and separate receiver contracts. Use secure actual Windows target tests if available, not mock acceptance; continue through all 77 fixed gates under full-product mandate.

## 2. Concrete baseline and delivery structure

Required: .NET 10 LTS/C#, ASP.NET Core 10, PostgreSQL 18 + Npgsql/EF Core 10, Microsoft.Data.Sqlite with WAL/FULL, AES-GCM/DPAPI on Windows, local mTLS PKI, Keycloak OIDC for operator/consumer and JWT bearer policy, gRPC/Protobuf over restricted Linux UDS with Windows named-pipe spike, detached CMS signed manifest/lock, Docker Compose, xUnit/Testcontainers, local scripts, OTel/redacted logs. Pin exact compatible current patches/images in dependency lock files. No premature extraction, no custom crypto/OAuth. Database raw bytea <=64 KiB, exact hash and ACID commit. Reference defaults synthetic-only.

Monorepo (names may adapt with ADR):
~~~text
device-connect/
  README.md
  docs/                       # supplied eight docs, ADRs, acceptance report, runbooks
  Directory.Build.props
  Directory.Packages.props
  global.json
  DeviceConnect.sln
  docker-compose.yml
  .env.example
  contracts/
    jsonschema/
    proto/dc/parser/v1/
    openapi/
    fixtures/
  src/
    DeviceConnect.Contracts/
    DeviceConnect.Domain/
    DeviceConnect.Application/
    DeviceConnect.Infrastructure.Postgres/
    DeviceConnect.Cloud.Api/
    DeviceConnect.Cloud.Worker/
    DeviceConnect.Edge.Core/
    DeviceConnect.Edge.WindowsService/
    DeviceConnect.Edge.Cli/
    DeviceConnect.Plugin.Sdk/
    DeviceConnect.Plugin.Runner/
    DeviceConnect.Plugin.SampleParser/    # independently built/distributed
    DeviceConnect.Simulator/
    DeviceConnect.Consumer.Sample/
    DeviceConnect.Operator.Cli/
  packages/                  # build output ignored; no committed signing private keys
  profiles/simulator/
  tests/
    Unit/
    Contract/
    Integration/
    Plugin/
    Windows/
    EndToEnd/
    Security/
  scripts/
  .github/workflows/
~~~
Core doesn't reference sample parser assembly. Plugin contracts project has no DB, auth implementation or privileged host dependencies. Domain/Application separate from storage/HTTP. Shared DTOs generated from schema where suitable; implement schema validation and golden JSON/proto tests. Use typed options, bounded cancellation, no hardcoded secrets/tenant IDs except synthetic seed fixture. Local system logs must not contain raw bytes, PHI or credentials.

## 3. Local bootstrap and deployment

Scripts must work from fresh checkout (document required OS, .NET SDK, Docker, port permissions; PowerShell equivalents where appropriate).
~~~bash
./scripts/bootstrap-dev.sh       # local CA, test publisher, realm, scoped clients, ignored secrets
./scripts/package-parser.sh      # independently build/sign package; verify before launcher starts
docker compose up -d --build postgres keycloak
./scripts/migrate.sh
./scripts/seed-demo.sh            # tenant A/B; devices; assignments; test context, signed lock
docker compose up -d --build    # API, worker, isolated plugin, simulator/receiver as configured
./scripts/demo-e2e.sh            # run synthetic happy path / scenario
dotnet test DeviceConnect.sln -c Release
./scripts/test-faults.sh
./scripts/test-plugin-rollout.sh
~~~
~~~powershell
.\scripts\build-agent.ps1
.\scripts\install-agent-dev.ps1
.\scripts\test-windows-agent.ps1
.\scripts\test-named-pipe-ipc.ps1
.\scripts\uninstall-agent.ps1
~~~
Code must actually implement scripts, not instructions to manually create them. No public-facing ports for DB/IdP/IPC; local UI/login if needed is loopback/explicit TLS. Use local dev CA for actual mTLS path and server cert hostname. Generate synthetic credentials in ignored private paths, print only safe startup instructions. Docker Compose may use host-run simulator/agent for Windows while Linux console agent tests exercise same core. Keycloak realm seed establishes tenant-specific demo user/roles and consumer service accounts. Admin/technical CLI uses Keycloak OAuth 2.0 Device Authorization Grant with dedicated public client, explicit user verification and bounded polling per server interval; use discovery/official endpoint configuration and validate exact supported pinned version in W0. No resource-owner password grant. If incompatible, document ADR for OAuth authorization-code+PKCE before switching. See https://www.keycloak.org/securing-apps/oidc-layers. Human approval interactive from scoped demo operator; automated integration tests may use dev-only scoped synthetic fixture actor, with actual valid IdP JWT (not auth bypass); production must never allow generic service account clinical/technical impersonation. Provide repeatable automated scenario, test identity clearly labeled and restricted to synthetic realm. No real password/token committed. Consumer uses client credentials. Gateway mTLS manually bound to approved assignment; no custom auth protocol, no production CA service requirement. Migrations controlled before service start; readiness checks storage/auth dependency, liveness not tied to unavailable optional systems. Plugin process may be local UDS container with shared private socket volume, no core/DB credentials/network. Operator-controlled deployment only; no Docker socket mounting/core shell launch of arbitrary artifacts.

## 4. Functional requirements — in scope

### F01. Windows service and simulator

- .NET Worker Service installed via Windows service management script with dedicated least-privilege identity, automatic/delayed startup, restart policy, ACLs for config/journal/cert/DPAPI key and logs; no interactive login dependency. Support Linux console test mode, explicitly synthetic-only key provider, never export/reuse production key. Configure one/multiple test TCP endpoints via signed assignments; real TCP client, bounded line reader, connection recovery and ACK grammar per wire contract. Windows serial adapter (System.IO.Ports) using same reference framing with configured COM parameters and loopback/virtual COM instructions; no actual hardware required to demonstrate main TCP path. Test transport abstractions and Windows service lifecycle; if no physical/virtual COM, report serial hardware unverified.
- Persist raw bytes, MID collision policy, stable raw ID, sequence, profile lock/connection epoch/metadata before eligible ACK. Atomic journal transaction WAL/FULL, encrypted AES-256-GCM sensitive payload/envelope; unique nonce per encryption and keyVersion stored, authenticated AAD binds row/lane; DPAPI protected per-agent data key under service account and OS ACL. SQLite index includes only non-sensitive operational identifiers/sequence/state/digest as allowed; source identifiers and raw values encrypted. To dedup source MID without plaintext, encrypted field + keyed HMAC lookup index with separate derived/index key using reviewed crypto library or scan bounded encrypted index; don't log source MID. Never ACK unwritten record. No cleanup of unreceipted rows. Set configurable synthetic spool budget (e.g. 100 MiB) and min free space; near limit pause/NAK and alert. Handle process kill/restart, cloud outage, lost response and TLS errors; persistent state transitions and exact retry.
- Simulator supports reference fixture, different legitimate MID with identical values, exact retransmit, changed bytes same MID, empty context, unknown context, malformed/oversize line, packet fragmentation, disconnect, ACK loss/delay. Use invented values only.

### F02. Cloud ingestion and receipt

Implement all Build 01 gateway endpoints and validation from EDGE_CLOUD_PROTOCOL.md. Real TLS client certificate authorization mapped to tenant/facility/gateway, assignment and active generation. Raw envelope JSON schema/hash/length; immutable bytes + metadata + receipt + job + audit transaction; sequence unique lane and stable raw ID; exact retries same receipt, conflicting data 409, stale generation, gap/collision refusal and reconciliation. Never return durable receipt before commit. Test DB failure/rollback and lost response. Heartbeat safe fields and status. No big file/object store dependency.

### F03. Isolated parser and deterministic representation

Implement actual SDK proto, signed manifest/lock verification, runner and UDS parser sample in PLUGIN_SDK_SPEC.md. Independently build, sign, verify and stage package; separate constrained process and resource limits; no direct DB/credential access. One simulator grammar and fixed mapping; strict candidate schema, digest and source original precision. Worker durable job state with DB claims, lease fencing/recovery, retry and blocked failures. Parse attempts immutable. Confirm core binary hashes unchanged after package v1.0.1 rollout, old locked jobs correct, invalid signature/version fails and rollback safe. Windows named-pipe spike: allowed client roundtrip and unauthorized caller rejected on supported Windows runner, not full edge plugin support.

### F04. Context verification and manual technical approval

Implement exact issuer/order reference supplied through authorized consumer context API (synthetic CTX). Scope tenant and facility, validate current active unique context/version, conflicting/unknown/cancelled/missing → HELD with reason, no consumer visibility or approval. No patient name inference or manual arbitrary reassign. Operator CLI/API: list review, inspect raw digest/original fields/provenance, context, warnings, and approve/reject explicit technical decision with reason and expected row/context version. Approval must be role-gated, optimistic/transactional, with immutable revision/audit/outbox/delivery atomic. No clinical validation, no chart write. Reprocess same approved lock as new immutable attempt; no mutation or duplicate event/eligible revision; unexpected changed output held. Further source revisions/corrections and retraction messages are later roadmap, data model preserves version and lineage so old evidence never overwritten.

### F05. Independent direct integration

Authorized released-only (technical ELIGIBLE) result revision endpoint, durable reference event + signed webhook, receipt API. Core dispatcher claims jobs, event IDs stable, application/correlation refs separate from transport acceptance, retry semantics, dead-letter and UNCERTAIN. Sample synthetic HIS receiver verifies HMAC and replay/digest, fetches exact revision using scoped OAuth client, persist event inbox/result/commit receipt in transaction, idempotent application commit and durable receipt retry. Test 2xx without app commit, timeout after consumer commit, lost receipt, bad signature, 429/5xx, duplicate event, unauthorized tenant and single destination failing. Use direct approved synthetic local TLS endpoint; no arbitrary URL, redirects or arbitrary external internet. No ICP integration; no full event-streaming infrastructure. Operator can inspect status, manually request safe same-ID retry only for explicitly idempotent target; cannot mark chart saved or override unknown commit.

### F06. Security, audit and operations

Apply role matrix in SAFETY_AND_SECURITY.md, scope every entity/route/read. Tenant A/B seeded and negative tests. Use DB composite tenant keys and RLS for runtime data paths as defense in depth (no BYPASSRLS owner role); set trusted session/transaction scope and test with pooled connection resets. Separate migrator from runtime grants, least privilege. For worker claims use narrowly authorized worker/system scope and tenant-specific job processing; never trust payload tenant. Append-only audit of enrollment/config, receipt conflicts, manual approvals/rejections/reprocessing, replay, raw access, security denials and role actions; store actor/ref/time/reason and safe hash, no patient values. Read-only raw/canonical evidence in normal runtime, no direct update/delete released revision; audit constraints and negative tests. Operational health, queue state/age, last receive/receipt, parser error, uncertainty, disk/lease metrics, trace correlation, safe logs and runbook. Clinical/production data use prohibited until gates in safety doc approved.

## 5. Persistence constraints (concrete minimum)

Create EF migrations and SQL constraints: tenants/facilities; identity grants, gateway cert bindings, devices, assignment history (unique active device, fenced generation), approved locks/package metadata; raw_records immutable bytea and safe metadata plus unique tenant+rawId and tenant+assignment+generation+sequence; lane counter, receipts unique raw FK; jobs unique raw+lock+attempt-purpose key, due index/lease/fence; immutable parse_attempt rows and candidates; context_ref and context_version unique issuer-scoped active identifiers where applicable; logical_result and immutable eligible representation revision PK(resultId, revision), approval/rejection decisions separate; outbox unique (tenant,resultId,revision,eventType), immutable body; delivery unique destination/event, attempts, receipts unique client event+receipt; AuditEvent; idempotency records. Store scope fields on every tenant entity and composite FK to prevent cross-tenant relationships. No clinical status mutation. Use DB time and short transaction for locking/release/outbox; stale lease token cannot finish. On restart recover expired jobs safely. DB config production migration not auto-destructive; backups of DB include all small raw; test local DB dump/restore/reconcile in synthetic environment (not production DR claim).

## 6. Mandatory acceptance gates — all required for full Build 01 pass

No deferred feature counts as a Build 01 gate. A gate that cannot be executed is UNVERIFIED, not passed. “Linux simulator-reference complete” may be independently reported when Linux path passes and Windows target tests remain unverified, but **full Build 01 complete** requires all applicable mandatory executed evidence. Real hardware certification is not a Build 01 gate and must be explicitly pending. Acceptance file maps each ID → test file, command, executed platform, expected/actual, PASS/FAIL/UNVERIFIED, evidence, owner/next action. Use deterministic synthetic fixtures.

| Gate | Test / success criterion |
|---|---|
| B01-01 Bootstrap & independence | Fresh local environment runs Compose, schema migrations, real OIDC/mTLS, CLI and complete synthetic path without medics, ICP, AI, paid cloud, Kafka/object-store/marketplace. |
| B01-02 Windows service + IPC | Windows CI test publishes and installs service with least privilege, starts without interactive login, restart/spool retention, uninstall preserves intended journal by default; actual .NET named-pipe gRPC roundtrip and unauthorized peer rejection. Windows serial adapter compiles and has framing test; loopback hardware status reported separately. |
| B01-03 Durable edge ACK | TCP test splits/coalesces lines; commit before ACK, crash/restart after local commit before ACK yields stable original raw ID; no positive ACK on disk full/write failure. Journal payload encrypted; keys protected/test strategy explicit. |
| B01-04 Offline/recovery | Stop cloud/network, collect within budget, restart edge and cloud, drain in order; all durably acknowledged raw accounted for by receipt or retained explicit held/quarantine. Simulate spool limit/backpressure and alert. |
| B01-05 Wire idempotency | Lost response after DB commit → same receipt via GET/retry; exact same raw ID with changed bytes or immutable metadata 409 unchanged; bad length/hash/schema/oversize/unauthorized profile refusal no receipt. Same measurements different MID preserved, same MID+bytes retransmit dedup, collision quarantined. |
| B01-06 Sequence/fence | Parallel lane tests: one active owner, concurrent same lane no skipped sequence, sequence gap and occupied sequence refused, stale assignment generation blocked, old exact receipt only authorized former binding; revoked gateway refused. Independent lanes progress when one blocked. |
| B01-07 Atomic durability | Raw/receipt/parse job commit as one transaction; injected transaction failure no receipt; kill worker/expire lease, stale completion blocked, retries produce no duplicate eligible revisions or events. |
| B01-08 True extension | Independently build/sign v1 and v1.0.1 parser packages; manifest and lock checked; execute out-of-process UDS with constrained identity, unchanged core binary digests, old record exact lock, new lock safe drain/rollback; no registry required. |
| B01-09 Plugin negative/fault | Bad signature/digest/contract, malicious ZIP, mismatched response, invalid fields, parser timeout/crash/oversize, unavailable package → held/quarantine/retry, unrelated jobs/ingest continue; plugin cannot access DB/keys/spool or unauthorized network, tested worker policy. |
| B01-10 Fidelity | Exact raw bytes including LF/hash, decimal trailing zeros and original lexemes, laterality/profile unit (not fabricated original unit), unknown source clinical status/time retained; invalid input not guessed or eligible. Reprocessing same lock deterministic attempts, old record unchanged. |
| B01-11 Context safety | Source exact externally supplied active context with issuer/site and exact version; missing/unknown/ambiguous/cancelled/wrong context blocked. Two concurrent approvals only one effect, authorized technical verifier reason/version, no automated clinical approval or arbitrary patient reassignment. |
| B01-12 Atomic technical event | Manual technical approval+eligible immutable revision+audit+event/outbox/delivery atomic; failure rollback no partial event; no unapproved result API; repeated request same outcome idempotently. |
| B01-13 Consumer application commit | Signed reference webhook verified on exact bytes; OAuth result fetch of exact revision, idempotent durable synthetic HIS application commit; valid application receipt distinct from HTTP 2xx, no false success; same event retried with stable ID. |
| B01-14 Failure/reconciliation | 429/5xx retried within bounds, HTTP timeout after commit uses agreed idempotency or UNCERTAIN, lost app receipt retry; app rejection/dead-letter, no blind non-idempotent resend; wrong receipt/consumer/event refused. |
| B01-15 Tenant/security | Tenant B cannot access A through all gateway/result/context/review/artifact/audit/receipt endpoints or DB relationships, auth/expired/revoked creds, row-level scope (including pooled connections), honest role denial, HMAC replay/time/digest, approved endpoint/SSRF redirect rejection, no committed real secrets/PHI. |
| B01-16 Operational evidence | Safe health/backlog/oldest/receipt/error metrics and audit, visible quarantine/uncertain; synthetic DB backup/restore/reconcile; basic load smoke, dependency/SBOM/security scan, readme fresh checkout command reproducibility and known gaps report. |

Minimum smoke load target in test environment: 10 synthetic lanes (two tenants), 10 small raw records/s for 2 min or 1,200 records total if feasible, durable receipt and worker backlog/drain measured; no unexplained accepted-record loss, duplicates or cross-tenant leakage. Report actual CPU/storage/environment and latencies, don't claim production SLO. If constrained environment can only do lower smoke, mark scale portion UNVERIFIED and provide runnable workload. Do not impose independent platform targets (e.g. 1000 devices) on first build.

## 7. Implementation work packages and planning estimate

Time estimates are **rough planning envelopes**, not commitments, and depend on coding-agent environment, engineer review, Windows CI and dependency setup. Baseline team assumption: one experienced .NET engineer with strong AI coding assistance plus part-time security/QA review; allow around 2–4 engineer-weeks for a well-tested synthetic reference build (illustrative, not measured). A single agent run may generate much code faster but real validation/review cannot be assumed complete. Time-box initial spike 1–2 working days, re-estimate after actual tooling/IPC/profile checks. If time/resources prevent full gates, keep working checkpoints and explicitly mark incomplete, don't expand scope.

| Step | Deliverable / gate |
|---|---|
| W0 | Inspect repo/OS and dependency/license availability; ADR exact versions, Keycloak flow, mTLS, UDS/signing and Windows named-pipe spike; bootstrap Compose and test PKI. |
| W1 | Raw schemas/envelope golden vectors, Postgres/SQLite migrations, authentic gateway provisioning, TCP simulator and durable ACK/receipt, one lane and retry. |
| W2 | Worker claims, isolated parser signed package + lock, fixed mapping, exact context and manual technical approval, scoped API. |
| W3 | Outbox, HMAC webhook, durable idempotent consumer receipt, uncertainty, failure/reconciliation, tenant RLS/audit. |
| W4 | Windows service/serial support and IPC tests, independent parser update/rollback, threat/fault tests, metrics/load/backup, CI and all acceptance evidence. |

Required repository output: working source, scripts, test files and logs/report, OpenAPI/JSON schemas and proto, example profiles and test packages (no signing keys), demo instructions, ADR/risk register, test report mapping 16 gates, operational limitations, manual hardware and production-readiness checklist. No commercial production deployment or certification claim. Beyond Build 01 use PRODUCT_ROADMAP.md to implement subsequent stages in dependency order. Do not build marketplace or AI before the core foundation; do not stop at Build 01 or require owner approval to start later engineering stages.

## 8. Early macOS bootstrap and Windows CI proof (V6.1)

The primary agent develops on macOS. Read AI_AGENT_PROMPT.md §10–11 and TARGET_ARCHITECTURE.md §11 before bootstrapping. Clone/inspect the authorized GitHub repository, establish a first meaningful commit/push, pin the local .NET 10 and Compose/dev dependency versions, and verify host architecture. Add a real Windows and Linux CI smoke build/test immediately; extend both incrementally. Use Linux containers or suitable Linux runner for the actual UDS/worker test and target database/identity stack; a macOS socket test is not proof of Linux OS isolation. Use Windows CI for the actual service/SCM, Windows named-pipe gRPC authorized/unauthorized round trip, Windows DPAPI/identity/permissions, publish and applicable serial/loopback tests. Cross-targeting on Mac is useful during implementation but does not meet B01-02 or other Windows runtime gates without runtime execution. The WiX graphical installer and WPF customer UI remain Build 02 and later; early CI setup is not an expansion of Build 01 into Build 02.

Build/run portable reference components locally where supported; verify Linux deployment architecture independently (particularly for Apple Silicon). Use the specific authorized interactive Windows environment when runner limits prevent a required real-target test; record missing prerequisites rather than marking a skipped test passed. Preserve all sixteen Build 01 gates, the V1 protocol/SDK and synthetic-only boundary. Pass and advance to dependent work per PRODUCT_ROADMAP.md §0; continue all independent engineering automatically.
