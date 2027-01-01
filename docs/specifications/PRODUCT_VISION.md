# Device Connect — Product Vision & Requirements

**Document:** DC-PRODUCT-006 · **Version:** 6.1 · **Date:** 1 January 2027  
**Status:** Agreed architectural direction; implementation and real-device certification pending  
**Audience:** Product owners, architects, engineering, hospital implementation and partner teams

## 0. Document set and precedence

This is one of eight coordinated files. Together they supersede the previous V1–V5 and earlier autonomous build packages, while preserving their strongest architecture, reliability and safety principles. The files are deliberately not eight separate unrelated build orders. In this autonomous delivery edition, AI_AGENT_PROMPT.md commissions the entire product (Builds 01–06) in dependency order, with Build 01 as the initial acceptance baseline and the roadmap as the remaining work breakdown.

| Document | Authority |
|---|---|
| PRODUCT_VISION.md | Product scope, intended purpose, long-term goals and boundaries. |
| TARGET_ARCHITECTURE.md | Target architecture, concrete technology decisions and separation of stable kernel from extensions. |
| EDGE_CLOUD_PROTOCOL.md | Normative V1 wire protocol for Build 01; authoritative HTTP envelopes, receipts, refusal conditions, sequencing and fencing. |
| PLUGIN_SDK_SPEC.md | Normative initial parser extension contract and long-term extension/registry model. |
| BUILD_01_SPEC.md | Mandatory first-stage build order and pass/fail acceptance gates. |
| PRODUCT_ROADMAP.md | Ordered remaining capability releases and entry/exit gates; implement all substantive software capabilities after the foundational slice under the autonomous mandate. |
| SAFETY_AND_SECURITY.md | Safety and security invariants, role/accountability matrix, risk and production gates; applies to every build. |
| AI_AGENT_PROMPT.md | Autonomous full-product mandate and decision authority, including all Builds 01–06. |

When requirements conflict, safety/security and intended purpose prevail; Build 01 and its normative V1 contracts govern its bounded implementation. The target architecture and roadmap, including fixed acceptance gates for Builds 02–06, govern the remaining stages. Resolve implementation details autonomously through ADRs; preserve or version contracts and prove compatibility. Only a genuine change to intended purpose or externally governed risk/production scope needs the applicable authorized owner, and it must not stop independent engineering. Separate engineering completion from external validation; no production or certification claim follows from software completion.

**Sources and limitation:** this split incorporates the earlier 31 December Device Connect draft, the saved V1 and V2 build specifications and the V2 review, including its product-boundary decision. The separately mentioned Device Agent wire-contract document was not available in the saved source files. The normative edge contract in this set is a newly specified baseline, not a claim of verbatim compatibility with that unavailable document. Reconcile it against the original before integrating an existing agent. Nothing in these files claims Device Connect is deployed, benchmarked, clinically certified or compatible with a particular physical device.

## 1. Product mission

**Connect a medical device once. Deliver its original evidence and faithfully represented device data to any authorized healthcare information system through a stable, secure interface.**

Device Connect is independent medical equipment interoperability infrastructure, not an HIS feature. The Windows desktop application is a first-class graphical equipment integration workbench, not merely a tray utility; the long-running service is independent of the UI. The cloud web application is its equally polished fleet, catalog, interoperability and collaboration control plane. It should make the next supported device model or receiving system substantially easier to integrate, operate and validate. Implement integrations once as reusable, versioned components and profile recipes rather than per-hospital custom changes to core code.

### 1.1 Intended purpose and responsibility boundary

Device Connect receives and transports equipment output, retains evidence, parses formats deterministically, preserves source semantics/precision, checks integrity, associates exact externally supplied identifiers where verified, holds ambiguous records, and delivers a technically approved data representation. It does not decide that a measurement is clinically correct or suitable for diagnosis, treatment or the chart.

| Responsibility | Device Connect | Authoritative HIS/LIS/EMR/site |
|---|---|---|
| Connectivity, message framing, durable acquisition | Owns | Supplies equipment access and operating procedures. |
| Raw bytes, hash, receipt, source status, technical provenance | Owns acquired evidence | Owns clinical record policy. |
| Format parsing and approved representation | Owns faithful normalized candidate, exact original fields | Owns clinical interpretation and field semantics. |
| Patient/order/specimen context | Checks issuer-scoped exact evidence and contradictions; holds unknowns | Supplies authoritative context/identifier namespaces and resolves ambiguity. |
| Technical delivery eligibility | Verifies prerequisites and exact context; records manual approval or execution of an approved deterministic eligibility policy, with actor/policy version, evidence and reason | Determines chart handling and clinical review; approves applicable interface/workflow policy. |
| Clinical approval, diagnosis, alarm response, chart release | **Does not own or automate** | Owns. |
| Corrections | Retains source correction or new technical representation as explicit immutable revisions; sends lineage | Determines clinical correction/retraction and chart reconciliation. |
| Receipt/commit evidence | Tracks transport acceptance vs application commit, uncertainty and retries | Confirms actual receiving-system application outcome. |
| Medical device control | No therapeutic control; future verified worklist/order exchange only after safety/contract approval | Owns clinical/device operating workflow. |

Use precise UI and API names: **technical approval**, **delivery eligibility**, **application confirmation**, not “clinical release”, “clinically validated result”, “chart saved” or “normal/abnormal” as a platform diagnosis. Device-supplied abnormal flags/reference ranges may be retained faithfully as source data, never newly inferred. Clinical interpretation and clinical data modification are excluded.

Data association still carries clinical risk. Device Connect is not automatically exempt from medical-device regulation merely because it is middleware. Regulatory/legal, clinical safety and privacy owners must assess intended use and target jurisdictions before real patient use (see SAFETY_AND_SECURITY.md).

### 1.2 Product qualities

1. Vendor independent; neither medics nor existing Integration Control Plane (ICP) required.
2. Windows-first local acquisition independent of browser sessions; dedicated or approved existing PC, multiple instruments per gateway where resources and isolation permit.
3. Configuration-first; select composable tested profile for known interfaces, develop a new approved plugin only for new behavior.
4. Plugin-first stable core; independently packaged role-limited extensions, exact version locks, capability/permission checks, signed distribution, safe deployment and rollback. No general unrestricted code execution.
5. Reliable patient-data handling; raw evidence immutable, original values/units/timing retained, no silent loss or hidden rounding, explicit failure and uncertainty, correction lineage.
6. Secure multi-tenant platform: tenant/facility routing, authentication, least privilege, encryption, audit and controlled artifact access.
7. Practical operator experience: setup and diagnosis, safe discovery, visible local backlog, explicit offline status, manual fallback and clear action/reason.
8. Developer ecosystem with stable schemas, SDK, sandbox, sample integrations, reproducible fixture validation and private marketplace.
9. Optional AI-assisted profile generation and troubleshooting on sanitized authorized inputs; clinical runtime is always deterministic, verified and independent of an AI service.
10. Scale by measured demand, not infrastructure complexity. Use a transactional core and independently scalable workers first; broker or service extraction only when warranted.
11. **Install once, extend continuously.** One signed EXE installation provides the full Windows GUI, separate acquisition service and recovery/update tooling. Both local and centrally authorized changes use graphical workflows. Install a new device adapter independently from the in-app marketplace; avoid core rebuild/reinstall and disruption to unrelated device lanes.
12. **Zero routine command-line / registry administration.** Installation, setup, enrollment, configuration, logs, service control, repair, safe upgrades, rollback, plugin install, backups/recovery, network tests and approved cloud settings are reachable through the installed GUI. OS-required UAC, enterprise approval or physical work is still required where applicable; no unsafe circumvention. Automation/CLI is an optional engineer/enterprise path, not a customer prerequisite.
13. **Modern, fast, accessible UX on both surfaces.** One coherent design language and typed workflow/state semantics. Responsive asynchronous interactions even when the network, device, plugin or cloud is slow. Practical operator experience before ornamental dashboards; explicit stale data and measured latency/failure evidence. See TARGET_ARCHITECTURE.md §8–9 for fixed screen and performance requirements.

## 2. Personas and functional requirements (target product)

The following identifiers are product-level requirements and roadmap references, not Build 01 pass/fail criteria.

| ID | Persona and outcome |
|---|---|
| PV-01 | Hospital IT enrolls a Windows gateway with identity, approved device assignments and restricted outbound cloud connection; views health and offline capacity. |
| PV-02 | Implementation engineer safely discovers local interfaces, checks actual device make/model/firmware/driver, selects a certified profile, configures endpoints and tests with approved fixtures. |
| PV-03 | Gateway acquires complete messages/files from configured instruments, persists before eligible ACK, retains during outage, retries and reports missing/uncertain data without silent discard. |
| PV-04 | Cloud authorizes gateway/device, verifies integrity and idempotency, retains exact raw and durable receipt, quarantines corrupt/unknown material. |
| PV-05 | Approved version-locked processing reproduces original fields, units, precision, laterality, grouping, source identifiers/status/flags and artifact metadata. Unknown data is explicit, not guessed. |
| PV-06 | Receiving system supplies issuer-scoped patient/order/sample context; platform compares exact evidence, rejects contradictory identity and holds missing/ambiguous context. For no-ID instruments an authorized receiving system/operator may explicitly associate after independent verification under a separately approved workflow, never based only on temporal proximity. |
| PV-07 | Authorized technical verifier reviews original evidence, identity assertions and warnings when required; the finished product also supports policy-controlled verified-context pass-through and exception review. Record eligibility evidence and immutable policy/version or human decision, never clinical/chart release. |
| PV-08 | Authorized vendors query scoped data and receive durable signed event notifications; consumer fetches immutable revision, commits idempotently and reports acknowledgement. |
| PV-09 | Site operator reconciles missing ACK, retry, rejected delivery, duplicate and uncertainty; no blind resend of non-idempotent uncertain write. |
| PV-10 | Preserve immutable raw, parse attempts, logical result revisions, source amendment/retraction notifications and delivery history; no in-place alteration of delivered representations. |
| PV-11 | Third-party development team uses published role SDK/contracts and certification CLI; creates package/profile without modifying core; publishes only through approved signed channel. |
| PV-12 | Fleet operator stages, validates, activates, drains, monitors and rolls back exact plugin/profile versions with one owner per device; unrelated devices remain healthy. |
| PV-13 | Profile engineer uses deterministic mapping editor, fixture replay, protocol simulator, test diff/evidence and optional AI authoring; artifact/code suggestions remain draft. |
| PV-14 | Tenant/site admin controls authorized users, devices, routes, policy, access, retention, exports and audit with separation of duties. |
| PV-15 | Operations monitors health, backlog/oldest age, certificate expiry, drift, processing and delivery latency; redacted diagnostics, incident response and recovery drills. |
| PV-16 | Site onboarding requires model/firmware/driver/OS/connection/certification/partner contract approval; synthetic fixture results never label real clinical support. |
| PV-17 | Consumer can integrate through canonical REST/events; optional tested FHIR/HL7 export adapters, approved document/PACS references or legacy route mechanism. Exact partner contracts govern semantics. |
| PV-18 | Optional ICP connector translates/routes already eligible output to partner systems where complex routing is justified; direct core never depends on it. |
| PV-19 | Privacy/security officer obtains audit and evidence, reviews access/retention and incident controls; no unauthorized raw patient data in analytics, AI or logs. |
| PV-20 | Product owner measures onboarding time, repeatability, connector coverage, availability and support quality; makes only evidenced support/scale claims. |
| PV-21 | Private-network hospital IT installs an independent outbound-only Local Integration Relay, consumes scoped cloud results, delivers locally using approved REST/HL7/files, durably reconciles actual receiving application commits and supplies authorized context/worklists if configured. No internet-facing hospital endpoint and no arbitrary network proxy. |
| PV-22 | Site/partner owners configure approved technical delivery policies: manual verification, verified-context pass-through, exception-based review, and raw-artifact-only delivery. No routine duplicate approval click for eligible verified records under an approved policy; unknown/ambiguous/conflicting data never silently passes. |
| PV-23 | Late, offline, cancelled, expired and reissued orders/specimens are correlated to immutable issuer-qualified issuance identities and acquisition/session evidence. Old records cannot silently rebind. Safe ownership transfer, stale-generation quarantine and audited historical recovery are first-class. |
| PV-24 | Fleet administrators manage agent and plugin releases independently: signed installation/update, staged rollout, journal-safe rollback, cert/key rotation, proxy/OS compatibility, redacted support bundles, decommissioning. |
| PV-25 | Operators deploy the same product artifacts as shared SaaS, dedicated single-tenant cloud, or supported customer-managed private environment. Site/tenant provisioning, quota and entitlement configuration are supported; paid billing and marketplace transactions are excluded. |
| PV-26 | Engineers and operators prove measured reliability, load/fairness, restore/receipt reconciliation, documented recovery objectives, and complete end-to-end product journeys. Maintain separate engineering and field readiness evidence for all capabilities. |
| PV-27 | Fresh Windows customer installs one signed setup EXE (bundled MSI/runtime as applicable) with guided wizard, first-launch setup, optional tray, local service start and secure enrollment. No terminal, registry edit, services.msc, environment/config file editing, SDK or separate runtime install needed for routine operation. Optional service-only silent enterprise deployment remains supported. |
| PV-28 | Device Connect Desktop is a full local integration workbench, with inventory, safe discovery, connect/test/configure, multiple device lanes, live activity, raw/parsed authorized inspector, local queue/receipts and result provenance, alert/failure troubleshooting, reports and support bundle, independent from cloud availability. |
| PV-29 | In-app private plugin marketplace accessible from Desktop and cloud web console: searchable model/protocol catalog, publisher and verified evidence tiers, compatibility/dependencies/version/permissions, signed download or approved portable import, install/stage/activate per device, update/rollback/disable/uninstall and live progress/history. New supported device works through profile or independent package without reinstalling core or restarting unrelated device lanes. |
| PV-30 | Desktop includes no-code profile composer, low-code deterministic mapping/framing editor, protocol workbench, simulator/fixture replay, SDK project scaffolding/package build-test-import workflow and optional cloud AI draft assistance. Same profile/approval/version contracts as cloud Studio. Development-only sandbox, manual mode and no AI dependency; no untrusted code executed by production UI or service. |
| PV-31 | Graphical service manager and maintenance center: start/stop/drain/restart, connection retry, health, latest configuration, cert renewal, safe update/rollback/repair, backups/recovery and decommission. UI can manage an unavailable service via restricted OS-authorized recovery path. Updates preserve encrypted journals; unsafe privilege escalation, generic command execution and arbitrary file edits are prohibited. |
| PV-32 | Desktop offers role-scoped cloud settings relevant to the workstation/site (cloud endpoint/enrollment, gateway/device, authorized assignments/profiles, destinations/relay, delivery policies, quota/alerts, sync/diagnostics) using shared control-plane APIs; graphical deep links only for broader central administration. No separate web visit necessary for routine gateway integration. Versioned desired/applied config, offline behavior and conflict handling are explicit. |
| PV-33 | Clearly show actual connection/health and latency across device, agent, local spool, cloud, queue, parser, delivery, receiving application and relay; structured causes/stage/error codes, evidence timestamp, measured duration/roundtrip vs queue age, stale/unknown, retries/backoff, actionable diagnostics; do not claim unmeasured network issues or successful chart writes. |
| PV-34 | Both desktop and web surfaces implement shared high-quality modern UX, accessible keyboard navigation, responsive/virtualized data screens, safe destructive actions, async loading/cancellation, smooth navigation at documented reference workload and explicit UX benchmarks in TARGET_ARCHITECTURE.md §9. Screens are real connected functionality, not mock data or commands pasted into dialogs. |
| PV-35 | Prove zero-CLI graphical golden journey from fresh install to independent plugin/device/route onboarding, cloud-outage diagnosis, restart/upgrade/rollback, support/recovery, desktop+web collaboration and uninstall/repair with evidence. Test real GUI on supported target environment, separate synthetic compatibility from actual device/model/site authorization. |
| PV-36 | Operator searches and installs an approved Integration Bundle containing all required reusable edge/cloud/relay components, immutable profile, fixtures and configuration schema, through one guided Desktop workflow. Coordinate readiness and safe activation/rollback across hosts with no partial unsafe activation or core reinstall; individual plugins remain independently reusable and versioned. |
| PV-37 | Hospital IT replaces a failed or retired gateway via Desktop/web wizard: fresh machine identity, approved configuration recovery, fresh authorized generation and safe physical handover, explicit old-owner revocation, authenticated encrypted portable evidence recovery and receipt reconciliation. Lost/unrecoverable evidence is reported honestly; no cloning credentials, identity, context or old active lane. |
| PV-38 | Approved bounded autonomous operational recovery policies (service/plugin/network reconnect, sync, certificate renewal, queue pressure and retry/reconciliation) run independently of open UI. Persistent retry budgets, jitter, circuit breaker, recovery history and escalation; uncertainty, identity conflicts, authorization loss and unsafe device writes remain held. |
| PV-39 | Safe physical lifecycle: device identity/evidence (manufacturer/model/firmware, serial/USB VID/PID/instance where available, physical verification), USB replug/COM remap, reboot, sleep/resume, IP/NIC change, busy port, driver/firmware mismatch, substitute device. No new patient/device association based solely on port; authorized non-invasive connection test uses existing session or exclusive drained lease. |
| PV-40 | Fleet administrators use approved versioned site/device templates, secure bulk enrollment, dry-run config diff, per-gateway bulk bundle/plugin deploy and rollout rings, drift detection and bounded failure isolation. Never template secrets, IDs, historical evidence or context. Actual observed applied state separate from desired. |
| PV-41 | Both UI surfaces expose a lightweight operational incident center: derived grouped alert episodes, severity, affected resources, actual timeline, acknowledgement/assignment, approved notification/escalation, bounded maintenance suppression, recovery and history. No clinical alarms, PHI in notifications or false resolution. |
| PV-42 | Graphical environment compatibility preflight explains supported OS/build/arch and native SDK/driver, disk/runtime, privileges, policy/EDR/AppLocker restrictions, proxy/TLS/firewall reachability, shared-PC/RDP and multi-user conditions with safe next actions. Test Windows UI in real interactive VM, normal user vs authorized elevation, independent Session 0 service. No bypass of corporate controls. |
| PV-43 | Progressive onboarding and role-based workspaces (Operator, Integration Engineer, Developer, Administrator) make routine tasks simple with advanced tools available on authorization. Independent task-based usability tests record success, elapsed active operator time, errors/assistance and recovery; preserve modern responsive/accessibility benchmarks. |
| PV-44 | Prove historical-volume and sustained operation beyond short load burst: representative multi-million-record storage/query/retention/archival/restore, long-duration ingest + artifacts/fairness, capacity and cost model with measured assumptions and production residual limits. No unmeasured scale claims or mandatory new middleware. |
| PV-45 | Graphical Reference HIS Sandbox demonstrates real partner-facing API journey: synthetic encounter/order, capability-gated capture/request status/cancel, exact context verification, receiving-system values/report preview, explicit receiving app save and durable application receipt, unsolicited lab results and correction/retraction lineage. Independent of medics, optional ICP/AI, not a clinical HIS product. |

## 3. Device and protocol scope

Physical connection, message sessions, data encoding, semantic mapping and device model are different layers. A profile composes the layers, and the existence of a port does not establish usable or safe clinical support.

| Device family | Possible routes (not promises) | Target support |
|---|---|---|
| Ophthalmology NCT, refraction, lens/keratometry | Serial RS-232/USB virtual COM, approved TCP, vendor export, file/PDF, SDK | Original measurements and laterality, exact axis/decimal precision; context verification for identifier-less devices. |
| Scales and spot BP/vitals | Serial/TCP/USB/VCOM, approved BLE/driver | Spot result, units/time/source identifiers; no critical continuous alarm pathway. |
| Lab analyzers | ASTM-style LIS interfaces, HL7 v2 over MLLP, serial/TCP, vendor middleware | Accession/specimen/order correlation, panels, statuses and flags; optional authorized worklist where model supports it. |
| ECG/diagnostic report | PDF/image/XML, HL7, DICOM waveform, proprietary formats | Preserve report/evidence and approved metadata; no waveform interpretation. |
| Diagnostic imaging | DICOM/DICOMweb, PACS, structured reports | Integrate with approved PACS/report workflow; not a PACS replacement. |
| Proprietary/print-only equipment | Manufacturer SDK, documented export, authorized file/scan | Raw/document-only or reviewed parser; no inferred clinical values, no unsupported reverse engineering. |

Target transports include serial (RS-232/approved RS-485 converter), TCP client/listener, folder, approved SMB/SFTP/vendor API, USB via supported driver, Bluetooth Classic/BLE where validated. Protocols include delimited/fixed framing, HL7 MLLP, ASTM-related reference variants, file completion and vendor-specific documented sessions; encodings include ASCII, CSV, XML, JSON, structured HL7, DICOM objects and proprietary binaries. Documents include PDF/images and waveform objects. Each capability is separately identified as candidate, fixture-tested, model-tested and site-approved. “Opaque retained” is not “parsed”, and “receive” is not “bidirectional.”

Build 01 deliberately exercises only a synthetic delimited line/TCP instrument, plus a Windows serial support spike and reference adapter as specified in BUILD_01_SPEC.md. It does not certify any actual eye machine, lab analyzer, DICOM modality or file ingestion workflow.

## 4. Product workflow examples (target)

### 4.1 On-demand ophthalmology

HIS creates verified encounter/context and requests selected device capture. Agent receives a scoped expiring coordination command, establishes exclusive lease/barrier, reports armed. Operator measures. Agent receives/persists and cloud normalizes. A result arriving late from a former patient is still possible; missing/conflicting device identifier cannot be automatically associated solely because a capture is armed. Consumer or authorized verifier resolves context under approved explicit evidence policy. Once technically eligible, result is available to HIS, which displays values/source and controls clinical chart save.

### 4.2 Unsolicited laboratory

LIS supplies authorized accession/specimen/order namespace and status. Analyzer sends results without a browser. Store raw and group analytes, preserve source status and correction flags, exact match sample/order and check conflicts. Hold uncertain or QC/nonpatient outcomes separately. Deliver eligible representation through approved verified-context or exception-based policy without a routine Device Connect click for each eligible specimen; LIS is authoritative for result validation and chart/report release. Worklist support is device/profile-specific and not a generic control channel.

### 4.3 Export/report artifact

Agent monitors approved source directory; waits for complete file, hashes/retains original, safe content type/scan/access. Link to authorized context only after verification; offer secure file access, not inferred OCR. Large imaging follows PACS/document workflow and approved connector.

### 4.4 New device/partner without core changes

Authorize vendor manual and sanitized samples, search private catalog by exact interface/firmware, configure existing components or implement a bounded plugin, validate fixture and model/site, sign and approve version lock, deploy to target, observe/reconcile, roll back safely. Modern HIS uses documented direct contract; partner-specific route plugin may use an optional ICP deployment. No arbitrary scripts or uncontrolled updates.

### 4.5 Private-network HIS/LIS

Hospital IT enrolls the Local Integration Relay as a separate scoped machine identity. The relay initiates authenticated HTTPS, pulls only authorized events and immutable revisions, persists an encrypted local inbox, delivers to configured internal HIS/LIS through a reviewed destination plugin, and reports the downstream application outcome. A local target is never exposed to the internet for the benefit of the cloud. Relay restart, duplicate events, cursor gaps, lost response after target application commit, and outage recovery must be safe and observable. The relay may run on an approved Windows or Linux host, including the device agent PC if identities, privileges, process and data directories are separate. It does not require ICP. A scoped optional inbound-context adapter may send authoritative HIS context upstream; verified worklist exchange uses the separately approved edge command/session contract, never a general proxy.

### 4.6 Policy-controlled technical delivery

The first build requires human technical approval. Later, the site-approved profile and route may use manual technical verification, deterministic verified-context pass-through, exception-based review, or file-only transport. The kernel evaluates an exact immutable input snapshot against a versioned policy (tenant/site/device/profile/route/issuer/mapping and context issuance scope); records a technical decision, provenance and outbox atomically. Pass-through is disabled by default and cannot be enabled by a plugin or AI. Unmatched, ambiguous, late without corroboration, wrong subject, cancelled/reissued or unsupported records enter review/hold. QC/nonpatient evidence stays in separately authorized routes. No patient chart writes, clinical approval, medical interpretation or unverified clinical transformation are implied by policy-driven transport.

### 4.7 Desktop-first installation, operations and plugin journey

Customer opens the signed graphical setup EXE, selects all-in-one default or approved enterprise service-only profile, accepts required OS UAC prompt, sees prerequisite checks and opens Device Connect Desktop. First-run wizard guides endpoint or enrollment link/code, OIDC login, site/identity selection, trust verification, proxy/network tests and gateway enrollment. User never manually creates cert files, edits registry/XML/JSON or runs PowerShell. Appropriate site roles approve requested device/profile/route. From the installed application, discover or add approved equipment, search compatible plugins by actual maker/model/protocol/firmware, inspect publisher/evidence/permissions/requirements, install pinned safe package, compose profile and connection settings, test supported handshake/sample fixture, approve/activate, see acquisition/journal/cloud receipt and consumer status. New parser/transport plug-in or profile is independently deployable; separate exact locks isolate unrelated devices. Local UI shows pending vs applied from actual service status; cloud offline browsing uses trusted cached catalog and permitted local operations, never fakes approval or fresh distribution.

### 4.8 Desktop workbench and graphical maintenance

Role-authorized integrator chooses configuration-only, low-code profile, or custom SDK plugin route. Profile composer lets user select compatible components, set schema-generated fields, preview parsed output from approved synthetic fixtures and view diff/errors. Device simulator and bounded byte inspector replay real framing. Desktop developer tools create SDK template, run isolated controlled build/test/package workflows and submit signed artifacts to approval; realistic vendor SDK development may still require a developer environment/vendor tools, but site installation of an approved finished extension never requires recompiling or reinstalling Device Connect. Manual Studio works without AI provider or cloud where permitted; optional AI drafts only from sanitized authorized input. Live equipment remains capability-gated.

Maintenance center displays stopped, starting, running, degraded, draining, failed and recovering state, install/update progress, version compatibility, service/relay controls and local/cloud diagnostics. If acquisition service stops, Desktop can open independently and use narrow OS-authorized recovery to restart it; if Desktop itself is broken, graphical installed setup maintenance/repair remains available. A restart is explicit, safe drain as applicable, preserve all pending bytes, cancel only where policy permits, communicate expected interruption; no claim of zero downtime for required OS/service reboot. Operator can diagnose endpoint/proxy/DNS/TLS/API/access and actual result-stage evidence, safely retry/reconcile, see last cloud heartbeat and stale information, export redacted bundle, perform approved backup/restore/revoke/decommission. The web console remains the central cross-site management surface and shares approvals, config revision and result terminology.

## 5. Competition and product measurements

The strength should be reduced marginal integration effort and trustworthy repeatability, not unproven claims about competitors. Proposed product targets to validate after prerequisites:

- Certified model onboarding: under 15 minutes of operator configuration effort in a compatible site, excluding cabling/driver/vendor approval.
- Straightforward mapping/format draft: hours rather than new application deployment; no promise for proprietary equipment or clinical certification.
- Modern HIS sandbox onboarding: within a working day for prepared teams with approved credentials/contract; real chart sign-off separate.
- No tolerance for silently discarded durably acknowledged raw; possible physical/network data loss beyond receipt is explicit and site SOP-managed.
- Zero unauthorized cross-tenant access and zero automatic patient association without verified evidence.
- Initial target cloud availability 99.9% after HA deployment and measurement; 72-hour spool capacity sized from actual bytes/device rate, not unlimited offline promise.
- Track exact certified models/firmware/site, independent plugin test passes, onboarding time, support backlog, release/route uncertainty, transport/worker errors, latency and resource saturation.

These are engineering/product goals, not actual performance or market superiority claims. No clinical certification is established by these documents or by AI implementation.

## 6. Explicit exclusions

Build no therapeutic control, diagnosis, medication advice, autonomous clinical AI, active alarm replacement, unrestricted remote shell, automatic firmware/driver install, default public device listeners, automatic discovery/probing, universal compatibility claims, full FHIR server/PACS/HIS, or patient MPI. Production use of clinical data, actual vendor SDKs and live deployments require permissions, individualized model/site validation and ownership sign-off. Public marketplace commerce, payment collection, invoicing, automated subscription billing and commercial license enforcement/payment integration are outside this engineering mandate. Build tenant/site entitlement grants, quota controls, private publisher approval and operational support sufficient for commercialization. Optional external publisher distribution and legal agreements require separate governance.

## 7. Primary product decisions

Independent cloud and Windows Agent is the selected product, separate from medics Resource Gateway. The existing gateway's print/scan/biometrics responsibilities stay separate and its earlier-reported security issues require independent audit/hardening. ICP is existing general integration infrastructure useful in later partner routing, never a mandatory dependency. Device Connect minimally owns its own result/event delivery so direct consumers work independently; it does **not** re-create a complete integration-control-plane product. See TARGET_ARCHITECTURE.md and PRODUCT_ROADMAP.md.

## 8. Completion boundary

Deliver all PV-01–45, the six engineering stages and their fixed minimum gates in PRODUCT_ROADMAP.md. Do not confuse a generic connector, a passing reference fixture, a verified exact manufacturer model/firmware, actual receiving-system commit behavior, or a qualified site/clinical approval. The target is complete software with an actionable and independently reported external validation register; it is not a promise of immediate authorization to handle patient records or universal compatibility. Business policy and actual deployment choices require the relevant external authorization; the agent owns all safe design, implementation, tests, and documentation without routine owner approval.

## 9. Surface ownership and final UI acceptance

Desktop is the workstation/site integration cockpit: from initial Setup EXE onward routine authorized configuration, lifecycle, plugin/SDK/profile authoring, diagnostics and support/recovery are graphical. Web is the full centralized operations/workflow/collaboration/fleet/catalog surface. Shared API/SDKs and one versioned design system, no duplicated source of truth. Relevant cloud management actions are actual role-scoped desktop forms/views, not placeholders telling user to open command line or copy curl/JSON; browser deep link is acceptable for optional broader organization administration, not core local workflows. The separate Windows service persists/acquires without any open window, and optional headless install is only an enterprise alternative. Both GUI experiences must pass the same functionality, accessibility, responsiveness and negative-case quality bar; see §8–9 of TARGET_ARCHITECTURE.md. A graphical demo that cannot operate the real service, verify plugin installation, synchronize settings or diagnose failures is incomplete.

## 10. V6 enterprise operating journeys (binding across Builds 02–06)

**Install an integration, not a collection of implementation parts.** Desktop marketplace presents an Integration Bundle (device model/firmware/interface and compatibility, pinned reusable transport/session/parser/export/destination plugin references and profile recipe, required fixtures and config schema). Guided select → compatible plan → configure → authorize → stage → validate → activate → observe; use cloud authority and actual host readiness, never presume multi-host atomic installation. Existing active integration stays healthy until approved cutover; an affected session may require safe drain/reconnect, unrelated lanes keep processing. Individual plugins remain separately reusable/deployable and developer tools available. See PLUGIN_SDK_SPEC.md §9 and TARGET_ARCHITECTURE.md §10.1.

**Replace a PC without developer support.** Authorized operator selects old gateway, views remaining/pending data and physical ownership, reviews replacements, enrolls new unique identity, restores approved configuration and exact locks through signed new assignment, confirms old equipment link isolated and previous owner fenced/revoked, imports recoverable authenticated encrypted historical evidence separately, configures/validates actual ports/devices, reconciles receipts and resumes. Distinguish normal planned transfer, emergency inaccessible old machine, and unrecoverable data. No machine identity/credential/key/sequence cloning, no magic recovery from destroyed unbacked disk. Desktop and cloud have guided wizard, operator proof and audit.

**Unattended normal operations.** After activation, service and relay own resilient retries and recovery within signed policy; UI closed/logged off does not stop acquisition. Actions with risk/ambiguity require explicit authorized review: physical mismatch, loss of ownership, expired trust, patient identity conflict, unsafe command or uncertain non-idempotent delivery. Group operational failures into incidents with actionable evidence; operators see recovery status without babysitting. Automatic recovery is not treatment/device control or autonomous clinical decisions.

**Scale without per-site custom code.** Versioned approved site/device templates, per-site overrides, secure batch enrollment and drift preview, staged fleet deployment plan with per-target approvals and identity isolation; no reusable private credentials/source patient context. Visibility and controlled notifications across allowed sites, with deduplicated episodes, acknowledgement/assignment, escalation, maintenance and actual verified recovery. Small operational incident feature only, not an ITSM or medical alarm replacement.

**Usability and integration adoption.** Quick operator mode, engineering wizard and advanced workspace, role grants server-enforced (modes are views not privileges). Leave complex protocol/SDK choices under Developer/Integration Engineer, guide basic device selection and configuration, preserve professional consistent theme and measurable performance. Reference HIS Sandbox proves third-party workflow end to end without a production HIS or real data: see TARGET_ARCHITECTURE.md §10.7 and acceptance gates. These enhancements complement—not replace—the original V5 guarantees and fixed engineering phases.

**Delivery repository:** The owner authorizes continuous source delivery to the public GitHub repository https://github.com/varaprasadreddy9676/medics-connect. See AI_AGENT_PROMPT.md §10. Repository name is not a runtime medics dependency; only safe code/specs/synthetic fixtures and sanitized evidence may be pushed.

## 11. Development environment clarification (V6.1)

The autonomous engineering agent is hosted on a Mac. This does not create a requirement for a macOS customer agent or change the Windows production target. The operator journey remains install a native graphical Windows EXE, discover/configure devices, manage signed plugins/updates/services, diagnose failures and configure cloud/partner routes from the installed application, complemented by the independent modern web fleet/application console. Mac development, Linux cloud tests and actual Windows CI/interactive validation are engineering responsibilities, not additional customer setup. All PV-01–45 and existing acceptance criteria remain in force. Neither cross-compilation nor a simulator certifies actual Windows runtime, clinical equipment or hospital production use.

The authorized public GitHub repository is the continuous engineering delivery destination; the Mac agent must clone it if needed and commit/push meaningful progress under AI_AGENT_PROMPT.md §10–11. Actual Windows release artifacts and validation are required per TARGET_ARCHITECTURE.md §11 and PRODUCT_ROADMAP.md §13. No change to product independence, optional ICP, stable kernel/plugin design or clinical safety boundaries.
