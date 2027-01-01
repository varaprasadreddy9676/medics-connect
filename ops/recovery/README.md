# Optional synthetic Build 02 recovery plane

The recovery overlay is independent of the default V1 deployment. It uses a dedicated HTTPS API on loopback port 8446, a separate Keycloak realm and audience, distinct scoped requester, reviewer and importer credentials, a restricted PostgreSQL role, and different keys for portable import and quarantine storage. Generated credentials and evidence stay in the ignored `.dev/recovery` directory.

From a fresh synthetic checkout:

```bash
./scripts/bootstrap-dev.sh
python3 -B ops/recovery/setup.py
./ops/compose.sh -f compose.yaml -f ops/compose.recovery.yaml up -d --wait postgres keycloak
./scripts/migrate.sh
./ops/recovery/migrate.sh
./ops/recovery/seed.sh
./ops/compose.sh -f compose.yaml -f ops/compose.recovery.yaml up -d --build recovery
```

The isolated fixture registers a fenced former gateway and a new active generation under a separate synthetic facility. Its signed historical assignment, independent export signer and recipient public key are under `.dev/recovery/synthetic-source`. The root-derived source registry records independently verified isolation evidence. The sample isolation proof is a fixture, and does not certify a physical handover.

Authenticate the two human scopes using the `dc-recovery-operators` Device Grant client with distinct generated identities. The imported export uses the confidential `dc-recovery-import` client with its delegated importer actor and recovery audience. Scope and subject must match a server-side recovery grant. Recovery does not accept any V1 control token or old gateway credential as an importer.

## API

| Method | Endpoint | Authority |
| --- | --- | --- |
| POST | `/api/v2/recovery/cases` | Scoped requester |
| GET | `/api/v2/recovery/cases/{caseId}` | Authorized participant or scoped reviewer with a pending case |
| POST | `/api/v2/recovery/cases/{caseId}/approve` | Scoped reviewer distinct from the requester and importer |
| POST | `/api/v2/recovery/cases/{caseId}/revoke` | Original scoped approving reviewer |
| POST | `/api/v2/recovery/cases/{caseId}/import` | The exact approved importer for the case and recipient |
| GET | `/api/v2/recovery/cases/{caseId}/receipts` | Authorized participant, with an optional `afterSequence` cursor |

A request names the original registry ID, eligible sequence range, pre-granted importer actor, approved recipient key ID, independently recorded isolation proof digest, reason and expiry. Approval requires expected case version 1 and an explicit approval UUID. Import accepts the portable `HistoricalExport` shape with a base64-encoded detached signed manifest and its compact JWE ciphertext. A repeated identical export returns the same historical receipts. A reconciled record references the existing immutable ingress receipt. A new record receives a quarantine receipt and remains unavailable for active results or delivery. The case reports unresolved sequence slots until they are reconciled.

The PostgreSQL role has no active-lane, clinical event, or delivery write grants. The cloud import validates the exact signed source and independently approved export outside a write transaction. It then rechecks current principal, revision, assigned recipient, signed historical origin, expiry and live fence before atomically recording only the re-encrypted quarantine, receipt and audit evidence.
