# Synthetic DC1 digital twin

The standalone twin replays checked-in protocol fixtures through the existing
`ReferenceDeviceSession.RunAsync` edge session and encrypted SQLite journal.
It opens one private ephemeral IPv4 loopback listener for each session and
accepts only its own TCP client as the peer. No address, port, file path,
environment variable, command or executable comes from a fixture. The CLI takes
a local fixture document path and keeps its temporary journal outside the
workspace. The journal key is generated for the run and retained only to
verify an explicit close and reopen of the same lane.

After a locked Release build, run the checked-in fault scenario with

```sh
dotnet run --project src/DeviceConnect.Studio.Twin --configuration Release --no-build -- \
  --fixture tests/Studio.Twin.Tests/Fixtures/reference-faults.v1.json
```

Exit code 0 means the observations match the fixture expectations. Exit code
1 means a difference or unavailable runtime. Exit code 2 means the fixture or
invocation was refused. The library entry point is
`ReferenceTwin.RunAsync(TwinFixtureV1, CancellationToken)`. No provider or
credential is required.

## Fixture authoring

The [reference fixture](../../tests/Studio.Twin.Tests/Fixtures/reference-faults.v1.json)
uses schema version `1.0` and wire `dc.sim.line.v1`. Its source names are
synthetic `TWIN-…` identifiers and its order references are `TEST-…`
identifiers. A `CAPTURE` frame becomes the exact ASCII DC1 reference record
with the declared right and left lexemes and a trailing LF. An
`UNRECOGNIZED` frame is the fixed malformed reference vector. Every frame
declares the SHA-256 of its exact bytes. Empty context and `BAD` model
missing context and invalid numeric input.

A session supplies ordered writes, splitting a frame by zero-based offset and
length or coalescing multiple frame slices in one TCP write. The gateway read
counter ensures one split fragment reaches the reader before the next write.
The fixture defines exact expected reply lines including LF, expected reported
faults and expected durable rows in sequence. The fixture compiler checks all
ranges, versions, hashes and counts before opening TCP. Bounds include 64 KiB
for the fixture and total traffic, eight sessions and sixteen writes per
session.

| Session ending | Behavior |
|---|---|
| `PEER_EOF` | The sender half-closes its write stream. A remaining fragment produces `PARTIAL_DISCONNECT`. |
| `PARTIAL_TIMEOUT` | The sender leaves a fragment open until the edge session records its partial-frame timeout. |
| `ACK_LOST` | The edge acknowledgment gate observes the committed journal row by its actual raw ID and suppresses the reply. The next session can reopen the journal and repeat the exact frame. |

The device sees the actual ACK or NAK bytes from the production reference
session. The runner records socket writes, replies and durable journal
metadata. It validates complete-frame digests and uses the SDK reference
grammar to distinguish invalid values and missing context from a structurally
valid frame. A device ACK means the edge durably retained input. It does not
assert that the parser or a cloud control workflow accepted the content.
Late context under an already observed source message ID is retained with a
collision disposition. Partial incidents never consume the completed-frame
sequence.

The transcript verifies raw-row identity across reopen without exposing random
IDs. Port, timestamps and generated values are excluded from the serialized
transcript hash. The same fixture must produce the same transcript on repeat
runs, and an incorrect expected reply produces a difference report with the
observed reply. The scoped Build 05 batch runs
`dotnet test tests/Studio.Twin.Tests/Studio.Twin.Tests.csproj -c Release --no-restore`.

This is a synthetic protocol fixture for DC1 acquisition and journal behavior.
The suite does not establish Windows installation, actual hardware,
independent publisher certification, full cloud workflow or medical device
performance.
