# Device Connect

Device Connect is a medical device interoperability platform under development.
The current engineering work uses an invented TCP device and synthetic identities.

The [V6.1 specifications](docs/specifications/AI_AGENT_PROMPT.md) define Builds
01–06. The [acceptance matrix](docs/ACCEPTANCE.md) records verification at the
requirement level. See [implementation status](IMPLEMENTATION_STATUS.md) for
the latest executed checks and environment dependencies.

## Run the portable contract smoke test

Use the .NET SDK version in `global.json`.

```sh
dotnet restore tests/ContractSmoke --locked-mode
dotnet run --project tests/ContractSmoke -c Release --no-restore
```

The smoke test checks the exact V1 fixture bytes, canonical JSON names, strict
field handling, integrity checks and matching of a durable receipt to its raw
envelope. It uses a local file and requires neither certificates nor a server.
