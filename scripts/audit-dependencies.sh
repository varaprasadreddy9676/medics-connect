#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 1 || $1 != /* || -e $1 || -L $1 ]]; then
    printf 'Usage: %s /absolute/path/to/new-audit-directory\n' "$0" >&2
    exit 2
fi
output=$1
mkdir "$output"
cd "$(dirname "$0")/.."
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
cyclonedx=${DC_CYCLONEDX:-dotnet-CycloneDX}

# The source commit and tool versions identify the scan's exact input and scope.
jq -n --arg commit "$(git rev-parse HEAD)" --arg dotnet "$("$dotnet_bin" --version)" \
    --arg npm "$(npm --version)" --arg cyclonedx "$("$cyclonedx" --version)" \
    '{sourceCommit:$commit,dotnetSdk:$dotnet,npm:$npm,cycloneDxDotnet:$cyclonedx}' > "$output/inputs.json"

"$dotnet_bin" restore --locked-mode -p:NuGetAuditMode=all --disable-build-servers -m:1
"$dotnet_bin" package list --vulnerable --include-transitive --no-restore --format json > "$output/nuget-audit.json"
"$cyclonedx" DeviceConnect.sln --disable-package-restore --output "$output" --json --filename dotnet-source.cyclonedx.json

status=0
for entry in web:apps/web browser:ops/browser; do
    label=${entry%%:*}
    prefix=${entry#*:}
    npm sbom --prefix "$prefix" --package-lock-only --omit=dev --sbom-format cyclonedx > "$output/$label-source.cyclonedx.json"
    if ! npm audit --prefix "$prefix" --omit=dev --json > "$output/$label-audit.json"; then
        status=1
    fi
    if ! jq -e '.metadata.vulnerabilities.total == 0' "$output/$label-audit.json" > /dev/null; then
        status=1
    fi
done
if ! jq -e '(.projects | length) > 0 and ((.problems // []) | length) == 0 and
    ([.projects[].frameworks[]? | ((.topLevelPackages // []) + (.transitivePackages // []))[]
       | .vulnerabilities[]?] | length) == 0' "$output/nuget-audit.json" > /dev/null; then
    status=1
fi
for bom in "$output"/*-source.cyclonedx.json; do
    jq -e '.bomFormat == "CycloneDX" and (.components | type == "array")' "$bom" > /dev/null
done
if (( status != 0 )); then
    printf 'Dependency audit found advisories or could not verify all advisory feeds. Review the audit reports.\n' >&2
    exit "$status"
fi
printf 'Dependency advisory checks passed for all three source reports.\n'
