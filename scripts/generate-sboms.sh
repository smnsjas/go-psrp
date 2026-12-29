#!/usr/bin/env bash
set -euo pipefail

# Use the same generator locally and in CI, independent of PATH.
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
GOBIN="$work" go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0

binary="$work/psrp-client"
targets=(linux/amd64 darwin/arm64 windows/amd64)
for target in "${targets[@]}"; do
  IFS=/ read -r goos goarch <<<"$target"
  output="sbom-${goos}-${goarch}.json"
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$binary" ./cmd/psrp-client
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 "$work/cyclonedx-gomod" app -json -noserial -notimestamp \
    -main ./cmd/psrp-client -output "$work/raw.json" .
  jq -S '
    # The generator executable is built for the host, not the target.
    del(.metadata.tools[] | select(.name == "cyclonedx-gomod") | .hashes)
    | .metadata.component.version as $oldVersion
    | .metadata.component["bom-ref"] as $oldRef
    | ($oldRef | split("@" + $oldVersion + "?") | join("@0.0.0?")) as $ref
    | .metadata.component["bom-ref"] = $ref
    | .metadata.component.purl |= (split("@" + $oldVersion + "?") | join("@0.0.0?"))
    | (.dependencies[] | select(.ref == $oldRef).ref) = $ref
    | .metadata.component.version = "0.0.0"
  ' "$work/raw.json" > "$work/$output"
  go version -m "$binary" | awk '
    NR == 1 && $NF != "go1.27.5" { exit 1 }
    $1 == "dep" { print $2 "@" $3 }
  ' | sort > "$work/binary-modules"
  jq -r '.components[] | .name + "@" + .version' "$work/$output" | sort > "$work/bom-modules"
  if ! diff -u "$work/binary-modules" "$work/bom-modules" >&2; then
    echo "SBOM module list does not match $binary ($target)" >&2
    exit 1
  fi
done
mv "$work"/sbom-*.json .
