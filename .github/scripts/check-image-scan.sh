#!/usr/bin/env bash
# check-image-scan.sh <image>: a real scan with the image, which `--version` alone does not prove works.
# The deliberately bad fixture must fail the gate (exit 1), with findings from each scanner and no gap
# in what ran. The same bundled command is what the GitLab and Azure DevOps templates run.
set -euo pipefail
image="${1:?image to check}"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/tree"
# A copy: the image's own user has to write `.terraform` beside the configuration.
cp fixtures/terraform-bad/main.tf "$dir/tree/"
chmod 755 "$dir"
chmod 777 "$dir/tree"
code=0
docker run --rm -v "$dir/tree:/workspace" "$image" /workspace --trust-tree --format json >"$dir/report.json" || code=$?
# What the container's user made is not ours to delete from outside.
docker run --rm -v "$dir/tree:/workspace" --entrypoint sh "$image" -c 'rm -rf /workspace/.terraform'
[ "$code" = 1 ] || { echo "::error::expected the gate to fail with exit 1, got $code"; exit 1; }
jq -e '
  .verdict == "fail" and .gaps == []
  and (["checkov", "trivy", "arkwarden"] - [.findings[].source] == [])
' "$dir/report.json" >/dev/null || {
  echo "::error::the scan did not run in full"
  jq '{verdict, gaps, sources: ([.findings[].source] | unique)}' "$dir/report.json"
  exit 1
}
echo "the image scans: $(jq '.findings | length' "$dir/report.json") findings, gate failed as it should"
