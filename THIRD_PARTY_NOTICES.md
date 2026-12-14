# Third-party notices

ArkWarden Scan is licensed under the AGPL-3.0-or-later (see `LICENSE`).

The Action's bundle (`action/dist/index.mjs`) and the command's release bundle
(`arkwarden-scan.mjs`) also contain the shared packages `@arkwarden/core`,
`@arkwarden/sandbox` and `@arkwarden/attest`, which are AGPL-3.0-only. A work
combined from AGPL-3.0-or-later and AGPL-3.0-only parts can be conveyed under
AGPL-3.0 only, so a recipient of either bundle should take it under the
AGPL-3.0-only. The `-or-later` in this repository's own files and in the package
metadata describes ArkWarden Scan's own code, not what the bundles can be
redistributed under. Each bundled package's licence text is in the bundle's
`THIRD_PARTY_LICENSES.txt`.

## The npm package and the Action

The published package does not yet include any third-party code. When a
dependency is bundled into `dist/`, its licence text and copyright notices are
reproduced here, as those licences require.

The package and the Action orchestrate the scanners (Terraform, TFLint, Trivy,
Checkov, Betterleaks); they do not distribute them. The user or the CI runner
installs them at run time, and their notices are theirs to carry.

## The Docker image

The Docker image `ghcr.io/arkwarden-io/arkwarden-scan`, built from
[`Dockerfile`](Dockerfile), redistributes the tools below, each under its own
licence. Each version is the Dockerfile `ARG` named in the table. Each licence
text is copied into the image from the release asset that installs the tool.

| Tool | Version | Licence | Licence text in the image |
| --- | --- | --- | --- |
| Terraform | `TF_VERSION` | Business Source License 1.1 (Change License: MPL 2.0) | `/usr/share/licenses/terraform/LICENSE.txt` |
| TFLint | `TFLINT_VERSION` | MPL-2.0, and BUSL-1.1 for files in its `terraform` package; its release binaries are bound by both | none: the release zip carries no licence file (see below) |
| Trivy | `TRIVY_VERSION` | Apache-2.0 | `/usr/share/licenses/trivy/LICENSE` |
| Betterleaks | `BETTERLEAKS_VERSION` | MIT | `/usr/share/licenses/betterleaks/LICENSE` |
| Checkov | `CHECKOV_VERSION` | Apache-2.0 | `/usr/share/licenses/checkov/LICENSE` |
| Node.js | `NODE_VERSION` | MIT, plus the licences of the third-party code it bundles, listed in the same file | `/usr/share/licenses/node/LICENSE` |

The `arkwarden-scan` command in the image is the release's single bundled file, with the
licence and notice files of every package inside it in
`/usr/share/licenses/arkwarden-scan/THIRD_PARTY_LICENSES.txt`.

Checkov's Python dependencies (pinned in
[`docker/checkov-requirements.txt`](docker/checkov-requirements.txt)) are installed
with their own licence files, in their `*.dist-info` directories under
`/opt/checkov/lib/python3*/site-packages/`. The Ubuntu packages of the base image
carry theirs in `/usr/share/doc/<package>/copyright`.

TFLint's licence texts are in its source repository:
<https://github.com/terraform-linters/tflint/blob/v0.66.0/LICENSE> (MPL-2.0) and
the BUSL-1.1 headers of the files in its `terraform` package. Its source code is
available from the same repository at the tag the image installs.

uv builds Checkov's environment during the image build and is deleted before the
image is finished, so it is not redistributed.
