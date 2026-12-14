# ArkWarden Scan

**Status: pre-release, under construction.** Nothing is published yet, and the
interfaces below will change before the first release.

ArkWarden Scan is a deterministic, model-free scanner for infrastructure as code.
It runs the checks a reviewer expects on Terraform (`terraform fmt` and
`terraform validate`, TFLint, Trivy, Checkov, ArkWarden's native rules and
secret detection with Betterleaks) and reports them as one set of findings. The
same input gives the same report: no language model is involved at any step.

It will ship as:

- the npm package `@arkwarden/scan`: the scanning engine as a library, and the
  `arkwarden-scan` command line;
- a GitHub Action at the root of this repository;
- templates for [Azure Pipelines](docs/azure-devops.md) and [GitLab CI](docs/gitlab.md),
  in [`templates/`](templates/);
- a Docker image with Node and the scanners at pinned versions
  ([`Dockerfile`](Dockerfile)), published from each release as
  `ghcr.io/arkwarden-io/arkwarden-scan` with the version tag and the `v0` / `v0.N` floats.

## Development

Node 24 and pnpm 11 (enforced by `engines` and the `packageManager` pin):

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm typecheck && pnpm lint:ci && pnpm test:coverage && pnpm build && pnpm knip
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## Licence

[AGPL-3.0-or-later](LICENSE). Contributions are accepted under the
[Contributor License Agreement](CLA.md). Report security issues as described in
[SECURITY.md](SECURITY.md).
