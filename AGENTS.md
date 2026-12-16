# arkwarden-scan — ArkWarden Scan

TypeScript ESM, **pnpm**, Biome, Vitest, knip. AGPL-3.0-only. A deterministic,
model-free infrastructure-as-code scanner (Terraform fmt/validate, TFLint, Trivy,
Checkov, native rules, Betterleaks), shipped as the npm package `@arkwarden/scan`
(engine and the `arkwarden-scan` CLI in one package) and a GitHub Action at the
repository root. Node **24**, pnpm **11** (`engines`, `.nvmrc`, `packageManager`).

**Status: moving in.** The scanner code comes from `arkwarden-refactor` with its
history. The library's public API is `src/index.ts` (`@arkwarden/scan`), and it
follows semver: run a scan, its findings and verdict, SARIF, and the baseline,
about forty names, each declared there with its docblock. Keep it small: a name
joins it only for an outside user who runs a scan and uses the result.

Everything else arkwarden-refactor imports is under the subpaths of
`@arkwarden/scan`: `gate`, `baseline`, `sarif`, `remediation`, `types`,
`terraform`, `process`, `host` and `testing` (test seams: resets of the scanner's
process-wide state), each a file in `src/exports/`, mapped in `package.json`
`exports`. They follow semver like the main entry: a name leaves one only in a
major release, and each file's header says so. A name goes there only when
arkwarden-refactor imports it. `@arkwarden/scan/internal/*` (`src/internal/`) is
the same set under its former names: deprecated aliases with no guarantee of
their own, removed once arkwarden-refactor has moved off them; add nothing there. `test/exports.test.ts` pins every name of every
entry, so a change there is an API change made on purpose. Scan publishes
findings, the gate and SARIF: no assessment, scorecard or compliance mapping,
and no small generic helpers.

**This repository is public.** Never write the name, contents or plans of a
private repository in code, docs, commits or a PR.

## Gates

```bash
pnpm install --frozen-lockfile
pnpm typecheck && pnpm lint:ci && pnpm test:coverage && pnpm build && pnpm knip
```

That mirrors CI (`.github/workflows/ci.yml`, which also runs `pnpm audit --audit-level high`
and a line-ending check). Coverage floors are in `vitest.config.ts` and are a
ratchet: raise them, never lower them to make a red run green. A lockfile
mismatch is a real failure to fix in the commit.

Tests sit beside their sources (`src/foo.ts`, `src/foo.test.ts`). Every
TypeScript and JavaScript file starts with the SPDX header:

```ts
// SPDX-License-Identifier: AGPL-3.0-only
```

## Biome

**`biome ci` (`pnpm lint:ci`) is enforced in CI, formatting included.**
`.gitattributes` sets `eol=lf`, so a CRLF checkout is not a cause of formatting
errors. Format only what you changed; never run a tree-wide formatter
(`pnpm format`, `pnpm lint:fix`) over files you did not touch.

**Never put `//` comments in `biome.json`.** Keep `$schema` on the installed
Biome version.

## Releases

**release-please owns every version** (`.github/workflows/release.yml`).
Conventional-Commit prefixes derive the version; merging the release PR on
`main` cuts the tag, publishes to npm through OIDC trusted publishing (environment
`npm`) and moves the `vN` / `vN.M` float tags. Never hand-edit `version` in
`package.json`, `CHANGELOG.md` or `.release-please-manifest.json`. Pre-1.0 a
breaking change bumps the minor, so the Action is pinned by its minor float
(`@v0.1`), never `@v0`. Details and recovery: [docs/RELEASING.md](docs/RELEASING.md).
Commit style: [.github/COMMIT_CONVENTION.md](.github/COMMIT_CONVENTION.md); no
attribution trailers.

Dependencies come from **Dependabot** (`.github/dependabot.yml`), with a cooldown.
pnpm 11's 24h `minimumReleaseAge` applies to every install; `@arkwarden/*` is
excluded from it in `pnpm-workspace.yaml`. `typescript` is pinned exactly and
bumped by hand.

## Workflows

**Pin every action to a full commit SHA with its version comment** (pinact
checks it, zizmor lints the rest in `workflow-lint.yml`). Give every workflow
least-privilege `permissions` (read-only at the top, raised per job). A
suppression in `.github/zizmor.yml` names one rule and one file, with its reason.

`cla.yml` is copied unchanged from `arkwarden-refactor` on purpose; change it
only together with that copy.

## Shared code: `@arkwarden/*`

Shared code lives in `arkwarden-packages` and installs from public npm as
ordinary semver ranges; there is no workspace link, so a change there is inert
here until it is published and the range picks it up. To develop against an
unreleased change, temporarily point the specifier at
`link:../arkwarden-packages/packages/<name>`, and never commit that.

- **Import by per-module subpath** (`@arkwarden/core/retry`,
  `@arkwarden/sandbox/glob`), never the `.` barrel. `vi.mock` names a whole
  module, so two barrel mocks in one test file collide on the same specifier.
  `biome.json` refuses the barrels (`noRestrictedImports`).
- **No re-export shims.** Never add a local file whose only content is
  `export { x } from "@arkwarden/<pkg>/<module>"` to give it a local name: it
  hides the real dependency and gives shared behaviour a second place to drift.
  Fix shared behaviour in the package, not in a local adapter.
- **`globToRegex` has ONE definition, in `@arkwarden/sandbox/glob`.** It is
  security-critical: the gates that enforce path policies must compile identical
  regexes, so a second copy (here or anywhere) is a hole, not duplication. Import
  it; never copy or reimplement it, and the same goes for the path matching
  around it.
- When scripting over package names, `@arkwarden/([a-z]+)` silently skips
  `policy-spec` and `report-contract`: use `([a-z-]+)`.
- `@arkwarden/core` and `@arkwarden/sandbox` are **peer dependencies** (with
  the same range in `devDependencies` for the tests), so a consumer and the
  scanner share one logger and one sandbox state. Move both ranges together.
  The Action bundle carries its own copy and needs neither installed.

## Working rules

- Simplest thing that works, surgical diffs, and a test that reproduces a bug
  before the fix.
- Never commit credentials, tokens or customer data, in code, tests or fixtures.
- Output must be deterministic: the same input gives byte-identical output on
  every machine.
