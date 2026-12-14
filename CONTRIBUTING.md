# Contributing to ArkWarden Scan

## Contributor License Agreement (required)

All contributions are accepted under the [Contributor License Agreement](CLA.md).
A plain DCO sign-off is _not_ sufficient: it attests you had the right to
submit, but does not grant the rights the CLA does.

Signing is automated by the **CLA Assistant** workflow
([`.github/workflows/cla.yml`](.github/workflows/cla.yml)): on your first PR the
`CLA Assistant` status check asks you to sign by commenting

> I have read the CLA Document and I hereby sign the CLA

once; that covers all your future PRs.

## Development setup

Node 24 and pnpm 11, enforced by `engines` and the `packageManager` pin in
[`package.json`](package.json). Use Corepack so the right pnpm is selected:

```bash
corepack enable
pnpm install --frozen-lockfile
```

## Submitting a change

1. Fork the repo and create a feature branch.
2. Make your change. Match the surrounding code (ES modules, named exports, the
   SPDX header on every TypeScript and JavaScript file) and keep the diff minimal
   and scoped to one concern. Format only the files you changed.
3. Ship new behaviour with a test. Don't weaken or delete a test to go green.
4. Run the checks CI runs:

   ```bash
   pnpm typecheck && pnpm lint:ci && pnpm test:coverage && pnpm build && pnpm knip
   ```

5. Title the PR as a [Conventional Commit](https://www.conventionalcommits.org)
   (see [`.github/COMMIT_CONVENTION.md`](.github/COMMIT_CONVENTION.md)): the type
   decides the release and the changelog section.
6. Open the PR and sign the CLA when prompted.

Never commit credentials, tokens or customer data, in code, tests or fixtures.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue.
