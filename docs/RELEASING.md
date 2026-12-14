# Releasing arkwarden-scan

How a release happens, which credentials it needs, and how to recover one that
went sideways. Maintainer-facing.

## The pipeline (all in `.github/workflows/release.yml`)

Stages on every push to `main`:

1. **release-please** — reads Conventional Commit subjects and keeps one release
   PR open (`chore(main): release X.Y.Z`). Merging that PR cuts the tag and the
   GitHub Release. The commit TYPE derives the version; never hand-edit
   `version`, `CHANGELOG.md` or `.release-please-manifest.json`.
2. **verify** — asserts the tag matches `package.json`. The tests are not re-run
   here: merging the release PR is a push to `main`, so `ci.yml` runs its gate
   set on the released SHA.
3. **build** then **publish** — `build` has read-only scopes: it installs, builds
   and packs the tarball, then hands it over as an artifact with a checksum passed
   as a job output. `publish` (the only job with the OIDC and attestation
   capability, in the `npm` environment) runs no install and no build: it verifies
   the checksum, attests the tarball, publishes that exact tarball to npm through
   **OIDC trusted publishing**, and moves the `vN` / `vN.M` float tags. A float tag
   only moves forward.

## The first release

The manifest starts at `0.0.0`, and a plain `feat` or `fix` from there would not
give `0.1.0`. The first release is `0.1.0`: the re-created repository's first
commit after the scaffold carries a `Release-As: 0.1.0` footer, and that is all.
release-please reads it once, proposes `0.1.0`, and every later release derives
from the commits as usual. There is no config line to delete afterwards, and no
`release-as` key in `release-please-config.json`. `bootstrap-sha` names the
commit before the scanner moved in, so the first changelog starts at that move.

## One-time setup on GitHub and npm

- An environment named `npm`, limited to the `main` branch.
- The first publish: a trusted publisher can only be configured on a package
  that already exists, so the very first publish uses an `NPM_TOKEN` secret on
  the `npm` environment. Once `@arkwarden/scan` exists on npm, add the trusted
  publisher (this repository, workflow `release.yml`, environment `npm`) and
  delete the secret.
- `RELEASE_PLEASE_TOKEN` (optional): a fine-grained PAT with Contents, Pull
  requests and Workflows read/write on this repository. Without it releases
  still work through `GITHUB_TOKEN`, but the release PR triggers no checks and a
  retry or recovery dispatch that targets a commit other than `main`'s head
  fails with 403.
- `cla.yml` needs a `cla-signatures` branch to exist (unprotected); its header
  comment has the commands.

## Recovery: the `workflow_dispatch` lever

A release that tagged but did not fully publish is re-driven from the Actions tab
or:

```sh
gh workflow run release.yml --repo arkwarden-io/arkwarden-scan -f tag=vX.Y.Z
```

It runs verify, build and publish at that tag using the workflow from `main`.
`verify` refuses anything that is not a `vX.Y.Z` tag reachable from `main` with a
GitHub Release. The publish is idempotent: a version npm already has is skipped,
and the float tags move only when the tag you re-drive is the newest in its line.
