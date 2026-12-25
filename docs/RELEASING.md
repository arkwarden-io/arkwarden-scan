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
- The npm trusted publisher on `@arkwarden/scan`: this repository, workflow
  `release.yml`, environment `npm`. Publishing uses no npm token.
- `RELEASE_PLEASE_TOKEN` (optional): a fine-grained PAT with Contents, Pull
  requests and Workflows read/write on this repository. Without it releases
  still work through `GITHUB_TOKEN`, but the release PR triggers no checks and a
  retry or recovery dispatch that targets a commit other than `main`'s head
  fails with 403.
- `cla.yml` needs a `cla-signatures` branch to exist (unprotected); its header
  comment has the commands.

## Release assets

Each GitHub Release carries the files the CI templates install from, so a template
runs the dependency tree this repository's lockfile resolved and its tests ran
against, not whatever is newest in range that day:

- `arkwarden-scan.mjs`: the `arkwarden-scan` command as one file with every
  dependency inside it (`pnpm build:cli <dir>`), licences in
  `THIRD_PARTY_LICENSES.txt`.
- `checkov-requirements.txt`: the hashed Checkov requirements the templates install
  Checkov from.
- `SHA256SUMS`: the sha256 of every release file, the npm tarball included.

The release builds these twice, on two runners, and publishes nothing unless both
give the same `SHA256SUMS`. This catches output that differs between builds, not a
change both builds make alike (such as one from the locked compiler).

The templates do not take a hash from the release they download: each carries
`ARKWARDEN_SCAN_SHA256` and `CHECKOV_REQUIREMENTS_SHA256`, written by this repository
before the release exists, so replacing the assets on the release does not replace
the hash they are checked against. How the pin gets there:

1. The bundle build is reproducible: the same tree gives the same bytes wherever it
   is built (`scripts/build-cli.mjs`; the version is written in from `package.json`).
2. When release-please opens or refreshes the release PR,
   `.github/workflows/release-pin.yml` builds the bundle from that PR's tree in a
   read-only job with no secret and writes both hashes into both templates
   (`scripts/pin-templates.mjs --write`). A second job, which runs nothing from the
   repository, takes only those two files from the first, commits them with hooks
   off and pushes one commit to the PR branch; the token is on that push step alone.
   Review that commit with the PR; with `RELEASE_PLEASE_TOKEN` set it also triggers
   the PR's checks.
3. Merging the PR runs `release.yml`, whose `build` job builds the bundle again and
   runs `scripts/pin-templates.mjs --check`: a bundle that is not the pinned one
   (a changed dependency, a changed tree) stops the release before anything is
   published.

The `build` job makes the assets, the `publish` job attests the bundle and attaches
them before the float tags move. The version pin (`ARKWARDEN_SCAN_VERSION`) is moved
by the release PR itself.

Until the first release, the templates carry the placeholder `0.0.0`
(`x-release-please-version`): there is no such release to download, so they cannot
run, and the template docs are not for copying before v0.1.0 exists. The first
release PR moves the pin.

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

## The Docker image

`image-build` builds the image on every release, around the bundled command the
`build` job made, so a broken Dockerfile or an off-pin tool fails the release.
`image-publish` pushes it to `ghcr.io/arkwarden-io/arkwarden-scan` (`X.Y.Z`, `vN`,
`vN.M`) **only when the repository variable `PUBLISH_IMAGE` is `true`**. It is unset
on purpose: the image has Terraform (BUSL-1.1) baked in, and whether publishing that
counts as redistribution the licence allows is the owner's open decision
(`THIRD_PARTY_NOTICES.md`). Until it is made, a release builds the image and
publishes nothing to ghcr; the image runs as an unprivileged user with no sudo (the
sandbox's `sudo` calls run arbitrary programs as root, which no sudoers rule can
limit, so none is offered; the Dockerfile says what that costs), and `docker.yml`
fails if the image has sudo or a `NOPASSWD` rule. Set the variable (Settings, Secrets and variables,
Actions, Variables) when the answer is yes, and re-drive a release's image with the
`workflow_dispatch` lever above.
