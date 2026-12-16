# ArkWarden Scan in GitLab CI

**Status: early releases (0.x).** The template pins a published `@arkwarden/scan` release, and its
pins move to each release automatically.

[`templates/gitlab-ci.yml`](../templates/gitlab-ci.yml) gates merge requests on GitLab.com with
`arkwarden-scan`: `terraform fmt` and `terraform validate`, TFLint, Trivy and Checkov (and
Betterleaks, if you install it), reported as one set of findings with one verdict. No language
model and no API key is involved, and the scan never writes to the repository.

## What it does

The template has one job, `arkwarden-scan`, that runs on every merge request pipeline and on the
default branch. It:

1. starts from `node:24-bookworm`, pinned by digest;
2. installs exact versions of Terraform, TFLint, Trivy and `@arkwarden/scan`, then Checkov from
   the hash-pinned requirements file that `@arkwarden/scan` ships (see
   [Supply chain](#supply-chain)). Each download is checked against the SHA-256 written in the
   template, so a download that was swapped at its origin fails the job;
3. runs, as the image's `node` user (see [Why not root](#why-not-root)),

   ```sh
   arkwarden-scan "$CI_PROJECT_DIR" --trust-tree \
     --sarif "$CI_PROJECT_DIR/arkwarden-scan.sarif" \
     --report-to gitlab
   ```

4. keeps `arkwarden-scan.sarif` as a job artifact for 30 days, whatever the verdict, which only
   members with the Developer role or higher can download (see
   [Who can download the SARIF log](#who-can-download-the-sarif-log)).

The verdict is `pass`, `fail` or `inconclusive`. `inconclusive` means the scan could not reach a
verdict (a scanner it needs did not run, for example), which is never taken for a pass: the job
fails, as it does on `fail`. The job's result is the gate: with **Pipelines must succeed** on,
GitLab will not merge a merge request whose job failed. `--report-to gitlab` also reports the
verdict to the pipeline and the merge request.

In the SARIF log the driver is `arkwarden` and each rule id is `<scanner>:<rule>`, such as
`trivy:AVD-AWS-0092` or `checkov:CKV_AWS_20`.

### Who can download the SARIF log

The SARIF log names every finding, its file and its line. GitLab's default lets anyone who can
see a pipeline download its job artifacts, which on a public project is anyone at all. So the job
sets [`artifacts:access`](https://docs.gitlab.com/ci/yaml/#artifactsaccess):

```yaml
artifacts:
  when: always
  access: developer
  expire_in: 30 days
  paths:
    - arkwarden-scan.sarif
```

- `developer`: only members with the Developer, Maintainer or Owner role can download the log,
  from the UI or the API. An anonymous visitor, a Guest or a Reporter cannot. `maintainer` (GitLab
  18.4 and later) narrows it further, and `none` keeps it from everyone; never set `all` or
  `artifacts:public` on a public project.
- The setting covers a job's `artifacts:reports` too. The template declares none: the verdict
  reaches the merge request through `--report-to gitlab`, not through a report artifact.
- It governs the UI and the API only. Later jobs of the same pipeline still receive the artifact
  (the Blastmap job below does), and a CI/CD job token can still fetch it; to limit that, set the
  project's **CI/CD** visibility to **Only project members**.
- `artifacts:access` needs **GitLab 16.11 or later** (GitLab.com has it). On an older GitLab, use
  the template on a private project only, or delete the job's `artifacts:` block: the job's
  result still gates without it. Do not remove the `access` line alone.
- GitLab's **Keep artifacts from most recent successful jobs** setting keeps the latest log past
  `expire_in`, under the same access rule.

### Why `--trust-tree`

`--trust-tree` says the checkout is your own code. The scan then runs `terraform init` and
`terraform validate`, which load the provider plugins the code names, and lets the scanners read
the tree's own config files. It gives a merge request nothing it lacks already: a merge request
pipeline runs the `.gitlab-ci.yml` of its source branch (see
[Who controls the pipeline](#who-controls-the-pipeline)).

### Why not root

GitLab.com runs the job as root. `terraform validate` and the scanners run in a sandbox that
refuses root, because a root command could undo its seals. So the template installs `sudo` and
`iproute2`, hands the checkout to the image's `node` user, lets that user use `sudo` to build the
sandbox (as on a GitHub-hosted runner) and runs `arkwarden-scan` as `node`. Keep those lines if you
copy the job.

On a runner where the sandbox cannot be built (no `sudo`, no network namespaces), a command runs
unsandboxed with a warning. To fail closed instead, uncomment `ARKWARDEN_REQUIRE_SANDBOX: "true"`
in the template: a command the runner cannot sandbox is then refused and the verdict is
`inconclusive`. Only `true`, `false`, `1` and `0` are accepted; anything else ends the job with
no verdict.

## Set it up

1. Copy [`templates/gitlab-ci.yml`](../templates/gitlab-ci.yml) into the repository as
   `.gitlab-ci.yml`, or copy its job into yours. Keep its `rules:` in that file: a rule that only
   lives in an `include` does not start merge request pipelines.
2. Under **Settings → Merge requests → Merge checks**, turn on **Pipelines must succeed**. That is
   what turns a failed job into a blocked merge, and it also blocks a merge request with no
   pipeline.
3. Protect the target branch and add the review rules in
   [Who controls the pipeline](#who-controls-the-pipeline).

### A summary thread on the merge request (optional)

GitLab's job token (`CI_JOB_TOKEN`) cannot create merge request notes, so a summary thread needs a
token of its own. The scan does not: without one it runs the same and the job result still gates.
To have the thread:

- In the group, **Settings → Service accounts**, create a service account and add it to this one
  project with the lowest role that works.
- Create a personal access token for it with the `api` scope and the shortest expiry you can live
  with. Where your plan offers project access tokens (Premium and Ultimate), use one instead.
- In the project, **Settings → CI/CD → Variables**, add it as `ARKWARDEN_GITLAB_TOKEN`, **masked
  and hidden** and **not protected**: a protected variable does not reach a merge request pipeline
  from an unprotected branch.

The `api` scope is broad and cannot be narrowed per run. Anyone who can edit the pipeline file in a
merge request from the same project can make the job print or send it, so keep the account's
membership to this project.

A merge request from a fork runs in the fork, with the fork's variables, so it never sees the
token. It is scanned, and the job result still gates it.

### Secret detection (optional)

The install script carries commented-out lines that install Betterleaks v2 (MIT), pinned and
checksum-checked like the other tools. Uncomment them to add secret detection to the scan.

## Who controls the pipeline

A merge request pipeline runs the `.gitlab-ci.yml` of the merge request's source branch, not the
target branch's. So the author of a merge request from a branch in the same project can edit the
job in that merge request: remove the scan, change its flags, or make it exit 0. With **Pipelines
must succeed** on, GitLab sees a passing pipeline either way.

A member of this project can also select **Run pipeline** on a fork's merge request. That pipeline
runs here, with the fork's `.gitlab-ci.yml` and this project's variables, the token included.
GitLab shows a warning first. Review the change, the pipeline file especially, before you run it,
or turn the option off with the projects API setting
`ci_allow_fork_pipelines_to_run_in_parent_project`.

What closes the gap is review before merge:

- Protect the target branch and limit **Allowed to merge** to the people who review.
- On Premium and Ultimate, add `.gitlab-ci.yml` and the scanners' config files (`.checkov.yaml`,
  `.checkov.yml`, `.trivyignore`, `.trivyignore.yaml`, `trivy.yaml`, `.tflint.hcl`,
  `.tflint.json`) to `CODEOWNERS`, and turn on **Require approval from code owners** for the
  branch.

## Supply chain

- The image is pinned by digest, every tool is installed at an exact version, and every download
  is checked against a SHA-256 written in the template. The tool pins are the same as in this
  repository's Docker image, and a test (`test/dockerfileToolPins.test.ts`) keeps them equal.
- ArkWarden Scan is not installed with npm, so no dependency range is resolved on the day. Each
  release publishes one bundled file with every dependency inside it (the tree this repository's
  lockfile resolved and its tests ran against), and the template downloads that file at the pinned
  release and checks it against a SHA-256 written in the template itself (the release PR pins
  it), not one taken from the release. Nothing is installed
  by a package manager, so no install script runs.
- Checkov and every one of its dependencies are pinned by version and SHA-256 in
  [`docker/checkov-requirements.txt`](../docker/checkov-requirements.txt), the file the Docker
  image installs. Each release publishes it as an asset, and the template reads it from the same
  release as the command, so Checkov moves with the ArkWarden Scan pin. It is installed with
  `--require-hashes --no-deps`: as the complete set it is, without resolving Checkov's own
  dependency pins again (the file's header says why).
- The file is resolved for Python 3.13, newer than the Python 3.11 in `node:24-bookworm`, so the
  template downloads uv (pinned, SHA-256 checked, the release the Docker image uses), which puts
  an exact Python 3.13 release in `/opt/python` and builds Checkov's venv in `/opt/checkov`.
  `python3-venv` and pip are not needed.
- A committed `arkwarden-scan.sarif` is deleted before the scan, so it can never be published as
  the job's output.

## Blastmap (optional)

The end of the template has a commented-out `arkwarden-blastmap` job. It takes the scan job's
SARIF artifact, then uses [ArkWarden Blastmap](https://github.com/arkwarden-io/arkwarden-blastmap)
to place each finding on your architecture and trace how it spreads, and keeps one standalone
HTML map as the artifact `blastmap/`. It runs when the gate fails too. It needs an architecture
file in the repository (`blastmap.arch.json` in the template). The Blastmap CLI is a single file
downloaded from a Blastmap release at a pinned version and checked against a pinned SHA-256. The
job runs no scanner and holds no token.

The map names every finding, its file and its component. Its artifact is kept to Developers and
up, as the SARIF log is; keep the job to private projects all the same.

Blastmap reads ArkWarden's SARIF scanner by scanner from the release after 0.2.1. Version 0.2.1,
which the template pins, reads it as the output of one tool.

## Limits

- GitLab.com shared runners on amd64. The template downloads linux amd64 builds.
- Self-managed GitLab is not covered.
