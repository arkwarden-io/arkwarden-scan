<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-white.svg">
  <img alt="ArkWarden" src="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-black.svg" width="240">
</picture>

# ArkWarden Scan

**Status: early releases (0.x).** The package is on npm and each release has a GitHub Release;
interfaces can still change between minor versions.

ArkWarden Scan is a deterministic, model-free scanner for infrastructure as code.
It runs the checks a reviewer expects on Terraform (`terraform fmt` and
`terraform validate`, TFLint, Trivy, Checkov, ArkWarden's native rules and
secret detection with Betterleaks) and reports them as one set of findings. No
language model is involved at any step, and for the same tree, the same tool
versions and the same providers the same input gives the same report. What is held
and what is not:

- The tools are held: each runs at a pinned version, and each download is checked
  against a sha256 written in this repository. Trivy runs with its checks built into
  the pinned binary (`--skip-check-update`, with an empty cache directory made for each
  scan), so its rules change only when its pin does: not when Aqua publishes a new checks
  bundle, and not with a bundle an earlier run left in `~/.cache/trivy` on the machine.
- Providers are not held. With `--trust-tree` (the Action's `trust-tree`), `terraform
  init` resolves the provider versions the code allows to whatever the registry serves
  that day and `terraform validate` runs them, so a tree with a provider range can
  report differently on two days. The lock file (`.terraform.lock.hcl`) is what holds
  them, and the `missing-provider-lock-file` and `unpinned-provider-version` rules say
  when there is none. Scan applies no release hold or minimum age to what `init`
  resolves; the sandbox around `init` and `validate` is what contains it.

It ships as:

- the npm package `@arkwarden/scan`: the scanning engine as a library, and the
  `arkwarden-scan` command line;
- a GitHub Action at the root of this repository;
- templates for [Azure Pipelines](docs/azure-devops.md) and [GitLab CI](docs/gitlab.md),
  in [`templates/`](templates/);
- a Docker image with the `arkwarden-scan` command, Node and the scanners at pinned versions
  ([`Dockerfile`](Dockerfile)), which a release publishes as
  `ghcr.io/arkwarden-io/arkwarden-scan` with the version tag and the `v0` / `v0.N` floats
  once image publishing is switched on for the repository ([`docs/RELEASING.md`](docs/RELEASING.md)).

Guides, the rules and how a verdict is reached are in the [ArkWarden Scan docs](https://arkwarden.io/docs/scan?utm_source=github-readme&utm_campaign=scan).

## The command line

`arkwarden-scan` scans a directory, judges the findings and exits on the verdict.
It needs no account and makes no network calls of its own; the scanners it runs
are the ones on `PATH`.

```bash
arkwarden-scan ./infra --trust-tree                     # gate a directory you own
arkwarden-scan ./infra --trust-tree --sarif scan.sarif  # and keep the SARIF report
arkwarden-scan --trust-tree --base main                 # judge only what this branch adds
arkwarden-scan --trust-tree --write-baseline            # accept today's findings
arkwarden-scan --format json | jq .verdict
```

Install the command outside the repository you scan, for example with
`npm install -g @arkwarden/scan`. Do not start it with `npx` from inside a
checkout you do not trust: npm runs a copy of the package the checkout holds in
`node_modules` before anything here can check it. The scanners, git and Terraform
must be installed outside the scanned checkout too: a copy inside it (a project
`.venv` or `node_modules/.bin`) is not run, and such directories are left off the
`PATH` those tools get. On a CI runner the same holds for the runner's temp dir,
except for `terraform` and `tofu`, which `hashicorp/setup-terraform` and its
OpenTofu equivalent install there.

git is run without your user or system configuration, and without the SSH command
or credential helpers a repository's own configuration names. A shallow checkout
that needs them to fetch the base (`actions/checkout` with `ssh-key`) must use
`fetch-depth: 0`.

The gate fails on a new high or critical finding: one that is not in
`.arkwarden.baseline.json` (every open finding when there is no baseline), or,
with `--base`, one the change introduced. When the scan could not look at
everything (a scanner is missing, a root could not be validated) the verdict is
`inconclusive`, never a pass.

The verdict is also `inconclusive` when:

- a configuration or variable file, or a directory holding one, is a symlink, including in a called local module. Terraform follows it; the scan does not.
- a file holds a string, comment, heredoc or block that never closes.
- with `--base`, a `module` source is not a plain local, registry, git or remote address.
- `*.tofu.json` files are present and Trivy did not run.

Betterleaks ignores `betterleaks:allow` and `gitleaks:allow` comments.

| Exit code | Meaning |
| --- | --- |
| 0 | the gate passed (or `--fail-on` let the verdict through) |
| 1 | the gate failed |
| 2 | no verdict: bad flags, an unreadable directory or base, no Terraform to scan, or an incomplete scan (`--fail-on fail` lets the last two through) |

Without `--trust-tree` the directory is treated as someone else's code: `terraform
init` and `validate`, which start the providers the code names, do not run, and
the tree's own scanner config is not read: Trivy and Checkov (and TFLint, with
`--flavor full`) run with config of their own, on a workstation as on a CI runner.
Remote module sources of such a tree are fetched over HTTPS only, not over SSH or
`git://`, and Trivy runs with no network where the runner can give it none.
`--sarif` and `--write-baseline` do not write through a symlink inside the scanned
checkout.
`--flavor full` adds TFLint, and Betterleaks on a `--base` run. `--report-to azure-devops` or `--report-to gitlab`
posts the verdict to the pipeline and the pull or merge request. On a CI host
(GitHub Actions, GitLab CI, Azure Pipelines) with a public project, or one whose
visibility cannot be read (a GitLab `internal` project counts as public), the
log, and that report and thread, name only the new findings (those `--base`
shows the change introduced, or those not in the baseline) and count the rest:
the backlog, the suppressed findings and the coverage gaps. With neither a base
nor a baseline everything is counted, and the scanners' own log lines are
withheld either way; a terminal names everything. `--details full` names
everything anyway, `--details counts` counts everything. `--format json` and
`--format sarif` print the whole document either way. `arkwarden-scan --help`
lists every option.

The secret scan reads the lines a change adds, in files of any kind under the scanned directory, not
only Terraform. A comment in the change cannot silence it: `betterleaks:allow` and `gitleaks:allow`
comments are ignored, and an inline `arkwarden:ignore` comment applies only once the base branch has
it. Lines added only while resolving a merge are not read.

## The GitHub Action

```yaml
permissions:
  contents: read # the checkout, and the Action's fetch of a pull request's base branch
  security-events: write # upload-sarif
  actions: read # upload-sarif, on a private repository

steps:
  - uses: actions/checkout@<sha> # pin a full commit SHA
    with:
      persist-credentials: false
  - id: scan
    uses: arkwarden-io/arkwarden-scan@<sha> # pin a full commit SHA
    with:
      working-directory: infra
  - if: always() && steps.scan.outputs.findings-sarif-path != ''
    uses: github/codeql-action/upload-sarif@<sha>
    with:
      sarif_file: ${{ steps.scan.outputs.findings-sarif-path }}
```

The step fails on a new high or critical finding, and by default also when the scan
could not cover everything or the `working-directory` holds no Terraform, so the
upload step above runs under `if: always()`. Set `fail-on: fail` to fail the step
only on a finding, or `fail-on: never` to only set the outputs and decide in the
workflow. GitHub gives a pull request from a fork a read-only token, which
`upload-sarif` cannot use, so the upload step is for pull requests from the same
repository and for pushes.

The upload sends every finding, the backlog included, not only the new ones the Action
names. The Security tab lists them only to people with write access, but on a public
repository anyone can read the code scanning annotations on a pull request. To keep a
public repository to the Action's own summary, add `&& github.event.repository.private` to
the upload step's `if`.

A pull request run judges against the policy on its base branch, so a pull request
cannot relax the gate that reviews it, and it fetches that branch (one commit) with
the `token` input. The default, the workflow's `github.token`, is enough on a
private or internal repository with a shallow checkout and `persist-credentials: false`:
the token goes to that one `git fetch` as an HTTP header, as `actions/checkout` does, and is
never written to the git config, the log, a scanner or Terraform. If the base cannot be
fetched the step warns why and the gate is `inconclusive`; give the token `contents: read`
or check out with `fetch-depth: 0`.

**Other events.** Only a `push`, `schedule`, `workflow_dispatch` or `repository_dispatch` run (and a
local run) reads the policy from the checkout. A run on any other event, such as `issue_comment` or
`release`, may hold a pull request's code. When it names no base branch, no waiver or baseline in
the checkout applies.

**Merge queues.** Add `merge_group` to the workflow's `on:` (a required check that does not run
on `merge_group` never reports, and the queue waits on it). A merge queue run checks out the group's
head, which holds the queued pull request's own edits, so it is judged as a pull request is: the
policy (`.arkwarden.yml`, the baseline, suppression waivers) is read from `merge_group.base_sha`,
the group's parent commit, which is the base branch's tip or the head of the group queued ahead of
it. That commit is fetched by id with the same `token`; if it cannot be fetched, or the event names
no base, the gate is `inconclusive` and the step fails under the default `fail-on`. With
`baseline: pull-request`, the default, the group is reviewed against `base_sha` too, and only the findings it
introduces are judged.

| Input | Default | What it does |
| --- | --- | --- |
| `working-directory` | `.` | the directory to scan, inside the workspace |
| `flavor` | `default` | `full` adds TFLint, and Betterleaks on a pull request reviewed against its base |
| `fail-on` | `inconclusive` | `fail` fails the step only on a new high or critical finding; `inconclusive` (the default) also fails it when the scan did not cover everything or a `working-directory` you named holds no Terraform; `never` only sets the outputs |
| `install-tools` | `true` | install the pinned, checksum-verified scanners (Linux runners); `false` uses those on `PATH` |
| `trust-tree` | `auto` | whether Terraform may run on the checkout; `auto` trusts the repository's own code, never a fork's |
| `details` | `auto` | `auto` names findings on a private repository and, on a public one, names only the new ones and counts the rest; `counts` counts all, `full` names all |
| `baseline` | `pull-request` | `pull-request` (judge only what the pull request, or the merge group, introduces; on a push, as `file`), `file` (the committed baseline), or `none`. `pull-request` scans the base commit too, so a pull request takes about twice as long; `file` scans once |
| `require-sandbox` | `false` | `true` refuses a command the runner cannot sandbox instead of running it unsandboxed, and sandboxes on a CI the sandbox does not recognise; anything but `true` or `false` fails the step |
| `cloud` | `false` | `true` reports a default-branch scan to ArkWarden Cloud (see below) |
| `api-token` | | an ArkWarden organisation token for that report, where the job cannot use the OIDC path; read only with `cloud: true` |
| `token` | `${{ github.token }}` | authorises the fetch of a pull request's base branch, or of a merge group's base commit (needs `contents: read`); used for that fetch only |

| Output | Meaning |
| --- | --- |
| `findings-gate` | `pass`, `fail` or `inconclusive`; unset when the workspace itself has no Terraform, `inconclusive` (with the counts at `0`) when a `working-directory` you named has none |
| `findings-count` | open (unsuppressed) findings |
| `findings-new-count` | open findings that are new against the baseline or the base |
| `findings-required-count` | always `0` (there are no required controls) |
| `findings-sarif-path` | absolute path of the step's report, `arkwarden-<step id>.sarif` in the workspace: one file per step, so two steps of a job keep separate reports. Read it from this output rather than hard-coding the name |

On a public repository, or one whose visibility the event does not state,
anyone can read the job summary, the annotations and the log. There the summary
and the annotations name only the new findings (`findings-new-count`: those the
pull request introduces with `baseline: pull-request`, or those not in the
committed baseline), which the author needs to fix the change, and count the
rest: the backlog, the suppressed findings and the coverage gaps. With no
baseline and no base comparison nothing is known to be new, so everything is
counted. The log gives counts only. The SARIF file always has every finding and
stays on the runner unless a later step uploads it. `details: full` names every
finding anyway; `details: counts` counts them all, the new ones too.

With `install-tools`, the Action downloads Terraform, TFLint, Trivy and uv at
pinned versions and checks each download against a sha256 written in
`src/action/toolPins.ts` before unpacking it; Checkov is installed by uv from
`docker/checkov-requirements.txt`, every package pinned by version and hash. Each
tool's version is checked after it is installed. The opt-out expects
`terraform`, `trivy` and `checkov` (and `tflint` for the full flavor) on `PATH`.

`terraform init` and `validate` run in a sandbox, which needs a Linux runner with `unshare` and
`setpriv` (or passwordless `sudo` for them); GitHub-hosted `ubuntu-*` runners have both. Where
the runner cannot give it, they are not run on the host: the verdict is `inconclusive` and the
reason says so, and the default `fail-on: inconclusive` makes that fail the step (`fail-on: fail` lets it through). The Action has no input to
run them unsandboxed; the `arkwarden-scan` command does, with `--tools-network terraform=open`.

The sandbox is applied when the run is recognised as CI (`CI=true`, GitHub Actions, GitLab CI or
Azure Pipelines); on another CI service, or a self-hosted runner that sets none of those, a command
runs unsandboxed with a warning. `require-sandbox: true` applies it wherever it can be and refuses
any command it cannot give one, so such a runner fails closed instead. The `arkwarden-scan` command
and the GitLab and Azure Pipelines templates take the same switch from the environment variable
`ARKWARDEN_REQUIRE_SANDBOX` (`true`, `false`, `1` or `0`; anything else ends the run with no
verdict, exit code 2).

### Findings on your architecture, with ArkWarden Blastmap

[ArkWarden Blastmap](https://github.com/arkwarden-io/arkwarden-blastmap) draws what Scan found
on your repository's architecture, in one comment on the pull request. It needs an architecture
file in the repository (`blastmap.arch.json` below).

The workflow has two jobs so that the scanners run where no token can write to the repository
or upload to ArkWarden Cloud. The second job can comment, and runs no code from the pull
request; it gets Scan's SARIF report as an artifact.

```yaml
# .github/workflows/arkwarden-scan.yml
name: ArkWarden Scan
on:
  pull_request:
  push:
    branches: [main] # your default branch: its run saves the blast document pull requests compare with
permissions: {}
concurrency:
  group: arkwarden-scan-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }} # a newer push supersedes a pull request's scan
jobs:
  scan:
    name: ArkWarden Scan
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
    outputs:
      gate: ${{ steps.scan.outputs.findings-gate }}
      sarif: ${{ steps.scan.outputs.findings-sarif-path != '' }}
    steps:
      - uses: actions/checkout@<sha> # pin a full commit SHA
        with:
          fetch-depth: 0 # full history, so the pull request's base can be read
          persist-credentials: false
      - id: scan
        uses: arkwarden-io/arkwarden-scan@<sha> # pin a full commit SHA
        with:
          # A failed or inconclusive gate fails a pull request's check. A push run must succeed: Blastmap compares
          # pull requests with the last successful push run of this workflow, so a failed one would leave them
          # without a base.
          fail-on: ${{ github.event_name == 'pull_request' && 'inconclusive' || 'never' }}
      - uses: actions/upload-artifact@<sha> # pin a full commit SHA
        # Also after a failed gate, as long as Scan wrote its SARIF: the map shows what blocked the change.
        if: ${{ !cancelled() && steps.scan.outputs.findings-sarif-path != '' }}
        with:
          name: arkwarden-scan-sarif
          path: ${{ steps.scan.outputs.findings-sarif-path }}
          retention-days: 1
  map:
    name: ArkWarden Blastmap
    needs: scan
    if: ${{ !cancelled() && needs.scan.outputs.sarif == 'true' }}
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      actions: read # find and download the base branch's blast document
      pull-requests: write # Blastmap's one comment on the pull request
    steps:
      - uses: actions/checkout@<sha> # pin a full commit SHA
        with:
          persist-credentials: false
      - uses: actions/download-artifact@<sha> # pin a full commit SHA
        with:
          name: arkwarden-scan-sarif
          path: sarif
      - uses: arkwarden-io/arkwarden-blastmap@<sha> # pin a full commit SHA
        with:
          architecture: blastmap.arch.json # your architecture file
          sarif: sarif/*.sarif
          gate: ${{ needs.scan.outputs.gate }}
```

The artifact holds every finding, the backlog included, and on a public repository anyone
signed in to GitHub can download it until it expires (one day here).

To also send the map to ArkWarden Cloud (this needs its GitHub App), add one permission to
the `map` job and one input to the Blastmap step. The step then fails if the map is not kept.

```yaml
    permissions:
      id-token: write # the OIDC token the map is sent with
```

```yaml
        with:
          cloud-upload: true
```

### Reporting to ArkWarden Cloud

The Action sends nothing anywhere unless the workflow sets `cloud: true`. Then a run on the
repository's default branch, started by a `push`, a `schedule` or `workflow_dispatch`, posts its
result to ArkWarden Cloud, where it becomes the repository's current findings and posture. A
pull request, a merge group or any other event reports nothing, so a fork never can, and a scan
that found no Terraform or failed reports nothing rather than clear the repository's findings.

A finding is sent as `fail`, or as `not-code-verifiable` when code cannot prove it either way: a
native rule in the `review-required` or `advisory` [band](docs/native-rules.md#bands).

A report also names the scanners whose findings it does not hold in full, and ArkWarden Cloud keeps
what it already holds from them. Those are a scanner that was on but did not run, one that could not
check everything (a native rule with no provider schema, a file too large to read), and one whose
findings exceed the report's limit. Naming them does not change the verdict.

A scanner you turned off is not named, and neither is a `severity_threshold` above `low`. Their
earlier findings are not in the report, so ArkWarden Cloud clears them.

With a `working-directory`, a report replaces only the findings in that directory and in the local
modules it calls, so a matrix can report one directory per job. A run without one replaces them all.

What is sent: each finding's rule, severity, category, file and line, the scanner's message with
secrets redacted, its rule page and its suppression, plus the gate's verdict, the commit, the run's
number and id, this Action's name and version, and the directory and module paths that were scanned. Never the Terraform itself: no file contents
and no source lines. A private repository's report counts against your ArkWarden plan's
private-repository limit; a public repository is free.

With the ArkWarden GitHub App installed on the repository, the job's GitHub OIDC token is the
credential and no secret is stored:

```yaml
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write # the OIDC token the Cloud report is sent with

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # pin a full commit SHA
        with:
          persist-credentials: false
      - uses: arkwarden-io/arkwarden-scan@<sha> # pin a full commit SHA
        with:
          cloud: true
          fail-on: never # report the findings; leave the gate to pull requests
```

Without the App, pass an organisation token from a secret instead: `api-token: ${{ secrets.ARKWARDEN_API_TOKEN }}`.
A report the Cloud refuses, or one that cannot be sent, is a warning in the log: it never fails the
step or changes the outputs.

## `.arkwarden.yml`

The CLI and the Action read these scan keys from `.arkwarden.yml` (or
`.arkwarden.yaml` / `.arkwarden.json`) in the scanned directory:
`severity_threshold`, `tools_enabled` (applied after the flavor),
`repeated_literal_threshold`, `identifier_style`, `naming` and
`var_files`. An explicit flag or Action input wins over the file, and the file
wins over the default. A value that cannot be read makes the verdict
`inconclusive` rather than being dropped. `scan_scope` and `iac_languages` are not
read (other ArkWarden tools read them from the same file): the gate always scans the
whole tree and gates Terraform and OpenTofu, and `--base` or `baseline: pull-request` judges
only what a change introduces. `tools_network` is a flag only.

Every one of these keys can hide a finding, so the scanned code does not choose
them for its own scan. On a pull or merge request they come from the base
branch. On a tree that is not trusted (the CLI without `--trust-tree`, or
`trust-tree: auto` deciding the event is untrusted) with no base branch to read,
the tree's own values for them are ignored and the defaults apply: a
`tools_enabled: -trivy` in a fork's file does not turn Trivy off.

The same file holds the `suppressions:` list. Each entry takes `rule` and `reason`, and may take
`expires` (`YYYY-MM-DD`), `paths`, `resource` and `resources`; the last three take a string or a
list of strings and narrow what the entry covers. An entry with any other field, or with one of
those three empty or in another form, is not applied. In the tree being scanned, the verdict is then
`inconclusive` with an error that names the entry and the field. On the base branch of a pull
request, the run warns and goes on, so the pull request that fixes the entry can pass.

## The library

`@arkwarden/scan` is a small API, and it follows semver:

- **run a scan:** `runFindingsGate` scans a directory and judges the findings,
  as the command and the Action do; `FLAVORS` and `flavorToolSelection` choose
  the scanners, `markTreeUntrusted` keeps the tree from being executed, and
  `resolveBaseCommitRef` with `recordCheckedOutPrBase` set up a review of a
  change against its base;
- **the result:** the run's findings (`Concern`, `Severity` and their helpers),
  its verdict (`GateVerdict`, `evaluateGate`, `severityBand`) and its reports
  (`renderMarkdown`, `renderJson`, `verdictLine`);
- **SARIF:** `buildSarifReport` writes SARIF 2.1.0 and `parseFindingsFile`
  reads it back;
- **the baseline:** `loadBaseline`, `parseBaseline`, `nextBaseline`,
  `writeBaseline` and their companions read and write
  `.arkwarden.baseline.json`.

```ts
import { runFindingsGate, renderMarkdown } from "@arkwarden/scan";

const run = await runFindingsGate({ cwd: "/path/to/terraform", severityThreshold: "low" });
if (run.verdict !== "pass") process.stderr.write(renderMarkdown(run, { details: true }));
```

Each name is documented where it is declared, in `src/index.ts`. Importing the
library installs nothing process-wide: no logger and no sandbox host. The
scanner logs through `@arkwarden/core`'s logger, so install yours with its
`setLogger` to see the output (only warnings and errors reach stderr
otherwise). Terraform and the scanners run in `@arkwarden/sandbox`, which keeps
one host per process, so bind it once before the first scan: call
`installScanSandbox()` if nothing else in your process does, or, if you bind a
host of your own, build it from `createScanSandboxHost(extra)` (your credential
variables, secret directories, sealed and hidden paths are appended to the
scanner's; `requireSandbox: true` makes the sandbox mandatory) and pass it to `setSandboxHost`. The `arkwarden-scan` command and
the Action bind it themselves.

`@arkwarden/core` and `@arkwarden/sandbox` are peer dependencies, so the
scanner shares one copy of each with your own code (the logger and the sandbox
keep process-wide state). npm and pnpm install them with the package; the
`arkwarden-scan` command needs nothing else.

Beyond the main entry, the pieces ArkWarden's own packages build on are public
subpaths that follow semver too: `@arkwarden/scan/gate` (the scan below
`runFindingsGate`), `/baseline`, `/sarif`, `/remediation`, `/types`,
`/terraform`, `/process`, `/host` and `/testing` (resets of the scanner's
process-wide state, for tests only). They are wide and track the scanner closely, so
prefer the main entry unless you need one of them. The subpaths under
`@arkwarden/scan/internal/` carry the same names, are deprecated, and have no
guarantee: use the ones above.

## Development

Node 24 and pnpm 11 (enforced by `engines` and the `packageManager` pin):

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm typecheck && pnpm lint:ci && pnpm test:coverage && pnpm build && pnpm knip
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## Licence

[AGPL-3.0-only](LICENSE). Contributions are accepted under the
[Contributor License Agreement](CLA.md). Report security issues as described in
[SECURITY.md](SECURITY.md).
