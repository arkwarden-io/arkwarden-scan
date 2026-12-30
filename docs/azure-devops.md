# ArkWarden Scan in Azure Pipelines

**Status: early releases (0.x).** The template pins a published `@arkwarden/scan` release, and its
pins move to each release automatically.

[`templates/azure-pipelines.yml`](../templates/azure-pipelines.yml) gates pull requests in Azure
Repos with `arkwarden-scan`: `terraform fmt` and `terraform validate`, TFLint, Trivy and Checkov
(and Betterleaks, if you install it), reported as one set of findings with one verdict. No
language model, no API key and no stored secret is involved, and the scan never writes to the
repository.

## What it does

The template has one stage, `scan`, with one job. It:

1. checks out the commit the build is for, shallow and without leaving the job token in the
   checkout;
2. installs Node 24 and exact versions of Terraform, TFLint, Trivy and `@arkwarden/scan`, then
   Checkov from the hash-pinned requirements file that `@arkwarden/scan` ships (see
   [Supply chain](#supply-chain)). Each download is checked against the SHA-256 written in the
   template, so a download that was swapped at its origin fails the step;
3. runs

   ```sh
   arkwarden-scan "$(Build.SourcesDirectory)" --trust-tree \
     --sarif "$(Build.ArtifactStagingDirectory)/arkwarden-scan.sarif" \
     --report-to azure-devops
   ```

4. publishes the SARIF log as the pipeline artifact `CodeAnalysisLogs`, whatever the verdict,
   when the project is private or the run asks for it (see
   [Who can download the SARIF log](#who-can-download-the-sarif-log)). That is the artifact name
   Microsoft's SARIF SAST Scans Tab extension reads, so with the extension installed the findings
   show on the run's **Scans** tab.

The verdict is `pass`, `fail` or `inconclusive`. `inconclusive` means the scan could not reach a
verdict (a scanner it needs did not run, for example), which is never taken for a pass: the step
fails, as it does on `fail`. The step's result is the gate. `--report-to azure-devops` also
reports the verdict to the run and, on a pull request build, to the pull request.

In the SARIF log the driver is `arkwarden` and each rule id is `<scanner>:<rule>`, such as
`trivy:AVD-AWS-0092` or `checkov:CKV_AWS_20`.

### Who can download the SARIF log

The SARIF log names every finding, its file and its line, and on a public project anyone who can
read a run can download its artifacts. So the template publishes it as its `publishSarif`
parameter says:

| `publishSarif` | The SARIF log is published |
| --- | --- |
| `auto` (default) | only when the project is private |
| `always` | on any project, public ones included |
| `never` | never |

With `auto`, a step that runs right after the checkout, before anything is installed, reads the
repository from the Azure DevOps REST API with the job token (`System.AccessToken`, which can read
the repository it builds, so no permission is added) and takes its project's `visibility`.
`private` and `organization` count as private. Anything else counts as public: `public`, a
missing token, a failed request or an answer it cannot read. The step sets a read-only variable,
`ARKWARDEN_PROJECT_PRIVATE`, which no later step can change, and it never fails the job.
`arkwarden-scan --report-to azure-devops` reads the visibility the same way.

To change the default, edit `default:` under `parameters:` at the top of the file. Whoever can
queue the pipeline can also pick a value for one run under **Run pipeline**, so on a public
project choose `always` only for a run whose log may be public.

Without the artifact the SARIF SAST Scans Tab shows nothing, and the Blastmap stage has nothing
to read.

### Why `--trust-tree`

`--trust-tree` says the checkout is your own code. The scan then runs `terraform init` and
`terraform validate`, which load the provider plugins the code names, and lets the scanners read
the tree's own config files. It gives a pull request nothing it lacks already: a pull request
build runs the pull request's own copy of the pipeline file (see
[Who controls the pipeline](#who-controls-the-pipeline)).

## Set it up

1. Copy [`templates/azure-pipelines.yml`](../templates/azure-pipelines.yml) into the repository
   (as `azure-pipelines.yml`, or wherever you keep pipelines) and create a pipeline from it.
2. In **Project settings → Repositories → your repository → Security**, give the project's
   **Build Service** identity (`<project> Build Service (<organisation>)`) **Contribute to pull
   requests**, so the report can reach the pull request. A new project does not grant it.
3. In the branch policies for `main`, add the pipeline as a **Build validation** policy and set it
   to **Required**. Azure Repos starts pull request builds from this policy; the `pr:` trigger in
   YAML is ignored for Azure Repos. The policy ties the result to this pull request's own build,
   and a pull request whose build failed cannot complete.
4. Add the reviewer policies in [Who controls the pipeline](#who-controls-the-pipeline).
5. Optional: uncomment `ARKWARDEN_REQUIRE_SANDBOX: "true"` in the template to refuse any command
   the agent cannot sandbox instead of running it unsandboxed with a warning; the verdict is then
   `inconclusive`. Only `true`, `false`, `1` and `0` are accepted; anything else ends the run with
   no verdict.

The step maps the job token explicitly, so it is visible in the file:

```yaml
env:
  SYSTEM_ACCESSTOKEN: $(System.AccessToken)
```

It is used only to report to the pull request. The scan itself needs no token. With
`publishSarif: auto` the visibility step maps the same token, only to read the repository.

A pull request from a fork is scanned like any other, and the build result gates it.

### Secret detection (optional)

The template carries a commented-out step that installs Betterleaks v2 (MIT), pinned and
checksum-checked like the other tools. Uncomment it to add secret detection to the scan.

## Who controls the pipeline

A pull request build runs the pipeline file as it is in the pull request: Azure Pipelines reads it
from the merge of the source branch into the target branch, not from the target branch alone. So
the author of a pull request from a branch in the same repository can edit the file in that pull
request: remove the scan, change its flags, or make the step exit 0. No scanner and no policy can
tell that build apart from an honest one.

The same holds for a pull request from a fork: its build runs the fork's copy of the pipeline file,
with the Build Service token of this project. The reviewer policies below apply to forks too.

What closes the gap is review, enforced by branch policy on `main`:

- **Require a minimum number of reviewers**, with **Prohibit the most recent pusher from approving
  their own changes**, and under **When new changes are pushed** choose **Reset all code reviewer
  votes**. A change then cannot merge on its author's approval, or on an approval given before the
  change.
- **Automatically included reviewers**, set to **Required**, naming a group that reviews the
  gate's inputs. List the pipeline file, any template it uses, and the scanners' config files
  (`.checkov.yaml`, `.checkov.yml`, `.trivyignore`, `.trivyignore.yaml`, `trivy.yaml`,
  `.tflint.hcl`, `.tflint.json`) under the files that require them.

## Supply chain

- Every tool is installed at an exact version, and every download is checked against a SHA-256
  written in the template. The pins are the same as in this repository's Docker image, and a test
  (`test/dockerfileToolPins.test.ts`) keeps them equal.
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
- The file is resolved for Python 3.13, so the template does not use the agent's Python: it
  downloads uv (pinned, SHA-256 checked, the release the Docker image uses), which puts an exact
  Python 3.13 release in the agent's temporary directory and builds Checkov's venv there.
- The checkout does not keep the job token (`persistCredentials: false`).

## Blastmap (optional)

The end of the template has a commented-out `blastmap` stage. It downloads the SARIF artifact,
then uses [ArkWarden Blastmap](https://github.com/arkwarden-io/arkwarden-blastmap) to place each
finding on your architecture and trace how it spreads, and publishes one standalone HTML map as
the artifact `blastmap`. It needs an architecture file in the repository (`blastmap.arch.json` in
the template). The Blastmap CLI is a single file downloaded from a Blastmap release at a pinned
version and checked against a pinned SHA-256. The stage runs no scanner and holds no token.

The map names every finding, its file and its component. On a public project anyone who can read
the run can download the artifact, so keep the stage to private projects. It reads the
`CodeAnalysisLogs` artifact, which the scan publishes only as `publishSarif` says.

Blastmap reads ArkWarden's SARIF scanner by scanner from the release after 0.2.1. Version 0.2.1,
which the template pins, reads it as the output of one tool.

## Limits

- Microsoft-hosted `ubuntu-24.04` agents on amd64. The template downloads linux amd64 builds.
- Azure DevOps Services only; Azure DevOps Server (on-premises) is not covered.
