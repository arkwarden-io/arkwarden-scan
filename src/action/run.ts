// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The GitHub Action: install the scanners, run the findings gate on the checkout, write the
 * SARIF file, and report.
 *
 * The step outputs mean what they mean in the ArkWarden Refactor Action, because workflows
 * read them by name: `findings-count` (open findings), `findings-new-count` (new ones),
 * `findings-required-count` (always 0: this scanner has no required controls),
 * `findings-gate` (`pass` / `fail` / `inconclusive`) and `findings-sarif-path` (an absolute
 * path to the step's own `arkwarden-<step>.sarif` in the workspace, see {@link sarifFileFor}). All are unset when the tree has no Terraform;
 * when the scan itself failed only `findings-gate` is set, to `inconclusive`.
 *
 * What the log, the job summary and the annotations may say depends on the repository's
 * visibility (`privacy.ts`). Where not every finding may be named, the summary and the
 * annotations name only the findings the baseline or the base comparison shows are new, and
 * count the rest; the log carries counts and nothing the scan printed. The SARIF file still
 * holds everything, and stays on the runner unless a later step uploads it.
 */

import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, isAbsolute, join, relative, resolve, sep } from "node:path";
import { errorMessage } from "@arkwarden/core/errors";
import { writeHarnessFile } from "@arkwarden/sandbox/seal";
import { type CloudReportInput, reportToCloud } from "#src/action/cloudReport";
import {
  type Payload,
  pullRequestOf,
  readPayload,
  untrustedReason,
  visibilityOf,
} from "#src/action/event";
import { type ActionFailOn, type ActionInputs, readInputs } from "#src/action/inputs";
import { type FindingDetail, findingDetail } from "#src/action/privacy";
import { type GuardMode, guardActionStdio } from "#src/action/stdio";
import { installTools } from "#src/action/tools";
import { type Annotation, Workflow } from "#src/action/workflow";
import { PRODUCT_SLUG, SARIF_FILE } from "#src/brand";
import { type FindingsGateRun, type GateScan, runFindingsGate } from "#src/gate/findingsGate";
import { countBySeverity, introducedFindings, renderMarkdown, verdictLine } from "#src/gate/report";
import { run as runProcess } from "#src/mcp/terraform/subprocess";
import { markTreeUntrusted } from "#src/mcp/terraform/treeTrust";
import { type Concern, SEVERITIES } from "#src/mcp/terraform/types";
import { neutralizeCapped } from "#src/mcp/untrustedContent";
import { preferInstalledTools } from "#src/utils/engineProgram";
import { parseMergeGroupEvent } from "#src/utils/github/mergeGroupEvent";
import { setLogSink } from "#src/utils/log";
import { setEnvVar } from "#src/utils/processEnv";
import { redactSecrets } from "#src/utils/redact";

/** The variable the base fetch reads the Action's `token` input from (`baseRefRead.ts`). */
const BASE_FETCH_TOKEN_ENV = "ARKWARDEN_BASE_FETCH_TOKEN";

/** At most this many findings become annotations; the SARIF file has the rest. */
const MAX_ANNOTATIONS = 50;

export interface ActionDeps {
  env: NodeJS.ProcessEnv;
  /** the real stdout: workflow commands and the Action's own log lines */
  stdout: (text: string) => void;
  /** the Action's checkout, where `docker/checkov-requirements.txt` is */
  actionRoot: string;
  platform?: NodeJS.Platform;
  arch?: string;
  install?: typeof installTools;
  scan?: GateScan;
  guard?: (mode: GuardMode) => { restore(): void; withheld(): number };
  setEnv?: (name: string, value: string) => void;
  report?: (input: CloudReportInput, wf: Workflow) => Promise<void>;
}

/** The Action's own version, from the package.json at the root of its checkout. */
function actionVersion(actionRoot: string): string {
  try {
    const version = (
      JSON.parse(readFileSync(join(actionRoot, "package.json"), "utf8")) as {
        version?: unknown;
      }
    ).version;
    return typeof version === "string" ? version : "";
  } catch {
    return "";
  }
}

/**
 * Whether the step fails for this verdict. A run with nothing to scan (no verdict) never fails;
 * {@link gateVerdict} gives one to a run that was pointed at a directory and found nothing there.
 */
export function failsStep(verdict: FindingsGateRun["verdict"], failOn: ActionFailOn): boolean {
  if (verdict === undefined || failOn === "never") return false;
  if (verdict === "fail") return true;
  return verdict === "inconclusive" && failOn === "inconclusive";
}

/**
 * The SARIF file name for this step. The runner names each step of a job (`GITHUB_ACTION`: its
 * `id`, else a generated name that is unique within the job), so two steps of one job (two
 * directories, two flavors) write two files and each step's `findings-sarif-path` points at its
 * own report. Without the variable the name is plain `arkwarden.sarif`.
 */
export function sarifFileFor(env: NodeJS.ProcessEnv): string {
  const step = (env.GITHUB_ACTION ?? "")
    .replace(/[^A-Za-z0-9_.-]+/g, "_")
    .replace(/^[._-]+/, "")
    .slice(0, 64);
  return step === "" ? SARIF_FILE : `${PRODUCT_SLUG}-${step}.sarif`;
}

/** The directory to scan: `working-directory` resolved inside the workspace, or an error. */
export function scanDirectory(workspace: string, workingDirectory: string): string {
  if (isAbsolute(workingDirectory)) {
    throw new Error("working-directory must be relative to the workspace");
  }
  const root = realpathSync(workspace);
  const target = resolve(root, workingDirectory);
  if (!existsSync(target) || !statSync(target).isDirectory()) {
    throw new Error(`working-directory ${workingDirectory} is not a directory in the workspace`);
  }
  const real = realpathSync(target);
  if (real !== root && !real.startsWith(root + sep)) {
    throw new Error(`working-directory ${workingDirectory} resolves outside the workspace`);
  }
  return real;
}

function headCommit(cwd: string): string | undefined {
  const r = runProcess("git", ["rev-parse", "--verify", "HEAD^{commit}"], cwd);
  const sha = r.stdout.trim();
  return r.status === 0 && sha !== "" ? sha : undefined;
}

/** One line of counts, the same on every run whatever the visibility. */
function countsLine(run: FindingsGateRun): string {
  const open = countBySeverity(run.open);
  const bySeverity = SEVERITIES.filter((s) => open[s] > 0).map((s) => `${open[s]} ${s}`);
  return [
    verdictLine(run),
    `open: ${run.open.length}${bySeverity.length > 0 ? ` (${bySeverity.join(", ")})` : ""}`,
    `new: ${run.newConcerns.length}, new high or critical: ${run.gating.length}`,
    `suppressed: ${run.concerns.length - run.open.length}, coverage gaps: ${run.gaps.length}`,
  ].join("\n");
}

const SEE_SARIF =
  "They are all in the SARIF file (`findings-sarif-path`); set `details: full` to name them in the summary and annotations.";

/** What the job summary says when it does not name every finding. */
function withheldNote(detail: Exclude<FindingDetail, "all">, run: FindingsGateRun): string {
  if (detail === "none")
    return `The findings are not named here (\`details: counts\`). ${SEE_SARIF}`;
  if (!run.reviewed && !run.hasBaseline) {
    return (
      "This repository is public (or its visibility is unknown), and there is no baseline or base " +
      `to tell what this change introduced, so the findings are not named here. ${SEE_SARIF}`
    );
  }
  return (
    "This repository is public (or its visibility is unknown), so only the new findings " +
    "(`findings-new-count`: introduced by the change, or not in the baseline) are named here; the " +
    `rest, the suppressed ones and the coverage gaps are counted. ${SEE_SARIF}`
  );
}

function annotateFindings(
  wf: Workflow,
  run: FindingsGateRun,
  concerns: readonly Concern[],
  workspace: string,
  cwd: string,
): void {
  const gating = new Set(run.gating.map((c) => c.id));
  for (const c of concerns.slice(0, MAX_ANNOTATIONS)) {
    const file = relative(workspace, join(cwd, c.location.file)).split(sep).join("/");
    wf.annotate({
      level: gating.has(c.id) ? "error" : "warning",
      title: neutralizeCapped(`${c.severity}: ${c.rule_id}`, 200),
      // the same redaction the report and the SARIF apply: a message can quote a secret
      message: neutralizeCapped(redactSecrets(c.evidence), 1000),
      ...(file.startsWith("..") ? {} : { file }),
      ...(c.location.line ? { line: c.location.line } : {}),
    });
  }
  if (concerns.length > MAX_ANNOTATIONS) {
    wf.annotate({
      level: "notice",
      message: `${concerns.length - MAX_ANNOTATIONS} more new findings are in the SARIF file`,
    });
  }
}

/**
 * The verdict the step is judged by. A run that scanned nothing has none, unless the workflow
 * named the directory (`working-directory` other than the workspace): then Terraform that moved
 * out from under it must not pass as a clean scan, so the gate is `inconclusive`.
 */
function gateVerdict(run: FindingsGateRun, nothingScannedIsInconclusive: boolean) {
  if (run.scanned) return run.verdict;
  return nothingScannedIsInconclusive ? "inconclusive" : undefined;
}

/** The annotation level for a verdict: a gate that failed is an error, one that did not look a warning. */
function verdictLevel(verdict: FindingsGateRun["verdict"]): Annotation["level"] {
  if (verdict === "fail") return "error";
  return verdict === "inconclusive" ? "warning" : "notice";
}

function setOutputs(
  wf: Workflow,
  run: FindingsGateRun,
  sarifPath: string | undefined,
  nothingScannedIsInconclusive: boolean,
): void {
  if (!run.scanned) {
    if (!nothingScannedIsInconclusive) return;
    wf.setOutput("findings-gate", "inconclusive");
    wf.setOutput("findings-count", "0");
    wf.setOutput("findings-new-count", "0");
    wf.setOutput("findings-required-count", "0");
    return;
  }
  wf.setOutput("findings-gate", run.verdict ?? "inconclusive");
  if (run.failed) return;
  wf.setOutput("findings-count", String(run.open.length));
  wf.setOutput("findings-new-count", String(run.newConcerns.length));
  wf.setOutput("findings-required-count", "0");
  if (sarifPath) wf.setOutput("findings-sarif-path", sarifPath);
}

/** Run the Action. Resolves with the process exit code; never throws. */
export async function runAction(deps: ActionDeps): Promise<number> {
  const { env } = deps;
  const wf = new Workflow(env, deps.stdout);
  let inputs: ActionInputs;
  let workspace: string;
  let cwd: string;
  try {
    inputs = readInputs(env);
    workspace = realpathSync(env.GITHUB_WORKSPACE || process.cwd());
    cwd = scanDirectory(workspace, inputs.workingDirectory);
  } catch (error) {
    wf.annotate({ level: "error", message: errorMessage(error) });
    return 1;
  }

  const payload: Payload = readPayload(env.GITHUB_EVENT_PATH);
  const visibility = visibilityOf(payload);
  const detail = findingDetail(visibility, inputs.details);
  const details = detail === "all";
  wf.info(
    `repository visibility: ${visibility}; findings ${
      details
        ? "named"
        : detail === "introduced"
          ? "named only where this change introduces them, the rest counted,"
          : "counted only"
    } in the summary and annotations`,
  );

  if (inputs.installTools) {
    try {
      const bin = await (deps.install ?? installTools)({
        // Not under RUNNER_TEMP or the checkout: the sandboxed shell may write there, so the
        // scan refuses to run a program it finds in them (engineProgram)
        root: join(env.RUNNER_TOOL_CACHE || tmpdir(), "arkwarden-scan-tools"),
        flavor: inputs.flavor,
        actionRoot: deps.actionRoot,
        platform: deps.platform ?? process.platform,
        arch: deps.arch ?? process.arch,
        env,
      });
      (deps.setEnv ?? setEnvVar)("PATH", [bin, env.PATH].filter(Boolean).join(delimiter));
      // the scan runs these, not a copy of the same program the runner image has in /usr/bin
      preferInstalledTools(bin);
      wf.info(`scanners installed in ${bin}`);
    } catch (error) {
      wf.annotate({ level: "error", message: `install-tools: ${errorMessage(error)}` });
      return 1;
    }
  }

  const pr = pullRequestOf(env.GITHUB_EVENT_NAME, payload);
  let review: { baseSha: string; headSha: string } | undefined;
  if (inputs.baseline === "pull-request" && pr) {
    const headSha = headCommit(cwd) ?? pr.headSha;
    if (!headSha) {
      wf.annotate({ level: "error", message: "baseline: pull-request needs a git checkout" });
      return 1;
    }
    review = { baseSha: pr.baseSha, headSha };
    wf.info(
      `judging only the findings pull request #${pr.number} introduces against ${pr.baseRef}`,
    );
  }
  // a merge queue run: the group's head is the base plus what the queue merges, so the base to
  // compare with is the group's parent commit, which is not the branch's tip behind another group
  const group = parseMergeGroupEvent(env.GITHUB_EVENT_NAME, payload);
  if (inputs.baseline === "pull-request" && group) {
    const headSha = headCommit(cwd) ?? group.headSha;
    if (!headSha) {
      wf.annotate({ level: "error", message: "baseline: pull-request needs a git checkout" });
      return 1;
    }
    review = { baseSha: group.baseSha, headSha };
    wf.info(
      `judging only the findings the merge group introduces against ${group.baseRef} at ${group.baseSha.slice(0, 12)}`,
    );
  }

  // The base fetch's credential. It sits in this process's env under a name only that fetch reads,
  // and every scanner and Terraform process gets an env without it (names ending in _TOKEN are
  // stripped), so nothing the scanned tree can run sees it, on any trigger.
  if (inputs.token) (deps.setEnv ?? setEnvVar)(BASE_FETCH_TOKEN_ENV, inputs.token);

  // scanner chatter goes to stderr, where the guard decides what reaches the log
  setLogSink("stderr");
  const guard = (deps.guard ?? guardActionStdio)(details ? "neutralise" : "withhold");
  let run: FindingsGateRun;
  try {
    const reason = untrustedReason(inputs.trustTree, env.GITHUB_EVENT_NAME, payload);
    if (reason) markTreeUntrusted(reason);
    run = await runFindingsGate(
      {
        cwd,
        flavor: inputs.flavor,
        env,
        ignoreBaseline: inputs.baseline === "none",
        review,
        countsOnly: !details,
      },
      deps.scan,
    );
  } finally {
    guard.restore();
  }
  if (!details && guard.withheld() > 0) {
    wf.info(
      "the scanners' own log lines were withheld (public repository); set details: full to show them",
    );
  }

  let sarifPath: string | undefined;
  if (run.scanned && run.sarif) {
    const sarifFile = sarifFileFor(env);
    sarifPath = join(workspace, sarifFile);
    try {
      writeHarnessFile(sarifPath, `${JSON.stringify(run.sarif, null, 2)}\n`, 0o644, workspace);
    } catch (error) {
      wf.annotate({
        level: "error",
        message: `could not write ${sarifFile}: ${errorMessage(error)}`,
      });
      return 1;
    }
  }

  // a directory the workflow named that holds no Terraform: nothing was checked, which is not a pass
  const namedDirectory = cwd !== workspace;
  const nothingScanned = !run.scanned && namedDirectory;
  setOutputs(wf, run, sarifPath, nothingScanned);
  if (nothingScanned) {
    wf.annotate({
      level: "warning",
      message: `nothing was scanned: no Terraform in working-directory ${inputs.workingDirectory}, so the gate is inconclusive`,
    });
  }
  wf.info(countsLine(run));
  wf.summary(
    renderMarkdown(
      run,
      detail === "all"
        ? { details: true }
        : {
            details: false,
            nameIntroduced: detail === "introduced",
            withheldNote: withheldNote(detail, run),
          },
    ),
  );
  const introduced = detail === "introduced" ? introducedFindings(run) : [];
  if (details) annotateFindings(wf, run, run.newConcerns, workspace, cwd);
  else if (introduced.length > 0) annotateFindings(wf, run, introduced, workspace, cwd);
  // A gate that did not look is a warning whatever else is annotated: this annotation says the check
  // did not cover everything, and with fail-on: fail it is all that does (the step stays green).
  if (run.scanned && (!(details || introduced.length > 0) || run.verdict === "inconclusive")) {
    // a scan that never started because its settings could not be read says why and how to fix it
    const why = run.settingsError ? ` — ${run.settingsError}` : "";
    wf.annotate({ level: verdictLevel(run.verdict), message: `${verdictLine(run)}${why}` });
  }

  if (inputs.cloud) {
    await (deps.report ?? reportToCloud)(
      {
        run,
        env,
        payload,
        apiToken: inputs.apiToken,
        workspace,
        cwd,
        sha: headCommit(cwd) ?? env.GITHUB_SHA,
        version: actionVersion(deps.actionRoot),
      },
      wf,
    );
  }

  const verdict = gateVerdict(run, nothingScanned);
  if (!failsStep(verdict, inputs.failOn)) return 0;
  wf.info(`failing the step: the gate is ${verdict} and fail-on is ${inputs.failOn}`);
  return 1;
}
