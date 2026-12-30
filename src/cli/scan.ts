// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `arkwarden-scan [dir]`: the findings gate as a command, for any CI system or a terminal.
 * No model, no token, no network beyond what the scanners themselves fetch, and no writes
 * unless `--sarif` or `--write-baseline` asks for one file.
 *
 * **Exit codes are the product**, and a pipeline must be able to tell them apart:
 *
 *   0  the gate passed (or `--fail-on` lets this verdict through)
 *   1  the gate failed: a new high or critical finding
 *   2  no verdict: bad flags, an unreadable directory or base, or a scan that did not cover
 *      everything (an enabled scanner that did not run, a root that was not validated)
 *
 * "The gate failed you" and "the gate could not run" are never the same code, or a broken
 * invocation would read as a clean tree.
 */

import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { errorMessage } from "@arkwarden/core/errors";
import arg from "arg";
import { readPayload, type Visibility, visibilityOf } from "#src/action/event";
import { DETAILS, type Details } from "#src/action/inputs";
import { type FindingDetail, findingDetail } from "#src/action/privacy";
import { guardActionStdio } from "#src/action/stdio";
import { BASELINE_FILE, CLI_BIN } from "#src/brand";
import {
  emptySarif,
  type FindingsGateRun,
  type GateScan,
  type GateVerdict,
  runFindingsGate,
} from "#src/gate/findingsGate";
import { FLAVORS, isFlavor } from "#src/gate/flavor";
import { renderJson, renderMarkdown, verdictLine } from "#src/gate/report";
import {
  azureDevOpsProjectVisibility,
  reportGateToAzureDevOps,
} from "#src/host/azureDevOps/gateReport";
import { AzureDevOpsLog } from "#src/host/azureDevOps/log";
import { guardStdio, type StdioGuard } from "#src/host/azureDevOps/stdio";
import { detectHost } from "#src/host/detect";
import { gitlabProjectVisibility, reportGateToGitLab } from "#src/host/gitlab/gateReport";
import { guardGitLabStdio } from "#src/host/gitlab/stdio";
import type { GitHostKind } from "#src/host/types";
import { writeBaseline } from "#src/mcp/terraform/baseline";
import { run as runProcess } from "#src/mcp/terraform/subprocess";
import { applyLocalTreeTrust } from "#src/mcp/terraform/treeTrust";
import { SEVERITIES, type Severity } from "#src/mcp/terraform/types";
import { resolveBaseCommitRef } from "#src/utils/config/baseRefRead";
import { gateBaseRef, recordCheckedOutPrBase } from "#src/utils/config/gateBaseRef";
import { setLogSink } from "#src/utils/log";
import { liveEnv } from "#src/utils/processEnv";
import { writeTreeFile } from "#src/utils/treeFile";

export const EXIT = { OK: 0, GATE_FAILED: 1, NO_VERDICT: 2 } as const;

const FORMATS = ["markdown", "json", "sarif"] as const;

/** Which verdicts stop the build: the default stops on both, as a gate that did not look must. */
const FAIL_ON = ["inconclusive", "fail", "never"] as const;
export type FailOn = (typeof FAIL_ON)[number];

const REPORT_TARGETS = ["azure-devops", "gitlab"] as const;
type ReportTarget = (typeof REPORT_TARGETS)[number];
const REPORT_NAMES: Readonly<Record<ReportTarget, string>> = {
  "azure-devops": "Azure DevOps",
  gitlab: "GitLab",
};

const oneOf = <T extends string>(list: readonly T[], value: string): value is T =>
  (list as readonly string[]).includes(value);

const SEE_SARIF = "They are all in the SARIF file (`--sarif`); pass `--details full` to name them.";

/** What the report says when it does not name every finding. */
function withheldNote(detail: Exclude<FindingDetail, "all">, run: FindingsGateRun): string {
  if (detail === "none")
    return `The findings are not named here (\`--details counts\`). ${SEE_SARIF}`;
  if (!run.reviewed && !run.hasBaseline) {
    return (
      "This project is public (or its visibility could not be read), and there is no baseline or " +
      `base to tell what this change introduced, so the findings are not named here. ${SEE_SARIF}`
    );
  }
  return (
    "This project is public (or its visibility could not be read), so only the new findings " +
    "(introduced by the change, or not in the baseline) are named here; the rest, the suppressed " +
    `ones and the coverage gaps are counted. ${SEE_SARIF}`
  );
}

/**
 * The verdict a run stands for once `--fail-on` is applied: what the exit code says and what
 * `--report-to` posts. A verdict `--fail-on` lets through is a pass. A run that scanned nothing
 * has no verdict of its own and counts as inconclusive: a tree that was not looked at is not clean.
 */
export function effectiveVerdict(verdict: GateVerdict | undefined, failOn: FailOn): GateVerdict {
  const judged = verdict ?? "inconclusive";
  if (judged === "fail" && failOn !== "never") return "fail";
  if (judged === "inconclusive" && failOn === "inconclusive") return "inconclusive";
  return "pass";
}

export function exitCodeOf(verdict: GateVerdict): number {
  if (verdict === "fail") return EXIT.GATE_FAILED;
  return verdict === "inconclusive" ? EXIT.NO_VERDICT : EXIT.OK;
}

/** Replaced with the package's version when `scripts/build-cli.mjs` bundles the command. */
declare const __ARKWARDEN_SCAN_VERSION__: string | undefined;

function packageVersion(): string {
  // a bundle has no package.json beside it, so its build writes the version in
  if (typeof __ARKWARDEN_SCAN_VERSION__ === "string") return __ARKWARDEN_SCAN_VERSION__;
  try {
    const raw = readFileSync(new URL("../../package.json", import.meta.url), "utf8");
    const version = (JSON.parse(raw) as { version?: unknown }).version;
    return typeof version === "string" ? version : "unknown";
  } catch {
    return "unknown";
  }
}

export function usage(prog: string = CLI_BIN): string {
  return `usage: ${prog} [dir] [options]

Scans a Terraform tree with the deterministic scanners (Terraform fmt and validate, Trivy,
Checkov, the native rules; TFLint and Betterleaks with --flavor full), judges the findings and
exits on the verdict. No model and no account. Only static scanners run unless --trust-tree
says the directory is your own code.

The gate fails on a new high or critical finding: one not in ${BASELINE_FILE}
(every open finding when there is no baseline), or, with --base, one the change introduced.

exit codes:
  0  the gate passed
  1  the gate failed
  2  no verdict: bad flags, an unreadable directory or base, no Terraform to scan, or a scan
     that did not cover everything (an enabled scanner that did not run, a root that was not
     validated)

options:
  --cwd <dir>                 directory to scan (default: [dir] or the current directory)
  --format <fmt>              what stdout carries: markdown (default) | json | sarif
  --sarif <path>              also write the SARIF 2.1.0 report to <path>
  --flavor <name>             scanner set: default | full (adds TFLint, and Betterleaks with --base)
  --tools-enabled <list>      scanner selection after the flavor (e.g. --tools-enabled=-trivy;
                              a list starting with "-" needs the "=")
  --tools-network <policy>    what each scanner may reach (e.g. "terraform=open")
  --severity-threshold <sev>  lowest severity reported (${SEVERITIES.join("|")}, default low)
  --fail-on <verdict>         inconclusive (default: exit 1 on fail, 2 on inconclusive)
                              | fail (an inconclusive scan exits 0, with a warning) | never
  --allow-missing-scanners    the same as --fail-on fail
  --base <branch>             review the checkout as a change onto origin/<branch>: scan the
                              base too, judge only what the change introduced, and take the
                              baseline, suppressions and settings from the base
  --trust-tree                the directory is your own code: run terraform init and validate
                              (which load the providers it names) and use its scanner config.
                              Without it validate does not run, so the verdict is inconclusive
  --write-baseline            write ${BASELINE_FILE} from this scan and exit 0, so the
                              gate judges only findings added after it (keeps a ledger of
                              findings resolved since the last write)
  --report-to <host>          azure-devops: set the findings_gate output, attach the report and,
                              on a pull request, post the arkwarden/findings-gate status and a
                              summary thread (needs SYSTEM_ACCESSTOKEN mapped on the step)
                              gitlab: write the findings_gate output (arkwarden.env) and the
                              report and, on a merge request pipeline, post a summary thread
                              (needs ARKWARDEN_GITLAB_TOKEN, a masked CI/CD variable)
  --details <level>           what the output says about the findings: auto (default) names
                              them in a terminal and, on a CI host (GitHub Actions, GitLab CI,
                              Azure Pipelines), on a private or internal project; on a public
                              one, or one whose visibility cannot be read, it names only the
                              new findings (introduced with --base, or not in the baseline)
                              and counts the rest; with --report-to the report and the thread
                              follow it too | counts (count all) | full (name all)
  -q, --quiet                 print only the verdict line
  -v, --version               print the version
  -h, --help                  show this help

examples:
  ${prog} --trust-tree                         # gate the current directory
  ${prog} ./infra --trust-tree --sarif arkwarden.sarif
  ${prog} --trust-tree --base main             # judge only what this branch adds
  ${prog} --trust-tree --write-baseline        # accept today's findings
  ${prog} --format json | jq .verdict
`;
}

function parse(args: string[]) {
  return arg(
    {
      "--help": Boolean,
      "--version": Boolean,
      "--cwd": String,
      "--format": String,
      "--sarif": String,
      "--flavor": String,
      "--tools-enabled": String,
      "--tools-network": String,
      "--severity-threshold": String,
      "--fail-on": String,
      "--allow-missing-scanners": Boolean,
      "--base": String,
      "--trust-tree": Boolean,
      "--write-baseline": Boolean,
      "--report-to": String,
      "--details": String,
      "--quiet": Boolean,
      "-h": "--help",
      "-v": "--version",
      "-q": "--quiet",
    },
    { argv: args },
  );
}

export interface ScanCliParams {
  args: string[];
  prog?: string;
}

export interface ScanCliDeps {
  /** the gate's scan; tests pass a double */
  scan?: GateScan;
}

/** Run the command; resolves to the exit code. Output goes to `console`. */
export async function runScanCli(params: ScanCliParams, deps: ScanCliDeps = {}): Promise<number> {
  const guard: { current?: StdioGuard } = {};
  // No `finally`: an error thrown out of the run is printed by the caller, and its text can come
  // from the tree, so the guard stays on until the process exits (it flushes then).
  const code = await runScan(params, deps, guard);
  guard.current?.restore();
  return code;
}

function usageError(message: string, prog: string): number {
  console.error(`${message}\n`);
  console.error(usage(prog));
  return EXIT.NO_VERDICT;
}

async function runScan(
  params: ScanCliParams,
  deps: ScanCliDeps,
  guard: { current?: StdioGuard },
): Promise<number> {
  const prog = params.prog ?? CLI_BIN;
  let parsed: ReturnType<typeof parse>;
  try {
    parsed = parse(params.args);
  } catch (error) {
    return usageError(errorMessage(error), prog);
  }
  if (parsed["--help"]) {
    console.log(usage(prog));
    return EXIT.OK;
  }
  if (parsed["--version"]) {
    console.log(packageVersion());
    return EXIT.OK;
  }

  // `scan ./infra` and `scan --cwd ./infra` are the same thing; disagreeing is a usage error
  // rather than a silent pick.
  const positional = parsed._[0];
  if (parsed._.length > 1) {
    return usageError(`unexpected arguments: ${parsed._.join(" ")}`, prog);
  }
  if (parsed["--cwd"] && positional && parsed["--cwd"] !== positional) {
    return usageError(
      `--cwd (${parsed["--cwd"]}) and the directory argument (${positional}) disagree: pass one`,
      prog,
    );
  }
  const rawCwd = parsed["--cwd"] ?? positional;
  const cwd = rawCwd
    ? isAbsolute(rawCwd)
      ? rawCwd
      : resolve(process.cwd(), rawCwd)
    : process.cwd();
  if (!existsSync(cwd) || !statSync(cwd).isDirectory()) {
    console.error(`${prog}: not a directory: ${cwd}`);
    return EXIT.NO_VERDICT;
  }

  const format = parsed["--format"] ?? "markdown";
  if (!oneOf(FORMATS, format)) {
    return usageError(`invalid --format: ${format} (expected ${FORMATS.join("|")})`, prog);
  }
  const severity = parsed["--severity-threshold"];
  if (severity !== undefined && !oneOf<Severity>(SEVERITIES, severity)) {
    return usageError(
      `invalid --severity-threshold: ${severity} (expected ${SEVERITIES.join("|")})`,
      prog,
    );
  }
  const flavor = parsed["--flavor"] ?? "default";
  if (!isFlavor(flavor)) {
    return usageError(`invalid --flavor: ${flavor} (expected ${FLAVORS.join("|")})`, prog);
  }
  let failOn: FailOn = "inconclusive";
  const failOnRaw = parsed["--fail-on"];
  if (failOnRaw !== undefined) {
    if (!oneOf(FAIL_ON, failOnRaw)) {
      return usageError(`invalid --fail-on: ${failOnRaw} (expected ${FAIL_ON.join("|")})`, prog);
    }
    failOn = failOnRaw;
  }
  if (parsed["--allow-missing-scanners"]) {
    if (failOnRaw === "inconclusive") {
      return usageError("--allow-missing-scanners contradicts --fail-on inconclusive", prog);
    }
    if (failOnRaw === undefined) failOn = "fail";
  }

  const writingBaseline = parsed["--write-baseline"] === true;
  const base = parsed["--base"];
  const reportTo = parsed["--report-to"];
  if (reportTo !== undefined) {
    if (!oneOf(REPORT_TARGETS, reportTo)) {
      return usageError(
        `invalid --report-to: ${reportTo} (expected ${REPORT_TARGETS.join("|")})`,
        prog,
      );
    }
    // The pipeline reads logging commands from stdout, which would break a JSON or SARIF
    // document there; and a baseline write is not a verdict.
    if (format !== "markdown" || writingBaseline) {
      return usageError(
        "--report-to cannot be combined with --format json, --format sarif or --write-baseline",
        prog,
      );
    }
  }
  const detailsRaw = parsed["--details"];
  if (detailsRaw !== undefined) {
    if (!oneOf<Details>(DETAILS, detailsRaw)) {
      return usageError(`invalid --details: ${detailsRaw} (expected ${DETAILS.join("|")})`, prog);
    }
  }
  if (writingBaseline) {
    // A baseline write is a full snapshot: every earlier key this scan does not see moves into
    // the resolved ledger. A narrowed scan would record findings it never looked for as fixed.
    if (severity !== undefined && severity !== "info") {
      return usageError(
        `--write-baseline records every finding, so it cannot be combined with --severity-threshold ${severity}`,
        prog,
      );
    }
    if (base !== undefined) {
      return usageError("--write-baseline cannot be combined with --base", prog);
    }
  }

  // Azure Pipelines acts on a `##vso[` or `##[` anywhere in a line of the step's output, and the
  // scanned tree controls much of what this command prints (paths, messages, scanner output). So
  // on that agent every write to stdout and stderr is neutralised, and only the logging commands
  // built below are let through. GitLab's runner acts on one control sequence (a collapsible
  // section marker), which the same kind of guard removes. GitHub's runner reads workflow
  // commands from both streams, so there the lines are neutralised too.
  const reportHost = reportTo ?? detectHost(liveEnv());
  if (reportHost === "gitlab") guard.current = guardGitLabStdio();
  else if (reportTo !== undefined || reportHost === "azure-devops") guard.current = guardStdio();
  else if (reportHost === "github") guard.current = guardGitHubStdio();
  const trusted = guard.current;

  // stdout carries the report (a caller may pipe it to jq), so scanner chatter goes to stderr
  setLogSink("stderr");
  applyLocalTreeTrust({ trustTree: parsed["--trust-tree"] === true, surface: CLI_BIN });

  let review: { baseSha: string; headSha: string } | undefined;
  if (base !== undefined) {
    const ciBase = gateBaseRef(liveEnv());
    if (ciBase !== undefined && ciBase !== base) {
      console.error(
        `${prog}: --base ${base} disagrees with the base branch the CI run names (${ciBase})`,
      );
      return EXIT.NO_VERDICT;
    }
    // the base, not the change, is where the baseline, suppressions and settings come from
    recordCheckedOutPrBase(base);
    try {
      const baseSha = resolveBaseCommitRef(cwd, base);
      const head = runProcess("git", ["rev-parse", "--verify", "HEAD^{commit}"], cwd);
      const headSha = head.stdout.trim();
      if (!baseSha || head.status !== 0 || headSha === "") {
        console.error(`${prog}: --base ${base}: the base or HEAD does not resolve to a commit`);
        return EXIT.NO_VERDICT;
      }
      review = { baseSha, headSha };
    } catch (error) {
      console.error(`${prog}: --base ${base}: ${errorMessage(error)}`);
      return EXIT.NO_VERDICT;
    }
  }

  // A CI job's log, and with --report-to its summary and the pull or merge request, can be read by
  // anyone on a public project. There, and where the visibility cannot be read, all of them name
  // only the findings the baseline or the base comparison shows are new, and count the rest,
  // unless --details says otherwise; a terminal shows them all.
  // Learned before the scan, whose own log lines (a suppression the change adds) count too. The
  // exit code, the outputs and the SARIF file do not change with it.
  const detail = findingDetail(
    await readerVisibility(reportHost, liveEnv()),
    (detailsRaw as Details | undefined) ?? "auto",
  );
  // every finding, every gap and everything the scanners print; otherwise counts, with the new
  // findings named where the visibility allows it
  const named = detail === "all";

  // what the scanners print names files, rules and resources: on a counts-only run it is withheld
  const quiet = named ? undefined : guardActionStdio("withhold");
  let run: FindingsGateRun;
  try {
    run = await runFindingsGate(
      {
        cwd,
        // a baseline write takes the lowest threshold, for the reason given above; otherwise an
        // unset flag leaves it to .arkwarden.yml, then low
        severityThreshold:
          (severity as Severity | undefined) ?? (writingBaseline ? "info" : undefined),
        flavor,
        toolsEnabled: parsed["--tools-enabled"],
        toolsNetwork: parsed["--tools-network"],
        review,
        countsOnly: !named,
      },
      deps.scan,
    );
  } finally {
    quiet?.restore();
  }
  if (quiet && quiet.withheld() > 0) {
    console.error(
      `${prog}: the scanners' own log lines were withheld, as they can name findings; pass --details full to show them`,
    );
  }

  if (writingBaseline) return writeBaselineFrom(run, cwd, prog, named);

  const sarifPath = parsed["--sarif"];
  if (sarifPath !== undefined) {
    // a file even when nothing was scanned, so a step that uploads it finds one
    try {
      writeTreeFile(
        resolve(process.cwd(), sarifPath),
        `${JSON.stringify(run.sarif ?? emptySarif(), null, 2)}\n`,
        cwd,
      );
    } catch (error) {
      console.error(`${prog}: could not write the SARIF report: ${errorMessage(error)}`);
      return EXIT.NO_VERDICT;
    }
  }

  const markdown = renderMarkdown(
    run,
    detail === "all"
      ? { details: true }
      : {
          details: false,
          nameIntroduced: detail === "introduced",
          withheldNote: withheldNote(detail, run),
        },
  );

  if (format === "json") process.stdout.write(renderJson(run));
  else if (format === "sarif") {
    process.stdout.write(`${JSON.stringify(run.sarif ?? emptySarif(), null, 2)}\n`);
  } else if (parsed["--quiet"]) console.log(verdictLine(run));
  else console.log(markdown);

  const verdict = effectiveVerdict(run.verdict, failOn);
  if (reportTo !== undefined) {
    const gate = {
      verdict,
      posture: run.band,
      concerns: run.open.length,
      line: verdictLine(run),
      markdown,
    };
    try {
      if (reportTo === "gitlab") {
        await reportGateToGitLab(gate, { env: liveEnv() });
      } else {
        await reportGateToAzureDevOps(gate, {
          env: liveEnv(),
          log: new AzureDevOpsLog(trusted ? (line) => trusted.trusted(line) : undefined),
        });
      }
    } catch (error) {
      // A passing gate whose result never reached the pull request has not passed. A failed
      // gate still exits 1: that is the stronger signal.
      console.error(
        `${prog}: could not report to ${REPORT_NAMES[reportTo]}: ${errorMessage(error)}`,
      );
      if (verdict !== "fail") return EXIT.NO_VERDICT;
    }
  }

  // the reasons go to stderr, so a JSON or SARIF stdout stays parseable
  if (!run.scanned) {
    console.error(
      `${prog}: no Terraform found in ${cwd}, nothing scanned${
        verdict === "inconclusive"
          ? " — so the gate is inconclusive. Point it at the Terraform directory, or pass --fail-on fail to accept it"
          : ""
      }`,
    );
  }
  if (run.verdict === "inconclusive") {
    // a gap can name a root or quote a scanner's error about a file
    const gaps = named ? run.gaps.join("; ") : `${gapCount(run.gaps)} (not named: see --details)`;
    if (verdict === "inconclusive") {
      console.error(
        `${prog}: ${gaps} — so a clean result cannot be trusted. Install what is missing, ` +
          "pass --trust-tree for your own code, or pass --fail-on fail to accept the gap",
      );
    } else {
      console.error(
        `${prog}: warning — ${gaps}; the result does not cover what that would have checked`,
      );
    }
  }
  if (verdict === "fail") {
    console.error(`\n${verdictLine(run)} — failing the gate (--fail-on ${failOn})`);
  }
  return exitCodeOf(verdict);
}

const gapCount = (gaps: readonly string[]): string =>
  `${gaps.length} coverage gap${gaps.length === 1 ? "" : "s"}`;

/**
 * Who can read what this command prints, as a visibility: the project's on a CI host (GitHub's
 * from the event, GitLab's and Azure DevOps's as `--report-to` reads them), and `private` on a
 * terminal, which only its user reads. A CI visibility that cannot be learned, and a CI host
 * whose visibility is not read (Bitbucket Pipelines), is `public`.
 */
async function readerVisibility(
  host: GitHostKind | undefined,
  env: NodeJS.ProcessEnv,
): Promise<Visibility> {
  switch (host) {
    case undefined:
      return "private";
    case "github":
      return visibilityOf(readPayload(env.GITHUB_EVENT_PATH));
    case "gitlab":
      return (await gitlabProjectVisibility(env)) ?? "public";
    case "azure-devops":
      return (await azureDevOpsProjectVisibility(env)) ?? "public";
    default:
      return "public";
  }
}

/**
 * GitHub's runner reads workflow commands from a step's stdout and stderr: a line that starts
 * with `::`, or the legacy `##[` anywhere in a line. The report and the reasons this command
 * prints carry paths, messages and root names from the tree, so on that runner every line is
 * neutralised on its way out, as the Action does. Like the other guards it stays on until the
 * process exits when a run throws.
 */
function guardGitHubStdio(): StdioGuard {
  const inner = guardActionStdio("neutralise");
  const restore = (): void => {
    process.off("exit", restore);
    inner.restore();
  };
  process.on("exit", restore);
  return { trusted: (line) => inner.trusted(`${line}\n`), restore };
}

/** `--write-baseline`: accept the scan's findings. The gate does not apply to it. */
function writeBaselineFrom(
  run: FindingsGateRun,
  cwd: string,
  prog: string,
  named: boolean,
): number {
  if (!run.scanned) {
    console.error(`${prog}: no Terraform found in ${cwd}, so there is no baseline to write`);
    return EXIT.NO_VERDICT;
  }
  if (run.failed || run.gaps.length > 0) {
    console.error(
      `${prog}: not writing ${BASELINE_FILE} — ${named ? run.gaps.join("; ") : gapCount(run.gaps)}; ` +
        "the baseline would record what was not checked as resolved",
    );
    return EXIT.NO_VERDICT;
  }
  try {
    // the open findings only: one a waiver hides is not accepted, so when the waiver lapses the
    // finding is new again instead of already in the baseline
    const written = writeBaseline(cwd, run.open, new Date().toISOString().slice(0, 10));
    console.log(
      `${prog}: wrote ${BASELINE_FILE} — ${written.keys.length} accepted, ` +
        `${written.resolved?.length ?? 0} in the resolved ledger`,
    );
    return EXIT.OK;
  } catch (error) {
    console.error(`${prog}: could not write ${BASELINE_FILE}: ${errorMessage(error)}`);
    return EXIT.NO_VERDICT;
  }
}
