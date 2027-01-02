// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync } from "node:fs";
import { posix } from "node:path";
import { walkFilesBySuffix, walkFilesBySuffixDetailed } from "#src/mcp/modules";
import { completeRange, fetchCommit, hasCommit, mergeBaseOf } from "#src/mcp/terraform/baseHistory";
import { loadBaselineForRun, loadResolvedLedger } from "#src/mcp/terraform/baseline";
import { checkOutDetached, relativeToScanDir, scanPrefix } from "#src/mcp/terraform/gitScope";
import { initArtefacts, removeNewInitArtefacts } from "#src/mcp/terraform/initArtefacts";
import { lineageResolver, repoFileReader } from "#src/mcp/terraform/lineage";
import type { PlanFile } from "#src/mcp/terraform/plan";
import { annotateConcerns, inChangedFiles } from "#src/mcp/terraform/reportedConcerns";
import type { ScanContext, ScanPayload } from "#src/mcp/terraform/scanContext";
import {
  coverageGaps,
  incompleteSources,
  ranOnOneSide,
  ranSet,
} from "#src/mcp/terraform/scanCoverage";
import {
  computeScanDelta,
  declaredAddresses,
  declaredJsonAddresses,
  type GateDelta,
  localModuleSources,
  type MovedBlock,
  parseMovedBlocks,
  repetitions,
} from "#src/mcp/terraform/scanDelta";
import { runScannersCached } from "#src/mcp/terraform/scannerCache";
import {
  changedTerraformFiles,
  initFailures,
  type RunScannersOptions,
  runScanners,
} from "#src/mcp/terraform/scanners";
import { scanAddedSecrets } from "#src/mcp/terraform/secretScan";
import { run } from "#src/mcp/terraform/subprocess";
import { readSuppliedPlan } from "#src/mcp/terraform/suppliedPlan";
import {
  applySuppressionReview,
  reviewScannerSuppressions,
} from "#src/mcp/terraform/suppressionReview";
import {
  inlineAcceptedForRun,
  inlineDirectiveKey,
  inlineDirectivesOf,
  type Suppression,
} from "#src/mcp/terraform/suppressions";
import {
  isOutsideScanDir,
  scopeFor,
  type TreeLayout,
  treeLayout,
} from "#src/mcp/terraform/treeLayout";
import {
  type Concern,
  isReviewedTerraformFile,
  type ScannerOutcome,
  SEVERITY_RANK,
  type Severity,
} from "#src/mcp/terraform/types";
import { log } from "#src/utils/cli";
import { unreadableGateConfigReason } from "#src/utils/config/baseRefConfig";
import { gateBase } from "#src/utils/config/gateBaseRef";
import type { ScanConfig } from "#src/utils/config/scanConfig";
import { resolveToolSelection } from "#src/utils/config/toolSelection";
import type { PullRequestRunContext } from "#src/utils/github/pullRequestEvent";
import { resolveModuleCredentialEnv } from "#src/utils/setup/registryAuth";

/** The files that hold Terraform or OpenTofu configuration: HCL in either dialect, and JSON syntax. */
const CONFIGURATION_SUFFIXES = [".tf", ".tofu", ".tf.json", ".tofu.json"];

/** The configuration files under `cwd`, so a tree of `.tf.json` (CDK for Terraform output) or
 *  `.tofu` files only is a tree the gate scans, not "nothing to scan". */
function configurationFiles(cwd: string): string[] {
  return walkFilesBySuffix(cwd, CONFIGURATION_SUFFIXES);
}

/** The HCL files under `cwd`: the ones that carry comments, resource blocks and `moved` blocks. */
function hclFiles(cwd: string): string[] {
  const called = treeLayout(cwd).calledFiles.filter((f) => /\.(?:tf|tofu)$/.test(f));
  return [...walkFilesBySuffix(cwd, [".tf", ".tofu"]), ...called];
}

/** {@link hclFiles} with the called local modules outside `cwd`, whose directives count too. */
function directiveFiles(cwd: string): string[] {
  const outside = treeLayout(cwd).outsideFiles.filter((f) => /\.(?:tf|tofu)$/.test(f));
  return [...hclFiles(cwd), ...outside];
}

/** The symlinks under `cwd`, and in the local modules it calls, that stand where Terraform
 *  reads configuration or variable values. The scan does not follow them. */
function linkedConfiguration(cwd: string): string[] {
  const suffixes = [...CONFIGURATION_SUFFIXES, ".tfvars", ".tfvars.json"];
  const walked = walkFilesBySuffixDetailed(cwd, suffixes).symlinks ?? [];
  return [...new Set([...walked, ...treeLayout(cwd).linked])];
}

const named = (paths: readonly string[]): string =>
  `${paths.slice(0, 5).join(", ")}${paths.length > 5 ? ` and ${paths.length - 5} more` : ""}`;

/** What the head's tree holds that no scanner of this run read: symlinks, and `*.tofu.json`
 *  files when trivy, the one scanner that parses them, did not run. */
function unreadHead(cwd: string, outcomes: readonly ScannerOutcome[]): string[] {
  const gaps: string[] = [];
  const links = linkedConfiguration(cwd);
  if (links.length > 0) {
    gaps.push(
      `the scan does not follow symlinks, and Terraform does: ${links.length} symlink(s) hold or stand for configuration (${named(links)})`,
    );
  }
  if (!outcomes.some((o) => o.source === "trivy" && o.ran)) {
    const { calledFiles, outsideFiles } = treeLayout(cwd);
    const called = [...calledFiles, ...outsideFiles].filter((f) => f.endsWith(".tofu.json"));
    const json = [...walkFilesBySuffix(cwd, ".tofu.json"), ...called];
    if (json.length > 0) {
      gaps.push(
        `no scanner that ran reads OpenTofu JSON syntax, so ${json.length} file(s) were not scanned (${named(json)})`,
      );
    }
  }
  return gaps;
}

/** The scanner entry points a scan runs through; tests pass doubles. */
export interface ScanScanners {
  runScannersCached: typeof runScannersCached;
  /** the uncached run: the suppression review's re-scan of its copy of the tree, which must never be
   *  served a result kept for another tree */
  runScanners: typeof runScanners;
  changedTerraformFiles: typeof changedTerraformFiles;
}

const realScanners: ScanScanners = { runScannersCached, runScanners, changedTerraformFiles };

/**
 * What the gate scan reads from the run: its settings, its temporary directory,
 * and the plan the workflow supplied. The host reads that plan once for the run
 * and passes it in here, so every scan judges the same one; without it the scan
 * reads the plan itself (`readSuppliedPlan`).
 */
export interface GateScanContext extends ScanContext {
  payload: ScanPayload & Pick<ScanConfig, "scanScope" | "severityThreshold">;
  suppliedPlan?: () => PlanFile | undefined;
}

/**
 * What the findings gate's scan found, for the host to record ({@link scanGate}).
 * Each field is set in the order listed, and one the scan did not reach (it
 * failed first) is absent:
 *
 *   - `delta`: a reviewed pull request's delta against its base; absent on
 *     every other run, and when the base could not be scanned.
 *   - `baseline`: the findings baseline, resolved with the scan from the tree
 *     and git state as invoked.
 *   - `lineage`: each concern's lineage key (`lineage.ts`), by concern id.
 *   - `resolved`: the baseline file's resolved ledger.
 *   - `concerns`: the gate's concern set, at the configured threshold and scope.
 *   - `coverage`: what the scan could not look at (`scanCoverage.ts`): `gaps`, and `counted`, the
 *     same gaps in the same order as a surface that counts findings says them (one that names a
 *     finding, an inline suppression directive the PR adds or a planned name that breaks a
 *     rule, says it without naming it).
 *   - `inconclusive`: set only when the scan failed: why the gate judged nothing.
 *   - `incompleteSources`: the scanners that were on but did not run, or did not check
 *     everything (`incompleteSources`); absent on a review, which is not reported.
 */
export interface GateScanResult {
  delta?: GateDelta;
  baseline?: { keys: Set<string> | null; note?: string };
  lineage?: Map<string, string>;
  resolved?: Map<string, string>;
  concerns?: Concern[];
  coverage?: { gaps: string[]; counted: string[] };
  inconclusive?: string[];
  incompleteSources?: string[];
}

/**
 * The findings gate's scan. Run by the engine, not the agent, before the agent
 * starts — so the `findings-gate` verdict for a given tree and configuration is
 * the same on every run:
 *
 *   - the TREE is the checkout the run was invoked on. A Remediate run branches
 *     and edits in this same working copy, so an end-of-run scan would gate the
 *     fix branch rather than the PR.
 *   - the THRESHOLD and SCOPE are the configured ones. `terraform_scan` lets the
 *     agent override both per call, which is right for choosing what to fix and
 *     wrong for deciding whether a PR passes.
 *
 * The scanner options mirror `runScan`'s field for field, so the agent's first
 * default `terraform_scan` of the unchanged tree is served from this scan's
 * cache entry instead of running the toolchain twice.
 *
 * Returns undefined when the checkout has no Terraform: the outputs then stay
 * unset, which is how a workflow tells "not scanned" from "scanned clean".
 */
export async function runGateScan(
  ctx: GateScanContext,
  scanners: ScanScanners = realScanners,
): Promise<Concern[] | undefined> {
  return (await gateScanOf(ctx, scanners))?.head;
}

/** {@link runGateScan} with what the scan could not look at (`scanCoverage.ts`). */
async function gateScanOf(
  ctx: GateScanContext,
  scanners: ScanScanners,
): Promise<ScannedGate | undefined> {
  const cwd = ctx.payload.cwd ?? process.cwd();
  if (configurationFiles(cwd).length === 0) return undefined;
  let outcomes: ScannerOutcome[] = [];
  const head = await scanTree(
    ctx,
    cwd,
    diffScope(ctx, cwd, scanners),
    scanners,
    reviewedConcern,
    undefined,
    (o) => {
      outcomes = o;
    },
    inlineAcceptedForRun(cwd, { countsOnly: ctx.countsOnly }),
    true,
  );
  const failures = initFailures(cwd);
  const unread = unreadHead(cwd, outcomes);
  return {
    head,
    incompleteSources: incompleteSources(outcomes),
    gaps: [...coverageGaps(outcomes, failures), ...unread],
    counted: [...coverageGaps(outcomes, failures, { countsOnly: true }), ...unread],
  };
}

/** The gate's scan: what it found, and its gaps as {@link GateScanResult}'s `coverage` holds them. */
interface ScannedGate {
  head: Concern[];
  delta?: GateDelta;
  gaps: string[];
  counted: string[];
  incompleteSources?: string[];
}

/** What a pull-request review judges: its own file scope, JSON syntax included. */
const reviewedConcern = (c: Concern): boolean => isReviewedTerraformFile(c.location.file);

/** the changed-file set a `scan_scope: diff` run keeps; null = everything. */
function diffScope(ctx: GateScanContext, cwd: string, scanners: ScanScanners): Set<string> | null {
  return (ctx.payload.scanScope ?? "full") === "diff" ? scanners.changedTerraformFiles(cwd) : null;
}

/**
 * One gate-configured scan of the tree at `cwd`, kept to `changed` when set.
 * `scope` limits it to those directories (`scopeFor`).
 */
async function scanTree(
  ctx: GateScanContext,
  cwd: string,
  changed: Set<string> | null,
  scanners: ScanScanners,
  isTerraform?: (c: Concern) => boolean,
  scope?: string[],
  onOutcomes?: (outcomes: ScannerOutcome[]) => void,
  inlineAccepted?: (directive: Suppression) => boolean,
  /** the scan of a pull request's own code: its scanner suppressions come from the target branch */
  reviewSuppressions = false,
): Promise<Concern[]> {
  const options: RunScannersOptions = {
    selection: resolveToolSelection(ctx.payload),
    terraformEnv: resolveModuleCredentialEnv(ctx.payload, { sshKeyDir: ctx.tmpdir }),
    downloadExternalModules: undefined,
    toolsNetwork: ctx.payload.toolsNetwork,
    repeatedLiteralThreshold: ctx.payload.repeatedLiteralThreshold,
    identifierStyle: ctx.payload.identifierStyle,
    naming: ctx.payload.naming,
    // The supplied plan describes the HEAD, and the base is scanned with the same one: a plan
    // finding is placed on the block its address maps to, so on the base it is found wherever
    // that resource already had a name built from variables, and reads as unchanged. Scanned
    // without it, the base would have no plan findings and every create in the plan would count
    // as introduced by the PR, pre-existing advisory convention misses included. A resource the
    // base lacks, or whose name it wrote as a literal, maps to nothing there: introduced.
    plan: ctx.suppliedPlan ? ctx.suppliedPlan() : readSuppliedPlan(ctx),
    varFiles: ctx.payload.varFiles,
    ...(scope ? { scope } : {}),
  };
  const scanned = await scanners.runScannersCached(cwd, options);
  // a finding a skip comment or scanner config of this change hid is raised again, and a scanner
  // whose suppressions could not be checked is reported as not run (a coverage gap)
  const outcomes = reviewSuppressions
    ? applySuppressionReview(
        scanned,
        await reviewScannerSuppressions(cwd, scanned, options, ctx.tmpdir, {
          scan: scanners.runScanners,
          countsOnly: ctx.countsOnly,
        }),
      )
    : scanned;
  onOutcomes?.(outcomes);

  const threshold = (ctx.payload.severityThreshold as Severity | undefined) ?? "low";
  return annotateConcerns(
    outcomes.flatMap((o) => o.concerns),
    {
      cwd,
      minRank: SEVERITY_RANK[threshold],
      inScope: inChangedFiles(changed),
      isTerraform,
      inlineAccepted,
    },
  );
}

/**
 * The inline suppression directives the base tree already carries, as keys
 * (`inlineDirectiveKey`). A directive in the head that is not among them was
 * written by the pull request under review; like a waiver in the suppression
 * policy it applies once merged, so the review does not let it silence the
 * finding it sits above.
 */
function reviewedInlineKeys(base: BaseCheckout): Set<string> {
  const read = repoFileReader(base.cwd);
  const keys = new Set<string>();
  for (const rel of directiveFiles(base.cwd)) {
    const content = read(rel);
    if (content === null) continue;
    for (const d of inlineDirectivesOf(content, rel)) keys.add(inlineDirectiveKey(content, d));
  }
  return keys;
}

/** Whether the base's copy of its file, of any kind, already carries an inline directive. */
function inlineInBase(cwd: string, baseCwd: string): (directive: Suppression) => boolean {
  const readHead = repoFileReader(cwd);
  const readBase = repoFileReader(baseCwd);
  return (d) => {
    const file = d.file ?? "";
    const before = existsSync(baseCwd) ? readBase(file) : null;
    if (before === null) return false;
    const key = inlineDirectiveKey(readHead(file) ?? "", d);
    return inlineDirectivesOf(before, file).some((b) => inlineDirectiveKey(before, b) === key);
  };
}

/** The head's inline directives that the base does not carry, as `file:line rule`. */
function unreviewedInlineDirectives(cwd: string, reviewed: ReadonlySet<string>): string[] {
  const read = repoFileReader(cwd);
  const out: string[] = [];
  for (const rel of directiveFiles(cwd)) {
    const content = read(rel);
    if (content === null) continue;
    for (const d of inlineDirectivesOf(content, rel)) {
      if (!reviewed.has(inlineDirectiveKey(content, d))) out.push(`${rel}:${d.line} ${d.rule}`);
    }
  }
  return out;
}

/** The PR's base, checked out beside the head. */
interface BaseCheckout {
  mergeBase: string;
  cwd: string;
  close: () => void;
}

/**
 * Check out the base of a pull request in a detached worktree, so the checkout
 * the agent works in is never touched. The base is the merge base of the PR's
 * base commit and HEAD, which is the base commit itself on GitHub's
 * `refs/pull/N/merge` checkout and the fork point on a head checkout — "what
 * this PR changed" either way. A shallow checkout is made whole enough first:
 * the base commit and the fork point are fetched when the clone lacks them
 * (`baseHistory.ts`). Undefined when that fails or the worktree cannot be made:
 * the run then gates as it always has, and says why.
 */
async function checkOutBase(
  cwd: string,
  pr: Pick<PullRequestRunContext, "baseSha">,
  tmp: string,
): Promise<BaseCheckout | undefined> {
  // a shallow checkout is enough: the base commit and the fork point are fetched
  // here when the clone lacks them, instead of every run cloning the full history
  if (!hasCommit(cwd, pr.baseSha) && !(await fetchCommit(cwd, pr.baseSha))) {
    log.warning(
      `» scan delta: base commit ${pr.baseSha.slice(0, 7)} is not in this clone and could not be fetched — ` +
        "every finding is treated as new. `fetch-depth: 0` on actions/checkout restores the delta.",
    );
    return undefined;
  }
  const mergeBase = (await mergeBaseOf(cwd, pr.baseSha)) ?? pr.baseSha;
  const worktree = await checkOutDetached({ cwd, ref: mergeBase, tmp, label: "scan-delta-base" });
  if (!worktree) {
    log.warning("» scan delta: could not check out the base — every finding is treated as new.");
    return undefined;
  }
  return { mergeBase, cwd: worktree.cwd, close: worktree.close };
}

/**
 * Every file the PR changed, relative to `cwd`; null when git cannot say. A file outside `cwd`
 * is `../`-relative (`../../modules/sg/main.tf`): a module the scanned root calls from there is
 * part of what the review judges.
 */
function changedSince(cwd: string, mergeBase: string): string[] | null {
  // `-z`: without it git quotes a non-ASCII name, which then matches no directory
  const diff = run("git", ["diff", "--name-only", "--no-renames", "-z", mergeBase, "HEAD"], cwd);
  if (diff.status !== 0) return null;
  const prefix = scanPrefix(cwd);
  return diff.stdout
    .split("\0")
    .filter((f) => f !== "")
    .map((f) => relativeToScanDir(f, prefix));
}

/**
 * The local modules of `layout` outside the scanned directory that cannot be placed in this
 * repository: no Terraform configuration there, or a path that leaves the repository (so no diff
 * can name it). `prefix` is the scanned directory's path from the repository root.
 */
function unresolvedModuleDirs(layout: TreeLayout, prefix: string): string[] {
  const found = new Set(layout.unresolvedModules.map((m) => m.dir));
  for (const root of layout.roots) {
    for (const dir of root.closure) {
      if (!isOutsideScanDir(dir)) continue;
      const fromRepoRoot = posix.normalize(posix.join(prefix, dir));
      if (isOutsideScanDir(fromRepoRoot)) found.add(dir);
    }
  }
  return [...found].sort();
}

/**
 * The directories both scans of a review cover: the root modules the PR's
 * changes reach, on either side, with their local modules. A root the PR cannot
 * reach has the same findings on both sides, so scanning it changes no count
 * the review reports or the gate judges — only how long it takes. Undefined
 * (the whole tree) when the change cannot be attributed. A local module outside the scanned
 * directory counts as part of the root that calls it; one that cannot be resolved to a directory
 * of this repository leaves the change unattributable, which is a gap in `gaps`.
 */
function reviewScope(
  ctx: GateScanContext,
  cwd: string,
  base: BaseCheckout,
  gaps: string[],
): string[] | undefined {
  const changed = changedSince(cwd, base.mergeBase);
  if (!changed) return undefined;
  const head = treeLayout(cwd, ctx.payload.varFiles);
  if (head.unattributableSources.length > 0) {
    const sources = head.unattributableSources.map((m) => `${m.source} in ${m.from || "."}`);
    const reason = `${sources.length} module source(s) are not a local, registry, git or remote literal (${named(sources)})`;
    log.warning(`» scan delta: ${reason} — scanning every root module`);
    gaps.push(`the review cannot tell which changes reach which root, because ${reason}`);
    return undefined;
  }
  const unresolved = unresolvedModuleDirs(head, scanPrefix(cwd));
  if (unresolved.length > 0) {
    const shown = unresolved.slice(0, 5).join(", ");
    const more = unresolved.length > 5 ? ` and ${unresolved.length - 5} more` : "";
    log.warning(
      `» scan delta: ${unresolved.length} local module(s) could not be resolved (${shown}${more}) — scanning every root module`,
    );
    gaps.push(
      `the review cannot tell which changes reach the scanned root, because ${unresolved.length} local module(s) it calls could not be resolved (${shown}${more})`,
    );
    return undefined;
  }
  const scope = scopeFor([head, treeLayout(base.cwd, ctx.payload.varFiles)], changed);
  if (!scope) {
    log.info("» scan delta: a scanner setting changed — scanning every root module");
    return undefined;
  }
  const reached = head.roots.filter((r) => scope.includes(r.dir)).length;
  log.info(
    `» scan delta: scanning the ${reached} of ${head.roots.length} root module(s) this change reaches`,
  );
  return scope;
}

/**
 * The head and base scans of a pull request, run together and over the same
 * scope, and the delta between them (`scanDelta.ts`). Undefined when the
 * checkout has no Terraform. No delta when the base could not be checked out
 * or scanned: the run then gates every finding, as a run without one always has.
 */
async function reviewScans(
  ctx: GateScanContext,
  pr: Pick<PullRequestRunContext, "baseSha" | "headSha">,
  scanners: ScanScanners,
): Promise<ScannedGate | undefined> {
  const cwd = ctx.payload.cwd ?? process.cwd();
  if (configurationFiles(cwd).length === 0) return undefined;
  const base = await checkOutBase(cwd, pr, ctx.tmpdir);
  const headReader = repoFileReader(cwd);
  const readHeadFile = (rel: string) => headReader(rel) ?? "";
  let headOutcomes: ScannerOutcome[] = [];
  let baseOutcomes: ScannerOutcome[] = [];
  // what the secrets scan could not do, which is a gap too
  const secretGaps: string[] = [];
  try {
    const changed = diffScope(ctx, cwd, scanners);
    // what the review's scope could not attribute, which is a gap too
    const scopeGaps: string[] = [];
    const scope = base ? reviewScope(ctx, cwd, base, scopeGaps) : undefined;
    const reviewedInline = base ? reviewedInlineKeys(base) : undefined;
    const started = Date.now();
    const scanBase = async (b: BaseCheckout) =>
      existsSync(b.cwd)
        ? scanTree(ctx, b.cwd, changed, scanners, reviewedConcern, scope, (o) => {
            baseOutcomes = o;
          })
        : [];
    // settled, not `all`: a failed head scan must not leave the base scanning
    // a worktree the `finally` below removes
    const [head, baseScan, secrets] = await Promise.allSettled([
      scanTree(
        ctx,
        cwd,
        changed,
        scanners,
        reviewedConcern,
        scope,
        (o) => {
          headOutcomes = o;
        },
        reviewedInline
          ? (d) => reviewedInline.has(inlineDirectiveKey(readHeadFile(d.file ?? ""), d))
          : undefined,
        true,
      ),
      base ? scanBase(base) : Promise.resolve([]),
      secretsOf(ctx, cwd, base, secretGaps),
    ]);
    if (head.status === "rejected") throw head.reason;
    const failures = initFailures(cwd);
    const gaps = [...coverageGaps(headOutcomes, failures), ...secretGaps];
    const counted = [...coverageGaps(headOutcomes, failures, { countsOnly: true }), ...secretGaps];
    /** a gap, and how a surface that counts findings says it (the same when it names none) */
    const gap = (text: string, countedText = text) => {
      gaps.push(text);
      counted.push(countedText);
    };
    for (const text of [...scopeGaps, ...unreadHead(cwd, headOutcomes)]) gap(text);
    if (reviewedInline) {
      const pending = unreviewedInlineDirectives(cwd, reviewedInline);
      if (pending.length > 0) {
        const shown = pending.slice(0, 5).join(", ");
        const more = pending.length > 5 ? ` and ${pending.length - 5} more` : "";
        const effect =
          "they apply once merged, so what a scanner's own skip comment hides is raised again as open";
        gap(
          `this pull request adds ${pending.length} inline suppression directive(s) (${shown}${more}); ${effect}`,
          `this pull request adds ${pending.length} inline suppression directive(s); ${effect}`,
        );
      }
    } else if (head.value.some((c) => c.suppression?.source === "inline")) {
      gap(
        "the base could not be checked out, so inline suppression directives could not be told from " +
          "the ones this pull request adds",
      );
    }
    if (!base) return { head: head.value, gaps, counted };
    const added = secrets.status === "fulfilled" ? secrets.value : [];
    if (baseScan.status === "rejected") {
      log.warning(
        `» scan delta: base scan failed, every finding is treated as new — ${baseScan.reason}`,
      );
      return { head: head.value, gaps, counted };
    }
    // A delta compares what the head's scanners found with what the base's did.
    // If a scanner ran on one side only, its findings are missing from the other:
    // absent from the head they would read as RESOLVED, absent from the base as
    // introduced. Judge the head on its own findings instead, as when there is no
    // base, and say so.
    // A directory the base does not have is not a scan that failed: there is nothing in it to
    // find, no scanner ran there, and every finding of the head is the change's own.
    if (existsSync(base.cwd) && ranSet(headOutcomes) !== ranSet(baseOutcomes)) {
      log.warning(
        "» scan delta: the same scanners did not run on the base and the head " +
          `(base: [${ranSet(baseOutcomes)}], head: [${ranSet(headOutcomes)}]) — no delta, every finding is judged on the head`,
      );
      const missing = ranOnOneSide(baseOutcomes, headOutcomes).join("; ");
      gap(`the base and head scans ran different scanners, so no delta was computed (${missing})`);
      return { head: head.value, gaps, counted };
    }
    const delta = deltaOf(cwd, base, head.value, baseScan.value);
    // every secret the PR's commits add is introduced by the PR
    delta.introduced.push(...added.map((concern) => ({ concern, address: null })));
    log.info(
      `» scan delta: ${delta.introduced.length} introduced, ${delta.resolved.length} resolved, ` +
        `${delta.unchanged.length} unchanged vs ${base.mergeBase.slice(0, 7)} ` +
        `(base and head scanned in ${Date.now() - started}ms)`,
    );
    return {
      head: [...head.value, ...added],
      delta: { ...delta, baseSha: base.mergeBase, headSha: pr.headSha },
      gaps,
      counted,
    };
  } finally {
    base?.close();
  }
}

/**
 * The secrets the PR's commits add, when `tools_enabled` names betterleaks
 * (`secretScan.ts`): in every file the PR changes, not only Terraform, with the
 * gate's threshold and the repository's suppressions applied.
 */
async function secretsOf(
  ctx: GateScanContext,
  cwd: string,
  base: BaseCheckout | undefined,
  gaps: string[],
): Promise<Concern[]> {
  if (!resolveToolSelection(ctx.payload).enabled("betterleaks")) return [];
  if (!base) {
    log.info("» betterleaks: no base commit to scan from — secrets were not scanned");
    gaps.push("betterleaks did not run: no base commit to scan from");
    return [];
  }
  // the secrets scan reads the PR's commits, so a shallow clone is deepened until
  // they are all there: a commit cut off at the boundary would read as adding the
  // whole tree
  if (!(await completeRange(cwd, base.mergeBase))) {
    log.warning("» betterleaks did not run: the pull request's commits could not be fetched");
    gaps.push("betterleaks did not run: the pull request's commits could not be fetched");
    return [];
  }
  const scan = await scanAddedSecrets(cwd, base.mergeBase, ctx.tmpdir);
  // a scan that did not finish still reports what it found
  if (!scan.ran) {
    log.warning(`» betterleaks did not run fully — ${scan.reason}`);
    gaps.push(`betterleaks did not run fully: ${scan.reason}`);
  }
  log.info(`» betterleaks: ${scan.concerns.length} secret(s) added by this pull request`);
  const threshold = (ctx.payload.severityThreshold as Severity | undefined) ?? "low";
  return annotateConcerns(scan.concerns, {
    cwd,
    minRank: SEVERITY_RANK[threshold],
    isTerraform: () => true,
    // an inline directive the pull request wrote must not hide the secret it adds
    inlineAccepted: inlineInBase(cwd, base.cwd),
  });
}

/** What `declaredIn` reads from each module directory's configuration, in HCL or JSON syntax. */
function byDir<T>(
  cwd: string,
  read: (src: string, json: boolean) => ReadonlyMap<string, T>,
): Map<string, Map<string, T>> {
  const { calledFiles, outsideFiles } = treeLayout(cwd);
  const readFile = repoFileReader(cwd);
  const out = new Map<string, Map<string, T>>();
  for (const rel of [...configurationFiles(cwd), ...calledFiles, ...outsideFiles]) {
    const src = readFile(rel);
    if (src === null) continue;
    const dir = posix.dirname(rel.replace(/\\/g, "/"));
    const key = dir === "." ? "" : dir;
    out.set(key, new Map([...(out.get(key) ?? []), ...read(src, rel.endsWith(".json"))]));
  }
  return out;
}

const addressesByDir = (cwd: string, declaredIn: (src: string, json: boolean) => string[]) =>
  new Map(
    [...byDir(cwd, (src, json) => new Map(declaredIn(src, json).map((a) => [a, true])))].map(
      ([dir, found]) => [dir, new Set(found.keys())],
    ),
  );

/** Match the two scans (`scanDelta.ts`), with what the head's configuration says moved. */
function deltaOf(cwd: string, base: BaseCheckout, head: Concern[], baseConcerns: Concern[]) {
  const moved = new Map<string, MovedBlock[]>();
  const modules = new Map<string, Map<string, string>>();
  const readHead = repoFileReader(cwd);
  for (const rel of hclFiles(cwd)) {
    const src = readHead(rel);
    if (src === null) continue;
    const dir = posix.dirname(rel.replace(/\\/g, "/"));
    const key = dir === "." ? "" : dir;
    moved.set(key, [...(moved.get(key) ?? []), ...parseMovedBlocks(src)]);
    modules.set(key, new Map([...(modules.get(key) ?? []), ...localModuleSources(src)]));
  }
  const readBase = repoFileReader(base.cwd);
  const declared = (src: string, json: boolean) =>
    json ? declaredJsonAddresses(src) : declaredAddresses(src);
  const addresses = addressesByDir(cwd, declared);
  const baseAddresses = addressesByDir(base.cwd, declared);
  const baseRepeated = byDir(base.cwd, repetitions);
  const headRepeated = byDir(cwd, repetitions);
  return computeScanDelta({
    base: baseConcerns.filter((c) => !c.suppression),
    head: head.filter((c) => !c.suppression),
    readBase,
    readHead,
    moved,
    moduleSources: (dir) => modules.get(dir) ?? new Map(),
    headAddresses: (dir) => addresses.get(dir) ?? new Set(),
    baseAddresses: (dir) => baseAddresses.get(dir) ?? new Set(),
    baseRepeated: (dir) => baseRepeated.get(dir) ?? new Map(),
    headRepeated: (dir) => headRepeated.get(dir) ?? new Map(),
  });
}

/**
 * Why a tree with no Terraform in the walk's reach may still hold some: its walk stops at a depth
 * limit, and a tree whose only configuration lies below it would otherwise read as "nothing to
 * scan", a pass by omission. Undefined when the walk saw the whole tree.
 */
function unreadTerraform(cwd: string): string | undefined {
  const walk = walkFilesBySuffixDetailed(cwd, CONFIGURATION_SUFFIXES);
  if (walk.files.length > 0) return undefined;
  if (walk.symlinks) {
    return (
      `the only configuration under the scanned directory is behind symlinks (${named(walk.symlinks)}), ` +
      "which the scan does not follow and Terraform does, so the scan covered nothing"
    );
  }
  if (!walk.truncated) return undefined;
  return (
    `no Terraform was found within ${walk.truncated.maxDepth} directory levels of the scanned directory, and deeper ` +
    "directories exist that were not read, so the scan covered nothing; point the scan at the " +
    "directory that holds the configuration"
  );
}

/**
 * The findings gate's scan, with what it found ({@link GateScanResult}) for the
 * host to record. Undefined when the checkout has no Terraform. A failure is
 * returned as `inconclusive` (never a pass, and no `concerns`) and must not
 * stop the run.
 *
 * With `review`, the run reviews that pull request: the base is scanned too and
 * the gate then judges only the findings the PR introduced.
 */
export async function scanGate(
  ctx: GateScanContext,
  scanners: ScanScanners = realScanners,
  review?: Pick<PullRequestRunContext, "baseSha" | "headSha">,
): Promise<GateScanResult | undefined> {
  const checkout = ctx.payload.cwd ?? process.cwd();
  const before = initArtefacts(checkout);
  try {
    return await scanGateInner(ctx, scanners, review);
  } finally {
    removeNewInitArtefacts(checkout, before, "findings gate");
  }
}

async function scanGateInner(
  ctx: GateScanContext,
  scanners: ScanScanners,
  review: Pick<PullRequestRunContext, "baseSha" | "headSha"> | undefined,
): Promise<GateScanResult | undefined> {
  const result: GateScanResult = {};
  try {
    // a review scans its base too, and the gate then judges only what the PR
    // introduced
    const scanned: ScannedGate | undefined = review
      ? await reviewScans(ctx, review, scanners)
      : await gateScanOf(ctx, scanners);
    if (!scanned) {
      // no Terraform in the part of the tree the walk reads is "nothing to scan" only when the
      // walk read all of it: one that stopped at its depth limit has not looked deeper
      const unread = unreadTerraform(ctx.payload.cwd ?? process.cwd());
      if (!unread) return undefined;
      result.inconclusive = [unread];
      log.warning(`» findings gate: ${unread}`);
      return result;
    }
    const concerns = scanned.head;
    if (scanned.delta) result.delta = scanned.delta;
    if (scanned.incompleteSources) result.incompleteSources = scanned.incompleteSources;
    // the baseline is part of the verdict, so it is resolved NOW too, from the
    // tree and git state as invoked. It is the scanned directory's: its keys are
    // relative to that directory, and it is where a baseline write puts it.
    const cwd = ctx.payload.cwd ?? process.cwd();
    result.baseline = loadBaselineForRun(cwd);
    const lineageOf = lineageResolver(repoFileReader(cwd));
    result.lineage = new Map(concerns.map((c) => [c.id, lineageOf(c)]));
    result.resolved = loadResolvedLedger(cwd);
    result.concerns = concerns;
    // gate settings that fell back to the defaults for want of a readable base are not the
    // repo's own: what the scan judged against is unknown, so a pass cannot stand.
    const configGap = unreadableGateConfigReason(cwd, gateBase());
    const gaps = configGap ? [...scanned.gaps, configGap] : scanned.gaps;
    const counted = configGap ? [...scanned.counted, configGap] : scanned.counted;
    result.coverage = { gaps, counted };
    if (gaps.length > 0) {
      log.warning(
        `» findings gate: the scan did not cover everything, so a passing gate is inconclusive — ${(ctx.countsOnly ? counted : gaps).join("; ")}`,
      );
    }
    const active = concerns.filter((c) => !c.suppression).length;
    log.info(`» findings gate: the scan found ${active} active concern(s)`);
  } catch (error) {
    // a gate that crashed has not judged anything: it is inconclusive, never a pass and
    // never "not evaluated", so block_on_inconclusive stops the step and the report says so.
    const reason = error instanceof Error ? error.message : String(error);
    result.inconclusive = [`findings scan failed: ${reason}`];
    log.warning(`» findings gate: scan failed, so findings-gate is inconclusive — ${reason}`);
  }
  return result;
}

/**
 * A gate-configured scan of `cwd` for the suggestion prover: the same scanners,
 * threshold and suppressions as the gate, over the whole tree (the prover
 * compares two trees, so scoping would only hide what a suggestion broke).
 * Active concerns only.
 */
export async function scanForProof(
  ctx: GateScanContext,
  cwd: string,
  files?: string[],
  scanners: ScanScanners = realScanners,
): Promise<Concern[]> {
  const layout = files ? treeLayout(cwd, ctx.payload.varFiles) : undefined;
  const scope =
    files && layout && layout.unattributableSources.length === 0
      ? (scopeFor([layout], files) ?? undefined)
      : undefined;
  return (await scanTree(ctx, cwd, null, scanners, reviewedConcern, scope)).filter(
    (c) => !c.suppression,
  );
}
