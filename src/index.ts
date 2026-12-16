// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan`: run the scan, read its findings and verdict, write SARIF,
 * and read and write the baseline.
 *
 * This entry is the package's public API and follows semver. It is small on
 * purpose: everything else the scanner is made of is under the subpaths
 * `@arkwarden/scan/gate`, `baseline`, `sarif`, `remediation`, `types`,
 * `terraform`, `process`, `host` and `testing`, which follow semver too and are
 * what ArkWarden's own packages build on. `@arkwarden/scan/internal/*` is the
 * same set under its former names, deprecated and without a guarantee.
 *
 * ```ts
 * import { runFindingsGate, renderMarkdown } from "@arkwarden/scan";
 *
 * const run = await runFindingsGate({ cwd: "/path/to/terraform", severityThreshold: "low" });
 * if (run.verdict !== "pass") process.stderr.write(renderMarkdown(run, { details: true }));
 * ```
 *
 * Importing it installs no logger and binds no sandbox host. The scanner logs
 * through `@arkwarden/core`'s logger: install one with that package's `setLogger`
 * to see its output (it receives the text as the scanner wrote it; redacting it
 * is its job). With none, only warnings and errors are written, to stderr.
 *
 * Terraform and the scanners run in `@arkwarden/sandbox`, which keeps one host per
 * process. A process with no host of its own calls {@link installScanSandbox} once
 * before the first scan; one that binds its own builds it from
 * {@link createScanSandboxHost}, so the scanner's part is not lost.
 */

import {
  emptySarif as emptySarifReport,
  type FindingsGateOptions as FindingsGateOptionsShape,
  type FindingsGateRun as FindingsGateRunShape,
  type GateVerdict as GateVerdictShape,
  runFindingsGate as runGate,
  type SarifReport as SarifReportShape,
  type SeverityBand as SeverityBandShape,
  severityBand as severityBandOf,
} from "#src/gate/findingsGate";
import {
  type Flavor as FlavorName,
  FLAVORS as flavors,
  isFlavor as isFlavorName,
  flavorToolSelection as toolSelectionOf,
} from "#src/gate/flavor";
import {
  countBySeverity as countBySeverityOf,
  type MarkdownOptions as MarkdownOptionsShape,
  renderJson as renderJsonOf,
  renderMarkdown as renderMarkdownOf,
  verdictLine as verdictLineOf,
} from "#src/gate/report";
import {
  createScanSandboxHost as createSandboxHost,
  installScanSandbox as installSandbox,
  type ScanSandboxHostExtra as ScanSandboxHostExtraShape,
} from "#src/mcp/sandboxHost";
import {
  type BaselineDelta as BaselineDeltaShape,
  type BaselineFile as BaselineFileShape,
  baselineDelta as baselineDeltaOf,
  BASELINE_FILENAME as baselineFilename,
  evaluateGate as evaluateGateOf,
  type GateResult as GateResultShape,
  loadBaseline as loadBaselineAt,
  loadBaselineFile as loadBaselineFileAt,
  loadResolvedLedger as loadResolvedLedgerAt,
  nextBaseline as nextBaselineOf,
  parseBaselineFile as parseBaselineFileText,
  parseBaseline as parseBaselineText,
  writeBaseline as writeBaselineAt,
} from "#src/mcp/terraform/baseline";
import {
  buildSarifReport as buildSarif,
  parseFindingsFile as parseFindings,
} from "#src/mcp/terraform/findings";
import { scanPrefix as scanPrefixOf } from "#src/mcp/terraform/gitScope";
import { markTreeUntrusted as markUntrusted } from "#src/mcp/terraform/treeTrust";
import {
  concernKeyOf as keyOfConcern,
  type Severity as SeverityName,
  SEVERITIES as severities,
  SEVERITY_RANK as severityRank,
  sortConcerns as sortByPlace,
} from "#src/mcp/terraform/types";
import { resolveBaseCommitRef as resolveBaseCommit } from "#src/utils/config/baseRefRead";
import { recordCheckedOutPrBase as recordPrBase } from "#src/utils/config/gateBaseRef";

// --- running a scan ----------------------------------------------------------

/** What to scan and how: the directory, the severity floor, the scanners and the change under review. */
export type FindingsGateOptions = FindingsGateOptionsShape;

/** Everything one scan found and decided: the findings, the verdict, the coverage gaps and the SARIF report. */
export type FindingsGateRun = FindingsGateRunShape;

/**
 * Scan `options.cwd` with the deterministic scanners and judge the findings: the same run the
 * `arkwarden-scan` command and the GitHub Action make. It never throws for a scan that fails:
 * that run's verdict is `inconclusive`. A tree with no Terraform is not scanned
 * (`scanned: false`, no verdict).
 *
 * The tree is taken to be the caller's own code unless {@link markTreeUntrusted} was called:
 * on a tree that may be someone else's, call it first, and only the static scanners run.
 * To judge only what a change introduced, pass `review` with the base and head commits
 * ({@link resolveBaseCommitRef}) and call {@link recordCheckedOutPrBase} first, so the
 * baseline, the suppressions and the settings are read from the base.
 */
export function runFindingsGate(options: FindingsGateOptions): Promise<FindingsGateRun> {
  return runGate(options);
}

/** A named scanner selection: `default` (the permissively licensed scanners) or `full` (adds TFLint, and Betterleaks on a review). */
export type Flavor = FlavorName;

/** The scan flavors, in the order the command line lists them. */
export const FLAVORS: typeof flavors = flavors;

/** Whether `value` names a scan flavor. */
export const isFlavor: typeof isFlavorName = isFlavorName;

/**
 * The `toolsEnabled` value a flavor stands for, with `extra` (a `tools_enabled` list of the
 * caller's own) after it. Undefined when it selects nothing beyond the defaults.
 */
export const flavorToolSelection: typeof toolSelectionOf = toolSelectionOf;

/**
 * Record that the tree to scan may be someone else's code, with the reason. From then on, in
 * this process, nothing in the tree is executed: no `terraform init`, `validate` or `plan`,
 * and no scanner configuration the tree carries. There is no way back within the process.
 */
export const markTreeUntrusted: typeof markUntrusted = markUntrusted;

/**
 * The commit a change's base branch resolves to in the repository at `cwd`, fetched from
 * `origin` first when it is missing; null when it does not resolve. Throws when the base can
 * be neither found nor fetched.
 */
export const resolveBaseCommitRef: typeof resolveBaseCommit = resolveBaseCommit;

/**
 * Record the base branch of the change under review, so the run reads its baseline,
 * suppressions and settings from the base rather than from the change itself.
 */
export const recordCheckedOutPrBase: typeof recordPrBase = recordPrBase;

// --- the sandbox --------------------------------------------------------------

/** What a host that embeds the scanner adds to its sandbox host: credential variables, secret directories, sealed and hidden paths. Each list is appended to the scanner's own. */
export type ScanSandboxHostExtra = ScanSandboxHostExtraShape;

/**
 * The scanner's part of the sandbox as a host object, with `extra` added, and nothing bound.
 * A process that binds its own host passes this to `setSandboxHost` from `@arkwarden/sandbox/host`
 * (once, with `configureShellNetwork` for the shell's allow-list), so Terraform and the scanners
 * keep the credential list and the network wording they were written for.
 */
export const createScanSandboxHost: typeof createSandboxHost = createSandboxHost;

/**
 * Bind the scanner's sandbox host and its shell network defaults to this process, once, before
 * the first scan. The command and the Action do it at start-up; call it from a library only when
 * nothing else binds a host (the sandbox keeps one per process, and a second, different host throws).
 */
export const installScanSandbox: typeof installSandbox = installSandbox;

// --- findings ----------------------------------------------------------------

/**
 * `Concern` is one finding: one scanner's report of one rule at one place (`id` is a content hash, and
 * `concernKeyOf` gives the line-independent key of scanner, rule and file; the baseline also keys on
 * the enclosing resource). `ConcernSuppression` says why a finding is suppressed: an inline comment
 * in the tree or the suppression policy. Both are re-exported as the same symbols the package's
 * functions return, not aliased, so a declaration that names a type inferred from one of them can
 * point at this entry.
 */
export type { Concern, ConcernSuppression } from "#src/mcp/terraform/types";

/** A finding's severity, from `critical` down to `info`. */
export type Severity = SeverityName;

/** The severities, most severe first. */
export const SEVERITIES: typeof severities = severities;

/** Each severity's rank: `critical` 4 down to `info` 0. */
export const SEVERITY_RANK: typeof severityRank = severityRank;

/** A finding's line-independent key (a hash of scanner, rule and file). The baseline keys on the enclosing resource as well, so it no longer stores this one. */
export const concernKeyOf: typeof keyOfConcern = keyOfConcern;

/** A sorted copy of the findings: most severe first, then by `id`. */
export const sortConcerns: typeof sortByPlace = sortByPlace;

/** How many findings there are of each severity. */
export const countBySeverity: typeof countBySeverityOf = countBySeverityOf;

// --- the verdict -------------------------------------------------------------

/** `pass`, `fail` (a new high or critical finding) or `inconclusive` (the scan did not look at everything). */
export type GateVerdict = GateVerdictShape;

/** The band of the open findings: `clean`, `advisory` (medium and below only) or `action-required`. */
export type SeverityBand = SeverityBandShape;

/** What {@link evaluateGate} decided: the new findings, those that fail the gate, and whether it passed. */
export type GateResult = GateResultShape;

/** The band of `open`'s severities. */
export const severityBand: typeof severityBandOf = severityBandOf;

/**
 * Judge active (unsuppressed) findings against a baseline's keys: a finding whose key is not
 * in it is new, and a new one at or above `threshold` (default `high`) fails the gate. With no
 * baseline (`null`) every finding is new.
 */
export const evaluateGate: typeof evaluateGateOf = evaluateGateOf;

/** `arkwarden-scan: fail — 3 open findings, 1 new high or critical`: a run's verdict in one line. */
export const verdictLine: typeof verdictLineOf = verdictLineOf;

/** How {@link renderMarkdown} writes: with each finding named, or with counts only and a note. */
export type MarkdownOptions = MarkdownOptionsShape;

/**
 * A run as a Markdown report. Text from the scanned tree is made inert for Markdown first. With
 * `details: false` it counts the findings without naming them, for a place anyone can read.
 */
export const renderMarkdown: typeof renderMarkdownOf = renderMarkdownOf;

/** A run as the JSON document `--format json` prints (`schema: "arkwarden-scan/result/v1"`). */
export const renderJson: typeof renderJsonOf = renderJsonOf;

// --- SARIF -------------------------------------------------------------------

/** A SARIF 2.1.0 document, as the scan writes it. */
export type SarifReport = SarifReportShape;

/**
 * Findings as a SARIF 2.1.0 document: driver `arkwarden`, one rule per `<scanner>:<rule>` id,
 * messages redacted. Paths are relative to the scanned directory; when that is below the
 * repository root, pass {@link scanPrefix} of it as `pathPrefix`.
 */
export const buildSarifReport: typeof buildSarif = buildSarif;

/** A SARIF report with no results, for a caller that promised a file when nothing was scanned. */
export const emptySarif: typeof emptySarifReport = emptySarifReport;

/** Read a SARIF 2.1.0 file, or a findings JSON file, back into findings. */
export const parseFindingsFile: typeof parseFindings = parseFindings;

/** The path from the repository root to `cwd` (`infra/prod/`), empty at the root or outside git. */
export const scanPrefix: typeof scanPrefixOf = scanPrefixOf;

// --- the baseline ------------------------------------------------------------

/** The committed baseline: the keys of the findings a team accepted, and the ones it has since fixed. */
export type BaselineFile = BaselineFileShape;

/** How the current findings compare with a baseline: how many are new, fixed and unchanged. */
export type BaselineDelta = BaselineDeltaShape;

/** The baseline's file name, at the root of the scanned directory. */
export const BASELINE_FILENAME: typeof baselineFilename = baselineFilename;

/** The baseline's keys under `cwd`; null when it is absent, unreadable or malformed. */
export const loadBaseline: typeof loadBaselineAt = loadBaselineAt;

/** The whole baseline document under `cwd`; null when it is absent, unreadable or malformed. */
export const loadBaselineFile: typeof loadBaselineFileAt = loadBaselineFileAt;

/** The fixed findings the baseline under `cwd` records, as key to the date the fix was first seen. */
export const loadResolvedLedger: typeof loadResolvedLedgerAt = loadResolvedLedgerAt;

/** A baseline's keys from its text; null when it is malformed or not the current version. */
export const parseBaseline: typeof parseBaselineText = parseBaselineText;

/** A whole baseline document from its text; null when it is malformed or not the current version. */
export const parseBaselineFile: typeof parseBaselineFileText = parseBaselineFileText;

/**
 * The next baseline for `findings`, carrying forward from `previous` what was fixed: a key the
 * previous one accepted and these findings no longer have is recorded as fixed on `created`.
 */
export const nextBaseline: typeof nextBaselineOf = nextBaselineOf;

/**
 * Write the next baseline for `findings` under `cwd` (see {@link nextBaseline}) and return it. A
 * baseline is a full snapshot: write it from a scan at the lowest severity threshold.
 */
export const writeBaseline: typeof writeBaselineAt = writeBaselineAt;

/** The new, fixed and unchanged counts of active findings against a baseline's keys. */
export const baselineDelta: typeof baselineDeltaOf = baselineDeltaOf;
