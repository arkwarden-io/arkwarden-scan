// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The findings gate: one scan of a tree and the verdict on it. The `arkwarden-scan` command
 * and the GitHub Action both run it, so a tree gets the same verdict from either.
 *
 * The verdict:
 *
 * - `fail`: a finding the gate judges is new and high or critical. "New" means not in the
 *   committed baseline file (every open finding when there is none), or, when the run reviews
 *   a change against its base, introduced by that change.
 * - `inconclusive`: nothing fails, but the scan did not look at everything (a scanner that did
 *   not run, a root that could not be validated, settings that could not be read from the
 *   base), or the scan itself failed. Never a pass.
 * - `pass`: otherwise.
 *
 * A tree with no Terraform is not scanned (`scanned: false`), which the hosts report as
 * "nothing to scan" rather than a pass.
 */

import { rmSync } from "node:fs";
import { errorMessage } from "@arkwarden/core/errors";
import { type Flavor, flavorToolSelection } from "#src/gate/flavor";
import { type GateSettings, resolveGateSettings } from "#src/gate/settings";
import { evaluateGate } from "#src/mcp/terraform/baseline";
import { buildSarifReport } from "#src/mcp/terraform/findings";
import { type GateScanContext, type GateScanResult, scanGate } from "#src/mcp/terraform/gateScan";
import { scanPrefix } from "#src/mcp/terraform/gitScope";
import { lineageKeyOf } from "#src/mcp/terraform/lineage";
import { buildLocalScanContext } from "#src/mcp/terraform/scanContext";
import { configureTerraformSandbox } from "#src/mcp/terraform/tfSandbox";
import type { Concern, Severity } from "#src/mcp/terraform/types";
import { liveEnv } from "#src/utils/processEnv";

export type GateVerdict = "pass" | "fail" | "inconclusive";

/** The SARIF 2.1.0 document the gate writes. */
export type SarifReport = ReturnType<typeof buildSarifReport>;

/** The band of the open findings' severities: none, only medium and below, any high or critical. */
export type SeverityBand = "clean" | "advisory" | "action-required";

/** A change under review: its base commit and the commit scanned. */
interface ReviewedChange {
  baseSha: string;
  headSha: string;
}

export interface FindingsGateOptions {
  /** absolute directory to scan */
  cwd: string;
  /**
   * minimum severity a finding must have to be reported at all; unset, `.arkwarden.yml`'s
   * `severity_threshold`, else `low`
   */
  severityThreshold?: Severity | undefined;
  /** the named scanner set (`flavor.ts`); `default` when unset */
  flavor?: Flavor | undefined;
  /**
   * `tools_enabled` syntax: which scanners run, after the flavor; unset, `.arkwarden.yml`'s
   * `tools_enabled`
   */
  toolsEnabled?: string | undefined;
  /** `tools_network` syntax: what each scanner may reach */
  toolsNetwork?: string | undefined;
  /** where the event name and the base branch are read; the process's environment when unset */
  env?: NodeJS.ProcessEnv | undefined;
  /** judge every open finding as new, whatever the baseline file says */
  ignoreBaseline?: boolean;
  /** scan the change's base too, and judge only the findings it introduced */
  review?: ReviewedChange | undefined;
  /**
   * the host's surfaces count findings without naming them (a public repository's log): the
   * scan's own log lines about a suppression the change adds, or a gap that names a finding,
   * count it too
   */
  countsOnly?: boolean | undefined;
}

export interface FindingsGateRun {
  /** false when the tree has no Terraform: nothing was scanned and there is no verdict */
  scanned: boolean;
  verdict: GateVerdict | undefined;
  /** every reported finding, suppressed ones included (marked with `suppression`) */
  concerns: Concern[];
  /** the findings no suppression covers */
  open: Concern[];
  /** the findings the gate judged: the open ones, or those the reviewed change introduced */
  judged: Concern[];
  /** the judged findings that are new (see the module comment) */
  newConcerns: Concern[];
  /** the new findings at or above high: what fails the gate */
  gating: Concern[];
  /** why the scan did not cover everything, or why it failed */
  gaps: string[];
  /**
   * the scanners whose findings `concerns` does not hold in full (on but did not run, or did not
   * check everything), for a report that must not clear the others; not a gap for the verdict
   */
  incompleteSources?: string[];
  /** the scan threw: no findings were judged */
  failed: boolean;
  /**
   * Set when the scan did not start because its settings (`.arkwarden.yml`, the base branch they
   * are read from) could not be read: why, in words that name no finding, so a counts-only surface
   * may print it.
   */
  settingsError?: string;
  /** whether a committed baseline was compared against */
  hasBaseline: boolean;
  /** why the baseline that applies is not the one in the tree, when it is not */
  baselineNote: string | undefined;
  /** whether the findings were judged against the reviewed change's base */
  reviewed: boolean;
  band: SeverityBand;
  /** the SARIF 2.1.0 report of `concerns`; undefined when nothing was scanned */
  sarif: SarifReport | undefined;
}

/** The scan the gate runs; tests pass a double. */
export type GateScan = (
  ctx: GateScanContext,
  review: ReviewedChange | undefined,
) => Promise<GateScanResult | undefined>;

const realScan: GateScan = (ctx, review) => scanGate(ctx, undefined, review);

export function severityBand(open: readonly Concern[]): SeverityBand {
  if (open.some((c) => c.severity === "critical" || c.severity === "high")) {
    return "action-required";
  }
  return open.length > 0 ? "advisory" : "clean";
}

/**
 * Run the scan and judge it. Never throws for a scan failure, or for settings that could not be
 * read (`settings.ts`): both are `inconclusive`.
 */
export async function runFindingsGate(
  options: FindingsGateOptions,
  scan: GateScan = realScan,
): Promise<FindingsGateRun> {
  let settings: GateSettings;
  try {
    settings = resolveGateSettings(options.cwd, options, options.env ?? liveEnv());
  } catch (error) {
    // the settings name no finding, so a counts-only surface may say why too
    const why = `the scan settings could not be read: ${errorMessage(error)}`;
    return {
      ...judge(undefined, options),
      scanned: true,
      verdict: "inconclusive",
      failed: true,
      gaps: [why],
      settingsError: why,
    };
  }
  const { config } = settings;
  const local = buildLocalScanContext({
    cwd: options.cwd,
    toolsEnabled: flavorToolSelection(options.flavor ?? "default", {
      reviewing: options.review !== undefined,
      extra: settings.toolsEnabled,
    }),
    toolsNetwork: options.toolsNetwork,
  });
  const ctx: GateScanContext = {
    ...local,
    payload: {
      ...local.payload,
      repeatedLiteralThreshold: config.repeatedLiteralThreshold,
      identifierStyle: config.identifierStyle,
      naming: config.naming,
      varFiles: config.varFiles,
      scanScope: "full",
      severityThreshold: settings.severityThreshold,
    },
    countsOnly: options.countsOnly === true,
  };
  // the same sandbox rules as every other surface: `terraform=open` takes effect here too
  configureTerraformSandbox(ctx.payload.toolsNetwork);
  try {
    return judge(await scan(ctx, options.review), options);
  } finally {
    rmSync(ctx.tmpdir, { recursive: true, force: true });
  }
}

function judge(result: GateScanResult | undefined, options: FindingsGateOptions): FindingsGateRun {
  const empty: FindingsGateRun = {
    scanned: result !== undefined,
    verdict: undefined,
    concerns: [],
    open: [],
    judged: [],
    newConcerns: [],
    gating: [],
    gaps: [],
    failed: false,
    hasBaseline: false,
    baselineNote: undefined,
    reviewed: false,
    band: "clean",
    sarif: undefined,
  };
  if (!result) return empty;
  if (!result.concerns) {
    // the scan failed: it judged nothing, so the gate cannot pass
    return {
      ...empty,
      verdict: "inconclusive",
      failed: true,
      gaps: result.inconclusive ?? ["the scan did not complete"],
    };
  }
  const concerns = result.concerns;
  const open = concerns.filter((c) => !c.suppression);
  const delta = result.delta;
  const baseline: { keys: Set<string> | null; note?: string } = options.ignoreBaseline
    ? { keys: null }
    : (result.baseline ?? { keys: null });
  const judged = delta ? delta.introduced.map((f) => f.concern) : open;
  const lineage = result.lineage;
  // the baseline's keys name each finding's enclosing resource, so a finding is looked up by the
  // same key the scan made for it
  const lineageOf = (c: Concern) => lineage?.get(c.id) ?? lineageKeyOf(c, null);
  const gate = delta
    ? evaluateGate(judged, null)
    : evaluateGate(open, baseline.keys, undefined, lineageOf);
  const gaps = result.coverage?.gaps ?? [];
  const verdict: GateVerdict = !gate.pass ? "fail" : gaps.length > 0 ? "inconclusive" : "pass";
  const sarif = buildSarifReport(concerns, {
    ...(lineage ? { lineageOf } : {}),
    ...(result.resolved ? { resolved: result.resolved } : {}),
    // finding paths are relative to the scanned directory, and a SARIF reader (code
    // scanning) reads a relative URI from the repository root
    pathPrefix: scanPrefix(options.cwd),
  });
  return {
    ...empty,
    verdict,
    concerns,
    open,
    judged,
    newConcerns: gate.newConcerns,
    gating: gate.gating,
    gaps,
    ...(result.incompleteSources ? { incompleteSources: result.incompleteSources } : {}),
    hasBaseline: !delta && gate.hasBaseline,
    baselineNote: delta ? undefined : baseline.note,
    reviewed: delta !== undefined,
    band: severityBand(open),
    sarif,
  };
}

/** A SARIF report with no results, for a host that promised a file when nothing was scanned. */
export function emptySarif(): SarifReport {
  return buildSarifReport([]);
}
