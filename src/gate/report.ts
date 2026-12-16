// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What a findings gate run says, as text: the one-line verdict, the Markdown report and the
 * JSON document. The Markdown has three levels: `details` names each finding (rule, file, line,
 * the scanner's message); without it the report carries counts, which is what a host shows
 * where anyone can read it, and with `nameIntroduced` it also names the findings the run's
 * comparison shows are new (`introducedFindings`), and only those.
 *
 * Every string that came from the scanned tree (paths, messages, coverage notes that name a
 * root) is made inert for Markdown first: no HTML, links, mentions or table breaks.
 */

import type { FindingsGateRun } from "#src/gate/findingsGate";
import { type Concern, SEVERITIES, type Severity } from "#src/mcp/terraform/types";
import { neutralizeCapped } from "#src/mcp/untrustedContent";
import { redactSecrets } from "#src/utils/redact";

const PRODUCT = "ArkWarden Scan";
/** a report lists at most this many findings; the rest are counted */
const MAX_ROWS = 100;

export function countBySeverity(concerns: readonly Concern[]): Record<Severity, number> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const c of concerns) counts[c.severity]++;
  return counts;
}

function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

/** `arkwarden-scan: fail — 3 open findings, 1 new high or critical` */
export function verdictLine(run: FindingsGateRun): string {
  if (!run.scanned) return "arkwarden-scan: no Terraform found, nothing scanned";
  if (run.failed) return "arkwarden-scan: inconclusive — the scan did not complete";
  const parts = [plural(run.open.length, "open finding")];
  if (run.gating.length > 0) parts.push(`${run.gating.length} new high or critical`);
  if (run.verdict === "inconclusive") parts.push(plural(run.gaps.length, "coverage gap"));
  return `arkwarden-scan: ${run.verdict} — ${parts.join(", ")}`;
}

/** Text for a Markdown table cell: inert, one line, no column breaks. */
function cell(text: string, max = 300): string {
  return neutralizeCapped(redactSecrets(text), max).replace(/\|/g, "\\|");
}

/**
 * The open findings the run's comparison shows are new: those the reviewed change introduced, or
 * those not in the committed baseline. Empty with no comparison (no base and no baseline), where
 * nothing is known to be introduced. These are what `findings-new-count` counts.
 */
export function introducedFindings(run: FindingsGateRun): Concern[] {
  if (!run.reviewed && !run.hasBaseline) return [];
  return run.newConcerns.filter((c) => !c.suppression);
}

function newSince(run: FindingsGateRun): string {
  if (run.reviewed) return "introduced by this change";
  return run.hasBaseline ? "not in the baseline" : "no baseline, so every open finding";
}

export interface MarkdownOptions {
  /** name each finding; without it the report carries counts */
  details: boolean;
  /** with `details: false`, still name the findings the comparison shows are new */
  nameIntroduced?: boolean;
  /** what to say when details are withheld (how to see them) */
  withheldNote?: string;
}

function findingRow(c: Concern, cells: { isNew?: boolean } = {}): string {
  const at = c.location.line ? `${c.location.file}:${c.location.line}` : c.location.file;
  const isNew = cells.isNew === undefined ? [] : [cells.isNew ? "yes" : ""];
  return `| ${[c.severity, cell(c.rule_id, 120), cell(at, 200), ...isNew, cell(c.evidence)].join(" | ")} |`;
}

export function renderMarkdown(run: FindingsGateRun, options: MarkdownOptions): string {
  const lines = [`## ${PRODUCT}`, ""];
  if (!run.scanned) {
    lines.push("No Terraform was found, so nothing was scanned.");
    return `${lines.join("\n")}\n`;
  }
  lines.push(`**Findings gate: ${run.verdict}**`, "");
  if (run.failed) {
    lines.push("The scan did not complete, so no finding was judged.");
    if (options.details) for (const g of run.gaps) lines.push(`- ${cell(g, 500)}`);
    else if (run.settingsError) lines.push(`- ${cell(run.settingsError, 500)}`);
    return `${lines.join("\n")}\n`;
  }
  const open = countBySeverity(run.open);
  lines.push(
    "| | Critical | High | Medium | Low | Info |",
    "| --- | --- | --- | --- | --- | --- |",
    `| Open | ${SEVERITIES.map((s) => open[s]).join(" | ")} |`,
    "",
    `- New findings (${newSince(run)}): ${run.newConcerns.length}, of which high or critical: ${run.gating.length}`,
    `- Suppressed: ${run.concerns.length - run.open.length}`,
  );
  if (run.gaps.length > 0) {
    lines.push(`- Not covered: ${plural(run.gaps.length, "gap")}, so a clean result is not a pass`);
  }
  if (!options.details) {
    const introduced = options.nameIntroduced ? introducedFindings(run) : [];
    if (introduced.length > 0) {
      lines.push(
        "",
        `### New findings (${newSince(run)})`,
        "",
        "| Severity | Rule | Location | Finding |",
        "| --- | --- | --- | --- |",
      );
      for (const c of introduced.slice(0, MAX_ROWS)) lines.push(findingRow(c));
      if (introduced.length > MAX_ROWS) {
        lines.push(
          "",
          `and ${introduced.length - MAX_ROWS} more (all of them are in the SARIF file).`,
        );
      }
    }
    if (options.withheldNote) lines.push("", options.withheldNote);
    return `${lines.join("\n")}\n`;
  }
  if (run.baselineNote) lines.push("", `> ${cell(run.baselineNote, 500)}`);
  if (run.gaps.length > 0) {
    lines.push("", "### Not covered", "");
    for (const g of run.gaps) lines.push(`- ${cell(g, 500)}`);
  }
  if (run.open.length > 0) {
    const newIds = new Set(run.newConcerns.map((c) => c.id));
    lines.push(
      "",
      "### Open findings",
      "",
      "| Severity | Rule | Location | New | Finding |",
      "| --- | --- | --- | --- | --- |",
    );
    for (const c of run.open.slice(0, MAX_ROWS)) {
      lines.push(findingRow(c, { isNew: newIds.has(c.id) }));
    }
    if (run.open.length > MAX_ROWS) {
      lines.push("", `and ${run.open.length - MAX_ROWS} more (all of them are in the SARIF file).`);
    }
  }
  return `${lines.join("\n")}\n`;
}

/** The JSON document `--format json` prints. Its shape is versioned by `schema`. */
export function renderJson(run: FindingsGateRun): string {
  const newIds = new Set(run.newConcerns.map((c) => c.id));
  const gatingIds = new Set(run.gating.map((c) => c.id));
  const doc = {
    schema: "arkwarden-scan/result/v1",
    scanned: run.scanned,
    verdict: run.verdict ?? null,
    band: run.scanned ? run.band : null,
    counts: {
      open: run.open.length,
      new: run.newConcerns.length,
      gating: run.gating.length,
      suppressed: run.concerns.length - run.open.length,
      by_severity: countBySeverity(run.open),
    },
    compared_with: run.reviewed ? "base" : run.hasBaseline ? "baseline" : "nothing",
    gaps: run.gaps,
    findings: run.concerns.map((c) => ({
      id: c.id,
      source: c.source,
      rule_id: c.rule_id,
      severity: c.severity,
      category: c.category,
      file: c.location.file,
      line: c.location.line,
      // the same redaction the SARIF applies: a message can quote a secret from the tree
      message: redactSecrets(c.evidence),
      new: newIds.has(c.id),
      gating: gatingIds.has(c.id),
      suppression: c.suppression ?? null,
    })),
  };
  return `${JSON.stringify(doc, null, 2)}\n`;
}
