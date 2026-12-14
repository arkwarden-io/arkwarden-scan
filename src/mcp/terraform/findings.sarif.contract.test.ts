// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Contract (emitter side): ArkWarden Blastmap reads this package's SARIF, and the
 * severity it shows is decided by its reader, not by us. The mapping below is a
 * copy of that reader's, from `arkwarden-blastmap/packages/engine/src/sarif.ts`
 * (`LEVEL_SEVERITY`, `severityFromScore` and the `score ?? level` choice in
 * `readSarif`), and the test runs every severity this package emits through it.
 *
 * A change on this side (a new score, a new level) fails the round trip below. A
 * change on Blastmap's side fails the sibling check, which looks for the copied
 * lines in Blastmap's source when it is checked out beside this repository.
 * Either way, change the copy and the expectation together, on purpose.
 */
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildSarifReport } from "#src/mcp/terraform/findings";
import { type Concern, SEVERITIES, type Severity } from "#src/mcp/terraform/types";
import { describeWithSibling } from "../../../test/siblings.ts";

// --- copied from arkwarden-blastmap/packages/engine/src/sarif.ts ------------
type BlastmapSeverity = "critical" | "high" | "medium" | "low";
const LEVEL_SEVERITY: ReadonlyMap<string, BlastmapSeverity> = new Map([
  ["error", "high"],
  ["warning", "medium"],
  ["note", "low"],
  ["none", "low"],
]);
function severityFromScore(score: number): BlastmapSeverity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}
function scoreOf(value: string | number | undefined): number | undefined {
  const score =
    typeof value === "string" ? (value.trim() === "" ? Number.NaN : Number(value)) : value;
  return score !== undefined && Number.isFinite(score) ? score : undefined;
}
// --- end of the copy --------------------------------------------------------

/** What Blastmap shows for a result: its score when it has one, else its level. */
function blastmapSeverity(result: { level?: string; properties?: Record<string, unknown> }) {
  const score = scoreOf(result.properties?.["security-severity"] as string | undefined);
  return score !== undefined
    ? severityFromScore(score)
    : (LEVEL_SEVERITY.get(result.level ?? "warning") ?? "medium");
}

/** What Blastmap must show for each severity the scanner reports. It has no
 *  `info`, and the lowest band it has is the honest place for one. */
const EXPECTED: Record<Severity, BlastmapSeverity> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "low",
};

function concern(severity: Severity): Concern {
  return {
    id: severity,
    source: "trivy",
    rule_id: "trivy:AVD-AWS-0088",
    severity,
    category: "security",
    evidence: "S3 bucket is not encrypted",
    location: { file: "main.tf", line: 1 },
    remediation_hint: null,
  };
}

describe("SARIF severity, as ArkWarden Blastmap reads it", () => {
  it.each([...SEVERITIES])("shows a %s finding in the same band", (severity) => {
    const result = buildSarifReport([concern(severity)]).runs[0]?.results[0];
    expect(result).toBeDefined();
    expect(blastmapSeverity(result!)).toBe(EXPECTED[severity]);
  });

  it("never shows a finding as worse than it is when only the level is read", () => {
    const rank: Record<BlastmapSeverity, number> = { critical: 3, high: 2, medium: 1, low: 0 };
    for (const severity of SEVERITIES) {
      const { level } = buildSarifReport([concern(severity)]).runs[0]!.results[0]!;
      const byLevel = LEVEL_SEVERITY.get(level ?? "") ?? "medium";
      expect(rank[byLevel], severity).toBeLessThanOrEqual(rank[EXPECTED[severity]]);
    }
  });
});

const HERE = dirname(fileURLToPath(import.meta.url));
const BLASTMAP_READER = resolve(
  HERE,
  "../../../../arkwarden-blastmap/packages/engine/src/sarif.ts",
);

describeWithSibling("Blastmap's SARIF reader still matches this copy", BLASTMAP_READER, () => {
  it("has every copied line of the severity mapping", () => {
    const source = readFileSync(BLASTMAP_READER, "utf8");
    for (const line of [
      '["error", "high"],',
      '["warning", "medium"],',
      '["note", "low"],',
      '["none", "low"],',
      'if (score >= 9) return "critical";',
      'if (score >= 7) return "high";',
      'if (score >= 4) return "medium";',
      'const severity = score !== undefined ? severityFromScore(score) : (LEVEL_SEVERITY.get(level) ?? "medium");',
    ]) {
      expect(source, line).toContain(line);
    }
  });

  it("reads the per-result properties this package writes", () => {
    const source = readFileSync(BLASTMAP_READER, "utf8");
    for (const key of ["arkwarden/scanner", "arkwarden/rule", "arkwarden/category"]) {
      expect(source, key).toContain(`"${key}"`);
    }
  });
});
