// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { TOOL_NAME } from "#src/brand";
import {
  BAND_SEVERITY,
  bandVerdictReason,
  NATIVE_RULES,
  NATIVE_SOURCE,
  nativeRuleOf,
} from "#src/mcp/terraform/nativeRules";
import { SEVERITY_RANK } from "#src/mcp/terraform/types";

describe("the native rule registry", () => {
  it("uses the emitted-artifact wordmark as its source, so our SARIF round-trips", () => {
    // `mapSarifDriver` keys on this: a report we emit must come back as native
    // (and therefore ✗→✓ verifiable), not collapse to `reviewer`.
    expect(NATIVE_SOURCE).toBe(TOOL_NAME);
  });

  it("has unique ids", () => {
    const ids = NATIVE_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("looks up by both the bare and the namespaced form", () => {
    expect(nativeRuleOf("secret-persisted-to-state")?.id).toBe("secret-persisted-to-state");
    expect(nativeRuleOf("arkwarden:secret-persisted-to-state")?.id).toBe(
      "secret-persisted-to-state",
    );
    expect(nativeRuleOf("trivy:AVD-AWS-0088")).toBeNull();
  });

  it("states BOTH what each rule asserts and what it refuses to assert", () => {
    // The pair is the honesty contract the report and the evidence bundle quote
    // verbatim — a rule that only says what it found invites the reader to infer
    // the rest.
    for (const rule of NATIVE_RULES) {
      expect(rule.asserts.length, rule.id).toBeGreaterThan(40);
      expect(rule.doesNotAssert.length, rule.id).toBeGreaterThan(40);
    }
  });

  it("never lets a non-verified band present as a high/critical violation", () => {
    for (const [band, severity] of Object.entries(BAND_SEVERITY)) {
      if (band === "verified") continue;
      expect(SEVERITY_RANK[severity], band).toBeLessThanOrEqual(SEVERITY_RANK.medium);
    }
  });

  it("gives every non-verified band a verdict reason, and `verified` none", () => {
    for (const rule of NATIVE_RULES) {
      const reason = bandVerdictReason(rule);
      if (rule.band === "verified") expect(reason, rule.id).toBeNull();
      else expect(reason, rule.id).toContain(rule.doesNotAssert);
    }
  });

  it("keeps every style rule in the advisory band", () => {
    // A style finding is about the form of the code, never a violation:
    // `advisory` renders as `not-code-verifiable` and floors at `low`.
    for (const rule of NATIVE_RULES) {
      if (rule.category === "style") expect(rule.band, rule.id).toBe("advisory");
    }
  });
});

/**
 * The pack's prose, held to the pack.
 *
 * `docs/native-rules.md` is hand-written — deliberately, since most of its value
 * is the reasoning behind each rule and nothing can render that. What it must
 * not do is silently fall behind the registry: two rules were added and the doc
 * went on saying "Sixteen findings" and listing three version-requirement rules
 * where there were four, so a reader was being told the pack is smaller than it
 * is. These two assertions are the cheapest thing that would have caught that,
 * and neither constrains how the prose is written.
 */
describe("docs/native-rules.md", () => {
  const doc = readFileSync(
    join(import.meta.dirname, "..", "..", "..", "docs", "native-rules.md"),
    "utf8",
  );

  it("names every rule in the registry", () => {
    const undocumented = NATIVE_RULES.map((r) => r.id).filter((id) => !doc.includes(`\`${id}\``));
    expect(
      undocumented,
      `add a section to docs/native-rules.md for: ${undocumented.join(", ")}`,
    ).toEqual([]);
  });

  it("states the pack's real size", () => {
    // Spelled out, as the doc spells them. This is the headline number a
    // reader takes on trust and cannot check without opening the source.
    const WORDS = [
      "zero",
      "one",
      "two",
      "three",
      "four",
      "five",
      "six",
      "seven",
      "eight",
      "nine",
      "ten",
      "eleven",
      "twelve",
      "thirteen",
      "fourteen",
      "fifteen",
      "sixteen",
      "seventeen",
      "eighteen",
      "nineteen",
      "twenty",
      "twenty-one",
      "twenty-two",
      "twenty-three",
      "twenty-four",
      "twenty-five",
      "twenty-six",
      "twenty-seven",
      "twenty-eight",
      "twenty-nine",
      "thirty",
      "thirty-one",
      "thirty-two",
      "thirty-three",
    ];
    const capitalise = (w: string | undefined): string =>
      w === undefined ? "" : w[0]?.toUpperCase() + w.slice(1);
    const total = WORDS[NATIVE_RULES.length];
    expect(total, "the registry outgrew this test's number words").toBeDefined();

    expect(doc).toContain(`${capitalise(total)} findings are the exception`);
  });

  it("words the cloud-name rules for every cloud they cover, not Azure alone", () => {
    for (const id of ["name-invalid", "name-off-convention"]) {
      expect(nativeRuleOf(id)?.asserts, id).toMatch(/Azure, Google Cloud or AWS/);
    }
  });
});
