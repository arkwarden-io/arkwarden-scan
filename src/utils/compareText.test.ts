// SPDX-License-Identifier: AGPL-3.0-or-later
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { compareText } from "#src/utils/compareText";

const BASELINE = resolve(import.meta.dirname, "../mcp/terraform/baseline.ts");

// Each pair is ordered differently by at least one locale's collation.
const WORDS = ["z", "ä", "B", "a", "I", "ı", "_x", "Z"];

describe("compareText", () => {
  it("orders by UTF-16 code unit", () => {
    expect([...WORDS].sort(compareText)).toEqual(["B", "I", "Z", "_x", "a", "z", "ä", "ı"]);
    expect(compareText("a", "a")).toBe(0);
  });

  it("is the order a locale-aware sort does not give", () => {
    const codeUnit = [...WORDS].sort(compareText);
    for (const locale of ["en", "sv", "tr"]) {
      expect([...WORDS].sort(new Intl.Collator(locale).compare)).not.toEqual(codeUnit);
    }
  });
});

/**
 * Runs `nextBaseline` (a file Scan writes and a gate compares against) in a fresh Node whose
 * default locale is `locale`: the process locale is read once at start, so it cannot be changed
 * inside this one.
 */
function baselineUnder(locale: string, dir: string): string {
  const script = join(dir, "run.mts");
  const concerns = WORDS.map((w, i) => ({
    id: `id${i}`,
    source: "trivy",
    rule_id: `trivy:${w}`,
    severity: "high",
    category: "security",
    evidence: "e",
    location: { file: `${w}.tf`, line: 1 },
    remediation_hint: null,
  }));
  const previous = { version: 1, keys: WORDS.map((w) => `gone-${w}`) };
  writeFileSync(
    script,
    [
      `import { nextBaseline } from ${JSON.stringify(pathToFileURL(BASELINE).href)};`,
      `const out = nextBaseline(${JSON.stringify(concerns)}, ${JSON.stringify(previous)}, "2026-12-13");`,
      "const locale = Intl.Collator().resolvedOptions().locale;",
      "process.stdout.write(JSON.stringify({ locale, out }));",
    ].join("\n"),
  );
  const env = { ...process.env, LC_ALL: locale, LANG: locale };
  const run = spawnSync(process.execPath, ["--conditions=@arkwarden/source", script], {
    env,
    encoding: "utf8",
  });
  if (run.status !== 0) throw new Error(run.stderr);
  return run.stdout;
}

describe("output under a non-English locale", () => {
  it("writes the same baseline under Swedish, Turkish and C locales", () => {
    const dir = mkdtempSync(join(tmpdir(), "scan-locale-"));
    try {
      const runs = ["C", "sv_SE.UTF-8", "tr_TR.UTF-8"].map((locale) => {
        const { locale: seen, out } = JSON.parse(baselineUnder(locale, dir));
        return { seen, out: JSON.stringify(out) };
      });
      // the child really ran under each locale, or this test proves nothing
      expect(runs.map((r) => r.seen)).toEqual(["en-US", "sv-SE", "tr-TR"]);
      expect(new Set(runs.map((r) => r.out)).size).toBe(1);
      const out = JSON.parse(runs[0]?.out ?? "{}");
      const sortedKeys = [...out.keys].sort(compareText);
      expect(Object.keys(out.index)).toEqual(sortedKeys);
      expect(out.resolved.map((e: { key: string }) => e.key)).toEqual(
        [...out.resolved.map((e: { key: string }) => e.key)].sort(compareText),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
