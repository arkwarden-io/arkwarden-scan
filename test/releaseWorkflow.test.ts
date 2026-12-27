// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The publish job holds the npm publish credential and installs nothing, so what it publishes
 * was made by the `build` job. This reads the release workflow as text and pins that a second
 * build, without the credential, has to reproduce those files before anything uses them.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// Comments dropped: a block above a job would otherwise be counted as the end of the one before.
const workflow = readFileSync(
  new URL("../.github/workflows/release.yml", import.meta.url),
  "utf8",
).replace(/^\s*#.*\n/gm, "");

/** The text of one job under `jobs:`: from its two-space key to the next one. */
function job(name: string): string {
  const found = new RegExp(`^  ${name}:\\n((?: {4}.*\\n|\\n)*)`, "m").exec(workflow)?.[1];
  if (!found) throw new Error(`release.yml has no ${name} job`);
  return found;
}

/** The job's steps without the artifact upload, which only `build` does. */
const builds = (name: string) =>
  job(name)
    .slice(job(name).indexOf("    steps:\n"))
    .replace(/^ {6}- uses: actions\/upload-artifact@[\s\S]*?(?=^ {6}- |(?![\s\S]))/m, "")
    .trim();

describe("release.yml publishes only a reproduced build", () => {
  it("rebuilds with the same steps, without the credential and without the first build", () => {
    expect(builds("rebuild")).toBe(builds("build"));
    expect(job("rebuild")).not.toMatch(/id-token|environment:|upload-artifact/);
    expect(job("rebuild")).toMatch(/^ {4}needs: \[release-please, verify\]$/m);
  });

  it.each(["publish", "image-build"])(
    "%s compares the two builds before using the files",
    (name) => {
      const text = job(name);
      expect(text).toMatch(/^ {4}needs: \[release-please, verify, tests, build, rebuild\]$/m);
      expect(text).toContain(`REBUILT_SUMS_SHA256: \${{ needs.rebuild.outputs.sums_sha256 }}`);
      const compare = text.indexOf('[ "$EXPECTED_SUMS_SHA256" = "$REBUILT_SUMS_SHA256" ]');
      expect(compare).toBeGreaterThan(text.indexOf("actions/download-artifact@"));
      expect(compare).toBeLessThan(text.indexOf("sha256sum --check"));
    },
  );

  it("runs ci.yml on the verified commit, and both publish jobs wait for it", () => {
    const tests = job("tests");
    expect(tests).toContain("uses: ./.github/workflows/ci.yml");
    expect(tests).toContain(`ref: \${{ needs.verify.outputs.sha }}`);
    // a job skipped by `always()` or `!cancelled()` would publish over a failed test
    for (const name of ["publish", "image-build"]) {
      expect(job(name)).not.toMatch(/always\(\)|cancelled\(\)|failure\(\)/);
    }
    const ci = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
    expect(ci).toContain(`ref: \${{ inputs.ref }}`);
  });
});
