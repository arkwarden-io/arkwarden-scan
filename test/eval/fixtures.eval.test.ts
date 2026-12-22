// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { type GroundTruth, scoreAccuracy } from "./accuracy.ts";
import { captureFindings } from "./harness.ts";

/**
 * SCAN-09 and SCAN-10: the eval fixtures scored with the REAL toolchain (terraform, trivy,
 * checkov, tflint on PATH, provider downloads allowed). Off unless ARKWARDEN_EVAL_TOOLCHAIN=1,
 * because a unit run has no scanners and no network; `pnpm eval:scan` is the interactive form.
 */
const on = process.env.ARKWARDEN_EVAL_TOOLCHAIN === "1";
const root = resolve(import.meta.dirname, "..", "..");
const truthOf = (dir: string) =>
  JSON.parse(readFileSync(resolve(root, "fixtures", dir, "expected.json"), "utf-8")) as GroundTruth;
const scan = (dir: string) => captureFindings(resolve(root, "fixtures", dir));

describe.skipIf(!on)("eval fixtures against the real toolchain", { timeout: 600_000 }, () => {
  it("SCAN-09: the known-good AWS, Azure and Google Cloud fixture has no high or critical finding", async () => {
    const capture = await scan("terraform-good-multicloud");
    for (const needed of ["terraform-validate", "trivy", "checkov"]) {
      expect(capture.ran, `${needed} must have run, or this proves nothing`).toContain(needed);
    }
    const loud = capture.findings.filter((f) => f.severity === "high" || f.severity === "critical");
    expect(loud.map((f) => `${f.severity} ${f.rule_id}`)).toEqual([]);
    expect(
      capture.findings.length,
      "the fixture is not empty of findings: it is a clean fixture, not a silent one",
    ).toBeGreaterThan(0);
  });

  it("SCAN-10: terraform-critical-multicloud (AWS and Azure) detects every declared defect", async () => {
    const accuracy = scoreAccuracy(
      truthOf("terraform-critical-multicloud"),
      await scan("terraform-critical-multicloud"),
    );
    expect(accuracy.coverage_complete).toBe(true);
    expect(accuracy.recall).toBe(1);
  });

  it("SCAN-10: the Google Cloud and Azure fixture detects every declared defect at or above its floor", async () => {
    const accuracy = scoreAccuracy(
      truthOf("terraform-critical-gcp-azure"),
      await scan("terraform-critical-gcp-azure"),
    );
    expect(accuracy.coverage_complete).toBe(true);
    // tcp/22 from 0.0.0.0/0 on a Google firewall is high, as on AWS and Azure (checkov
    // CKV_GCP_2 is rated by our own table; trivy's GCP-0071 is passed through as trivy rates it)
    expect(
      accuracy.outcomes.filter((o) => o.status === "missed").map((o) => o.defect.class),
    ).toEqual([]);
    expect(accuracy.recall).toBe(1);
  });

  it("SCAN-16: two scans of one tree, same tools, give the same findings in the same order", async () => {
    const key = (c: Awaited<ReturnType<typeof scan>>) =>
      c.findings.map((f) => [f.rule_id, f.severity, f.file, f.line].join("|"));
    const first = await scan("terraform-critical-gcp-azure");
    const second = await scan("terraform-critical-gcp-azure");
    expect(key(first).length).toBeGreaterThan(10);
    expect(key(second)).toEqual(key(first));
  });
});
