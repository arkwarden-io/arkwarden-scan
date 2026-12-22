// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterAll, describe, expect, it, vi } from "vitest";
import { buildReportBody, cloudReportSkip, encodeReportBody } from "#src/action/cloudReport";
import { runFindingsGate } from "#src/gate/findingsGate";

/**
 * SCAN-06 and SCAN-08 with the real scanners: a tree holding a hard-coded AWS key, a password
 * default and a private key goes through the real scan and into the Cloud report body, which
 * must carry no secret value, no source line, and stay under the Cloud's limits. Off unless
 * ARKWARDEN_EVAL_TOOLCHAIN=1 (needs terraform, trivy and checkov on PATH and provider downloads).
 */
const on = process.env.ARKWARDEN_EVAL_TOOLCHAIN === "1";

const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const PASSWORD = "Tr0ub4dor&3-canary-pw";
const PEM_BODY = "MIIEowIBAAKCAQEAcanaryprivatekeybody0123456789abcdefghijklmnopqrstuvwxyz";
const dirs: string[] = [];

function tree(): string {
  const dir = mkdtempSync(join(tmpdir(), "tools-scan08-"));
  dirs.push(dir);
  mkdirSync(join(dir, "stack"));
  writeFileSync(
    join(dir, "stack", "main.tf"),
    `terraform {
  required_version = "~> 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region     = "eu-west-2"
  access_key = "${AWS_KEY}"
  secret_key = "${AWS_SECRET}"
}

variable "db_password" {
  type    = string
  default = "${PASSWORD}"
}

locals {
  deploy_key = <<-EOT
    -----BEGIN RSA PRIVATE KEY-----
    ${PEM_BODY}
    -----END RSA PRIVATE KEY-----
  EOT
}

resource "aws_db_instance" "main" {
  identifier          = "x"
  allocated_storage   = 20
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  username            = "admin"
  password            = var.db_password
  skip_final_snapshot = true
}
`,
  );
  return dir;
}

afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

describe.skipIf(!on)("the Cloud report built from a real scan", { timeout: 600_000 }, () => {
  it("SCAN-08: carries no secret value and no source line, keeps rule id and file:line, and fits the limits", async () => {
    const root = tree();
    const env = { GITHUB_EVENT_NAME: "push" } as NodeJS.ProcessEnv;
    const run = await runFindingsGate({ cwd: join(root, "stack"), env });
    expect(run.scanned).toBe(true);
    const body = buildReportBody(run, {
      env,
      relDir: "stack",
      sha: "a".repeat(40),
      version: "0.1.9",
    });
    expect(body.findings.length).toBeGreaterThan(0);
    const wire = gunzipSync(encodeReportBody(body)).toString("utf-8");
    for (const secret of [AWS_KEY, AWS_SECRET, PASSWORD, PEM_BODY, "BEGIN RSA PRIVATE KEY"]) {
      expect(wire.includes(secret), `the report holds ${secret.slice(0, 12)}...`).toBe(false);
    }
    expect(body.findings.every((f) => f.file.startsWith("stack/") && f.rule_id !== "")).toBe(true);
    expect(body.findings.some((f) => f.line !== undefined)).toBe(true);
    expect(Buffer.byteLength(wire)).toBeLessThan(16_000_000);
  });

  it("SCAN-06: a scan that did not cover everything (a scanner missing) is not reported, so Cloud keeps its findings", async () => {
    const root = mkdtempSync(join(tmpdir(), "tools-scan06-"));
    dirs.push(root);
    writeFileSync(join(root, "main.tf"), 'resource "terraform_data" "x" {}\n');
    const env = {
      GITHUB_EVENT_NAME: "push",
      GITHUB_REPOSITORY: "acme/infra",
      GITHUB_REF: "refs/heads/main",
      PATH: "/usr/bin:/bin", // no terraform, trivy or checkov
    } as NodeJS.ProcessEnv;
    vi.stubEnv("PATH", "/usr/bin:/bin");
    const run = await runFindingsGate({ cwd: root, env }).finally(() => vi.unstubAllEnvs());
    // An inconclusive run (a scanner or validate did not run) would send a partial snapshot, and
    // the Cloud takes a report as the repository's whole set of findings.
    const skip = cloudReportSkip(env, { repository: { default_branch: "main" } } as never, run);
    expect(run.verdict).toBe("inconclusive");
    expect(run.gaps.length).toBeGreaterThan(0);
    expect(skip).toMatch(/did not cover everything/);
  });
});
