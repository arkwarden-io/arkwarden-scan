// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const secretScan = vi.hoisted(() => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: false, reason: "not under test", concerns: [] })),
}));
vi.mock("#src/mcp/terraform/secretScan", () => secretScan);

import { type GateScanContext, type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";
import {
  changedTerraformFiles,
  keepInScope,
  type RunScannersOptions,
} from "#src/mcp/terraform/scanners";
import { resetTreeTrust } from "#src/mcp/terraform/treeTrust";
import { buildConcern, type ScannerOutcome } from "#src/mcp/terraform/types";
import { parseToolSelection } from "#src/utils/config/toolSelection";

/**
 * A review with `working-directory` below the repository root, where the scanned root calls a
 * local module from outside it: the Action's `envs/prod` calling `../../modules/sg`. The scanner is
 * a double that follows the module the way a real one does and names its findings by their path
 * from the scanned directory; everything around it is the real gate scan.
 */

const ROOT_TF = `provider "aws" {
  region = "eu-west-1"
}

terraform {
  backend "s3" {
    bucket = "state"
    key    = "prod"
    region = "eu-west-1"
  }
}

module "sg" {
  source = "../../modules/sg"
}
`;
const SG_CLOSED = `resource "aws_security_group" "sg" {\n  ingress_cidr = "10.0.0.0/8"\n}\n`;
const SG_OPEN = `resource "aws_security_group" "sg" {\n  ingress_cidr = "0.0.0.0/0"\n}\n`;

let repo: string;
const git = (...args: string[]) =>
  execFileSync("git", args, { cwd: repo, stdio: ["ignore", "pipe", "ignore"] }).toString();
const write = (rel: string, text: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true });
  writeFileSync(join(repo, rel), text);
};
const commit = (message: string) => {
  git("add", "-A");
  git("commit", "-q", "--allow-empty", "-m", message);
};

/** The base holds `files`; the checkout is a branch whose change `change` writes. */
function setUp(files: Record<string, string>, change: Record<string, string>): [string, string] {
  git("init", "-q", "-b", "main");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "commit.gpgsign", "false");
  for (const [rel, text] of Object.entries(files)) write(rel, text);
  commit("base");
  const base = git("rev-parse", "HEAD").trim();
  git("checkout", "-q", "-b", "feature");
  for (const [rel, text] of Object.entries(change)) write(rel, text);
  commit("change");
  return [base, git("rev-parse", "HEAD").trim()];
}

/** the scoped scans the double was asked for, and the findings it names */
function doubleScanners(scopes: (string[] | undefined)[]): ScanScanners {
  const run = async (cwd: string, options?: RunScannersOptions) => {
    scopes.push(options?.scope);
    const { readFileSync } = await import("node:fs");
    const concerns = [];
    const sg = readFileSync(join(cwd, "../../modules/sg/main.tf"), "utf8");
    if (sg.includes("0.0.0.0/0")) {
      concerns.push(
        buildConcern({
          source: "trivy",
          rule: "AVD-AWS-0107",
          file: "../../modules/sg/main.tf",
          line: 2,
          severity: "high",
          category: "security",
          evidence: "an ingress rule allows 0.0.0.0/0",
          remediation_hint: null,
        }),
      );
    }
    const outcomes: ScannerOutcome[] = [{ source: "trivy", ran: true, concerns }];
    return keepInScope(outcomes, options?.scope);
  };
  return { changedTerraformFiles: () => null, runScannersCached: run, runScanners: run };
}

function ctx(cwd: string): GateScanContext {
  return {
    payload: { cwd, toolsEnabled: parseToolSelection("all") },
    tmpdir: mkdtempSync(join(tmpdir(), "arkwarden-outside-")),
  } as unknown as GateScanContext;
}

const BASE_FILES = {
  "envs/prod/main.tf": ROOT_TF,
  "modules/sg/main.tf": SG_CLOSED,
  "README.md": "docs\n",
};

describe("scanGate review: a module outside the working directory", () => {
  beforeEach(() => {
    repo = mkdtempSync(join(tmpdir(), "arkwarden-outside-repo-"));
    for (const name of ["GITHUB_BASE_REF", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH"]) {
      vi.stubEnv(name, undefined);
    }
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    resetTreeTrust();
    rmSync(repo, { recursive: true, force: true });
  });

  it("reads a change that only touches the module as introducing its finding", async () => {
    const [baseSha, headSha] = setUp(BASE_FILES, { "modules/sg/main.tf": SG_OPEN });
    const scopes: (string[] | undefined)[] = [];
    const result = await scanGate(ctx(join(repo, "envs/prod")), doubleScanners(scopes), {
      baseSha,
      headSha,
    });
    expect(result?.delta?.introduced).toHaveLength(1);
    expect(result?.delta?.introduced[0]?.concern.location.file).toBe("../../modules/sg/main.tf");
    expect(result?.concerns).toHaveLength(1);
    expect(result?.coverage?.gaps.join(" ")).not.toContain("could not be resolved");
  });

  it("does not let an unrelated change in the working directory hide it", async () => {
    const [baseSha, headSha] = setUp(BASE_FILES, {
      "modules/sg/main.tf": SG_OPEN,
      "envs/prod/README.md": "notes\n",
    });
    const scopes: (string[] | undefined)[] = [];
    const result = await scanGate(ctx(join(repo, "envs/prod")), doubleScanners(scopes), {
      baseSha,
      headSha,
    });
    expect(result?.delta?.introduced).toHaveLength(1);
    expect(scopes.every((s) => s?.includes("../../modules/sg"))).toBe(true);
  });

  it("reports a module it cannot resolve as a gap, and scans every root", async () => {
    const files = {
      ...BASE_FILES,
      "envs/prod/main.tf": `${ROOT_TF}\nmodule "gone" {\n  source = "../../modules/gone"\n}\n`,
    };
    const [baseSha, headSha] = setUp(files, { "modules/sg/main.tf": SG_OPEN });
    const scopes: (string[] | undefined)[] = [];
    const result = await scanGate(ctx(join(repo, "envs/prod")), doubleScanners(scopes), {
      baseSha,
      headSha,
    });
    expect(scopes.every((s) => s === undefined)).toBe(true);
    expect(result?.coverage?.gaps.join(" ")).toContain("../../modules/gone");
    expect(result?.coverage?.gaps.join(" ")).toContain("could not be resolved");
  });

  it("reports a module that leaves the repository as a gap", async () => {
    const files = {
      ...BASE_FILES,
      "envs/prod/main.tf": `${ROOT_TF}\nmodule "far" {\n  source = "../../../elsewhere"\n}\n`,
    };
    const [baseSha, headSha] = setUp(files, { "README.md": "more\n" });
    const result = await scanGate(ctx(join(repo, "envs/prod")), doubleScanners([]), {
      baseSha,
      headSha,
    });
    expect(result?.coverage?.gaps.join(" ")).toContain("could not be resolved");
  });

  it("raises again what a skip comment added in the outside module hid", async () => {
    const skipped = `#checkov:skip=CKV_AWS_24:ok\n${SG_OPEN}`;
    const [baseSha, headSha] = setUp(BASE_FILES, { "modules/sg/main.tf": skipped });
    git("update-ref", "refs/remotes/origin/main", baseSha);
    vi.stubEnv("GITHUB_BASE_REF", "main");
    // a scanner that honours the comment in whichever tree it is pointed at
    const run = async (cwd: string) => {
      const text = readFileSync(join(cwd, "../../modules/sg/main.tf"), "utf8");
      const open = text.includes("0.0.0.0/0") && !text.includes("checkov:skip=");
      const concerns = open
        ? [
            buildConcern({
              source: "checkov",
              rule: "CKV_AWS_24",
              file: "../../modules/sg/main.tf",
              line: 2,
              severity: "high",
              category: "security",
              evidence: "open",
              remediation_hint: null,
            }),
          ]
        : [];
      return [{ source: "checkov" as const, ran: true, concerns }];
    };
    const result = await scanGate(
      ctx(join(repo, "envs/prod")),
      { changedTerraformFiles: () => null, runScannersCached: run, runScanners: run },
      { baseSha, headSha },
    );
    expect(result?.delta?.introduced.map((i) => i.concern.location.file)).toEqual([
      "../../modules/sg/main.tf",
    ]);
  });

  it("lists the module's changed files for a diff-scoped scan, as paths from the working directory", () => {
    const [baseSha] = setUp(BASE_FILES, {
      "modules/sg/main.tf": SG_OPEN,
      "envs/prod/extra.tf": "locals {}\n",
    });
    git("update-ref", "refs/remotes/origin/main", baseSha);
    expect(changedTerraformFiles(join(repo, "envs/prod"))).toEqual(
      new Set(["extra.tf", "../../modules/sg/main.tf"]),
    );
  });
});
