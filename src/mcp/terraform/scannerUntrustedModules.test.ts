// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The module sources of an untrusted tree are its author's: the scanners that resolve them get
 * git over https only, and trivy no network where the runner can give it none. tflint's version
 * probe never loads the tree's plugins, on any tree.
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { devNull, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseToolsNetwork } from "#src/mcp/terraform/scannerEgress";
import { resetScannerNetns } from "#src/mcp/terraform/scannerNetns";
import type { RunResult } from "#src/mcp/terraform/subprocess";
import { resetToolVersionCache } from "#src/mcp/terraform/toolchainIntegrity";
import { markTreeUntrusted, resetTreeTrust } from "#src/mcp/terraform/treeTrust";

const { calls } = vi.hoisted(() => ({
  calls: [] as { cmd: string; args: string[]; env: Record<string, string> | undefined }[],
}));

vi.mock("#src/mcp/terraform/treeTools", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/treeTools")>();
  return { ...actual, treeToolRoute: () => "host" as const };
});

vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  const fake = (cmd: string, args: string[], env?: Record<string, string>): RunResult => {
    calls.push({ cmd, args, env });
    return { status: 0, stdout: "{}", stderr: "", missing: false };
  };
  return {
    ...actual,
    run: (cmd: string, args: string[], _cwd: string, env?: Record<string, string>) =>
      fake(cmd, args, env),
    runAsync: async (cmd: string, args: string[], _cwd: string, env?: Record<string, string>) =>
      fake(cmd, args, env),
    runTfAsync: async (args: string[]) => fake("terraform", args),
  };
});

const { runScanners } = await import("#src/mcp/terraform/scanners");

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "iw-modules-"));
  writeFileSync(
    join(dir, "main.tf"),
    'module "a" {\n  source = "git::ssh://git@host.invalid/r"\n}\n',
  );
  vi.stubEnv("CI", "false");
  vi.stubEnv("GITHUB_ACTIONS", "");
  calls.length = 0;
  resetTreeTrust();
  resetToolVersionCache();
  resetScannerNetns({ netns: { method: "userns" }, which: (cmd) => `/opt/${cmd}` });
});
afterEach(() => {
  resetTreeTrust();
  resetScannerNetns();
  vi.unstubAllEnvs();
  rmSync(dir, { recursive: true, force: true });
});

const scan = () =>
  runScanners(dir, {
    downloadExternalModules: true,
    toolsNetwork: parseToolsNetwork(undefined),
  });
const ran = (tool: string, verb: string) =>
  calls.find((c) => [c.cmd, ...c.args].some((a) => a.endsWith(tool)) && c.args.includes(verb));
const HTTPS_ONLY = { GIT_ALLOW_PROTOCOL: "https", GIT_SSH_COMMAND: "false" };

describe("module sources of an untrusted tree", () => {
  it("runs trivy with no network and git over https only", async () => {
    markTreeUntrusted("a fork");
    await scan();
    const trivy = ran("trivy", "config");
    expect(trivy?.args).toContain("--net");
    expect(trivy?.env).toMatchObject(HTTPS_ONLY);
  });

  it("gives a downloading checkov git over https only", async () => {
    markTreeUntrusted("a fork");
    await scan();
    expect(ran("checkov", "--download-external-modules")?.env).toMatchObject(HTTPS_ONLY);
  });

  it("leaves a trusted tree's scanners as they were", async () => {
    await scan();
    expect(ran("trivy", "config")?.args).not.toContain("--net");
    expect(ran("trivy", "config")?.env).not.toHaveProperty("GIT_ALLOW_PROTOCOL");
    expect(ran("checkov", "--download-external-modules")?.env).not.toHaveProperty(
      "GIT_ALLOW_PROTOCOL",
    );
  });

  it.each([
    ["trusted", false],
    ["untrusted", true],
  ])("asks tflint its version without the tree's plugins (%s)", async (_name, untrusted) => {
    if (untrusted) markTreeUntrusted("a fork");
    await scan();
    const probe = ran("tflint", "--version");
    expect(probe?.env).toMatchObject({
      TFLINT_CONFIG_FILE: devNull,
      TFLINT_PLUGIN_DIR: join(devNull, "plugins"),
    });
  });
});
