// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Trivy's checks come from the pinned binary alone. `--skip-check-update` stops the download of a
 * checks bundle but not the use of one an earlier run left in trivy's cache directory, so a scan
 * is given an empty cache directory of its own, made for it and removed after it.
 */
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetScannerNetns } from "#src/mcp/terraform/scannerNetns";
import type { RunResult } from "#src/mcp/terraform/subprocess";
import { resetToolVersionCache } from "#src/mcp/terraform/toolchainIntegrity";
import { resetTreeTrust } from "#src/mcp/terraform/treeTrust";

interface Call {
  args: string[];
  /** what the cache directory held while trivy "ran"; undefined when it named none */
  cacheEntries: string[] | undefined;
}

const { calls } = vi.hoisted(() => ({ calls: [] as Call[] }));

vi.mock("#src/mcp/terraform/treeTools", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/treeTools")>();
  return { ...actual, treeToolRoute: () => "host" as const };
});

vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  const fs = await import("node:fs");
  const ok = (stdout: string): RunResult => ({ status: 0, stdout, stderr: "", missing: false });
  const fake = (cmd: string, args: string[]): RunResult => {
    if (args[0] === "--version") return ok(`${cmd} 9.9.9`);
    if (cmd === "trivy" || cmd.endsWith("/trivy")) {
      const at = args.indexOf("--cache-dir");
      const dir = at === -1 ? undefined : args[at + 1];
      calls.push({
        args,
        cacheEntries: dir && fs.existsSync(dir) ? fs.readdirSync(dir) : undefined,
      });
    }
    return ok("{}");
  };
  return {
    ...actual,
    run: (cmd: string, args: string[]) => fake(cmd, args),
    runAsync: async (cmd: string, args: string[]) => fake(cmd, args),
    runTfAsync: async (args: string[]) => fake("terraform", args),
  };
});

const { runScanners } = await import("#src/mcp/terraform/scanners");

let tree: string;
beforeEach(() => {
  tree = mkdtempSync(join(tmpdir(), "iw-trivy-cache-repo-"));
  writeFileSync(join(tree, "main.tf"), 'resource "null_resource" "a" {}\n');
  calls.length = 0;
  resetTreeTrust();
  resetToolVersionCache();
  resetScannerNetns({ netns: { method: "none" } });
});
afterEach(() => {
  resetTreeTrust();
  rmSync(tree, { recursive: true, force: true });
});

describe("trivy's cache directory", () => {
  it("is an empty directory made for the scan, so a host's cached checks bundle is never read", async () => {
    // a bundle an earlier run left in the cache of the user running this scan
    const home = mkdtempSync(join(tmpdir(), "iw-trivy-home-"));
    vi.stubEnv("HOME", home);
    vi.stubEnv("XDG_CACHE_HOME", join(home, ".cache"));
    try {
      await runScanners(tree);
      expect(calls.length).toBeGreaterThan(0);
      for (const call of calls) {
        const at = call.args.indexOf("--cache-dir");
        expect(at).toBeGreaterThan(-1);
        const dir = call.args[at + 1] as string;
        expect(dir.startsWith(home)).toBe(false);
        expect(call.cacheEntries).toEqual([]);
      }
    } finally {
      vi.unstubAllEnvs();
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("is removed after the scan, and is a new one for the next", async () => {
    await runScanners(tree);
    const first = calls.map((c) => c.args[c.args.indexOf("--cache-dir") + 1] as string);
    expect(first.length).toBeGreaterThan(0);
    expect(new Set(first).size).toBe(1);
    expect(existsSync(first[0] as string)).toBe(false);
    calls.length = 0;
    await runScanners(tree);
    const second = calls.map((c) => c.args[c.args.indexOf("--cache-dir") + 1] as string);
    expect(second[0]).not.toBe(first[0]);
  });
});
