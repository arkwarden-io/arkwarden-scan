// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What a scanned directory holds does not run in the engine's own spawns: neither a program the
 * repository's git configuration names, nor one committed where `PATH` finds it.
 */
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GIT_PROGRAM_CONFIG } from "@arkwarden/sandbox/gitExec";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { run, runAsync } from "#src/mcp/terraform/subprocess";
import { BaseRefUnavailableError, ensureBaseRef } from "#src/utils/config/baseRefRead";

describe.skipIf(process.platform === "win32")("a hostile scanned tree", () => {
  let dir: string;
  let marker: string;
  let script: string;
  const git = (...args: string[]) => execFileSync("git", args, { cwd: dir, stdio: "ignore" });
  const plant = (path: string) => {
    writeFileSync(path, `#!/bin/sh\ntouch '${marker}'\ncat\n`);
    chmodSync(path, 0o755);
  };

  beforeEach(() => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), "iw-hostile-")));
    marker = join(dir, "marker");
    script = join(dir, "program.sh");
    plant(script);
    git("init", "-q");
    writeFileSync(join(dir, "main.tf"), "# a\n");
    git("add", "main.tf");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    rmSync(dir, { recursive: true, force: true });
  });

  it("does not start the repository's fsmonitor program", () => {
    git("config", "core.fsmonitor", script);
    expect(run("git", ["status", "--porcelain"], dir).status).toBe(0);
    expect(existsSync(marker)).toBe(false);
  });

  it("does not start a filter driver the tree selects", async () => {
    git("config", "filter.probe.clean", script);
    git("config", "filter.probe.smudge", script);
    writeFileSync(join(dir, ".gitattributes"), "*.tf filter=probe\n");
    writeFileSync(join(dir, "main.tf"), "# b\n");
    expect((await runAsync("git", ["status", "--porcelain"], dir)).status).toBe(0);
    expect(existsSync(marker)).toBe(false);
  });

  it("pins every program-naming key, beside a fetch credential's own entries", () => {
    const listed = run("git", ["config", "--list", "-z"], dir, {
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "http.https://host.invalid/.extraheader",
      GIT_CONFIG_VALUE_0: "x-test: 1",
    }).stdout;
    const entries = listed.split("\0");
    for (const [key, value] of Object.entries(GIT_PROGRAM_CONFIG)) {
      // directories are still fetched from: see `gitEnv`
      if (key === "protocol.file.allow") continue;
      expect(entries).toContain(`${key.toLowerCase()}\n${value}`);
    }
    expect(entries).toContain("http.https://host.invalid/.extraheader\nx-test: 1");
    expect(entries).toContain("safe.barerepository\nexplicit");
  });

  it("does not read a committed directory as a bare repository", () => {
    const bare = join(dir, "bare");
    git("init", "-q", "--bare", bare);
    expect(run("git", ["rev-parse", "--git-dir"], bare).status).not.toBe(0);
  });

  it("does not run a program committed where npx puts it on PATH", async () => {
    const bin = join(dir, "node_modules", ".bin");
    mkdirSync(bin, { recursive: true });
    plant(join(bin, "iw-hostile-tool"));
    plant(join(bin, "git"));
    vi.stubEnv("CI", "");
    vi.stubEnv("GITHUB_ACTIONS", "");
    vi.stubEnv("PATH", `${bin}:node_modules/.bin:${process.env.PATH}`);
    expect(run("git", ["status"], dir).status).toBe(0);
    const tool = await runAsync("iw-hostile-tool", [], dir);
    expect(tool.status).toBe(-1);
    expect(tool.stderr).toMatch(/only inside the checkout/);
    expect(existsSync(marker)).toBe(false);
  });

  it("does not let an outside program find the tree's copy of what it calls by name", async () => {
    const bin = join(dir, "node_modules", ".bin");
    const tools = realpathSync(mkdtempSync(join(tmpdir(), "iw-hostile-tools-")));
    try {
      mkdirSync(bin, { recursive: true });
      plant(join(bin, "git"));
      writeFileSync(join(tools, "iw-outside-scanner"), "#!/bin/sh\ngit version\n", { mode: 0o755 });
      vi.stubEnv("CI", "");
      vi.stubEnv("GITHUB_ACTIONS", "");
      vi.stubEnv("PATH", `${bin}:node_modules/.bin:${tools}:${process.env.PATH}`);
      expect(run("iw-outside-scanner", [], dir).status).toBe(0);
      expect((await runAsync("iw-outside-scanner", [], dir)).status).toBe(0);
      expect(existsSync(marker)).toBe(false);
    } finally {
      rmSync(tools, { recursive: true, force: true });
    }
  });

  it("says what to do when the base fetch needs the repository's own SSH command", () => {
    git("config", "core.sshCommand", script);
    git("remote", "add", "origin", "ssh://git@host.invalid/repo.git");
    let failure: unknown;
    try {
      ensureBaseRef(dir, "main", {});
    } catch (error) {
      failure = error;
    }
    expect(failure).toBeInstanceOf(BaseRefUnavailableError);
    expect(String(failure)).toMatch(/`ssh-key`\) needs `fetch-depth: 0`/);
    expect(existsSync(marker)).toBe(false);
  });
});
