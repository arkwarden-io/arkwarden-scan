// SPDX-License-Identifier: AGPL-3.0-or-later
// This Action's part of the sandbox: what it hands `setSandboxHost`, and the harness files it
// seals or hides. The runner, the seals, the shell's environment and the credential cover are
// `@arkwarden/sandbox`'s and are tested there; this file tests what only this host adds.
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { setEnvAllowlist } from "@arkwarden/core/secrets";
import { getSandboxHost, hostCredentialEnv } from "@arkwarden/sandbox/host";
import { shellNetworkPolicy } from "@arkwarden/sandbox/network";
import { shellEnv } from "@arkwarden/sandbox/shellEnv";
import { credentialCover } from "@arkwarden/sandbox/workspaceCredentials";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EVIDENCE_FILE, LEARNINGS_FILE, SUMMARY_FILE } from "#src/brand";
import {
  ASKPASS_DIR_PREFIX,
  configSealPaths,
  harnessAssets,
  harnessPrivateDirs,
  prepareConfigSeal,
  sandboxHost,
} from "#src/mcp/sandboxHost";
import { defaultShellNetworkPolicy } from "#src/mcp/shellNetworkPolicy";

describe("harnessAssets", () => {
  let tempDir: string;
  beforeEach(() => {
    tempDir = realpathSync(mkdtempSync(join(tmpdir(), "iw-assets-")));
  });
  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  const touch = (...parts: string[]) => {
    const file = join(tempDir, ...parts);
    mkdirSync(join(file, ".."), { recursive: true });
    writeFileSync(file, "x");
    return file;
  };

  it("finds the hook scripts, the flag settings, the write policy and the gate plugin", () => {
    const gate = touch("arkwarden-pretool-gate.mjs");
    const stop = touch("arkwarden-stop-hook.sh");
    const settings = touch("arkwarden-claude-settings.json");
    const policy = touch("arkwarden-write-policy.json");
    const plugin = touch(".config", "opencode", "plugin", "arkwarden-subagent-gate.ts");
    const mcp = touch(".claude", "mcp.json");
    expect(new Set(harnessAssets(tempDir))).toEqual(
      new Set([gate, stop, settings, policy, plugin, mcp]),
    );
  });

  it("leaves the files the agent edits, and the run's own outputs, writable", () => {
    touch("arkwarden-learnings.md");
    touch("arkwarden-summary.md");
    touch("arkwarden-evidence.json");
    touch("arkwarden-vex.cdx.json");
    touch("arkwarden-oscal.json");
    expect(harnessAssets(tempDir)).toEqual([]);
  });

  it("leaves files without the product prefix, and subdirectories, alone", () => {
    touch("notes.txt");
    touch("pm-bin", "arkwarden-not-a-direct-child");
    mkdirSync(join(tempDir, "arkwarden-a-directory"));
    expect(harnessAssets(tempDir)).toEqual([]);
  });

  it("yields nothing for a temp dir that does not exist", () => {
    expect(harnessAssets(join(tempDir, "missing"))).toEqual([]);
  });
});

describe("harnessPrivateDirs", () => {
  let tempDir: string;
  beforeEach(() => {
    tempDir = realpathSync(mkdtempSync(join(tmpdir(), "iw-private-")));
  });
  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("finds the askpass directories, and nothing else, under the temp dir", () => {
    const askpass = mkdtempSync(join(tempDir, ASKPASS_DIR_PREFIX));
    mkdirSync(join(tempDir, "arkwarden-other"));
    writeFileSync(join(tempDir, `${ASKPASS_DIR_PREFIX}file`), "x");
    expect(harnessPrivateDirs(tempDir)).toEqual([askpass]);
    expect(harnessPrivateDirs(join(tempDir, "missing"))).toEqual([]);
  });
});

describe("configSealPaths and prepareConfigSeal", () => {
  let tempDir: string;
  beforeEach(() => {
    tempDir = realpathSync(mkdtempSync(join(tmpdir(), "iw-config-")));
  });
  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("names every config tree either harness reads hooks, plugins or MCP settings from", () => {
    expect(new Set(configSealPaths(tempDir))).toEqual(
      new Set(
        [
          ".config/opencode",
          ".config/claude",
          ".config/git",
          ".claude",
          ".opencode",
          ".agents",
          ".local/share/opencode",
          ".cache/opencode",
          ".claude.json",
          ".gitconfig",
        ].map((rel) => join(tempDir, rel)),
      ),
    );
  });

  it("creates the trees and the user configs, so each can be sealed before the harness writes", () => {
    prepareConfigSeal(tempDir);
    for (const path of configSealPaths(tempDir)) {
      const isFile = path.endsWith(".claude.json") || path.endsWith(".gitconfig");
      expect(isFile ? statSync(path).isFile() : statSync(path).isDirectory()).toBe(true);
    }
    expect(readFileSync(join(tempDir, ".claude.json"), "utf8").trim()).toBe("{}");
    // an empty git config: it sets nothing, and nothing the shell writes can reach it
    expect(readFileSync(join(tempDir, ".gitconfig"), "utf8")).toBe("");
  });

  it("never replaces what the harness already wrote", () => {
    mkdirSync(join(tempDir, ".claude"), { recursive: true });
    writeFileSync(join(tempDir, ".claude", "mcp.json"), "mine");
    writeFileSync(join(tempDir, ".claude.json"), '{"a":1}');
    prepareConfigSeal(tempDir);
    expect(readFileSync(join(tempDir, ".claude", "mcp.json"), "utf8")).toBe("mine");
    expect(readFileSync(join(tempDir, ".claude.json"), "utf8")).toBe('{"a":1}');
  });

  it("creates nothing when the temp dir is missing", () => {
    const missing = join(tempDir, "missing");
    prepareConfigSeal(missing);
    expect(() => statSync(missing)).toThrow();
  });

  it("fails closed when a tree is a symlink, and still prepares the others", () => {
    const elsewhere = join(tempDir, "..", `${basename(tempDir)}-elsewhere`);
    mkdirSync(elsewhere, { recursive: true });
    try {
      symlinkSync(elsewhere, join(tempDir, ".claude"));
      expect(() => prepareConfigSeal(tempDir)).toThrow(/\.claude: not a real directory/);
      // each path has its own try: the failure did not skip the ones after it
      for (const rel of [".opencode", ".agents", join(".cache", "opencode")]) {
        expect(statSync(join(tempDir, rel)).isDirectory()).toBe(true);
      }
      expect(statSync(join(tempDir, ".claude.json")).isFile()).toBe(true);
    } finally {
      rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  it("fails closed when a tree is reached through a symlinked parent", () => {
    const elsewhere = join(tempDir, "..", `${basename(tempDir)}-elsewhere`);
    mkdirSync(elsewhere, { recursive: true });
    try {
      symlinkSync(elsewhere, join(tempDir, ".config"));
      expect(() => prepareConfigSeal(tempDir)).toThrow(/reached through a symlink/);
    } finally {
      rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  it("fails closed when a tree is a file, or the Claude config is a symlink or a directory", () => {
    writeFileSync(join(tempDir, ".agents"), "x");
    expect(() => prepareConfigSeal(tempDir)).toThrow(/\.agents: not a real directory/);
    rmSync(join(tempDir, ".agents"));
    // the failed call above still created the Claude config; start that case clean
    rmSync(join(tempDir, ".claude.json"), { force: true });

    writeFileSync(join(tempDir, "target.json"), "{}");
    symlinkSync(join(tempDir, "target.json"), join(tempDir, ".claude.json"));
    expect(() => prepareConfigSeal(tempDir)).toThrow(/\.claude\.json: not a real file/);
    rmSync(join(tempDir, ".claude.json"));

    mkdirSync(join(tempDir, ".claude.json"));
    expect(() => prepareConfigSeal(tempDir)).toThrow(/\.claude\.json: not a real file/);
  });

  it("fails closed when a tree cannot be created", () => {
    // `.cache` is a file, so `.cache/opencode` can never exist
    writeFileSync(join(tempDir, ".cache"), "x");
    expect(() => prepareConfigSeal(tempDir)).toThrow(/\.cache\/opencode: cannot create/);
    expect(statSync(join(tempDir, ".claude")).isDirectory()).toBe(true);
  });

  it("seals trees that sit outside the files the agent is meant to write", () => {
    // the allow-list (learnings, summary, evidence, ...) lives directly in the temp dir:
    // no sealed path is that file, holds it or sits above it
    for (const name of [LEARNINGS_FILE, SUMMARY_FILE, EVIDENCE_FILE]) {
      const file = join(tempDir, name);
      for (const sealed of configSealPaths(tempDir)) {
        expect(file === sealed || file.startsWith(`${sealed}/`)).toBe(false);
      }
    }
  });
});

describe("the host it installs", () => {
  let tempDir: string;
  beforeEach(() => {
    tempDir = realpathSync(mkdtempSync(join(tmpdir(), "iw-host-")));
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    setEnvAllowlist("");
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("is the sandbox's host from import on, named after the product", () => {
    expect(getSandboxHost()).toBe(sandboxHost);
    expect(sandboxHost.label).toBe("arkwarden");
    expect(sandboxHost.dataDirs).toEqual(["/var/lib/arkwarden"]);
  });

  it("gives the shell this product's default allow-list, not the package's empty one", () => {
    expect(shellNetworkPolicy()).toEqual(defaultShellNetworkPolicy());
    expect(shellNetworkPolicy().hosts.length).toBeGreaterThan(0);
  });

  it("reads the run's temp dir from the environment, and requires it", () => {
    vi.stubEnv("ARKWARDEN_TEMP_DIR", tempDir);
    expect(sandboxHost.tempDir()).toBe(tempDir);
    expect(sandboxHost.requireTempDir?.()).toBe(tempDir);
    vi.stubEnv("ARKWARDEN_TEMP_DIR", "");
    expect(sandboxHost.tempDir()).toBeUndefined();
    expect(() => sandboxHost.requireTempDir?.()).toThrow(/ARKWARDEN_TEMP_DIR not set/);
  });

  it("seals the agent's config trees, created first, and the harness's assets", () => {
    writeFileSync(join(tempDir, "arkwarden-write-policy.json"), "{}");
    const sealed = sandboxHost.sealedPaths?.(tempDir) ?? [];
    expect(new Set(sealed)).toEqual(
      new Set([...configSealPaths(tempDir), join(tempDir, "arkwarden-write-policy.json")]),
    );
    expect(statSync(join(tempDir, ".claude")).isDirectory()).toBe(true);
  });

  it("refuses the launch when a config tree cannot be sealed", () => {
    writeFileSync(join(tempDir, ".agents"), "x");
    expect(() => sandboxHost.sealedPaths?.(tempDir)).toThrow(/\.agents: not a real directory/);
  });

  it("hides the askpass directories", () => {
    const askpass = mkdtempSync(join(tempDir, ASKPASS_DIR_PREFIX));
    expect(sandboxHost.hiddenPaths?.(tempDir)).toEqual([askpass]);
  });

  it("keeps the federation, GitLab and Vertex credentials out of the shell, allow-listed or not", () => {
    const names = [
      "ANTHROPIC_FEDERATION_RULE_ID",
      "ANTHROPIC_ORGANIZATION_ID",
      "ANTHROPIC_IDENTITY_TOKEN_FILE",
      "ANTHROPIC_SERVICE_ACCOUNT_ID",
      "ANTHROPIC_WORKSPACE_ID",
      "ARKWARDEN_GITLAB_TOKEN",
      "VERTEX_SERVICE_ACCOUNT_JSON",
    ];
    for (const name of names) vi.stubEnv(name, "canary-host-credential");
    vi.stubEnv("TF_IN_AUTOMATION", "1");
    setEnvAllowlist(names.join("\n"));
    for (const mode of ["restricted", "inherit"] as const) {
      const env = shellEnv(mode);
      for (const name of names) expect(env, `${mode} ${name}`).not.toHaveProperty(name);
      expect(JSON.stringify(env)).not.toContain("canary-host-credential");
    }
    expect(shellEnv("inherit").TF_IN_AUTOMATION).toBe("1");
  });

  it("hides the federation token file, on top of the generic pointers", () => {
    const cover = credentialCover(hostCredentialEnv().pointers);
    expect(cover.isCredentialPointerName("ANTHROPIC_IDENTITY_TOKEN_FILE")).toBe(true);
    expect(cover.isCredentialPointerName("GOOGLE_APPLICATION_CREDENTIALS")).toBe(true);
    expect(
      cover.credentialPointerPaths({ ANTHROPIC_IDENTITY_TOKEN_FILE: "/runner/temp/wif/token" }),
    ).toEqual(["/runner/temp/wif/token"]);
  });

  it("words a refused host with where its users opt in", () => {
    const refused = sandboxHost.egressRefusedMessage;
    expect(refused?.("attacker.example", "not-allowed")).toMatch(
      /refused attacker\.example \(not-allowed\)\. .*shell_network_allow in \.arkwarden\.yml/,
    );
    expect(refused?.("github.com", "not-allowed")).toMatch(/shell_network_restore input/);
    expect(sandboxHost.networkOptOutHint).toMatch(/shell_network: open/);
  });
});
