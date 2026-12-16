// SPDX-License-Identifier: AGPL-3.0-only
// This scanner's part of the sandbox: what it hands `setSandboxHost`, and what it leaves to the
// host that embeds it. The runner, the seals, the shell's environment and the credential cover are
// `@arkwarden/sandbox`'s and are tested there; this file tests what only this scanner adds, and
// that nothing is bound until a process asks.
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setEnvAllowlist } from "@arkwarden/core/secrets";
import {
  getSandboxHost,
  hostCredentialEnv,
  resetSandboxHost,
  type SandboxHost,
  setSandboxHost,
} from "@arkwarden/sandbox/host";
import { configureShellNetwork, shellNetworkPolicy } from "@arkwarden/sandbox/network";
import { shellEnv } from "@arkwarden/sandbox/shellEnv";
import { credentialCover } from "@arkwarden/sandbox/workspaceCredentials";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createScanSandboxHost,
  installScanSandbox,
  parseRequireSandbox,
} from "#src/mcp/sandboxHost";
import { defaultShellNetworkPolicy } from "#src/mcp/shellNetworkPolicy";

beforeEach(() => {
  resetSandboxHost();
  configureShellNetwork({ mode: "allowlist", hosts: [], extra: [] });
});

afterEach(() => {
  vi.unstubAllEnvs();
  setEnvAllowlist("");
  resetSandboxHost();
});

describe("importing the module", () => {
  it("binds no host and no network policy", async () => {
    vi.resetModules();
    const host = await import("@arkwarden/sandbox/host");
    await import("#src/mcp/sandboxHost");
    await import("#src/mcp/terraform/tfSandbox");
    expect(() => host.getSandboxHost()).toThrow();
    const network = await import("@arkwarden/sandbox/network");
    expect(network.shellNetworkPolicy().hosts).toEqual([]);
  });

  it("leaves a host the consumer bound first in place, and a host it binds afterwards", async () => {
    vi.resetModules();
    const host = await import("@arkwarden/sandbox/host");
    const own: SandboxHost = {
      label: "consumer",
      tempDir: () => undefined,
      credentialEnv: { names: [], pointers: [] },
    };
    host.setSandboxHost(own);
    await import("#src/index");
    await import("#src/mcp/terraform/tfSandbox");
    expect(host.getSandboxHost()).toBe(own);
  });
});

describe("createScanSandboxHost", () => {
  it("builds a host named after the product and binds nothing", () => {
    const host = createScanSandboxHost();
    expect(host.label).toBe("arkwarden");
    expect(host.dataDirs).toEqual(["/var/lib/arkwarden"]);
    expect(() => getSandboxHost()).toThrow();
  });

  it("carries no agent harness: no sealed or hidden paths, no federation or Vertex credentials", () => {
    const host = createScanSandboxHost();
    expect(host.sealedPaths).toBeUndefined();
    expect(host.hiddenPaths).toBeUndefined();
    expect(host.credentialEnv).toEqual({ names: ["ARKWARDEN_GITLAB_TOKEN"], pointers: [] });
  });

  it("appends a host's extras to its own lists", () => {
    const tempDir = "/run/temp";
    const host = createScanSandboxHost({
      credentialEnv: {
        names: ["ANTHROPIC_WORKSPACE_ID"],
        pointers: ["ANTHROPIC_IDENTITY_TOKEN_FILE"],
      },
      dataDirs: ["/var/lib/other"],
      sealedPaths: (dir) => [`${dir}/policy.json`],
      hiddenPaths: (dir) => [`${dir}/askpass`],
    });
    expect(host.credentialEnv).toEqual({
      names: ["ARKWARDEN_GITLAB_TOKEN", "ANTHROPIC_WORKSPACE_ID"],
      pointers: ["ANTHROPIC_IDENTITY_TOKEN_FILE"],
    });
    expect(host.dataDirs).toEqual(["/var/lib/arkwarden", "/var/lib/other"]);
    expect(host.sealedPaths?.(tempDir)).toEqual(["/run/temp/policy.json"]);
    expect(host.hiddenPaths?.(tempDir)).toEqual(["/run/temp/askpass"]);
  });

  it("accepts a partial credential list", () => {
    expect(
      createScanSandboxHost({ credentialEnv: { pointers: ["X_FILE"] } }).credentialEnv,
    ).toEqual({
      names: ["ARKWARDEN_GITLAB_TOKEN"],
      pointers: ["X_FILE"],
    });
  });

  it("can be bound by the consumer itself", () => {
    const host = createScanSandboxHost();
    setSandboxHost(host);
    expect(getSandboxHost()).toBe(host);
  });
});

describe("parseRequireSandbox", () => {
  it.each([
    ["true", true],
    ["1", true],
    [" TRUE ", true],
    ["false", false],
    ["0", false],
    ["False", false],
    ["", false],
    [undefined, false],
  ])("reads %j as %s", (raw, want) => {
    expect(parseRequireSandbox(raw, "X")).toBe(want);
  });

  it.each(["yes", "on", "no", "2", "truee", "tru"])(
    "refuses %j and names the setting, so a typo never leaves the sandbox optional",
    (raw) => {
      expect(() => parseRequireSandbox(raw, "ARKWARDEN_REQUIRE_SANDBOX")).toThrow(
        /ARKWARDEN_REQUIRE_SANDBOX: ".*" is not true, false, 1 or 0/,
      );
    },
  );
});

describe("requireSandbox", () => {
  it("is left off the host unless the run asks, so the package default applies", () => {
    expect("requireSandbox" in createScanSandboxHost()).toBe(false);
    expect(createScanSandboxHost({ requireSandbox: false }).requireSandbox).toBe(false);
  });

  it("reaches the host the sandbox is given, as a boolean", () => {
    installScanSandbox({ requireSandbox: true });
    expect(getSandboxHost().requireSandbox).toBe(true);
  });

  it("can be turned off explicitly", () => {
    installScanSandbox({ requireSandbox: false });
    expect(getSandboxHost().requireSandbox).toBe(false);
  });

  it("leaves the Action's own INPUT_ variables out of a sandboxed command's environment", () => {
    installScanSandbox();
    vi.stubEnv("INPUT_FAIL-ON", "fail");
    vi.stubEnv("INPUT_REQUIRE-SANDBOX", "true");
    vi.stubEnv("INPUT_FLAVOR", "full");
    const names = Object.keys(shellEnv("restricted"));
    expect(names.filter((name) => name.startsWith("INPUT_"))).toEqual([]);
  });
});

describe("installScanSandbox", () => {
  let tempDir: string;
  beforeEach(() => {
    tempDir = realpathSync(mkdtempSync(join(tmpdir(), "iw-host-")));
  });
  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("binds the host, named after the product", () => {
    installScanSandbox();
    expect(getSandboxHost().label).toBe("arkwarden");
    expect(getSandboxHost().dataDirs).toEqual(["/var/lib/arkwarden"]);
  });

  it("gives the shell this product's default allow-list, not the package's empty one", () => {
    installScanSandbox();
    expect(shellNetworkPolicy()).toEqual(defaultShellNetworkPolicy());
    expect(shellNetworkPolicy().hosts.length).toBeGreaterThan(0);
  });

  it("refuses to replace a host that is already bound", () => {
    installScanSandbox();
    expect(() => installScanSandbox({ dataDirs: ["/var/lib/other"] })).toThrow(
      /already has a host/,
    );
  });

  it("reads the run's temp dir from the environment, and requires it", () => {
    installScanSandbox();
    const host = getSandboxHost();
    vi.stubEnv("ARKWARDEN_TEMP_DIR", tempDir);
    expect(host.tempDir()).toBe(tempDir);
    expect(host.requireTempDir?.()).toBe(tempDir);
    vi.stubEnv("ARKWARDEN_TEMP_DIR", "");
    expect(host.tempDir()).toBeUndefined();
    expect(() => host.requireTempDir?.()).toThrow(/ARKWARDEN_TEMP_DIR not set/);
  });

  it("creates nothing under the run's temp dir", () => {
    installScanSandbox();
    mkdirSync(join(tempDir, "keep"));
    vi.stubEnv("ARKWARDEN_TEMP_DIR", tempDir);
    expect(getSandboxHost().sealedPaths).toBeUndefined();
  });

  it("keeps the GitLab token, and an embedding host's credentials, out of the shell, allow-listed or not", () => {
    installScanSandbox({
      credentialEnv: {
        names: ["ANTHROPIC_WORKSPACE_ID"],
        pointers: ["ANTHROPIC_IDENTITY_TOKEN_FILE"],
      },
    });
    const names = ["ARKWARDEN_GITLAB_TOKEN", "ANTHROPIC_WORKSPACE_ID"];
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

  it("hides what an embedding host's credential pointers name, on top of the generic ones", () => {
    installScanSandbox({ credentialEnv: { pointers: ["ANTHROPIC_IDENTITY_TOKEN_FILE"] } });
    const cover = credentialCover(hostCredentialEnv().pointers);
    expect(cover.isCredentialPointerName("ANTHROPIC_IDENTITY_TOKEN_FILE")).toBe(true);
    expect(cover.isCredentialPointerName("GOOGLE_APPLICATION_CREDENTIALS")).toBe(true);
    expect(
      cover.credentialPointerPaths({ ANTHROPIC_IDENTITY_TOKEN_FILE: "/runner/temp/wif/token" }),
    ).toEqual(["/runner/temp/wif/token"]);
  });

  it("words a refused host with where its users opt in", () => {
    const refused = createScanSandboxHost().egressRefusedMessage;
    expect(refused?.("attacker.example", "not-allowed")).toMatch(
      /refused attacker\.example \(not-allowed\)\. .*shell_network_allow in \.arkwarden\.yml/,
    );
    expect(refused?.("github.com", "not-allowed")).toMatch(/shell_network_restore input/);
    expect(createScanSandboxHost().networkOptOutHint).toMatch(/shell_network: open/);
  });
});
