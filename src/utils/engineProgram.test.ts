// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TRUSTED_DIRS } from "@arkwarden/sandbox/trustedBinary";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  engineProgram,
  findOnWindowsPath,
  preferInstalledTools,
  treeRoots,
  withChildPath,
} from "#src/utils/engineProgram";

const os = vi.hoisted(() => ({ home: undefined as string | undefined }));
vi.mock("node:os", async (original) => {
  const actual = await original<typeof import("node:os")>();
  return { ...actual, homedir: () => os.home ?? actual.homedir() };
});

// The real file system, as a CI run sees it: a PATH whose first entry is inside the checkout.
describe.skipIf(process.platform === "win32")("engineProgram", () => {
  let checkout: string;
  let outside: string;
  const plant = (dir: string, name: string) => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, name), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  };

  beforeEach(() => {
    checkout = realpathSync(mkdtempSync(join(tmpdir(), "iw-engine-checkout-")));
    outside = realpathSync(mkdtempSync(join(tmpdir(), "iw-engine-tools-")));
    vi.stubEnv("GITHUB_ACTIONS", "true");
    vi.stubEnv("GITHUB_WORKSPACE", checkout);
    vi.stubEnv(
      "PATH",
      [join(checkout, "node_modules", ".bin"), outside, ...TRUSTED_DIRS].join(":"),
    );
  });
  afterEach(() => {
    preferInstalledTools(undefined);
    os.home = undefined;
    vi.unstubAllEnvs();
    rmSync(checkout, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  it("runs the root-owned copy, not one planted earlier on PATH inside the checkout", () => {
    plant(join(checkout, "node_modules", ".bin"), "sh");
    const resolved = engineProgram("sh");
    expect(resolved.startsWith("/")).toBe(true);
    expect(resolved.startsWith(checkout)).toBe(false);
  });

  it("takes a workflow-installed tool from a PATH entry outside the checkout", () => {
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-a");
    plant(outside, "iw-engine-tool-a");
    expect(engineProgram("iw-engine-tool-a")).toBe(join(outside, "iw-engine-tool-a"));
  });

  // `hashicorp/setup-terraform` installs under the runner's temp dir and puts it on PATH
  it.each(["terraform", "tofu"])("runs the %s the workflow set up in the runner's temp", (name) => {
    vi.stubEnv("RUNNER_TEMP", outside);
    plant(join(checkout, "node_modules", ".bin"), name);
    plant(outside, name);
    expect(engineProgram(name, checkout)).toBe(join(outside, name));
  });

  it("takes no other tool from the runner's temp dir", () => {
    vi.stubEnv("RUNNER_TEMP", outside);
    plant(outside, "iw-engine-tool-t");
    expect(() => engineProgram("iw-engine-tool-t")).toThrow(/runner's temp dir/);
  });

  it("refuses a program whose only copy is inside the checkout", () => {
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-b");
    expect(() => engineProgram("iw-engine-tool-b")).toThrow(/only inside the checkout/);
  });

  it("leaves a program that is not installed as the bare name, so the spawn fails with ENOENT", () => {
    expect(engineProgram("iw-engine-tool-c")).toBe("iw-engine-tool-c");
  });

  it("runs the pinned install's copy, not the root-owned one a runner image carries", () => {
    plant(outside, "sh");
    preferInstalledTools(outside);
    expect(engineProgram("sh")).toBe(join(outside, "sh"));
    // a program the install lacks resolves as it always did
    expect(engineProgram("env")).not.toBe(join(outside, "env"));
    expect(engineProgram("env").startsWith("/")).toBe(true);
  });

  it("does not take an install directory the run's shell can write", () => {
    const inside = join(checkout, "tools");
    plant(inside, "sh");
    preferInstalledTools(inside);
    expect(engineProgram("sh").startsWith(checkout)).toBe(false);
  });

  it("keeps the bare name off CI", () => {
    vi.stubEnv("GITHUB_ACTIONS", "");
    vi.stubEnv("CI", "");
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-d");
    expect(engineProgram("iw-engine-tool-d")).toBe("iw-engine-tool-d");
  });

  it("skips the scanned tree off CI too", () => {
    vi.stubEnv("GITHUB_ACTIONS", "");
    vi.stubEnv("CI", "");
    mkdirSync(join(checkout, ".git"));
    mkdirSync(join(checkout, "infra"));
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-e");
    plant(outside, "iw-engine-tool-e");
    expect(engineProgram("iw-engine-tool-e", join(checkout, "infra"))).toBe(
      join(outside, "iw-engine-tool-e"),
    );
  });

  it("does not leave a missing program to a relative PATH entry", () => {
    vi.stubEnv("PATH", `node_modules/.bin:${outside}`);
    expect(engineProgram("iw-engine-tool-f", checkout)).toMatch(/^\/.*arkwarden-not-installed/);
  });

  it("does not count a home directory with a .git as the scanned checkout", () => {
    mkdirSync(join(outside, ".git"));
    mkdirSync(join(outside, "project"));
    vi.stubEnv("HOME", outside);
    expect(treeRoots([join(outside, "project")])).toEqual([join(outside, "project")]);
  });

  it("finds the home directory without HOME, as on Windows", () => {
    mkdirSync(join(outside, ".git"));
    mkdirSync(join(outside, "project"));
    vi.stubEnv("HOME", undefined);
    os.home = outside;
    expect(treeRoots([join(outside, "project")])).toEqual([join(outside, "project")]);
  });

  it("gives a child no PATH entry that is relative or inside the checkout", () => {
    const path = `${join(checkout, "node_modules", ".bin")}:node_modules/.bin::.:${outside}`;
    expect(withChildPath({ PATH: path }, checkout).PATH).toBe(outside);
    // an empty PATH would mean the working directory
    expect(withChildPath({ PATH: "." }, checkout).PATH).toMatch(/^\/.*arkwarden-not-installed/);
  });
});

describe("findOnWindowsPath", () => {
  const files = new Set(["C:\\tree\\git.exe", "C:\\tools\\git.exe", "git.exe"]);
  const real = (path: string) => (files.has(path) ? path : undefined);

  it("takes an absolute entry outside the tree, never the working directory", () => {
    const path = ".;\\rel;C:\\TREE;C:\\tools";
    expect(findOnWindowsPath("git", path, ["C:\\tree"], real)).toBe("C:\\tools\\git.exe");
    expect(findOnWindowsPath("git", ".;C:\\tree", ["C:\\tree"], real)).toBeUndefined();
  });
});
