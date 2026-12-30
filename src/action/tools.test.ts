// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { devNull, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  CHECKOV_PYTHON,
  CHECKOV_REQUIREMENTS,
  CHECKOV_VERSION,
  TOOL_PINS,
} from "#src/action/toolPins";
import {
  type InstallDeps,
  installTools,
  pinArch,
  sha256Hex,
  type ToolPins,
  toolsFor,
} from "#src/action/tools";

const repoRoot = new URL("../../", import.meta.url).pathname;

/**
 * A fake world: every pinned URL serves bytes whose hash the test swaps into the pins, the
 * archive tools "unpack" by writing an empty file where the real one would, and each tool
 * answers its version as the pinned release does.
 */
function world(
  overrides: { body?: (url: string) => Uint8Array; version?: (cmd: string) => string } = {},
) {
  const calls: {
    cmd: string;
    args: readonly string[];
    env?: NodeJS.ProcessEnv | undefined;
    cwd?: string | undefined;
  }[] = [];
  const served = new Map<string, Uint8Array>();
  // the same releases, each with the hash of the bytes this fake serves for it
  const pins = Object.fromEntries(
    Object.entries(TOOL_PINS).map(([name, tool]) => [
      name,
      {
        version: tool.version,
        assets: Object.fromEntries(
          Object.entries(tool.assets).map(([arch, asset]) => {
            const bytes = new TextEncoder().encode(`asset ${asset.url}`);
            served.set(asset.url, bytes);
            return [arch, { url: asset.url, sha256: sha256Hex(bytes) }];
          }),
        ),
      },
    ]),
  ) as ToolPins;
  const versionOf = (cmd: string): string => {
    const name = basename(cmd);
    if (name === "terraform") return `Terraform v${TOOL_PINS.terraform.version}\non linux_amd64\n`;
    if (name === "tflint")
      return `TFLint version ${TOOL_PINS.tflint.version}\n+ ruleset.terraform\n`;
    if (name === "trivy") return `Version: ${TOOL_PINS.trivy.version}\n`;
    if (name === "betterleaks") return `${TOOL_PINS.betterleaks.version}\n`;
    if (name === "uv") return `uv ${TOOL_PINS.uv.version} (x86_64-unknown-linux-gnu)\n`;
    if (name === "checkov") return `${CHECKOV_VERSION}\n`;
    return "";
  };
  const deps: InstallDeps = {
    fetch: async (url) => {
      const body = overrides.body?.(url) ?? served.get(url);
      return {
        ok: body !== undefined,
        status: body ? 200 : 404,
        arrayBuffer: async () => (body ?? new Uint8Array()).slice().buffer,
      };
    },
    exec: async (cmd, args, env, cwd) => {
      calls.push({ cmd, args, env, cwd });
      if (cmd.endsWith("/unzip")) {
        const dest = args[args.indexOf("-d") + 1] as string;
        writeFileSync(join(dest, args[3] as string), "");
        return "";
      }
      if (cmd.endsWith("/tar")) {
        const into = args[args.indexOf("-C") + 1] as string;
        const member = args[args.length - 1] as string;
        mkdirSync(join(into, member, ".."), { recursive: true });
        writeFileSync(join(into, member), "");
        return "";
      }
      if (args[0] === "venv") {
        const venv = args[args.length - 1] as string;
        // uv refuses to replace an environment that is already there unless told to
        if (existsSync(venv) && !args.includes("--clear"))
          throw new Error(`A virtual environment already exists at: ${venv}`);
        mkdirSync(join(venv, "bin"), { recursive: true });
        writeFileSync(join(venv, "bin", "checkov"), "");
        return "";
      }
      if (args[0] === "pip") return "";
      return (overrides.version ?? versionOf)(cmd);
    },
    system: (name) => `/usr/bin/${name}`,
    log: () => {},
  };
  return { deps, calls, pins };
}

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "tools-"));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

const options = (w: { pins: ToolPins }, flavor: "default" | "full" = "default") => ({
  pins: w.pins,
  root,
  flavor,
  actionRoot: repoRoot,
  platform: "linux" as const,
  arch: "x64",
  env: { PATH: "/usr/bin" },
});

describe("installTools", () => {
  it("runs every program outside the checkout, and tflint without its plugins", async () => {
    const w = world();
    await installTools(options(w), w.deps);
    expect(new Set(w.calls.map((c) => c.cwd))).toEqual(new Set([root]));
    const tflint = w.calls.find((c) => c.cmd.endsWith("bin/tflint"));
    expect(tflint?.env?.TFLINT_CONFIG_FILE).toBe(devNull);
    expect(tflint?.env?.TFLINT_PLUGIN_DIR).toBe(join(devNull, "plugins"));
  });

  it("installs each pinned tool, checks its version and returns the directory for PATH", async () => {
    const w = world();
    const bin = await installTools(options(w), w.deps);
    expect(bin).toBe(join(root, "bin"));
    for (const tool of ["terraform", "tflint", "trivy", "checkov"]) {
      expect(existsSync(join(bin, tool))).toBe(true);
    }
    expect(existsSync(join(bin, "betterleaks"))).toBe(false);
    const uv = w.calls.filter((c) => c.cmd.endsWith("/uv")).map((c) => c.args);
    expect(uv).toContainEqual([
      "venv",
      "--quiet",
      "--clear",
      "--python",
      CHECKOV_PYTHON,
      "--managed-python",
      join(root, "checkov"),
    ]);
    const pip = uv.find((a) => a[0] === "pip") ?? [];
    expect(pip).toContain("--require-hashes");
    // the file is Checkov's whole tree with asteval overridden past Checkov's own exact pin
    expect(pip).toContain("--no-deps");
    expect(pip).toContain(join(repoRoot, CHECKOV_REQUIREMENTS));
  });

  it("installs again over a root an earlier step of the same job installed into", async () => {
    const w = world();
    await installTools(options(w), w.deps);
    const bin = await installTools(options(w), w.deps);
    expect(existsSync(join(bin, "checkov"))).toBe(true);
  });

  it("empties the root first, so nothing an earlier job left there is reused", async () => {
    const w = world();
    mkdirSync(join(root, "python"), { recursive: true });
    writeFileSync(join(root, "python", "planted"), "");
    await installTools(options(w), w.deps);
    expect(existsSync(join(root, "python", "planted"))).toBe(false);
  });

  it("adds Betterleaks for flavor full", async () => {
    const w = world();
    const bin = await installTools(options(w, "full"), w.deps);
    expect(existsSync(join(bin, "betterleaks"))).toBe(true);
    expect(toolsFor("full")).toContain("betterleaks");
    expect(toolsFor("default")).not.toContain("betterleaks");
  });

  it("refuses a download whose hash is not the pin, before unpacking it", async () => {
    const w = world({
      body: (url) =>
        (url.includes("trivy") ? new TextEncoder().encode("evil") : undefined) as never,
    });
    await expect(installTools(options(w), w.deps)).rejects.toThrow(/trivy .*sha256 mismatch/);
    expect(existsSync(join(root, "downloads", "trivy.tar.gz"))).toBe(false);
    expect(w.calls.some((c) => c.cmd.endsWith("/tar") && c.args.join(" ").includes("trivy"))).toBe(
      false,
    );
  });

  // SCAN-17: whichever pinned download is wrong, the install stops, names the tool, and the
  // runner is left without that tool and without anything unpacked from the bad bytes
  it.each(["terraform", "tflint", "trivy", "uv", "betterleaks"])(
    "SCAN-17: a %s archive that differs by one byte fails closed, naming it, with nothing unpacked",
    async (tool) => {
      const w = world();
      const url = TOOL_PINS[tool as keyof typeof TOOL_PINS].assets.amd64.url;
      const served = await w.deps.fetch(url);
      const good = new Uint8Array(await served.arrayBuffer());
      const bad = good.slice();
      bad[0] = (bad[0] ?? 0) ^ 1;
      const tampered = installTools(options(w, "full"), {
        ...w.deps,
        fetch: async (u) =>
          u === url
            ? { ok: true, status: 200, arrayBuffer: async () => bad.buffer as ArrayBuffer }
            : w.deps.fetch(u),
      });
      await expect(tampered).rejects.toThrow(
        new RegExp(`${tool} .*sha256 mismatch.*nothing was installed`),
      );
      expect(existsSync(join(root, "bin", tool))).toBe(false);
      // no archive tool was asked to open the tampered download
      expect(w.calls.some((c) => c.args.join(" ").includes(basename(url)))).toBe(false);
    },
  );

  it.each(["terraform", "tflint", "trivy", "uv", "betterleaks"])(
    "SCAN-17: a mirror that is down for %s fails the install naming it",
    async (tool) => {
      const w = world();
      const url = TOOL_PINS[tool as keyof typeof TOOL_PINS].assets.amd64.url;
      const down = installTools(options(w, "full"), {
        ...w.deps,
        fetch: async (u) =>
          u === url
            ? { ok: false, status: 503, arrayBuffer: async () => new ArrayBuffer(0) }
            : w.deps.fetch(u),
      });
      await expect(down).rejects.toThrow(new RegExp(`${tool} .*download failed \\(HTTP 503\\)`));
      expect(existsSync(join(root, "bin", tool))).toBe(false);
    },
  );

  it("fails on a download error", async () => {
    const w = world({ body: () => undefined as never });
    (w.deps as { fetch: InstallDeps["fetch"] }).fetch = async () => ({
      ok: false,
      status: 503,
      arrayBuffer: async () => new ArrayBuffer(0),
    });
    await expect(installTools(options(w), w.deps)).rejects.toThrow(/HTTP 503/);
  });

  it("refuses a tool that reports another version than its pin, whole line", async () => {
    const w = world({
      version: (cmd) =>
        cmd.endsWith("/terraform") ? `Terraform v${TOOL_PINS.terraform.version}0\n` : "",
    });
    await expect(installTools(options(w), w.deps)).rejects.toThrow(/terraform reports/);
  });

  it("needs unzip and tar from a root-owned directory", async () => {
    const w = world();
    await expect(installTools(options(w), { ...w.deps, system: () => undefined })).rejects.toThrow(
      /needs unzip/,
    );
  });

  it("fails when the requirements file is missing", async () => {
    const w = world();
    await expect(installTools({ ...options(w), actionRoot: root }, w.deps)).rejects.toThrow(
      /requirements file is missing/,
    );
  });
});

describe("pinArch", () => {
  it("maps the runners the pins cover, and refuses the rest", () => {
    expect(pinArch("linux", "x64")).toBe("amd64");
    expect(pinArch("linux", "arm64")).toBe("arm64");
    expect(() => pinArch("darwin", "arm64")).toThrow(/Linux runners only/);
    expect(() => pinArch("win32", "x64")).toThrow(/install-tools: false/);
    // the way out it names must exist: terraform validate needs the sandbox of a Linux runner too
    expect(() => pinArch("win32", "x64")).toThrow(/use a Linux runner/);
    expect(() => pinArch("win32", "x64")).toThrow(/verdict is inconclusive/);
    expect(() => pinArch("linux", "s390x")).toThrow(/no pinned builds/);
  });
});

describe("the pins", () => {
  it("are full sha256 digests on https URLs that name their version", () => {
    for (const [name, tool] of Object.entries(TOOL_PINS)) {
      for (const asset of Object.values(tool.assets)) {
        expect(asset.sha256, name).toMatch(/^[0-9a-f]{64}$/);
        expect(asset.url, name).toMatch(/^https:\/\//);
        expect(asset.url, name).toContain(tool.version);
      }
    }
  });

  it("pin Checkov in the requirements file, every line with a hash", () => {
    const text = readFileSync(join(repoRoot, CHECKOV_REQUIREMENTS), "utf8");
    expect(text).toMatch(new RegExp(`^checkov==${CHECKOV_VERSION.replace(/\./g, "\\.")} `, "m"));
    const requirements = text.split("\n").filter((l) => /^[A-Za-z0-9]/.test(l));
    expect(requirements.length).toBeGreaterThan(10);
    for (const line of requirements) expect(line, line).toMatch(/^[A-Za-z0-9._-]+==\S+( ;.*)? \\$/);
    expect(text.match(/--hash=sha256:[0-9a-f]{64}/g)?.length).toBeGreaterThanOrEqual(
      requirements.length,
    );
  });

  // Checkov pins asteval==1.0.6 exactly, below the sandbox-escape fixes in 1.0.9
  it("pin asteval at 1.0.9 or later in the requirements file", () => {
    const text = readFileSync(join(repoRoot, CHECKOV_REQUIREMENTS), "utf8");
    const version = /^asteval==(\d+)\.(\d+)\.(\d+)/m.exec(text);
    expect(version, "asteval pin").not.toBeNull();
    const [major = 0, minor = 0, patch = 0] = (version ?? []).slice(1).map(Number);
    expect(major * 1e6 + minor * 1e3 + patch).toBeGreaterThanOrEqual(1_000_009);
  });

  // the image and the CI templates install the same versions, when they are in the tree
  it("equal the Dockerfile's", () => {
    const dockerfile = join(repoRoot, "Dockerfile");
    if (!existsSync(dockerfile)) return;
    const text = readFileSync(dockerfile, "utf8");
    const arg = (name: string) => text.match(new RegExp(`^ARG ${name}=(.+)$`, "m"))?.[1]?.trim();
    expect(arg("TF_VERSION")).toBe(TOOL_PINS.terraform.version);
    expect(arg("TF_SHA256_AMD64")).toBe(TOOL_PINS.terraform.assets.amd64.sha256);
    expect(arg("TF_SHA256_ARM64")).toBe(TOOL_PINS.terraform.assets.arm64.sha256);
    expect(arg("TFLINT_VERSION")).toBe(`v${TOOL_PINS.tflint.version}`);
    expect(arg("TFLINT_SHA256_AMD64")).toBe(TOOL_PINS.tflint.assets.amd64.sha256);
    expect(arg("TFLINT_SHA256_ARM64")).toBe(TOOL_PINS.tflint.assets.arm64.sha256);
    expect(arg("TRIVY_VERSION")).toBe(`v${TOOL_PINS.trivy.version}`);
    expect(arg("TRIVY_SHA256_AMD64")).toBe(TOOL_PINS.trivy.assets.amd64.sha256);
    expect(arg("TRIVY_SHA256_ARM64")).toBe(TOOL_PINS.trivy.assets.arm64.sha256);
    expect(arg("CHECKOV_VERSION")).toBe(CHECKOV_VERSION);
    expect(text).toContain(`ghcr.io/astral-sh/uv:${TOOL_PINS.uv.version}@`);
  });
});
