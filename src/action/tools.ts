// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Installs the scanners the Action runs, at the versions in `toolPins.ts`.
 *
 * Every download is a release asset at a pinned URL, checked against the sha256 written in
 * `toolPins.ts` before anything is unpacked, and every tool is asked its version afterwards,
 * which must be the pin (an installer that quietly gives the latest is how a pin decays). No
 * script is fetched and run. Checkov comes from PyPI through uv, with every package of its tree
 * pinned by version and hash (`--require-hashes`), into a Python uv downloads and checks against
 * the hashes the pinned uv release carries. The file is the whole tree, with asteval overridden
 * past Checkov's own exact pin, so it is installed as it is (`--no-deps`), not resolved again.
 *
 * Everything goes under one directory of the runner's temp space, outside the workspace, and
 * its `bin` is put first on PATH, so the scan runs these and not whatever the runner image or
 * an earlier step left on PATH.
 */

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import { promisify } from "node:util";
import { trustedBinary } from "@arkwarden/sandbox/trustedBinary";
import {
  type Arch,
  CHECKOV_PYTHON,
  CHECKOV_REQUIREMENTS,
  CHECKOV_VERSION,
  type PinnedTool,
  TOOL_PINS,
} from "#src/action/toolPins";
import type { Flavor } from "#src/gate/flavor";
import { TFLINT_VERSION_ENV } from "#src/mcp/terraform/scannerEgress";
import { withChildPath } from "#src/utils/engineProgram";

const execFileP = promisify(execFile);

/** The outside world the installer touches; tests pass doubles. */
export interface InstallDeps {
  fetch: (
    url: string,
  ) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }>;
  /** run a program by absolute path; resolves with its stdout, rejects on a non-zero exit */
  exec: (
    cmd: string,
    args: readonly string[],
    env?: NodeJS.ProcessEnv,
    cwd?: string,
  ) => Promise<string>;
  /** find `tar` or `unzip` in a root-owned directory */
  system: (name: string) => string | undefined;
  log: (line: string) => void;
}

/** One pinned release per tool the installer knows. */
export type ToolPins = Record<keyof typeof TOOL_PINS, PinnedTool>;

export interface InstallOptions {
  /** the directory to install into; created if missing */
  root: string;
  flavor: Flavor;
  /** the Action's own checkout, where the Checkov requirements file is */
  actionRoot: string;
  platform: NodeJS.Platform;
  arch: string;
  env: NodeJS.ProcessEnv;
  /** the releases to install; the pins in `toolPins.ts` unless a test swaps them */
  pins?: ToolPins;
}

const defaultDeps: InstallDeps = {
  fetch: (url) => fetch(url, { redirect: "follow" }),
  exec: async (cmd, args, env, cwd) =>
    (await execFileP(cmd, [...args], { env, cwd, maxBuffer: 16 * 1024 * 1024 })).stdout,
  system: trustedBinary,
  log: () => {},
};

/** The runner's architecture as the pins name it, or an error for one they do not cover. */
export function pinArch(platform: NodeJS.Platform, arch: string): Arch {
  if (platform !== "linux") {
    throw new Error(
      `install-tools supports Linux runners only (this one is ${platform}); use a Linux runner, since the sandbox around terraform init and validate needs one too. ` +
        "With install-tools: false and terraform, trivy and checkov on PATH, the static scanners run and terraform validate is reported as not run, so the verdict is inconclusive",
    );
  }
  if (arch === "x64") return "amd64";
  if (arch === "arm64") return "arm64";
  throw new Error(`install-tools has no pinned builds for ${arch}; set install-tools: false`);
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Download a pinned asset and check it; the file is written only when the hash matches. */
async function download(
  name: string,
  tool: PinnedTool,
  arch: Arch,
  dest: string,
  deps: InstallDeps,
): Promise<void> {
  const { url, sha256 } = tool.assets[arch];
  const res = await deps.fetch(url);
  if (!res.ok) throw new Error(`${name} ${tool.version}: download failed (HTTP ${res.status})`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  const got = sha256Hex(bytes);
  if (got !== sha256) {
    throw new Error(
      `${name} ${tool.version}: sha256 mismatch (expected ${sha256}, got ${got}); nothing was installed`,
    );
  }
  writeFileSync(dest, bytes);
}

function need(deps: InstallDeps, name: string): string {
  const path = deps.system(name);
  if (!path) throw new Error(`install-tools needs ${name} in /usr/bin or /bin`);
  return path;
}

/** Ask a tool its version and require the pin, matched as a whole line. */
async function assertVersion(
  name: string,
  cmd: string,
  args: readonly string[],
  expected: string,
  pick: "first" | "last",
  deps: InstallDeps,
  env: NodeJS.ProcessEnv,
): Promise<void> {
  const lines = (await deps.exec(cmd, args, env))
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const line = (pick === "first" ? lines[0] : lines[lines.length - 1]) ?? "";
  if (line !== expected) {
    throw new Error(`${name} reports "${line}", not the pinned "${expected}"`);
  }
}

/** The tools `flavor` needs; betterleaks only runs in the full flavor. */
export function toolsFor(flavor: Flavor): string[] {
  const tools = ["terraform", "tflint", "trivy", "checkov"];
  if (flavor === "full") tools.push("betterleaks");
  return tools;
}

/**
 * Install every tool `options.flavor` needs into `options.root` and return the directory to
 * put first on PATH. Throws on any download, hash, unpack or version failure.
 */
export async function installTools(
  options: InstallOptions,
  deps: InstallDeps = defaultDeps,
): Promise<string> {
  const arch = pinArch(options.platform, options.arch);
  const pins: ToolPins = options.pins ?? TOOL_PINS;
  const bin = join(options.root, "bin");
  const downloads = join(options.root, "downloads");
  // start empty: a self-hosted runner keeps its tool cache between jobs, and nothing an
  // earlier job left there (a Python build above all) may be reused unchecked
  rmSync(options.root, { recursive: true, force: true });
  mkdirSync(bin, { recursive: true });
  mkdirSync(downloads, { recursive: true });
  // every program runs from the install root, never the checkout, whose files (a `.tflint.hcl`
  // and its plugins) some tools load from the working directory
  const outside = deps.exec;
  deps = { ...deps, exec: (cmd, args, env) => outside(cmd, args, env, options.root) };
  const env: NodeJS.ProcessEnv = {
    ...options.env,
    // no entry in the checkout: these programs look others up by name
    PATH: [bin, withChildPath({ PATH: options.env.PATH }, process.cwd()).PATH]
      .filter(Boolean)
      .join(delimiter),
    // `terraform version` would otherwise ask HashiCorp whether a newer release exists
    CHECKPOINT_DISABLE: "1",
  };
  const unzip = need(deps, "unzip");
  const tar = need(deps, "tar");
  const wanted = new Set(toolsFor(options.flavor));

  const zipTool = async (name: "terraform" | "tflint") => {
    const file = join(downloads, `${name}.zip`);
    await download(name, pins[name], arch, file, deps);
    await deps.exec(unzip, ["-o", "-q", file, name, "-d", bin]);
    chmodSync(join(bin, name), 0o755);
  };
  const tarTool = async (name: "trivy" | "betterleaks" | "uv", member: string, into: string) => {
    const file = join(downloads, `${name}.tar.gz`);
    await download(name, pins[name], arch, file, deps);
    await deps.exec(tar, ["-xzf", file, "-C", into, "--no-same-owner", member]);
  };

  await zipTool("terraform");
  await assertVersion(
    "terraform",
    join(bin, "terraform"),
    ["version"],
    `Terraform v${pins.terraform.version}`,
    "first",
    deps,
    env,
  );
  deps.log(`installed terraform ${pins.terraform.version}`);

  await zipTool("tflint");
  await assertVersion(
    "tflint",
    join(bin, "tflint"),
    ["--version"],
    `TFLint version ${pins.tflint.version}`,
    "first",
    deps,
    { ...env, ...TFLINT_VERSION_ENV },
  );
  deps.log(`installed tflint ${pins.tflint.version}`);

  await tarTool("trivy", "trivy", bin);
  await assertVersion(
    "trivy",
    join(bin, "trivy"),
    ["--version"],
    `Version: ${pins.trivy.version}`,
    "first",
    deps,
    env,
  );
  deps.log(`installed trivy ${pins.trivy.version}`);

  if (wanted.has("betterleaks")) {
    await tarTool("betterleaks", "betterleaks", bin);
    await assertVersion(
      "betterleaks",
      join(bin, "betterleaks"),
      ["--version"],
      pins.betterleaks.version,
      "first",
      deps,
      env,
    );
    deps.log(`installed betterleaks ${pins.betterleaks.version}`);
  }

  // uv lives outside bin: it builds Checkov's environment and is not a scanner
  const uvDir = join(options.root, "uv");
  mkdirSync(uvDir, { recursive: true });
  const uvMember = `uv-${arch === "amd64" ? "x86_64" : "aarch64"}-unknown-linux-gnu/uv`;
  await tarTool("uv", uvMember, uvDir);
  const uv = join(uvDir, uvMember);
  const uvEnv: NodeJS.ProcessEnv = {
    ...env,
    UV_PYTHON_INSTALL_DIR: join(options.root, "python"),
    UV_CACHE_DIR: join(options.root, "uv-cache"),
    UV_NO_CONFIG: "1",
  };
  const firstLine = (await deps.exec(uv, ["--version"], uvEnv)).split(/\r?\n/)[0] ?? "";
  if (!firstLine.startsWith(`uv ${pins.uv.version} `)) {
    throw new Error(`uv reports "${firstLine}", not the pinned ${pins.uv.version}`);
  }
  const requirements = join(options.actionRoot, CHECKOV_REQUIREMENTS);
  if (!existsSync(requirements))
    throw new Error(`the Checkov requirements file is missing (${requirements})`);
  const venv = join(options.root, "checkov");
  await deps.exec(
    uv,
    // --clear: a second run of the Action in one job finds the first one's environment there
    ["venv", "--quiet", "--clear", "--python", CHECKOV_PYTHON, "--managed-python", venv],
    uvEnv,
  );
  await deps.exec(
    uv,
    [
      "pip",
      "install",
      "--quiet",
      "--no-deps",
      "--require-hashes",
      "--python",
      join(venv, "bin", "python"),
      "-r",
      requirements,
    ],
    uvEnv,
  );
  const checkov = join(bin, "checkov");
  if (!existsSync(checkov)) symlinkSync(join(venv, "bin", "checkov"), checkov);
  await assertVersion("checkov", checkov, ["--version"], CHECKOV_VERSION, "last", deps, env);
  deps.log(`installed checkov ${CHECKOV_VERSION}`);

  return bin;
}
