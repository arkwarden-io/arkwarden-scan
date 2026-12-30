// SPDX-License-Identifier: AGPL-3.0-only
// The program behind each of the engine's own unsandboxed spawns, found without trusting PATH.
//
// `@arkwarden/sandbox/trustedBinary` finds root-owned programs and the copies on PATH outside
// given roots; which roots a CI run's shell can write (the checkout, the runner's temp dir, the
// working directory) is this host's to say, so the lookup is bound here.

import { accessSync, constants, existsSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep, win32 } from "node:path";
import { findBinaryOutsideRoots, trustedBinary } from "@arkwarden/sandbox/trustedBinary";
import { isCiRun, runnerEnv, setEnvVar } from "#src/utils/processEnv";

// Windows looks in a child's working directory, which here is the scanned tree, before PATH.
// libuv skips that step when this is set on the process that spawns.
if (process.platform === "win32") setEnvVar("NoDefaultCurrentDirectoryInExePath", "1");

const enginePrograms = new Map<string, string>();

/** the directory the Action's pinned, hash-verified install wrote the scanners to, when it ran */
let installedToolsDir: string | undefined;

/**
 * Make `dir`, where the pinned and verified scanners were installed, win over any other copy of
 * the same program. A root-owned `/usr/bin/trivy` on a self-hosted runner would otherwise run in
 * its place at whatever version it is, though every version check and hash covered only the
 * install. Not honoured inside the checkout, the runner's temp dir or the working directory,
 * which a run's shell can write.
 */
export function preferInstalledTools(dir: string | undefined): void {
  installedToolsDir = dir;
  enginePrograms.clear();
}

const isExecutableFile = (path: string): boolean => {
  try {
    if (!statSync(path).isFile()) return false;
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

const within = (path: string, root: string): boolean =>
  path === root || path.startsWith(root.endsWith(sep) ? root : `${root}${sep}`);

/**
 * Each of `dirs` and the checkout around it (the nearest directory above with a `.git`): where
 * the scanned repository's own files are. The home directory and what holds it are left out,
 * or a repository of dotfiles there would put every tool a developer installed inside it.
 */
export function treeRoots(dirs: readonly (string | undefined)[]): string[] {
  // Windows usually leaves HOME unset
  const homes = [runnerEnv.HOME, homedir()].flatMap((home) => (home ? [resolve(home)] : []));
  const roots = new Set<string>();
  for (const dir of dirs) {
    if (!dir) continue;
    const start = resolve(dir);
    roots.add(start);
    for (let at = start; ; at = dirname(at)) {
      if (existsSync(join(at, ".git"))) {
        roots.add(at);
        break;
      }
      if (at === dirname(at)) break;
    }
  }
  return [...roots].filter((root) => !homes.some((home) => within(home, root)));
}

/**
 * The CLIs a workflow sets up itself: `hashicorp/setup-terraform` and its OpenTofu twin install
 * under the runner's temp dir and put that first on `PATH`. The sandboxed `init` and `validate`
 * run that copy, so the host's `fmt` does too.
 */
const WORKFLOW_CLIS: ReadonlySet<string> = new Set(["terraform", "tofu"]);

/**
 * The directories no program is taken from, for a child started in `cwd`: on CI the checkout,
 * the runner's temp dir (not for {@link WORKFLOW_CLIS}) and the working directory, else the working directory and the checkout
 * around it; and in both `cwd` and the checkout around it.
 */
function hostRoots(cwd: string | undefined, allowTemp = false): string[] {
  return [
    ...(isCiRun()
      ? [runnerEnv.GITHUB_WORKSPACE, allowTemp ? undefined : runnerEnv.RUNNER_TEMP, process.cwd()]
      : treeRoots([process.cwd()])),
    ...treeRoots([cwd]),
  ].filter((root): root is string => typeof root === "string" && isAbsolute(root));
}

const realOr = (path: string): string => {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
};

/** a path nothing is installed at: an empty `PATH` would mean the working directory */
const notInstalled = (name: string): string =>
  join(dirname(process.execPath), "arkwarden-not-installed", name);

/**
 * `env` for a child started for the tree at `cwd`, its `PATH` without relative entries and
 * without those inside {@link hostRoots}. A child looks programs up by name too (a scanner
 * calling `git`, a `#!/usr/bin/env` shim), and would otherwise find the tree's copy.
 */
export function withChildPath<E extends NodeJS.ProcessEnv>(env: E, cwd: string): E {
  const windows = process.platform === "win32";
  const separator = windows ? ";" : ":";
  const roots = hostRoots(cwd).flatMap((root) => [root, realOr(root)]);
  const inside = (path: string): boolean =>
    roots.some((root) => {
      const rel = relative(root, path);
      return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
    });
  const kept: NodeJS.ProcessEnv = { ...env };
  for (const [key, value] of Object.entries(env)) {
    // Windows names it `Path`
    if (value === undefined || (windows ? key.toUpperCase() : key) !== "PATH") continue;
    const entries = value.split(separator).filter((raw) => {
      const entry = windows ? raw.replace(/^"(.*)"$/, "$1") : raw;
      const absolute = windows ? /^([a-z]:[\\/]|\\\\)/i.test(entry) : entry.startsWith("/");
      return absolute && !inside(resolve(entry)) && !inside(realOr(entry));
    });
    kept[key] = entries.join(separator) || notInstalled("bin");
  }
  return kept as E;
}

/** {@link findBinaryOutsideRoots} for Windows: `;`-separated absolute entries, `.exe` or `.com`. */
export function findOnWindowsPath(
  name: string,
  pathValue: string | undefined,
  roots: readonly string[],
  /** the real path of a regular file, or undefined; a test passes its own */
  realFile: (path: string) => string | undefined = (path) => {
    try {
      return statSync(path).isFile() ? realpathSync(path) : undefined;
    } catch {
      return undefined;
    }
  },
): string | undefined {
  const inside = (path: string): boolean =>
    roots.some((root) => {
      const rel = win32.relative(root, path);
      return rel !== ".." && !rel.startsWith("..\\") && !win32.isAbsolute(rel);
    });
  const files = /\.(exe|com)$/i.test(name) ? [name] : [`${name}.exe`, `${name}.com`];
  for (const raw of (pathValue ?? "").split(";")) {
    const entry = raw.replace(/^"(.*)"$/, "$1");
    // a relative entry, and one with no drive (`\tools`), resolve against the working directory
    if (!/^([a-z]:[\\/]|\\\\)/i.test(entry)) continue;
    for (const file of files) {
      const candidate = win32.join(entry, file);
      const real = realFile(candidate);
      if (real !== undefined && !inside(real) && !inside(candidate)) return candidate;
    }
  }
  return undefined;
}

/** Whether a bare name can only be found through an absolute `PATH` entry. */
const bareNameIsSafe = (): boolean =>
  process.platform !== "win32" &&
  (runnerEnv.PATH === undefined ||
    runnerEnv.PATH.split(":").every((entry) => entry.startsWith("/")));

/**
 * The program one of the engine's own unsandboxed spawns runs for `name` (git, docker, sudo,
 * unshare, setpriv, a scanner), as an absolute path outside the tree being scanned, resolved
 * once per process. `cwd` is the directory the program is started in.
 *
 * On a CI run: the copy the pinned install wrote ({@link preferInstalledTools}), else, for
 * {@link WORKFLOW_CLIS}, the first on `PATH` outside the checkout and the working directory, else a
 * root-owned copy ({@link trustedBinary}), else the first on `PATH` outside the checkout, the
 * runner's temp dir and the working directory. A run's shell can write a `PATH` entry inside the
 * checkout (`node_modules/.bin` added through `$GITHUB_PATH`), and a bare name would run what it
 * planted there, with the run's secrets.
 *
 * Off CI: the first on `PATH` outside `cwd`, the working directory and the checkouts around
 * them. `npx` puts a clone's `node_modules/.bin` first on `PATH`, and Windows looks in the
 * working directory. Without a `cwd` the bare name is returned, for the spawn site to resolve.
 *
 * When no such copy exists: an error if the only copy is inside the tree, else a name the spawn
 * fails on with ENOENT (the caller's "not installed").
 */
export function engineProgram(name: string, cwd?: string): string {
  if (isAbsolute(name)) return name;
  const ci = isCiRun();
  if (!ci && cwd === undefined) return name;
  const windows = process.platform === "win32";
  const workflowCli = WORKFLOW_CLIS.has(name);
  const roots = hostRoots(cwd, workflowCli);
  const key = [name, ci, runnerEnv.PATH, ...roots].join("\0");
  const cached = enginePrograms.get(key);
  if (cached !== undefined) return cached;
  const found = (path: string): string => {
    enginePrograms.set(key, path);
    return path;
  };
  if (ci && !windows) {
    const installed = installedToolsDir && join(installedToolsDir, name);
    if (
      installed &&
      installedToolsDir?.startsWith("/") &&
      !roots.some((root) => within(installed, root)) &&
      isExecutableFile(installed)
    ) {
      return found(installed);
    }
    // the version the workflow set up, ahead of one the runner image carries
    const trusted = workflowCli
      ? (findBinaryOutsideRoots(name, runnerEnv.PATH, roots) ?? trustedBinary(name))
      : trustedBinary(name);
    if (trusted !== undefined) return found(trusted);
  }
  const find = windows ? findOnWindowsPath : findBinaryOutsideRoots;
  const path = find(name, runnerEnv.PATH, roots);
  if (path !== undefined) return found(path);
  if (find(name, runnerEnv.PATH, []) !== undefined) {
    throw new Error(
      `${name} is on PATH only inside the checkout${workflowCli ? "" : " or the runner's temp dir"}, so it is not run`,
    );
  }
  // not installed: a bare name would still be looked up in a relative PATH entry, inside the tree
  return found(bareNameIsSafe() ? name : notInstalled(name));
}
