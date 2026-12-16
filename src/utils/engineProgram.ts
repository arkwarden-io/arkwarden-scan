// SPDX-License-Identifier: AGPL-3.0-only
// The program behind each of the engine's own unsandboxed spawns, found without trusting PATH.
//
// `@arkwarden/sandbox/trustedBinary` finds root-owned programs and the copies on PATH outside
// given roots; which roots a CI run's shell can write (the checkout, the runner's temp dir, the
// working directory) is this host's to say, so the lookup is bound here.

import { accessSync, constants, statSync } from "node:fs";
import { join } from "node:path";
import { findBinaryOutsideRoots, trustedBinary } from "@arkwarden/sandbox/trustedBinary";
import { isCiRun, runnerEnv } from "#src/utils/processEnv";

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

/**
 * The program one of the engine's own unsandboxed spawns runs for `name` (git, docker, sudo,
 * unshare, setpriv, a scanner), resolved once per process, as an absolute path on a CI run:
 * the copy the pinned install wrote ({@link preferInstalledTools}), else a root-owned copy ({@link trustedBinary}), else the first on `PATH` outside the
 * checkout, the runner's temp dir and the working directory ({@link findBinaryOutsideRoots}).
 * A run's shell can write a `PATH` entry inside the checkout (`node_modules/.bin` added through
 * `$GITHUB_PATH`), and a bare name would run what it planted there, with the run's secrets.
 *
 * When neither has it: the bare name if `PATH` has no copy at all (the spawn fails with ENOENT,
 * the caller's "not installed"), and an error if the only copy is inside one of those roots.
 * Off CI (a developer's machine, where the sandbox is off and the program may live anywhere,
 * Windows included) the bare name, as before.
 */
export function engineProgram(name: string): string {
  if (!isCiRun()) return name;
  if (process.platform === "win32") return name;
  const cached = enginePrograms.get(name);
  if (cached !== undefined) return cached;
  const roots = [runnerEnv.GITHUB_WORKSPACE, runnerEnv.RUNNER_TEMP, process.cwd()].filter(
    (root): root is string => typeof root === "string" && root.startsWith("/"),
  );
  const installed = installedToolsDir && join(installedToolsDir, name);
  if (
    installed &&
    installedToolsDir?.startsWith("/") &&
    !roots.some((root) => installed === root || installed.startsWith(`${root}/`)) &&
    isExecutableFile(installed)
  ) {
    enginePrograms.set(name, installed);
    return installed;
  }
  const path =
    trustedBinary(name) ??
    findBinaryOutsideRoots(name, runnerEnv.PATH, roots) ??
    (findBinaryOutsideRoots(name, runnerEnv.PATH, []) === undefined ? name : undefined);
  if (path === undefined) {
    throw new Error(
      `${name} is on PATH only inside the checkout or the runner's temp dir, so it is not run`,
    );
  }
  enginePrograms.set(name, path);
  return path;
}
