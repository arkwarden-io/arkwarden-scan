// SPDX-License-Identifier: AGPL-3.0-or-later
// The program behind each of the engine's own unsandboxed spawns, found without trusting PATH.
//
// `@arkwarden/sandbox/trustedBinary` finds root-owned programs and the copies on PATH outside
// given roots; which roots a CI run's shell can write (the checkout, the runner's temp dir, the
// working directory) is this host's to say, so the lookup is bound here.

import { findBinaryOutsideRoots, trustedBinary } from "@arkwarden/sandbox/trustedBinary";
import { isCiRun, runnerEnv } from "#src/utils/processEnv";

const enginePrograms = new Map<string, string>();

/**
 * The program one of the engine's own unsandboxed spawns runs for `name` (git, docker, sudo,
 * unshare, setpriv, a scanner), resolved once per process, as an absolute path on a CI run:
 * a root-owned copy ({@link trustedBinary}) first, else the first on `PATH` outside the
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
