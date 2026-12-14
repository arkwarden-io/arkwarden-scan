// SPDX-License-Identifier: AGPL-3.0-or-later
import { resolveRepoRoot } from "@arkwarden/sandbox/runner";
import { findBinaryOutsideRoots } from "@arkwarden/sandbox/trustedBinary";
import { readTempDir } from "#src/utils/env";
import { runnerEnv } from "#src/utils/processEnv";

/**
 * The absolute path of a tool the workflow installs (terraform, conftest), for the engine's
 * own unsandboxed spawns: found on `PATH` but never in an entry inside the checkout or the
 * run's temp dir, which the agent's shell can write (`node_modules/.bin` put on PATH through
 * `$GITHUB_PATH` is the usual way in). Undefined means "not installed" to the caller, the
 * same as a bare name that PATH does not resolve.
 */
export function workspaceToolBinary(name: string): string | undefined {
  const roots: string[] = [];
  try {
    roots.push(resolveRepoRoot());
  } catch {
    roots.push(process.cwd());
  }
  const temp = readTempDir();
  if (temp) roots.push(temp);
  return findBinaryOutsideRoots(name, runnerEnv.PATH, roots);
}
