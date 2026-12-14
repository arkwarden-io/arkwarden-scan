// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A scratch directory the agent's shell cannot read or write.
 *
 * The shell sees the temp dir; it does not see the engine data dir (`/var/lib/arkwarden`
 * is tmpfs-overlaid for it, and the agent's file tools deny it). What the engine sets aside
 * and later trusts again (a stashed init, a plugin cache) belongs in the second, not the
 * first. Outside CI there is no agent shell to fence off, so the temp dir is used. In CI
 * where the data dir cannot be made (no passwordless sudo) there is no safe place:
 * undefined, and the caller does without.
 */
import { execFileSync } from "node:child_process";
import { accessSync, chmodSync, constants, mkdtempSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { errorMessage } from "@arkwarden/core/errors";
import { requireTrustedBinary } from "@arkwarden/sandbox/trustedBinary";
import { isCiRun } from "#src/utils/processEnv";
import { ARKWARDEN_DATA_DIR } from "#src/utils/setup/stateGuard";

/**
 * make the fenced data dir (idempotent): owned by the runner user, mode 700.
 * An untrusted-tree scan needs it: its engine-owned scanner config cannot live
 * in the temp dir the sandboxed commands can reach. Throws when passwordless
 * sudo is not available.
 */
export function bootstrapArkwardenDataDir(): void {
  const user = userInfo().username;
  // `id -gn $user` resolves the user's primary group name correctly even on
  // self-hosted images where the group isn't `<user>:<user>` (e.g., `runner`
  // belongs to `runner`, but a self-hosted setup might use `users`, `docker`,
  // or a project-specific gid). avoids the brittle "group has same name as
  // user" assumption.
  let primaryGroup: string;
  try {
    primaryGroup = execFileSync(requireTrustedBinary("id"), ["-gn", user], {
      stdio: "pipe",
      encoding: "utf-8",
    }).trim();
  } catch {
    primaryGroup = user;
  }
  // `-n` (non-interactive) makes sudo fail-fast on locked-down runners
  // instead of prompting and timing out.
  try {
    const sudo = requireTrustedBinary("sudo");
    execFileSync(sudo, ["-n", "mkdir", "-p", ARKWARDEN_DATA_DIR], {
      stdio: "pipe",
    });
    execFileSync(sudo, ["-n", "chown", `${user}:${primaryGroup}`, ARKWARDEN_DATA_DIR], {
      stdio: "pipe",
    });
    execFileSync(sudo, ["-n", "chmod", "700", ARKWARDEN_DATA_DIR], {
      stdio: "pipe",
    });
  } catch (err) {
    throw new Error(
      `failed to bootstrap ${ARKWARDEN_DATA_DIR} in CI: ${errorMessage(err)}. ` +
        `the sandbox cannot hide a directory under $HOME from the commands it runs, and silently ` +
        `falling back would leave what the scanner keeps there within their reach. ` +
        `passwordless sudo is required to make it on this runner.`,
    );
  }
}

function dataDirWritable(): boolean {
  try {
    accessSync(ARKWARDEN_DATA_DIR, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** a fresh mode-0700 directory `<prefix>XXXXXX` out of the agent's reach, or undefined. */
export function fencedScratchDir(prefix: string): string | undefined {
  try {
    if (!isCiRun()) return mkdtempSync(join(tmpdir(), prefix));
    if (!dataDirWritable()) bootstrapArkwardenDataDir();
    if (!dataDirWritable()) return undefined;
    const dir = mkdtempSync(join(ARKWARDEN_DATA_DIR, prefix));
    chmodSync(dir, 0o700);
    return dir;
  } catch {
    return undefined;
  }
}
