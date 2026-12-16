// SPDX-License-Identifier: AGPL-3.0-only
// What this scanner adds to the sandbox, and how a process takes it.
//
// The sandbox (`@arkwarden/sandbox`: the runner, its seals, the shell's home, environment and
// network) knows what any CI job needs hidden or sealed. What only this scanner knows it hands
// over once, through `setSandboxHost`, which `installScanSandbox` calls. Nothing here runs at
// import: the sandbox allows one host per process, so a package that binds its own at import
// would crash any consumer that binds a host of its own, in either order. The command line and
// the Action bind this one at start-up (`src/cli/main.ts`, `src/action/main.ts`); a library
// consumer that has no host of its own calls `installScanSandbox()`, and one that has composes
// its own from `createScanSandboxHost(extra)`.
//
// The host carries:
//
//   - the credential variable the scanner's own report step reads (`credentialEnv`): the project
//     access token a GitLab run posts with. The shell's environment (`shellEnv`) and the
//     credential-file cover are both made from this list, so every command the sandbox starts
//     (Terraform, the scanners) gets the same one;
//   - the run's temp dir (`ARKWARDEN_TEMP_DIR`) and the on-disk secret store (`/var/lib/<slug>`);
//   - the wording of the shell network's messages;
//   - `requireSandbox`, when the run asks for it (the `require-sandbox` Action input, or
//     `ARKWARDEN_REQUIRE_SANDBOX` for the command line and the GitLab and Azure templates): the
//     sandbox applies wherever it can, on a CI it does not recognise too, and a command it cannot
//     sandbox is refused instead of run unsandboxed. The package reads no variable of its own;
//     `parseRequireSandbox` is where this product reads the value, strictly.
//
// What a host that drives a model adds (its harness files sealed or hidden, its federation and
// service-account credentials) is that host's own, and goes in `extra`.
//
// `installScanSandbox` also sets the shell network's allow-list to this product's defaults
// (`defaultShellNetworkPolicy`): the package starts with an empty one.

import { displayHost } from "@arkwarden/sandbox/egressProxy";
import { type HostCredentialEnv, type SandboxHost, setSandboxHost } from "@arkwarden/sandbox/host";
import { configureShellNetwork } from "@arkwarden/sandbox/network";
import { CONFIG_FILE, PRODUCT_SLUG } from "#src/brand";
import {
  defaultShellNetworkPolicy,
  WITHHELD_SHELL_NETWORK_HOSTS,
} from "#src/mcp/shellNetworkPolicy";
import { getTempDir, readTempDir } from "#src/utils/env";

/**
 * What a host that embeds the scanner adds to the sandbox on top of the scanner's own. Every
 * list is appended to the scanner's, never replacing it: the sandbox only ever adds.
 */
export type ScanSandboxHostExtra = {
  /** Credential variables, and variables naming a credential file, dropped from every sandboxed environment. */
  readonly credentialEnv?: Partial<HostCredentialEnv>;
  /** Directories the host keeps secrets in, hidden from every sandboxed command. */
  readonly dataDirs?: readonly string[];
  /** Paths under the run's temp dir made read-only in every launch (see `SandboxHost.sealedPaths`). */
  sealedPaths?(tempDir: string): readonly string[];
  /** Directories under the run's temp dir hidden from every sandboxed command (see `SandboxHost.hiddenPaths`). */
  hiddenPaths?(tempDir: string): readonly string[];
  /** Refuse any command the runner cannot sandbox, and sandbox on an unrecognised CI (off by default). */
  readonly requireSandbox?: boolean;
};

/** The environment variable that turns `requireSandbox` on for the command line and the CI templates. */
export const REQUIRE_SANDBOX_ENV = "ARKWARDEN_REQUIRE_SANDBOX";

/**
 * Read a require-sandbox switch: `true`/`1` is on, `false`/`0` is off, unset or empty is off.
 * Anything else throws, so a typo fails the run instead of quietly leaving the sandbox optional.
 * `name` is how the setting is spelled where the user wrote it (the input or the variable).
 */
export function parseRequireSandbox(raw: string | undefined, name: string): boolean {
  const value = (raw ?? "").trim().toLowerCase();
  if (value === "") return false;
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw new Error(`${name}: "${value}" is not true, false, 1 or 0`);
}

/**
 * This scanner's part of the sandbox, with `extra` added (see the header). Builds a host and
 * binds nothing: pass it to `setSandboxHost` once, or call {@link installScanSandbox}.
 */
export function createScanSandboxHost(extra: ScanSandboxHostExtra = {}): SandboxHost {
  const { sealedPaths, hiddenPaths, requireSandbox } = extra;
  return {
    label: PRODUCT_SLUG,
    tempDir: readTempDir,
    requireTempDir: () => getTempDir(),
    dataDirs: [`/var/lib/${PRODUCT_SLUG}`, ...(extra.dataDirs ?? [])],
    ...(requireSandbox === undefined ? {} : { requireSandbox }),
    ...(sealedPaths ? { sealedPaths: (tempDir: string) => sealedPaths(tempDir) } : {}),
    ...(hiddenPaths ? { hiddenPaths: (tempDir: string) => hiddenPaths(tempDir) } : {}),
    credentialEnv: {
      names: [
        // the project access token a GitLab write run posts with
        "ARKWARDEN_GITLAB_TOKEN",
        ...(extra.credentialEnv?.names ?? []),
      ],
      pointers: [...(extra.credentialEnv?.pointers ?? [])],
    },
    networkOptOutHint:
      "Set `shell_network: open` in the repo config to run it with unrestricted network access instead.",
    egressRefusedMessage: (host, reason) =>
      `» shell network: refused ${displayHost(host)} (${reason}). ${
        WITHHELD_SHELL_NETWORK_HOSTS.includes(host)
          ? "If the run needs it, the workflow sets the shell_network_restore input (it cannot come from a file in the checkout)"
          : `If the run needs it, add the host under shell_network_allow in ${CONFIG_FILE} on the base branch`
      }`,
    scopedEgressStartedMessage: (hostCount) =>
      `» shell network: a command that runs the tree's own code gets ${hostCount} allow-listed hosts (GitHub only where its modules and providers name it)`,
    openNetworkMessage: `» shell network: ${CONFIG_FILE} sets shell_network: open, so the sandboxed shell has unrestricted network access and anything it can read can be sent out of the run`,
  };
}

/**
 * Bind this scanner's sandbox host and its shell network defaults to the process, once, before
 * any sandboxed command. The command line and the Action call it at start-up. A second call
 * with a different `extra` throws (the sandbox keeps one host per process).
 */
export function installScanSandbox(extra: ScanSandboxHostExtra = {}): void {
  setSandboxHost(createScanSandboxHost(extra));
  configureShellNetwork(defaultShellNetworkPolicy());
}
