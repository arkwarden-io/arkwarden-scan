// SPDX-License-Identifier: AGPL-3.0-or-later
// What this Action adds to the sandbox, and the one place it does.
//
// The sandbox (`@arkwarden/sandbox`: the runner, its seals, the shell's home, environment and
// network) knows what any CI job needs hidden or sealed. What only this host knows it takes once,
// through `setSandboxHost`, which this module calls at import, before any sandboxed command:
//
//   - the credential variables its tools read (`credentialEnv`): the variables of Anthropic's
//     workload identity federation, which Claude Code reads, and the token file one of them
//     names; the project access token a GitLab run posts with; and the Vertex service-account
//     key, a credential document under a name the shared secret patterns do not recognise. The
//     shell's environment (`shellEnv`) and the credential-file cover are both made from this list,
//     so every command the sandbox starts (Terraform, the scanners) gets the same one;
//   - the run's temp dir (`ARKWARDEN_TEMP_DIR`) and the on-disk secret store (`/var/lib/<slug>`);
//   - the harness's files under the temp dir, sealed read-only (`sealedPaths`: the agent's config
//     trees and the `<slug>-*` assets), and its private directories, hidden (`hiddenPaths`: the git
//     askpass scripts). The engine's scanners are reached in-process from a host that runs an agent,
//     whose harness writes these files, so they are sealed here as they were before the split;
//   - the wording of the shell network's messages.
//
// It also sets the shell network's allow-list to this product's defaults
// (`defaultShellNetworkPolicy`): the package starts with an empty one.

import {
  type Dirent,
  lstatSync,
  mkdirSync,
  readdirSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, relative } from "node:path";
import { displayHost } from "@arkwarden/sandbox/egressProxy";
import { type SandboxHost, setSandboxHost } from "@arkwarden/sandbox/host";
import { configureShellNetwork } from "@arkwarden/sandbox/network";
import {
  CONFIG_FILE,
  EVIDENCE_FILE,
  LEARNINGS_FILE,
  OSCAL_FILE,
  PRODUCT_SLUG,
  SUMMARY_FILE,
  VEX_FILE,
} from "#src/brand";
import {
  defaultShellNetworkPolicy,
  WITHHELD_SHELL_NETWORK_HOSTS,
} from "#src/mcp/shellNetworkPolicy";
import { getTempDir, readTempDir } from "#src/utils/env";
import { FEDERATION_ENV_NAMES, FEDERATION_TOKEN_FILE_ENV } from "#src/utils/federationEnvNames";

/**
 * Files in the run's temp dir that carry the product prefix but are the agent's to edit, or
 * outputs of the run: every other `<slug>-*` file there is a harness asset.
 */
const AGENT_OWNED_FILES: ReadonlySet<string> = new Set([
  LEARNINGS_FILE,
  SUMMARY_FILE,
  EVIDENCE_FILE,
  VEX_FILE,
  OSCAL_FILE,
]);

type SealFs = {
  readdir: (path: string) => Dirent[];
};

const realFs: SealFs = {
  readdir: (path) => readdirSync(path, { withFileTypes: true }),
};

/**
 * The harness's own files under the run's temp dir: the PreToolUse gate, the Stop hook, the
 * flag settings and write policy (`<slug>-*` in the directory itself), the OpenCode gate
 * plugin (`<slug>-*` in `.config/opencode/plugin`) and the Claude MCP config. Whatever
 * exists when a shell starts; a missing directory yields nothing.
 */
export function harnessAssets(tempDir: string, fs: SealFs = realFs): string[] {
  const out: string[] = [];
  const addPrefixed = (dir: string, skip: ReadonlySet<string>) => {
    let entries: Dirent[];
    try {
      entries = fs.readdir(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.startsWith(`${PRODUCT_SLUG}-`)) continue;
      if (skip.has(entry.name)) continue;
      out.push(join(dir, entry.name));
    }
  };
  addPrefixed(tempDir, AGENT_OWNED_FILES);
  addPrefixed(join(tempDir, ".config", "opencode", "plugin"), new Set());
  addPrefixed(join(tempDir, ".claude"), new Set());
  try {
    const mcp = join(tempDir, ".claude", "mcp.json");
    if (statSync(mcp).isFile()) out.push(mcp);
  } catch {
    // no Claude config in this run
  }
  return out;
}

/** The prefix of the private directory, under the run's temp dir, the git askpass server writes
 *  its scripts into. */
export const ASKPASS_DIR_PREFIX = `${PRODUCT_SLUG}-askpass-`;

/**
 * The harness's private directories under the run's temp dir (the git askpass server's), whose
 * contents no sandboxed command may see: a script there embeds the port and the live code that
 * fetch an installation token, and the agent runs as the same user, so mode 0700 does not keep
 * it out. Read-only would not help either; `hideCommands` (`@arkwarden/sandbox/seal`) covers each with an empty tmpfs.
 * The engine's own git runs outside the namespace and still finds the scripts.
 */
export function harnessPrivateDirs(tempDir: string, fs: SealFs = realFs): string[] {
  let entries: Dirent[];
  try {
    entries = fs.readdir(tempDir);
  } catch {
    return [];
  }
  return entries
    .filter((entry) => entry.isDirectory() && entry.name.startsWith(ASKPASS_DIR_PREFIX))
    .map((entry) => join(tempDir, entry.name));
}

/**
 * The config trees under the agent's HOME (the run's temp dir, see `agentHomeEnv`) that
 * either harness reads config, hooks, plugins, skills or MCP settings from, or installs
 * code into, with the run's full environment. They are sealed whole: sealing the files
 * that exist is not enough, because the shell could create a new one (an opencode plugin,
 * a `.claude/settings.json` with hooks) and the unsandboxed agent would run it.
 *
 *   - `.config/opencode`: opencode.json, `plugin/` (the gate), agents, commands
 *   - `.config/claude`: `XDG_CONFIG_HOME/claude`, which the harness creates for Claude
 *   - `.config/git`: the XDG git config, read by every `git` the agent CLI runs with this HOME
 *   - `.claude`: Claude's user settings, hooks, agents, commands, skills, `mcp.json`
 *     (opencode reads its skills and CLAUDE.md from here too)
 *   - `.opencode`, `.agents`: the skill directories both harnesses auto-scan
 *   - `.local/share/opencode`: opencode's data directory, whose `bin` it executes
 *   - `.cache/opencode`: opencode's cache, whose `node_modules` it imports provider code from
 *
 * Writable allow-list inside them: none. What the agent writes during a run (the learnings,
 * summary and evidence files, see AGENT_OWNED_FILES) sits directly in the temp dir, which
 * is not sealed, and the harnesses write their own session state from OUTSIDE the
 * namespace, which a read-only bind inside it does not touch.
 */
const CONFIG_SEAL_DIRS: readonly (readonly string[])[] = [
  [".config", "opencode"],
  [".config", "claude"],
  [".config", "git"],
  [".claude"],
  [".opencode"],
  [".agents"],
  [".local", "share", "opencode"],
  [".cache", "opencode"],
];

/**
 * Files directly under the agent's HOME that are sealed whole, with what to create them
 * holding: Claude's own user config, which can name MCP servers (and so commands to run),
 * and git's user config, whose `core.fsmonitor`, `core.pager` or `alias.*` runs a program in
 * every `git` the agent CLI starts with this HOME.
 */
const CONFIG_SEAL_FILES: readonly { name: string; initial: string }[] = [
  { name: ".claude.json", initial: "{}\n" },
  { name: ".gitconfig", initial: "" },
];

/** The config trees and files under `tempDir` to seal. They need not exist yet. */
export function configSealPaths(tempDir: string): string[] {
  return [
    ...CONFIG_SEAL_DIRS.map((parts) => join(tempDir, ...parts)),
    ...CONFIG_SEAL_FILES.map(({ name }) => join(tempDir, name)),
  ];
}

/**
 * Create the config trees (and the Claude and git user configs, empty) before a shell starts, so each
 * can be sealed even when the harness has not written anything there, then check every one:
 * a real directory (a regular file for the user configs) whose real path is where it
 * should be under the temp dir, never a symlink and never reached through one. Each path
 * is created and checked on its own, so one failure cannot skip the rest. Never replaces
 * anything. Throws when any path is wrong or cannot be created, so the shell is refused
 * rather than started with an agent config tree the command could write: a path that is
 * not sealed is one the unsandboxed agent would run code from. Does nothing when the temp
 * dir itself is missing (there is nothing there to protect).
 */
export function prepareConfigSeal(tempDir: string): void {
  let base: string;
  try {
    if (!statSync(tempDir).isDirectory()) return;
    base = realpathSync(tempDir);
  } catch {
    return;
  }
  const problems: string[] = [];
  const check = (path: string, want: "dir" | "file", create: () => void) => {
    try {
      create();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
        problems.push(`${path}: cannot create (${(err as Error).message})`);
        return;
      }
    }
    try {
      const info = lstatSync(path);
      const right = want === "dir" ? info.isDirectory() : info.isFile();
      if (info.isSymbolicLink() || !right) {
        problems.push(`${path}: not a real ${want === "dir" ? "directory" : "file"}`);
      } else if (realpathSync(path) !== join(base, relative(tempDir, path))) {
        problems.push(`${path}: reached through a symlink`);
      }
    } catch (err) {
      problems.push(`${path}: ${(err as Error).message}`);
    }
  };
  for (const parts of CONFIG_SEAL_DIRS) {
    const dir = join(tempDir, ...parts);
    check(dir, "dir", () => mkdirSync(dir, { recursive: true }));
  }
  for (const { name, initial } of CONFIG_SEAL_FILES) {
    const file = join(tempDir, name);
    check(file, "file", () => writeFileSync(file, initial, { flag: "wx" }));
  }
  if (problems.length > 0) {
    throw new Error(`the agent's config cannot be sealed in ${tempDir}: ${problems.join("; ")}`);
  }
}

/** This host's part of the sandbox (see the header). Installed once, below. */
export const sandboxHost: SandboxHost = {
  label: PRODUCT_SLUG,
  tempDir: readTempDir,
  requireTempDir: () => getTempDir(),
  dataDirs: [`/var/lib/${PRODUCT_SLUG}`],
  sealedPaths(tempDir) {
    // the config trees must exist to be sealed, and they are sealed whole (not by prefix)
    prepareConfigSeal(tempDir);
    return [...configSealPaths(tempDir), ...harnessAssets(tempDir)];
  },
  // the git askpass scripts carry a live token code: hidden, not just read-only (see
  // harnessPrivateDirs); the engine's git runs outside the namespace and still reads them
  hiddenPaths: (tempDir) => harnessPrivateDirs(tempDir),
  credentialEnv: {
    names: [
      ...FEDERATION_ENV_NAMES,
      // the project access token a GitLab write run pushes and posts with
      "ARKWARDEN_GITLAB_TOKEN",
      // a credential document itself (`*_JSON`): the shell has no use for it (the model runs outside it)
      "VERTEX_SERVICE_ACCOUNT_JSON",
    ],
    // the job's OIDC token the action keeps fresh
    pointers: [FEDERATION_TOKEN_FILE_ENV],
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

setSandboxHost(sandboxHost);
configureShellNetwork(defaultShellNetworkPolicy());
