// SPDX-License-Identifier: AGPL-3.0-only
/** The Action's inputs, read from `INPUT_*` and checked. A bad value fails the run. */

import { FLAVORS, type Flavor, isFlavor } from "#src/gate/flavor";
import { parseRequireSandbox } from "#src/mcp/sandboxHost";

const ACTION_FAIL_ON = ["never", "fail", "inconclusive"] as const;
export type ActionFailOn = (typeof ACTION_FAIL_ON)[number];

export const DETAILS = ["auto", "counts", "full"] as const;
export type Details = (typeof DETAILS)[number];

const BASELINES = ["file", "none", "pull-request"] as const;
type Baseline = (typeof BASELINES)[number];

const TRUST = ["auto", "true", "false"] as const;
type Trust = (typeof TRUST)[number];

export interface ActionInputs {
  workingDirectory: string;
  flavor: Flavor;
  failOn: ActionFailOn;
  installTools: boolean;
  trustTree: Trust;
  details: Details;
  baseline: Baseline;
  /** authorises the one fetch of a pull request's base branch; empty when the workflow gave none */
  token: string;
  /** report the scan to ArkWarden Cloud; off unless the workflow turns it on */
  cloud: boolean;
  /** an ArkWarden organisation token for the Cloud report; empty for the OIDC path */
  apiToken: string;
}

/** `INPUT_<NAME>`, the way the runner names an input: upper case, spaces as underscores. */
function input(env: NodeJS.ProcessEnv, name: string): string {
  return (env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`] ?? "").trim();
}

function choice<T extends string>(
  env: NodeJS.ProcessEnv,
  name: string,
  list: readonly T[],
  fallback: T,
): T {
  const raw = input(env, name).toLowerCase();
  if (raw === "") return fallback;
  if ((list as readonly string[]).includes(raw)) return raw as T;
  throw new Error(`input ${name}: "${raw}" is not one of ${list.join(", ")}`);
}

/** true/false in the forms YAML users write; anything else is an error, never a silent default. */
function bool(env: NodeJS.ProcessEnv, name: string, fallback: boolean): boolean {
  const raw = input(env, name).toLowerCase();
  if (raw === "") return fallback;
  if (["true", "yes", "on", "1"].includes(raw)) return true;
  if (["false", "no", "off", "0"].includes(raw)) return false;
  throw new Error(`input ${name}: "${raw}" is not true or false`);
}

/**
 * The `require-sandbox` input, read on its own because the sandbox host is bound at start-up,
 * before `runAction` reads the rest. Strictly true/false/1/0: a typo fails the run.
 */
export function readRequireSandbox(env: NodeJS.ProcessEnv): boolean {
  return parseRequireSandbox(input(env, "require-sandbox"), "input require-sandbox");
}

export function readInputs(env: NodeJS.ProcessEnv): ActionInputs {
  const flavor = input(env, "flavor").toLowerCase() || "default";
  if (!isFlavor(flavor)) {
    throw new Error(`input flavor: "${flavor}" is not one of ${FLAVORS.join(", ")}`);
  }
  // "true"/"false" are trust-tree's own words; the other boolean spellings mean the same
  const trustRaw = input(env, "trust-tree").toLowerCase();
  const trustTree: Trust =
    trustRaw === "" || trustRaw === "auto"
      ? "auto"
      : bool(env, "trust-tree", false)
        ? "true"
        : "false";
  return {
    workingDirectory: input(env, "working-directory") || ".",
    flavor,
    failOn: choice(env, "fail-on", ACTION_FAIL_ON, "inconclusive"),
    installTools: bool(env, "install-tools", true),
    trustTree,
    details: choice(env, "details", DETAILS, "auto"),
    baseline: choice(env, "baseline", BASELINES, "pull-request"),
    token: input(env, "token"),
    cloud: bool(env, "cloud", false),
    apiToken: input(env, "api-token"),
  };
}
