// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Scan flavors: named scanner selections, so a workflow can pick a toolchain with one word
 * instead of a `tools_enabled` list.
 *
 * - `default`: the permissively licensed scanners (Terraform fmt and validate, Trivy,
 *   Checkov) and the native rules. It is what an unset selection gives.
 * - `full`: `default` plus TFLint (MPL-2.0, so off until named; choosing this flavor is
 *   that choice) and, on a run that reviews a change against its base, Betterleaks over
 *   the lines the change adds. Betterleaks needs the base commit, so it is left out of a
 *   run with no base rather than reported as a scanner that did not run.
 *
 * A flavor is a `tools_enabled` prefix: an explicit list given beside it is appended, so
 * `-trivy` still turns Trivy off under `full`.
 */

export const FLAVORS = ["default", "full"] as const;
export type Flavor = (typeof FLAVORS)[number];

export function isFlavor(value: string): value is Flavor {
  return (FLAVORS as readonly string[]).includes(value);
}

/**
 * The tool selection a flavor stands for, with `extra` (the operator's own list) after it.
 * Undefined when nothing is selected, which keeps the licence-aware defaults.
 */
export function flavorToolSelection(
  flavor: Flavor,
  options: { reviewing: boolean; extra?: string | undefined },
): string | undefined {
  const tokens: string[] = [];
  if (flavor === "full") {
    tokens.push("tflint");
    if (options.reviewing) tokens.push("betterleaks");
  }
  const extra = options.extra?.trim();
  if (extra) tokens.push(extra);
  return tokens.length > 0 ? tokens.join(",") : undefined;
}
