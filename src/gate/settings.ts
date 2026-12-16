// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The findings gate's settings: an explicit flag or Action input, else the repository's
 * `.arkwarden.yml`, else the default.
 *
 * The file keys the gate reads: `severity_threshold`, `tools_enabled`,
 * `repeated_literal_threshold`, `identifier_style`, `naming` and `var_files`. `scan_scope` and
 * `iac_languages` are not read (the gate gates Terraform and OpenTofu, and nothing narrows it): the gate always scans the whole tree, and a run that should judge only what a change
 * introduces reviews it against its base (`--base`, `baseline: pull-request`). `tools_network`
 * is a flag only, never the file's, as a security posture belongs to whoever runs the scan.
 *
 * Every key that can turn a finding off or hide it is gate-relevant (`GATE_RELEVANT_CONFIG_KEYS`),
 * and the scanned tree must not choose those for its own scan. A pull or merge request's run
 * takes them from its base branch (`applyBaseRefConfigPolicy`, which also covers a run on a pull
 * request's code that names no base). A tree that is not trusted (a CLI run without
 * `--trust-tree`, or `trust-tree: auto` deciding the event is untrusted) and has no base branch
 * to read them from gets the defaults: its own values for them are dropped.
 */

import { CONFIG_FILE } from "#src/brand";
import { untrustedTreeReason } from "#src/mcp/terraform/treeTrust";
import type { Severity } from "#src/mcp/terraform/types";
import { log } from "#src/utils/cli";
import { type ArkwardenFileValues, loadArkwardenConfig } from "#src/utils/config/arkwardenConfig";
import {
  applyBaseRefConfigPolicy,
  checkedOutRefIsDefaultBranch,
  GATE_RELEVANT_CONFIG_KEYS,
} from "#src/utils/config/baseRefConfig";
import { gateBase } from "#src/utils/config/gateBaseRef";
import { resolveScanConfig, type ScanConfig } from "#src/utils/config/scanConfig";

/** What the host set explicitly: each wins over the file. */
export interface ExplicitSettings {
  severityThreshold?: Severity | undefined;
  /** `tools_enabled` syntax, after the flavor */
  toolsEnabled?: string | undefined;
  /** `tools_network` syntax */
  toolsNetwork?: string | undefined;
}

export interface GateSettings {
  severityThreshold: Severity;
  /** the operator's tool list, explicit or from the file, to put after the flavor */
  toolsEnabled: string | undefined;
  config: ScanConfig;
}

/** The head's values without the gate-relevant keys, saying which were dropped and why. */
function withoutGateKeys(head: ArkwardenFileValues, reason: string): ArkwardenFileValues {
  const values: ArkwardenFileValues = { ...head };
  const dropped = GATE_RELEVANT_CONFIG_KEYS.filter((k) => values[k] !== undefined);
  for (const key of dropped) delete values[key];
  if (dropped.length > 0) {
    log.warning(
      `» ${CONFIG_FILE}: the tree is not trusted (${reason}) and no base branch names a reviewed ` +
        `state, so this tree's [${dropped.join(", ")}] are ignored and the defaults apply: the code ` +
        "under scan cannot choose the gates that judge it",
    );
  }
  return values;
}

/**
 * Resolve the gate's settings for the tree at `cwd`. Throws when the file, or the base branch's
 * copy of it, cannot be read or holds a value that is not one, as a gate setting must not be
 * dropped without notice.
 */
export function resolveGateSettings(
  cwd: string,
  explicit: ExplicitSettings,
  env: NodeJS.ProcessEnv,
): GateSettings {
  const base = gateBase(env);
  const untrusted = untrustedTreeReason();
  const head = loadArkwardenConfig(cwd);
  const file = applyBaseRefConfigPolicy({
    cwd,
    headValues:
      untrusted !== undefined && base.kind !== "base" ? withoutGateKeys(head, untrusted) : head,
    baseRef: base.kind === "base" ? base.ref : undefined,
    prCodeWithoutBase: base.kind === "none-trusted",
    eventName: env.GITHUB_EVENT_NAME?.trim() || undefined,
    refIsDefaultBranch: checkedOutRefIsDefaultBranch(env),
  });
  const config = resolveScanConfig(
    {
      severity_threshold: explicit.severityThreshold,
      tools_enabled: explicit.toolsEnabled,
      tools_network: explicit.toolsNetwork,
    },
    file,
  );
  if (file.scan_scope !== undefined) {
    log.info(
      `» ${CONFIG_FILE}: scan_scope is not read by the findings gate, which scans the whole tree; ` +
        "review a change against its base to judge only what it introduces",
    );
  }
  return {
    severityThreshold: (config.severityThreshold as Severity | undefined) ?? "low",
    toolsEnabled: explicit.toolsEnabled ?? file.tools_enabled,
    config,
  };
}
