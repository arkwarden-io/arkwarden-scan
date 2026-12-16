// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan/internal/process`: for ArkWarden's own packages; may change
 * in any release. No semver guarantee.
 *
 * How the scanner starts the tools it runs: the subprocess runner (`run`,
 * `runAsync`, `runTfAsync`, with the Terraform-or-OpenTofu choice and the git
 * readers), the scanners' egress policy (`parseToolsNetwork`, `egressEnvFor`)
 * and its network namespace (`scannerSpawn`, `egressIsolationOf`), the
 * Terraform sandbox and the route of a tool that reads the tree's own code or
 * configuration (`configureTerraformSandbox`, `treeToolRoute`,
 * `runTreeToolSandboxed`), the isolation of a tool that holds a credential,
 * where a workflow-installed tool is found, the module credentials' hosts and
 * directory, and the data directory the scanner keeps its own configuration in
 * (`bootstrapArkwardenDataDir`).
 *
 * `markTreeWritableDuringRun` tells the scanner that something else in the
 * same process can write the checkout, so the tree tools are never run on the
 * host without a sandbox from then on. The state is the package's own: a
 * consumer that keeps a copy of this module would leave the scanner unaware.
 */

export {
  egressEnvFor,
  parseToolsNetwork,
  SCANNER_EGRESS_ALLOWLIST,
  type ToolsNetworkDirective,
} from "#src/mcp/terraform/scannerEgress";
export {
  type EgressIsolation,
  egressIsolationOf,
  probeUnder,
  scannerSpawn,
} from "#src/mcp/terraform/scannerNetns";
export {
  type RunResult,
  readGitBlobs,
  readGitFilesAtRef,
  run,
  runAsync,
  runTfAsync,
  SUBPROCESS_TIMEOUT_MS,
} from "#src/mcp/terraform/subprocess";
export { configureTerraformSandbox, terraformSandboxed } from "#src/mcp/terraform/tfSandbox";
export { prepareToolIsolation } from "#src/mcp/terraform/toolIsolation";
export {
  markTreeWritableDuringRun,
  runTreeToolSandboxed,
  runTreeToolSandboxedSync,
  treeToolRefusal,
  treeToolRoute,
} from "#src/mcp/terraform/treeTools";
export { workspaceToolBinary } from "#src/mcp/workspaceTool";
export { bootstrapArkwardenDataDir } from "#src/utils/setup/fencedScratch";
export { MODULE_FETCH_CRED_SUBDIR } from "#src/utils/setup/moduleFetch";
export { registryHosts } from "#src/utils/setup/registryAuth";
