// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `@arkwarden/scan/internal/testing`: test seams, for ArkWarden's own packages;
 * may change in any release. No semver guarantee, and not API.
 *
 * The scanner keeps some state for the life of the process: the tree trust,
 * the PR base it checked out, the scanner and `init` caches, the resolved
 * Terraform CLI, the probed tool versions, the network-namespace probe, the
 * module discovery and provider schema caches. A consumer's tests that drive
 * the scanner through this package reset that state between cases with these
 * functions, since a copy of the module would hold a state of its own.
 *
 * Never call them outside a test: each one makes the next run redo work or
 * forget a decision.
 */

export { _clearProviderSchemaCache } from "#src/mcp/providerSchema";
export { _clearModuleDiscoveryCache } from "#src/mcp/terraform/currency";
export { clearScannerCache } from "#src/mcp/terraform/scannerCache";
export { resetScannerNetns } from "#src/mcp/terraform/scannerNetns";
export { resetTerraformInitCache } from "#src/mcp/terraform/scanners";
export { resetTerraformCliCache } from "#src/mcp/terraform/subprocess";
export { resetToolVersionCache } from "#src/mcp/terraform/toolchainIntegrity";
export { resetTreeTrust } from "#src/mcp/terraform/treeTrust";
export { resetCheckedOutPrBase } from "#src/utils/config/gateBaseRef";
