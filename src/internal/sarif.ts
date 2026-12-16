// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan/internal/sarif`: for ArkWarden's own packages; may change in
 * any release. No semver guarantee: an outside user writes and reads SARIF
 * through the main entry (`@arkwarden/scan`).
 *
 * The lineage helpers give each result a fingerprint that names its rule, file
 * and enclosing resource and survives line shifts (`lineageKeyOf`,
 * `lineageResolver`, and `repoFileReader`, which the resolver reads the tree
 * with).
 */

export type { ReintroducedFinding } from "#src/mcp/terraform/lineage";
export { lineageKeyOf, lineageResolver, repoFileReader } from "#src/mcp/terraform/lineage";
