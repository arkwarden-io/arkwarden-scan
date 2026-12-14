// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `@arkwarden/scan/internal/types`: for ArkWarden's own packages; may change in
 * any release. No semver guarantee: the finding model an outside user relies on
 * (`Concern`, `Severity` and their helpers) is on the main entry
 * (`@arkwarden/scan`).
 *
 * The rest of the model: `buildConcern` makes a finding, the rule and severity
 * helpers, a `ConcernGroup` is the findings one fix addresses, and a
 * `ScannerOutcome` says whether a scanner ran and why not.
 */

export type { IdentifierStyle } from "#src/mcp/terraform/identifierStyle";
export {
  bareRuleOf,
  buildConcern,
  type ConcernGroup,
  canonicalTrivyRule,
  concernId,
  cvssScoreForSeverity,
  dedupe,
  type EquivalenceVerdict,
  isReviewedTerraformFile,
  isTerraformFile,
  PRIORITY_BANDS,
  type PriorityBand,
  type ScannerOutcome,
  type ScannerSkips,
  SEVERITY_SCHEMA,
  skipped,
} from "#src/mcp/terraform/types";
