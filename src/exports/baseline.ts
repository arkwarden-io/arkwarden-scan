// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan/baseline`: the run-aware baseline and the delta against the base;
 * under semver. A run's findings and the baseline are read and written through
 * the main entry (`@arkwarden/scan`).
 *
 * The run-aware baseline loader (`loadBaselineForRun` reads it from the base
 * ref where the head must not steer it), the delta against the base
 * (`computeScanDelta` compares the head's findings with the base's by rule,
 * module directory and enclosing resource, `findingKey`, and names the renames
 * a change did not declare), the reintroduced findings and the keys they are looked up by
 * (`occurrenceKeys`, the ones the baseline holds), and the marking of the findings in the
 * files a change touched (`annotateConcerns`).
 */

export { loadBaselineForRun, loadBaselineWithMetaForRun } from "#src/mcp/terraform/baseline";
export { findReintroduced, occurrenceKeys } from "#src/mcp/terraform/lineage";
export { annotateConcerns, inChangedFiles } from "#src/mcp/terraform/reportedConcerns";
export {
  computeScanDelta,
  type DeltaFinding,
  findingKey,
  type GateDelta,
  type UndeclaredRename,
  undeclaredRenames,
} from "#src/mcp/terraform/scanDelta";
