// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan/internal/remediation`: for ArkWarden's own packages; may
 * change in any release. No semver guarantee.
 *
 * What a fixer needs from the scanner: re-scanning a changed tree and comparing
 * it with the original scan (`computeRemediationVerdict`, `computeRegressions`
 * and the key helpers, and `scanForProof`, the gate's scan of a whole tree), the
 * rule documentation links, the grouping of findings into fixes and batches,
 * the guards on version constraints and foreign dialects a change brings in, a
 * detached checkout of the base and the `init` artefacts a re-scan leaves
 * behind.
 */

export {
  annotateGroups,
  type BatchPlan,
  type CostDirection,
  classifyRefusal,
  clusterByLocation,
  computeConfidence,
  docUrlsForGroup,
  groupConcerns,
  groupConcernsByRule,
  type LocationCluster,
  type PreventiveControl,
  planBatches,
  preventiveControlFor,
  ruleDocUrl,
} from "#src/mcp/terraform/decisions";
export {
  type DialectMarker,
  findDialectMarkers,
  foreignDialectIntroductions,
} from "#src/mcp/terraform/dialect";
export type { ExternalFixProof } from "#src/mcp/terraform/findingFix";
export { scanForProof } from "#src/mcp/terraform/gateScan";
export { checkOutDetached } from "#src/mcp/terraform/gitScope";
export { initArtefacts, removeNewInitArtefacts } from "#src/mcp/terraform/initArtefacts";
export { declaredAddresses } from "#src/mcp/terraform/scanDelta";
export {
  computeRegressions,
  computeRemediationVerdict,
  partitionByKey,
  regressionIdsByKey,
} from "#src/mcp/terraform/scanners";
export {
  type ConstraintChange,
  describeAfter,
  guardVersionConstraints,
  spansMajors,
} from "#src/mcp/terraform/versionGuard";
