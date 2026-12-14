// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `@arkwarden/scan/internal/gate`: for ArkWarden's own packages; may change
 * in any release. No semver guarantee: an outside user runs a scan and reads its
 * result through the main entry (`@arkwarden/scan`).
 *
 * The pieces of a scan below the main entry's `runFindingsGate`: `scanGate`
 * (base and head, baseline, delta, coverage), `runScanners`, `scanFmt`,
 * `scanValidate` and `scanTflint` over one tree, `runScannersCached` memoised by
 * tree hash, and the native rules (`NATIVE_RULES`, `scanNative` and the rule
 * scanners).
 *
 * The rest decide what a run may scan and with what, and read what comes from
 * outside the scan:
 *
 * - the configuration: `.arkwarden.yml`, its presets, the scan settings, the
 *   scanner selection and the naming policy, read from the base ref where the
 *   head must not steer it;
 * - trust: the tree trust, the trigger's trust, whether the run read text a
 *   third party wrote, the toolchain's integrity, and the base the gate
 *   compares with;
 * - the suppressions in the tree and the policy that reviews them;
 * - Terraform plans, external (CSPM) findings mapped onto the tree, an IaC
 *   inventory, and the provider and module version checks;
 * - the module credentials and the roots whose `init` failed.
 */

export {
  type CloudRef,
  type ExternalFinding,
  ExternalFindingsFile,
  indexTfModuleCalls,
  indexTfResources,
  MAX_EXTERNAL_FINDINGS,
  mapExternalFindings,
  ruleToken,
  type TfResourceEntry,
  type UnmanagedFinding,
} from "#src/mcp/terraform/cspm";
export {
  checkVersionCurrency,
  DEFAULT_REGISTRY_BASE_URL,
  discoverModulesV1Base,
  fetchRegistryJson,
  type LookupStatus,
  type ModuleLookupStatus,
  type PrivateRegistryAuth,
  PUBLIC_REGISTRY_HOST,
  splitModuleAddress,
} from "#src/mcp/terraform/currency";
export {
  type GateScanContext,
  type GateScanResult,
  runGateScan,
  type ScanScanners,
  scanGate,
} from "#src/mcp/terraform/gateScan";
export { relativeToPrefix, scanPrefixOrNull, toPosixRepoPath } from "#src/mcp/terraform/gitScope";
export { findActionTriggers } from "#src/mcp/terraform/governance";
export {
  type IacInventory,
  type InventoryRejectCode,
  parseIacInventory,
} from "#src/mcp/terraform/iacInventory";
export { classifyByPath } from "#src/mcp/terraform/iacLanguages";
export { scanInterfaceHygiene } from "#src/mcp/terraform/moduleInterfaceRules";
export {
  hasConvention,
  type NamingPolicy,
  parseNamingPolicy,
} from "#src/mcp/terraform/namingPolicy";
export { PROVIDER_SCHEMA_GAP } from "#src/mcp/terraform/nativeRuleScanners";
export {
  AUTO_MERGED_PROVIDER_UPDATES,
  CI_INIT_UPGRADE,
  COMMITTED_STATE_FILE,
  IDENTIFIER_STYLE,
  MISSING_PROVIDER_LOCK_FILE,
  NAME_INVALID,
  NAME_OFF_CONVENTION,
  NATIVE_RULES,
  NATIVE_SOURCE,
  type NativeBand,
  type NativeRule,
  nativeRuleOf,
  OPT_IN_RULES,
  PROVIDER_VERSION_RANGE,
  SCHEMA_BACKED_RULES,
} from "#src/mcp/terraform/nativeRules";
export { scanNative } from "#src/mcp/terraform/nativeScan";
export {
  findNormalizationCandidates,
  scanNormalizationRules,
} from "#src/mcp/terraform/normalization";
export { resolveBaseRef, resolveRoots } from "#src/mcp/terraform/paths";
export {
  type AggregatedPlan,
  aggregatePlans,
  type BlastRadius,
  classifyDestructive,
  comparePlanStability,
  computeBlastRadius,
  type DestroyClassification,
  isPureMovePlan,
  type PlanFile,
  type PlanResourceChange,
  type PlanSummary,
  parseTerraformPlanFile,
  parseTerraformPlanJson,
  type RootPlan,
  STATEFUL_RESOURCE_TYPES,
  summaryFromPlanFile,
} from "#src/mcp/terraform/plan";
export { REDACTED, redactPlanJson } from "#src/mcp/terraform/planRedact";
export {
  DEFAULT_MIN_RELEASE_AGE_DAYS,
  DEFAULT_RELEASE_POLICY,
  type ReleasePolicy,
} from "#src/mcp/terraform/releaseHold";
export {
  type LocalScanOptions,
  localScanPayload,
  type ScanContext,
  type ScanPayload,
} from "#src/mcp/terraform/scanContext";
export { PLAN_NAMES_UNPLACED_CHECK, unverifiableSources } from "#src/mcp/terraform/scanCoverage";
export { runScannersCached, treeHash } from "#src/mcp/terraform/scannerCache";
export { parseScannerJson } from "#src/mcp/terraform/scannerJson";
export {
  changedTerraformFiles,
  checkArgumentsAgainstSchema,
  collectProviderRequirements,
  collectResourceArguments,
  initFailedRoots,
  initFailures,
  type LocatedResource,
  type ProviderRequirement,
  parseRequiredProviders,
  runScanners,
  scanFmt,
  scanTflint,
  scanValidate,
} from "#src/mcp/terraform/scanners";
export {
  findWorkflowPlanJson,
  PLAN_JSON_NAMES,
  readSuppliedPlan,
} from "#src/mcp/terraform/suppliedPlan";
export {
  auditNativeSkips,
  collectNativeSkips,
  loadSuppressionPolicy,
  loadSuppressionPolicyForRun,
  type NativeSkip,
  parseInlineSuppressions,
  parseNativeSuppressions,
  resourceAddressAt,
  type Suppression,
} from "#src/mcp/terraform/suppressions";
export { CANONICAL_CLASSES, dedupeCrossScanner } from "#src/mcp/terraform/taxonomy";
export {
  assertToolchainIntegrity,
  probedToolVersions,
} from "#src/mcp/terraform/toolchainIntegrity";
export {
  applyLocalTreeTrust,
  notRunReason,
  untrustedEventReason,
  untrustedTreeReason,
} from "#src/mcp/terraform/treeTrust";
export { scanVersionRequirements } from "#src/mcp/terraform/versionRequirements";
export {
  noteModulesFetched,
  noteReadThirdPartyText,
  thirdPartyTextReason,
} from "#src/mcp/thirdPartyText";
export {
  ARKWARDEN_CONFIG_FILENAMES,
  ARKWARDEN_CONFIG_KEYS,
  type ArkwardenConfigKey,
  type ArkwardenFileValues,
  loadArkwardenConfig,
  parseArkwardenConfig,
  readConfigFile,
} from "#src/utils/config/arkwardenConfig";
export {
  applyBaseRefConfigPolicy,
  checkedOutRefIsDefaultBranch,
  unreadableGateConfigReason,
} from "#src/utils/config/baseRefConfig";
export {
  BaseRefUnavailableError,
  readFileAtBaseRef,
  readTreeAtBaseRef,
  showAtRef,
} from "#src/utils/config/baseRefRead";
export { type GateBase, gateBase } from "#src/utils/config/gateBaseRef";
export { parseBooleanInput, parseEnumInput, parseGlobList } from "#src/utils/config/inputParsers";
export { normalizeExtends, resolvePresets } from "#src/utils/config/presets";
export { parseSeverityThreshold, resolveScanConfig } from "#src/utils/config/scanConfig";
export {
  parseToolSelection,
  resolveToolSelection,
  type ToolSelectionFlags,
} from "#src/utils/config/toolSelection";
export {
  isOutsiderSteerableEvent,
  needsPermissionLookup,
  type TriggerText,
  triggererBelowWriteReason,
} from "#src/utils/config/triggerTrust";
export type { PullRequestRunContext } from "#src/utils/github/pullRequestEvent";
export { resolveModuleCredentialEnv } from "#src/utils/setup/registryAuth";
