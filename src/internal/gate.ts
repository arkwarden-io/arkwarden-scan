// SPDX-License-Identifier: AGPL-3.0-only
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
 * - the suppressions in the tree, the policy that reviews them and the review
 *   of what a change suppressed (`reviewScannerSuppressions`,
 *   `applySuppressionReview`, which reads the base's suppressions from the base ref);
 * - the run's outsider marker (`markRunStartedByOutsider`): a trigger that is text
 *   from someone below write access marks the run's state once, here;
 * - the languages a tree holds and which of them the scanners cover;
 * - Terraform plans, external (CSPM) findings mapped onto the tree, an IaC
 *   inventory, and the provider and module version checks;
 * - the module credentials and the roots whose `init` failed.
 */

export { REDACTED, redactPlanJson } from "@arkwarden/core/planRedact";
export {
  type CloudImportOutcome,
  type CloudRef,
  type ExternalFinding,
  ExternalFindingsFile,
  indexTfModuleCalls,
  indexTfResources,
  MAX_EXTERNAL_FINDINGS,
  mapExternalFindings,
  matchResource,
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
export { findActionTriggers, isStatefulResourceType } from "#src/mcp/terraform/governance";
export {
  type IacInventory,
  type InventoryRejectCode,
  parseIacInventory,
} from "#src/mcp/terraform/iacInventory";
export {
  applyScannerAvailability,
  checkovFrameworksFor,
  classifyByPath,
  detectIacLanguages,
  type IacLanguage,
  inLanguageScope,
  type LanguageScope,
  languageOfConcern,
  resolveLanguageScope,
} from "#src/mcp/terraform/iacLanguages";
export { scanInterfaceHygiene } from "#src/mcp/terraform/moduleInterfaceRules";
export {
  hasConvention,
  type NamingPolicy,
  parseNamingPolicy,
} from "#src/mcp/terraform/namingPolicy";
export { PROVIDER_SCHEMA_GAP } from "#src/mcp/terraform/nativeRuleScanners";
export {
  AUTO_MERGED_PROVIDER_UPDATES,
  bandVerdictReason,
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
  isNoOpPlan,
  isPureMovePlan,
  movedAddresses,
  type PlanFile,
  type PlanResourceChange,
  type PlanSummary,
  parseTerraformPlanFile,
  parseTerraformPlanJson,
  type RootPlan,
  resourceTypeOf,
  STATEFUL_RESOURCE_TYPES,
  summaryFromPlanFile,
} from "#src/mcp/terraform/plan";
export {
  DEFAULT_MIN_RELEASE_AGE_DAYS,
  DEFAULT_RELEASE_POLICY,
  type ReleasePolicy,
} from "#src/mcp/terraform/releaseHold";
export {
  buildLocalScanContext,
  type LocalScanOptions,
  localScanPayload,
  type ScanContext,
  type ScanPayload,
} from "#src/mcp/terraform/scanContext";
export {
  PLAN_NAMES_UNPLACED_CHECK,
  PLAN_NAMES_UNPLACED_COUNTED,
  unverifiableSources,
} from "#src/mcp/terraform/scanCoverage";
export { runScannersCached, treeHash } from "#src/mcp/terraform/scannerCache";
export { parseScannerJson } from "#src/mcp/terraform/scannerJson";
export {
  attachSourceSnippets,
  changedTerraformFiles,
  checkArgumentsAgainstSchema,
  collectProviderRequirements,
  collectResourceArguments,
  initFailedRoots,
  initFailures,
  type LocatedResource,
  type ProviderRequirement,
  parseRequiredProviders,
  type RunScannersOptions,
  runScanners,
  scanFmt,
  scanTflint,
  scanValidate,
  type UnknownArgument,
} from "#src/mcp/terraform/scanners";
export {
  findWorkflowPlanJson,
  PLAN_JSON_NAMES,
  readSuppliedPlan,
} from "#src/mcp/terraform/suppliedPlan";
export {
  applySuppressionReview,
  RERAISED_LABEL,
  reviewScannerSuppressions,
  type SuppressionReview,
} from "#src/mcp/terraform/suppressionReview";
export {
  auditNativeSkips,
  collectNativeSkips,
  inlineAcceptedForRun,
  loadSuppressionPolicy,
  loadSuppressionPolicyForRun,
  type NativeSkip,
  parseInlineSuppressions,
  parseNativeSuppressions,
  resourceAddressAt,
  type Suppression,
  suppressConcerns,
} from "#src/mcp/terraform/suppressions";
export {
  CANONICAL_CLASSES,
  canonicalClassOf,
  dedupeCrossScanner,
} from "#src/mcp/terraform/taxonomy";
export {
  assertToolchainIntegrity,
  compromisedRelease,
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
  type ResolvedToolSelection,
  resolveToolSelection,
  scannerToolId,
  type ToolDirective,
  type ToolSelectionFlags,
} from "#src/utils/config/toolSelection";
export {
  isOutsiderSteerableEvent,
  markRunStartedByOutsider,
  needsPermissionLookup,
  type TriggerText,
  triggererBelowWriteReason,
} from "#src/utils/config/triggerTrust";
export type { PullRequestRunContext } from "#src/utils/github/pullRequestEvent";
export { resolveModuleCredentialEnv } from "#src/utils/setup/registryAuth";
export type { ToolId } from "#src/utils/setup/toolLicensing";
