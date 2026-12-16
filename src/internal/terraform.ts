// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan/internal/terraform`: for ArkWarden's own packages; may change
 * in any release. No semver guarantee.
 *
 * Reading a Terraform tree the way the scanner does: the bounded walks and
 * capped reads (`walkTfFiles`, `readTfTree`, `readTextCapped`), the HCL block
 * parser and its helpers, module calls, their sources, catalogue and interface
 * (`parseModuleBlocks`, `classifyModuleSource`, `collectModuleGraph`), the roots
 * of a tree and their environment twins, the installed provider schema, and
 * resource addresses (`normaliseAddress`, `stripIndices` and the module-hop
 * helpers).
 */

export {
  CATALOGUE_NAME,
  classifyModuleSource,
  classifyRef,
  collectModuleGraph,
  collectModuleInterface,
  dependencyOrderedModuleDirs,
  isExactVersion,
  isInHouseModule,
  isModuleDir,
  type ModuleBlock,
  type ModuleCatalogueEntry,
  type ModuleInterface,
  type ModuleSourceKind,
  moduleDirExists,
  ORG_SOURCE_PREFIX,
  parseModuleBlocks,
  parseModuleCatalogue,
  parseModuleInterface,
  parseModuleInterfaceSites,
  parseOrgSources,
  type RefKind,
  readTextCapped,
  readTextWithinCwd,
  refPins,
  splitModuleSource,
  tokenizeCatalogue,
  WALK_SKIP_DIRS,
  walkFilesBySuffix,
  walkFilesBySuffixDetailed,
  walkTfFiles,
  warnUnexpandableOrgSources,
} from "#src/mcp/modules";
export { loadProvidersSchema, unknownArgsForResource } from "#src/mcp/providerSchema";
export {
  classifyRootDirs,
  detectEnvironmentTwins,
  discoverTerraformRoots,
  groupFilesByDir,
} from "#src/mcp/roots";
export {
  BLOCK_LABEL,
  blockAddress,
  type HclBlock,
  isStringLiteral,
  lineOf,
  MODULE_HEADER,
  maskNonCode,
  matchBraceBody,
  parseBlocks,
  RESOURCE_HEADER,
  skipNonCode,
  stringEnd,
  stripTrailingComment,
  topLevelAssignments,
  topLevelEntries,
  unquoteLabel,
} from "#src/mcp/terraform/hcl";
export { localSourceFrom } from "#src/mcp/terraform/localModules";
export {
  addressKey,
  instanceKeysOf,
  isModuleAddress,
  moduleHops,
  normaliseAddress,
  qualify,
  stripIndices,
  stripModuleHops,
} from "#src/mcp/terraform/refactor/addresses";
export {
  describeTruncation,
  readTfTree,
  type SourceFile,
  type TreeTruncation,
} from "#src/mcp/terraform/tree";
export type { VarFileMapping } from "#src/mcp/terraform/treeLayout";
