// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The brand constants the scanner code uses: the product name and slug, the
 * prefixes, and the file names it reads, writes or keeps out of a scanner's
 * reach. Only what the package uses is here; add a constant with its first use.
 */
/** Display name — run summaries, reports and notes. */
export const PRODUCT_NAME = "ArkWarden";

/** Lowercase wordmark — package/dir names, CLI usage strings, slugs. */
export const PRODUCT_SLUG = "arkwarden";

/** Installed command name (package.json `bin`): usage text and help. */
export const CLI_BIN = `${PRODUCT_SLUG}-scan`;

/** SARIF `driver.name` and the native rules' source. Spelled out rather than
 * derived from the slug: consumers of the SARIF key on this exact name. */
export const TOOL_NAME = "arkwarden";

/** Prefix of an ArkWarden API token; the log redacts any token that starts with it. */
export const TOKEN_PREFIX = "akw_";

/** Prefix for all brand-scoped environment variables. */
export const ENV_PREFIX = "ARKWARDEN_";

// ---------------------------------------------------------------------------
// Brand-derived filenames (repo config, state, and emitted artifacts).
// ---------------------------------------------------------------------------

/** Repo config file (YAML). */
export const CONFIG_FILE = `.${PRODUCT_SLUG}.yml`;
/** Repo config file (`.yaml` spelling variant). */
export const CONFIG_FILE_YAML = `.${PRODUCT_SLUG}.yaml`;
/** Repo config file (JSON variant). */
export const CONFIG_FILE_JSON = `.${PRODUCT_SLUG}.json`;
/** Committed baseline of accepted pre-existing findings. */
export const BASELINE_FILE = `.${PRODUCT_SLUG}.baseline.json`;
/** Repo-committed reviewer learnings file seeded by the server. */
export const LEARNINGS_FILE = `${PRODUCT_SLUG}-learnings.md`;
/** Rolling PR summary snapshot file. */
export const SUMMARY_FILE = `${PRODUCT_SLUG}-summary.md`;
/** Signed evidence bundle. */
export const EVIDENCE_FILE = `${PRODUCT_SLUG}-evidence.json`;
/** SARIF report. */
export const SARIF_FILE = `${PRODUCT_SLUG}.sarif`;
/** CycloneDX VEX document. */
export const VEX_FILE = `${PRODUCT_SLUG}-vex.cdx.json`;
/** OSCAL Assessment Results document. */
export const OSCAL_FILE = `${PRODUCT_SLUG}-oscal.json`;
