// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Keeps the two sha256 pins in the CI templates equal to the release files they download:
 * ARKWARDEN_SCAN_SHA256 (the bundled command) and CHECKOV_REQUIREMENTS_SHA256 (the hashed Checkov
 * requirements). Both come from the output of `node scripts/build-cli.mjs <dir>`.
 *
 *   node scripts/pin-templates.mjs --write <dir>   write the hashes of <dir>'s files into the templates
 *   node scripts/pin-templates.mjs --check <dir>   fail unless the templates already hold them
 *
 * The release PR cannot carry the hash on its own (release-please writes the version, and the
 * bundle is built from the tree the PR holds), so .github/workflows/release-pin.yml runs --write
 * on the release PR, and the release job runs --check on the commit it ships: a bundle that is
 * not the one the templates pin fails the release before anything is published.
 */

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const TEMPLATES = ["templates/azure-pipelines.yml", "templates/gitlab-ci.yml"];

/** The template variable that pins each release file. */
export const PINS = {
  ARKWARDEN_SCAN_SHA256: "arkwarden-scan.mjs",
  CHECKOV_REQUIREMENTS_SHA256: "checkov-requirements.txt",
};

const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

/** `text` with each pin variable set to `hashes[name]`; throws when a variable is missing. */
export function withPins(text, hashes) {
  let out = text;
  for (const [name, hash] of Object.entries(hashes)) {
    const line = new RegExp(`^(\\s+${name}: ")[0-9a-f]{64}(")`, "m");
    if (!line.test(out)) throw new Error(`no ${name}: "<64 hex>" line`);
    out = out.replace(line, `$1${hash}$2`);
  }
  return out;
}

/** The hash of each pinned file in `dir`, keyed by template variable. */
export function hashesOf(dir) {
  return Object.fromEntries(
    Object.entries(PINS).map(([name, file]) => [name, sha256(join(dir, file))]),
  );
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const [mode, dir] = process.argv.slice(2);
  if ((mode !== "--write" && mode !== "--check") || !dir) {
    console.error("usage: node scripts/pin-templates.mjs --write|--check <dir>");
    process.exit(2);
  }
  const hashes = hashesOf(resolve(dir));
  let stale = false;
  for (const rel of TEMPLATES) {
    const file = join(root, rel);
    const text = readFileSync(file, "utf8");
    const pinned = withPins(text, hashes);
    if (pinned === text) continue;
    if (mode === "--write") {
      writeFileSync(file, pinned);
      console.log(`pinned ${rel}`);
    } else {
      console.error(`${rel} does not pin the bundle this release built`);
      stale = true;
    }
  }
  if (stale) {
    console.error(
      `built: ${Object.entries(hashes)
        .map(([k, v]) => `${k}=${v}`)
        .join(" ")}`,
    );
    process.exit(1);
  }
}
