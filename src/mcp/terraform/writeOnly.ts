// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `secret-persisted-to-state` — the write-only / ephemeral-value finding class
 * (Terraform 1.11+, OpenTofu 1.11+).
 *
 * THE DEFECT. Before write-only arguments, handing a provider a credential meant
 * the credential landed in the state file in plain text — forever, in every
 * historical state version, readable by everyone with state access, and copied
 * into every backup. `terraform plan` could not avoid it: the value had to be in
 * the plan to be sent to the provider. Write-only arguments (`password_wo` and
 * its `password_wo_version` companion) fix this properly: the value is sent to
 * the provider and then discarded, never serialised into state.
 *
 * WHY THE PROVIDER SCHEMA, NOT A RULE TABLE. Whether `password_wo` exists is a
 * fact about the provider version the customer has pinned — providers adopted
 * write-only arguments resource by resource, over several majors. A hardcoded
 * catalogue of "resources that support write-only" would be wrong for somebody on
 * the day it was written and wronger every month after, and it would propose
 * `password_wo` on a provider where that argument does not exist — a "fix" that
 * fails `terraform plan`. So the rule reads `terraform providers schema -json`
 * (already loaded and cached by [[providerSchema]]) and fires ONLY when the
 * installed provider genuinely declares the counterpart. No schema ⇒ no finding,
 * reported as a coverage gap rather than guessed at.
 *
 * The remediation takes its names from the same place: rename the argument to the
 * counterpart the schema named, and add the `_wo_version` the schema named. The
 * schema says nothing about what the provider DOES with the change, though: some
 * providers replace the resource when the version is first set. The arguments known
 * to do that are listed in `REPLACES_THE_RESOURCE` and get no rewrite.
 *
 * WHAT THIS RULE DELIBERATELY DOES NOT DO. The plan it came from paired it with a
 * suppressor for stale UPSTREAM findings — a resource that has already migrated to
 * `password_wo` can still trip "password stored in plaintext" rules in scanner
 * packs that predate write-only arguments, and being punished for adopting the
 * better pattern is a real incentive inversion. That suppressor is not here,
 * because deciding another tool's finding is stale means pattern-matching its
 * message text, and we have no verified example of such a message to match
 * against. Guessing would risk waving away a real finding, which is a strictly
 * worse failure than leaving a stale one visible. If a concrete offending rule id
 * turns up, suppress that id — by evidence, not by regex.
 *
 * What IS handled here: this rule does not fire on a block that has already
 * migrated (see the `assigned.has(wo)` check), so we never contradict ourselves.
 *
 * Pure except for `scanWriteOnlyFiles`, which consults the cached provider schema.
 */
import { loadProvidersSchema } from "#src/mcp/providerSchema";
import {
  isStringLiteral,
  parseBlocks,
  stripTrailingComment,
  topLevelAssignments,
} from "#src/mcp/terraform/hcl";
import { NATIVE_SOURCE, SECRET_PERSISTED_TO_STATE } from "#src/mcp/terraform/nativeRules";
import type { SourceFile } from "#src/mcp/terraform/tree";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";
import { codeSpan } from "#src/mcp/untrustedContent";

/** Look up a resource type's attribute names in the installed provider schema.
 *  Returns null when the type is unknown — the caller must then make NO claim. */
export type ResourceAttributes = (resourceType: string) => ReadonlySet<string> | null;

/** The write-only counterpart of an argument, by provider convention. */
function writeOnlyNameFor(argument: string): string {
  return `${argument}_wo`;
}

export interface WriteOnlySite {
  resourceType: string;
  resourceName: string;
  /** the persisted argument as written, e.g. `password`. */
  argument: string;
  /** the counterpart the INSTALLED provider declares, e.g. `password_wo`. */
  writeOnlyArgument: string;
  /** the `_wo_version` companion, when the provider declares one. Null means the
   *  provider takes the write-only argument without a version — do not invent it. */
  versionArgument: string | null;
  /** 1-based line of the offending assignment in the file. */
  line: number;
  /** true when the value is a bare string literal — a credential written into the
   *  repo, not merely into state. Strictly worse, and not fixable by a rename. */
  literal: boolean;
  /** true when the value opens a heredoc, i.e. it continues past this line. The
   *  finding is unaffected (the value is persisted either way) but a single-line
   *  rewrite cannot express it, so none is offered. */
  multiline: boolean;
  /** the assignment as written. */
  before: string;
  /** true when the provider replaces the resource as soon as the write-only form is
   *  set (see `REPLACES_THE_RESOURCE`), so the change is not a rename. */
  replaces: boolean;
  /** the resource that generated the value and holds it in state itself, e.g.
   *  `random_password.db`; null when the value does not come from one. */
  keptBy: string | null;
  /** the write-only form. Empty for a `literal` or `multiline` value and when the
   *  change `replaces` the resource: there is no correct one-line rewrite for any of
   *  them, and offering one would imply the transform had solved a problem it hasn't. */
  after: string;
}

/**
 * `<resource type>.<argument>` where moving to the write-only form replaces the
 * resource: the provider forces replacement on the version argument, the persisted
 * one, or both. A certificate is issued again, a secret version is destroyed and
 * created, a VPN tunnel goes down.
 *
 * A table, unlike the rest of this rule, because `terraform providers schema -json`
 * does not say which arguments force replacement. Read from the providers' source
 * (aws, azurerm, google, tls and vault, December 2026). An argument that is missing here is not
 * known to update in place, which is why the hint asks for the plan to be read.
 */
const REPLACES_THE_RESOURCE: ReadonlySet<string> = new Set([
  "aws_dx_macsec_key_association.cak",
  "aws_dx_macsec_key_association.ckn",
  "aws_kms_ciphertext.plaintext",
  "google_compute_region_ssl_certificate.private_key",
  "google_compute_ssl_certificate.private_key",
  "google_compute_vpn_tunnel.shared_secret",
  "google_oracle_database_autonomous_database_wallet.password",
  "google_secret_manager_regional_secret_version.secret_data",
  "google_secret_manager_secret_version.secret_data",
  "tls_cert_request.private_key_pem",
  "tls_locally_signed_cert.ca_private_key_pem",
  "tls_self_signed_cert.private_key_pem",
  "vault_consul_secret_backend.client_key",
]);

/** a managed resource that generates a secret and keeps it in state under its own address. */
const GENERATED_IN_STATE =
  /(?<![\w.-])(?:random_(?:password|string|id|bytes)|tls_private_key)\.[A-Za-z_][\w-]*/;

/** Terraform meta-arguments never carry a provider value, so a `_wo` collision on
 *  one could only be a coincidence of naming. Excluded so a future provider
 *  attribute named e.g. `count_wo` can't make us rewrite a meta-argument. */
const META_ARGUMENTS: ReadonlySet<string> = new Set([
  "count",
  "for_each",
  "provider",
  "depends_on",
  "lifecycle",
  "provisioner",
  "connection",
]);

/**
 * Every argument in `hcl` that is persisted to state while the installed provider
 * offers a write-only counterpart.
 *
 * Skipped without a finding: a resource type the schema doesn't know (we cannot
 * judge it), a block that already assigns the counterpart (mid-migration, or the
 * author set both — a provider-level conflict `terraform validate` reports better
 * than we could), and meta-arguments.
 */
export function findPersistedSecrets(
  hcl: string,
  attributesFor: ResourceAttributes,
): WriteOnlySite[] {
  const out: WriteOnlySite[] = [];
  for (const block of parseBlocks(hcl, ["resource"])) {
    const [resourceType = "", resourceName = ""] = block.labels;
    const attributes = attributesFor(resourceType);
    if (!attributes) continue; // unknown to the installed providers — make no claim
    const assignments = topLevelAssignments(block.body);
    const assigned = new Set(assignments.map((a) => a.name));
    for (const a of assignments) {
      if (META_ARGUMENTS.has(a.name) || a.name.endsWith("_wo")) continue;
      const wo = writeOnlyNameFor(a.name);
      if (!attributes.has(wo)) continue; // provider offers no write-only form
      if (assigned.has(wo)) continue; // already migrated (or both set — not our call)
      const versionArgument = attributes.has(`${wo}_version`) ? `${wo}_version` : null;
      const value = stripTrailingComment(a.value);
      const literal = isStringLiteral(a.value);
      const multiline = value.startsWith("<<");
      const replaces = REPLACES_THE_RESOURCE.has(`${resourceType}.${a.name}`);
      out.push({
        resourceType,
        resourceName,
        argument: a.name,
        writeOnlyArgument: wo,
        versionArgument,
        line: block.bodyLine + a.bodyLine - 1,
        literal,
        multiline,
        replaces,
        keptBy: literal || multiline ? null : (GENERATED_IN_STATE.exec(value)?.[0] ?? null),
        before: `${a.name} = ${value}`,
        after:
          literal || multiline || replaces
            ? ""
            : [`${wo} = ${value}`, ...(versionArgument ? [`${versionArgument} = 1`] : [])].join(
                "\n",
              ),
      });
    }
  }
  return out;
}

/** What else is true of a value a resource generated: the rename does not take it out of state. */
function keptInStateNote(site: WriteOnlySite): string {
  if (site.keptBy === null) return "";
  return (
    ` The value also stays in state under \`${site.keptBy}\`, which generated it: to keep it out of ` +
    "state, take it from an ephemeral resource or a secret manager instead."
  );
}

/** The remediation hint for one site — the exact edit, or the reason there isn't
 *  a mechanical one. */
export function writeOnlyHint(site: WriteOnlySite): string {
  if (site.replaces) {
    return (
      `Moving \`${site.argument}\` to \`${site.writeOnlyArgument}\` makes the provider replace ` +
      `${codeSpan(`${site.resourceType}.${site.resourceName}`)}: Terraform destroys it and creates it again, so no ` +
      "edit is offered. " +
      (site.literal
        ? "The value is a literal, so it is in the repository as well as in state: rotate it and move it to a secret manager or an ephemeral input. "
        : "") +
      "Plan the change on its own and apply it when the replacement is acceptable." +
      keptInStateNote(site)
    );
  }
  if (site.literal) {
    return (
      `\`${site.argument}\` holds a literal value, so it is in the repository as well as in state. ` +
      "Rotate it, move it to a secret manager or an ephemeral input, and only then switch to " +
      `\`${site.writeOnlyArgument}\`` +
      (site.versionArgument ? ` + \`${site.versionArgument} = 1\`` : "") +
      " — renaming the argument alone would leave the secret committed."
    );
  }
  if (site.multiline) {
    return (
      `Rename \`${site.argument}\` to \`${site.writeOnlyArgument}\`, keeping the heredoc body exactly as ` +
      `it is` +
      (site.versionArgument
        ? `, and add \`${site.versionArgument} = 1\` after the closing delimiter`
        : "") +
      ". The value spans several lines, so no single-line rewrite is offered — the edit is the " +
      "argument name, not the value."
    );
  }
  return (
    `Replace ${codeSpan(site.before)} with \`${site.writeOnlyArgument} = <the same expression>\`` +
    (site.versionArgument
      ? ` and add \`${site.versionArgument} = 1\` (bump it whenever the value changes — that is how the provider is told to re-send it)`
      : "") +
    ". The provider receives the value and discards it instead of writing it to state. " +
    "Read the plan before applying: the provider schema does not say whether the resource is updated in place." +
    keptInStateNote(site)
  );
}

/**
 * Turn detected sites into native concerns.
 *
 * Severity is the band floor (`medium`) for the mechanical case and `high` for a
 * literal: a referenced secret in state is a real exposure with a one-line fix,
 * whereas a committed literal needs rotation before anything else and should
 * escalate. That split is also what keeps the mechanical case auto-remediable —
 * `classifyAutonomy` routes high-severity security findings to a human, which is
 * correct for the literal and wrong for the rename.
 */
export function persistedSecretsToConcerns(sites: WriteOnlySite[], file: string): Concern[] {
  return sites.map((site) =>
    buildConcern({
      source: NATIVE_SOURCE,
      rule: SECRET_PERSISTED_TO_STATE,
      file,
      line: site.line,
      severity: site.literal ? "high" : "medium",
      category: "security",
      evidence:
        `${codeSpan(`${site.resourceType}.${site.resourceName}`)}: \`${site.argument}\` is written to Terraform state in ` +
        `plain text — the installed provider declares \`${site.writeOnlyArgument}\`, which is not persisted` +
        (site.literal ? ", and the value here is a hardcoded literal" : ""),
      remediation_hint: writeOnlyHint(site),
      // the offending line as written, so a reader sees the code and not just a line number.
      code_snippet: site.before,
    }),
  );
}

// --- workspace scan (I/O composition) ----------------------------------------

export interface WriteOnlyScan {
  concerns: Concern[];
  /** set when the provider schema was unavailable, so this rule did NOT run. An
   *  honest coverage gap, never a silent pass. */
  coverageGap: string | null;
}

/**
 * The workspace-level entry point, over files ALREADY READ by the caller —
 * `[repo-relative POSIX path, contents]` pairs. The native pack reads the tree
 * once and passes the same text to every rule; re-reading each `.tf` per rule
 * would double the I/O of every scan on exactly the monorepos where it hurts.
 */
export function scanWriteOnlyFiles(cwd: string, files: readonly SourceFile[]): WriteOnlyScan {
  const schema = loadProvidersSchema(cwd);
  const attributesFor: ResourceAttributes = (t) => schema?.get(t)?.attributes ?? null;
  const concerns: Concern[] = [];
  if (schema) {
    for (const { path: file, hcl } of files) {
      concerns.push(...persistedSecretsToConcerns(findPersistedSecrets(hcl, attributesFor), file));
    }
  }
  return {
    concerns,
    coverageGap: schema
      ? null
      : "provider schema unavailable (the directory is not `terraform init`-ed, or terraform is not " +
        "installed) — whether a write-only counterpart exists is a fact about the INSTALLED provider, " +
        "so no persisted-secret claim was made either way",
  };
}
