// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import type { Concern } from "#src/mcp/terraform/types";
import {
  findPersistedSecrets,
  persistedSecretsToConcerns,
  type ResourceAttributes,
  type WriteOnlySite,
  writeOnlyHint,
} from "#src/mcp/terraform/writeOnly";
import { codeSpan } from "#src/mcp/untrustedContent";

/** A stand-in provider schema. The real one comes from
 *  `terraform providers schema -json`; the rule's whole contract is that it
 *  believes the schema and nothing else, so the tests inject it directly. */
function schema(map: Record<string, string[]>): ResourceAttributes {
  return (t) => (map[t] ? new Set(map[t]) : null);
}

const RDS = schema({
  aws_db_instance: ["password", "password_wo", "password_wo_version", "username", "engine"],
});

describe("findPersistedSecrets", () => {
  it("fires when the installed provider declares a write-only counterpart", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  engine   = "postgres"\n  password = var.db_password\n}\n`,
      RDS,
    );
    expect(sites).toHaveLength(1);
    expect(sites[0]).toMatchObject({
      resourceType: "aws_db_instance",
      resourceName: "main",
      argument: "password",
      writeOnlyArgument: "password_wo",
      versionArgument: "password_wo_version",
      line: 3,
      literal: false,
      before: "password = var.db_password",
    });
    // the transform is built from the schema's own names, so applying it can't
    // propose an argument the installed provider doesn't have.
    expect(sites[0]?.after).toBe("password_wo = var.db_password\npassword_wo_version = 1");
  });

  it("makes NO claim when the resource type is unknown to the installed providers", () => {
    // The alternative — assuming a `_wo` form exists — would propose a fix that
    // fails `plan`. Silence is the honest answer.
    const sites = findPersistedSecrets(
      `resource "acme_widget" "w" {\n  password = var.p\n}\n`,
      RDS,
    );
    expect(sites).toEqual([]);
  });

  it("makes no claim when the provider offers no write-only form for that argument", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  username = var.u\n}\n`,
      RDS,
    );
    expect(sites).toEqual([]);
  });

  it("does not flag a block that has already migrated", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password_wo         = var.p\n  password_wo_version = 1\n}\n`,
      RDS,
    );
    expect(sites).toEqual([]);
  });

  it("stays silent when BOTH forms are set — a provider-level conflict validate reports better", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password    = var.p\n  password_wo = var.p\n}\n`,
      RDS,
    );
    expect(sites).toEqual([]);
  });

  it("marks a hardcoded literal and offers NO mechanical rewrite for it", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password = "hunter2"\n}\n`,
      RDS,
    );
    expect(sites[0]?.literal).toBe(true);
    // renaming the argument would move a committed secret, not remove it.
    expect(sites[0]?.after).toBe("");
  });

  it("treats an interpolated string as a reference, not a literal", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password = "\${var.prefix}-pw"\n}\n`,
      RDS,
    );
    expect(sites[0]?.literal).toBe(false);
  });

  it("ignores an argument inside a NESTED block (it belongs to that block)", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  engine = "postgres"\n  restore_to_point_in_time {\n    password = var.p\n  }\n}\n`,
      RDS,
    );
    expect(sites).toEqual([]);
  });

  it("is not fooled by a commented-out assignment or a heredoc body", () => {
    const sites = findPersistedSecrets(
      [
        `resource "aws_db_instance" "main" {`,
        `  # password = var.old`,
        `  init_sql = <<EOF`,
        `password = not-hcl-at-all`,
        `EOF`,
        `}`,
        ``,
      ].join("\n"),
      RDS,
    );
    expect(sites).toEqual([]);
  });

  it("reports the right line in the second of two resources", () => {
    const sites = findPersistedSecrets(
      [
        `resource "aws_db_instance" "a" {`,
        `  engine = "postgres"`,
        `}`,
        ``,
        `resource "aws_db_instance" "b" {`,
        `  password = var.p`,
        `}`,
        ``,
      ].join("\n"),
      RDS,
    );
    expect(sites).toHaveLength(1);
    expect(sites[0]).toMatchObject({ resourceName: "b", line: 6 });
  });

  it("still fires on a heredoc value but offers no one-line rewrite", () => {
    // The secret is persisted either way, so silence would be wrong. A one-line
    // `after` would be wrong too — the value continues past this line, and the
    // `_wo_version` companion has to land after the closing delimiter.
    const schemaWithBlob = schema({
      acme_secret: ["data", "data_wo", "data_wo_version"],
    });
    const sites = findPersistedSecrets(
      `resource "acme_secret" "s" {\n  data = <<EOF\n{"key":"value"}\nEOF\n}\n`,
      schemaWithBlob,
    );
    expect(sites).toHaveLength(1);
    expect(sites[0]).toMatchObject({
      multiline: true,
      after: "",
      before: "data = <<EOF",
    });
    expect(writeOnlyHint(sites[0] as WriteOnlySite)).toMatch(/keeping the heredoc body/);
  });

  it("omits the version argument when the provider does not declare one", () => {
    const noVersion = schema({ acme_db: ["password", "password_wo"] });
    const sites = findPersistedSecrets(
      `resource "acme_db" "d" {\n  password = var.p\n}\n`,
      noVersion,
    );
    expect(sites[0]?.versionArgument).toBeNull();
    expect(sites[0]?.after).toBe("password_wo = var.p");
  });

  const CERT = schema({
    tls_self_signed_cert: ["private_key_pem", "private_key_pem_wo", "private_key_pem_wo_version"],
    google_secret_manager_secret_version: [
      "secret_data",
      "secret_data_wo",
      "secret_data_wo_version",
    ],
  });

  it("offers no rewrite where the provider replaces the resource", () => {
    const [site] = findPersistedSecrets(
      `resource "tls_self_signed_cert" "ca" {\n  private_key_pem = tls_private_key.ca.private_key_pem\n}\n`,
      CERT,
    );
    expect(site).toMatchObject({ replaces: true, after: "", keptBy: "tls_private_key.ca" });
    const hint = writeOnlyHint(site as WriteOnlySite);
    expect(hint).toContain("replace `tls_self_signed_cert.ca`");
    expect(hint).toContain("stays in state under `tls_private_key.ca`");
    expect(hint).not.toContain("private_key_pem_wo_version = 1");
  });

  it("keeps a name or a value from the scanned file inside its code span", () => {
    const name = "x` @someone [link](https://example.com)";
    const [replaced] = findPersistedSecrets(
      [`resource "tls_self_signed_cert" "${name}" {`, "  private_key_pem = var.k", "}"].join("\n"),
      CERT,
    );
    const replacedHint = writeOnlyHint(replaced as WriteOnlySite);
    expect(replacedHint).toContain(codeSpan(`tls_self_signed_cert.${name}`));
    expect(replacedHint).not.toContain(name);

    const value = 'join("` @someone ", [var.a])';
    const [renamed] = findPersistedSecrets(
      ['resource "aws_db_instance" "main" {', `  password = ${value}`, "}"].join("\n"),
      RDS,
    );
    const renamedHint = writeOnlyHint(renamed as WriteOnlySite);
    expect(renamedHint).toContain(codeSpan(`password = ${value}`));
    expect(renamedHint).not.toContain(value);
  });

  it("names the replacement for a secret version, literal or not", () => {
    const hintFor = (value: string) =>
      writeOnlyHint(
        findPersistedSecrets(
          `resource "google_secret_manager_secret_version" "v" {\n  secret_data = ${value}\n}\n`,
          CERT,
        )[0] as WriteOnlySite,
      );
    expect(hintFor("var.token")).toMatch(/destroys it and creates it again/);
    expect(hintFor("var.token")).not.toMatch(/rotate/);
    expect(hintFor('"hunter2"')).toMatch(/destroys it and creates it again.*rotate it/);
  });

  it("still offers the rename for a generated value, and says where it stays", () => {
    const [site] = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password = random_password.db.result\n}\n`,
      RDS,
    );
    expect(site).toMatchObject({ replaces: false, keptBy: "random_password.db" });
    expect(site?.after).toContain("password_wo = random_password.db.result");
    expect(writeOnlyHint(site as WriteOnlySite)).toContain(
      "stays in state under `random_password.db`",
    );
  });

  it("does not call an ephemeral value one that stays in state", () => {
    const [site] = findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password = ephemeral.random_password.db.result\n}\n`,
      RDS,
    );
    expect(site?.keptBy).toBeNull();
    expect(writeOnlyHint(site as WriteOnlySite)).not.toContain("stays in state");
  });
});

describe("persistedSecretsToConcerns", () => {
  const site = (literal: boolean) =>
    findPersistedSecrets(
      `resource "aws_db_instance" "main" {\n  password = ${literal ? '"hunter2"' : "var.p"}\n}\n`,
      RDS,
    );

  it("escalates a committed literal and keeps the mechanical case auto-fixable", () => {
    // `classifyAutonomy` routes high-severity security findings to a human. That
    // is right for a secret that needs rotating and wrong for a rename, so the
    // severity split is what keeps the fix loop usable.
    expect(persistedSecretsToConcerns(site(true), "main.tf")[0]?.severity).toBe("high");
    expect(persistedSecretsToConcerns(site(false), "main.tf")[0]?.severity).toBe("medium");
  });

  it("is a native finding under its own rule", () => {
    const c = persistedSecretsToConcerns(site(false), "main.tf")[0] as Concern;
    expect(c.rule_id).toBe("arkwarden:secret-persisted-to-state");
  });

  it("carries the offending line as the snippet and the exact edit as the hint", () => {
    const c = persistedSecretsToConcerns(site(false), "main.tf")[0] as Concern;
    expect(c.code_snippet).toBe("password = var.p");
    expect(c.remediation_hint).toContain("password_wo");
    expect(c.remediation_hint).toContain("password_wo_version = 1");
  });

  it("tells a reader to rotate — not rename — when the value is committed", () => {
    const c = persistedSecretsToConcerns(site(true), "main.tf")[0] as Concern;
    expect(c.remediation_hint).toMatch(/rotate/i);
    expect(c.remediation_hint).toMatch(/renaming the argument alone/i);
  });
  it("quotes a hostile resource label as a code span in the evidence", () => {
    const sites = findPersistedSecrets(
      `resource "aws_db_instance" "m\`@octocat [a](http://e.example)" {\n  password = var.p\n}\n`,
      RDS,
    );
    const [c] = persistedSecretsToConcerns(sites, "main.tf");
    expect(c?.evidence).toContain("`aws_db_instance.m @octocat [a](http://e.example)`");
    expect(c?.evidence).not.toContain("m`@");
  });
});
