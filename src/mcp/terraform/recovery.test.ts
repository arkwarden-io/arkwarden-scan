// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import { RECOVERY_DISABLED, RECOVERY_NOT_CONFIGURED } from "#src/mcp/terraform/nativeRules";
import { findRecoveryGaps, scanRecovery } from "#src/mcp/terraform/recovery";

const found = (hcl: string) => findRecoveryGaps(hcl).map((s) => [s.rule, s.setting, s.line]);
const sql = (engine: string, settings: string, top = "") => `
resource "google_sql_database_instance" "main" {
  database_version = ${engine}
  ${top}
  settings {
    tier = "db-custom-2-7680"
    ${settings}
  }
}
`;

describe("findRecoveryGaps", () => {
  it.each([
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_docdb_cluster",
    "aws_neptune_cluster",
    "aws_redshift_cluster",
  ])("reports a skipped final snapshot on %s at its own line", (type) => {
    const hcl = `resource "${type}" "main" {\n  engine = "x"\n  skip_final_snapshot = true # test\n}\n`;
    expect(found(hcl)).toEqual([[RECOVERY_DISABLED, "skip_final_snapshot", 3]]);
  });

  it("leaves alone a kept snapshot, an expression, a replica and an absent setting", () => {
    for (const body of [
      "skip_final_snapshot = false",
      "skip_final_snapshot = var.skip",
      "skip_final_snapshot = true\n  replicate_source_db = aws_db_instance.main.identifier",
      'engine = "postgres"',
    ]) {
      expect(found(`resource "aws_db_instance" "main" {\n  ${body}\n}\n`)).toEqual([]);
    }
  });

  it("reports a secret with no recovery window, and not one with seven days or the default", () => {
    const secret = (body: string) =>
      found(`resource "aws_secretsmanager_secret" "db" {\n  ${body}\n}\n`);
    expect(secret("recovery_window_in_days = 0")).toEqual([
      [RECOVERY_DISABLED, "recovery_window_in_days", 2],
    ]);
    expect(secret("recovery_window_in_days = 7")).toEqual([]);
    expect(secret('name = "db"')).toEqual([]);
  });

  it("tells a cache whose snapshots are turned off from one that never set them", () => {
    const cache = (body: string) =>
      found(`resource "aws_elasticache_replication_group" "c" {\n  ${body}\n}\n`);
    expect(cache("snapshot_retention_limit = 0")).toEqual([
      [RECOVERY_DISABLED, "snapshot_retention_limit", 2],
    ]);
    expect(cache('engine = "redis"')).toEqual([
      [RECOVERY_NOT_CONFIGURED, "snapshot_retention_limit", 1],
    ]);
    expect(cache("snapshot_retention_limit = 5")).toEqual([]);
    expect(cache("snapshot_retention_limit = var.days")).toEqual([]);
    expect(cache("global_replication_group_id = var.primary")).toEqual([]);
  });

  it("tells Firestore recovery that is turned off from recovery that was never set", () => {
    const db = (body: string) =>
      found(`resource "google_firestore_database" "d" {\n  ${body}\n}\n`);
    const name = "point_in_time_recovery_enablement";
    expect(db(`${name} = "POINT_IN_TIME_RECOVERY_DISABLED"`)).toEqual([
      [RECOVERY_DISABLED, name, 2],
    ]);
    expect(db('type = "FIRESTORE_NATIVE"')).toEqual([[RECOVERY_NOT_CONFIGURED, name, 1]]);
    expect(db(`${name} = "POINT_IN_TIME_RECOVERY_ENABLED"`)).toEqual([]);
  });

  it("asks each Cloud SQL engine for its own argument", () => {
    const backups = "backup_configuration {\n      enabled = true\n    }";
    const pitr = "settings.backup_configuration.point_in_time_recovery_enabled";
    expect(found(sql('"POSTGRES_17"', backups))).toEqual([[RECOVERY_NOT_CONFIGURED, pitr, 7]]);
    expect(found(sql('"MYSQL_8_4"', backups))).toEqual([
      [RECOVERY_NOT_CONFIGURED, "settings.backup_configuration.binary_log_enabled", 7],
    ]);
    expect(found(sql("var.engine", backups))).toEqual([]);
  });

  it("points at the Cloud SQL line that turns recovery off", () => {
    const off =
      "backup_configuration {\n      enabled = true\n      point_in_time_recovery_enabled = false\n    }";
    expect(found(sql('"POSTGRES_17"', off))).toEqual([
      [RECOVERY_DISABLED, "settings.backup_configuration.point_in_time_recovery_enabled", 9],
    ]);
  });

  it("does not repeat a scanner, or judge an edition that turns recovery on by itself", () => {
    const backups = "backup_configuration {\n      enabled = true\n    }";
    expect(found(sql('"POSTGRES_17"', ""))).toEqual([]);
    expect(
      found(sql('"POSTGRES_17"', "backup_configuration {\n      enabled = false\n    }")),
    ).toEqual([]);
    expect(found(sql('"POSTGRES_17"', `edition = "ENTERPRISE_PLUS"\n    ${backups}`))).toEqual([]);
    expect(found(sql('"POSTGRES_17"', `edition = var.edition\n    ${backups}`))).toEqual([]);
    expect(found(sql('"POSTGRES_17"', `edition = "ENTERPRISE"\n    ${backups}`))).toHaveLength(1);
  });

  it("reports Cloud SQL deletion protection only when it is turned off", () => {
    expect(found(sql('"POSTGRES_17"', "", "deletion_protection = false"))).toEqual([
      [RECOVERY_DISABLED, "deletion_protection", 4],
    ]);
    expect(found(sql('"POSTGRES_17"', "", "deletion_protection = true"))).toEqual([]);
  });

  it("ignores comments, heredocs and resources that hold no data", () => {
    expect(
      found(`# resource "aws_db_instance" "x" { skip_final_snapshot = true }
resource "aws_vpc" "main" {
  skip_final_snapshot = true
}
`),
    ).toEqual([]);
  });
});

describe("scanRecovery", () => {
  it("bands a written value above a missing one, and never claims recovery is proven", () => {
    const [off, missing] = scanRecovery([
      {
        path: "db.tf",
        hcl: 'resource "aws_db_instance" "main" {\n  skip_final_snapshot = true\n}\n',
      },
      { path: "cache.tf", hcl: 'resource "aws_elasticache_replication_group" "c" {\n}\n' },
    ] as Parameters<typeof scanRecovery>[0]);
    expect(off).toMatchObject({
      rule_id: `arkwarden:${RECOVERY_DISABLED}`,
      location: { file: "db.tf", line: 2 },
      severity: "medium",
    });
    expect(missing).toMatchObject({
      rule_id: `arkwarden:${RECOVERY_NOT_CONFIGURED}`,
      location: { file: "cache.tf", line: 1 },
      severity: "low",
    });
    // the value as written: "turned off" would say the opposite for `skip_final_snapshot = true`
    expect(off?.evidence).toContain("(`skip_final_snapshot` is set to `true`)");
    expect(missing?.evidence).toContain(
      "(`snapshot_retention_limit` is not set, and its default is off)",
    );
    for (const c of [off, missing]) {
      expect(c?.remediation_hint).toContain("a setting is not proof of recovery");
    }
    // how long to keep backups is the owner's choice, so no number is suggested
    expect(missing?.remediation_hint).toContain("owner's choice");
  });
});
