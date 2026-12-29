// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Recovery settings no upstream scanner reports.
 *
 * Checkov and Trivy already cover most of this ground: backup retention on RDS, DocumentDB and
 * Redshift, point-in-time recovery on DynamoDB, versioning on buckets, automated backups on Cloud
 * SQL, geo-redundant backups on Azure databases, purge protection on Key Vault, deletion
 * protection on RDS. None of that is repeated here. This file holds only what a scan of both
 * left unreported:
 *
 *   - a final snapshot that is skipped when the database is deleted;
 *   - a secret that is deleted with no recovery window;
 *   - a cache replication group with no snapshots;
 *   - Firestore and Cloud SQL without point-in-time recovery;
 *   - Cloud SQL with Terraform's deletion protection turned off.
 *
 * TWO RULES, BECAUSE THEY SAY DIFFERENT THINGS. `recovery-disabled` is a value somebody wrote.
 * `recovery-not-configured` is a setting nobody wrote whose default is off. Neither is a
 * violation: a test environment is right to skip a final snapshot. So the first is
 * review-required and the second advisory, and neither can fail a verdict on its own.
 *
 * NEVER GUESSED. An expression (`var.skip`) is not judged, a replica is not judged (its source
 * holds the data), and disks and file systems are not judged at all: their backups are usually
 * chosen by tag from a plan in another repository, so their absence here proves nothing.
 *
 * Pure: HCL text in, findings out.
 */
import {
  type HclBlock,
  parseBlocks,
  stripTrailingComment,
  topLevelAssignments,
} from "#src/mcp/terraform/hcl";
import {
  BAND_SEVERITY,
  NATIVE_SOURCE,
  RECOVERY_DISABLED,
  RECOVERY_NOT_CONFIGURED,
} from "#src/mcp/terraform/nativeRules";
import type { SourceFile } from "#src/mcp/terraform/tree";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";

export interface RecoverySite {
  rule: typeof RECOVERY_DISABLED | typeof RECOVERY_NOT_CONFIGURED;
  /** `<type>.<name>`. */
  resourceAddress: string;
  /** 1-based line of the setting, or of the resource when the setting is absent. */
  line: number;
  setting: string;
  /** the value somebody wrote, or null when the setting is absent. */
  written: string | null;
  /** what is lost, as a clause that follows the address. */
  loses: string;
  fix: string;
}

const FINAL_SNAPSHOT: ReadonlySet<string> = new Set([
  "aws_db_instance",
  "aws_rds_cluster",
  "aws_docdb_cluster",
  "aws_neptune_cluster",
  "aws_redshift_cluster",
]);

/** Types judged only on a value somebody wrote, and the argument that holds it. */
const NEEDS_THE_WORD: ReadonlyMap<string, string> = new Map([
  ...[...FINAL_SNAPSHOT].map((type) => [type, "skip_final_snapshot"] as const),
  ["aws_secretsmanager_secret", "recovery_window_in_days"],
]);

/** Types whose missing setting is a finding too. */
const JUDGED_WHEN_ABSENT: ReadonlySet<string> = new Set([
  "aws_elasticache_replication_group",
  "google_firestore_database",
  "google_sql_database_instance",
]);

/** Arguments that make a resource a copy of another one, which holds the data. */
const REPLICA_ARGUMENTS = [
  "replicate_source_db",
  "replication_source_identifier",
  "master_instance_name",
  "global_replication_group_id",
];

interface Setting {
  value: string;
  line: number;
}

/** The arguments at the top of a block, by name, with lines counted from the start of the file. */
function settingsOf(body: string, bodyLine: number): Map<string, Setting> {
  return new Map(
    topLevelAssignments(body).map((a) => [
      a.name,
      { value: stripTrailingComment(a.value).trim(), line: bodyLine + a.bodyLine - 1 },
    ]),
  );
}

const RETENTION_FIX =
  "How many days to keep is the owner's choice, and longer costs more. Offer a variable with no default, " +
  "or use the length this repository already uses for the same kind of data.";

function cloudSqlSites(resource: HclBlock, own: Map<string, Setting>, address: string) {
  const out: RecoverySite[] = [];
  const protection = own.get("deletion_protection");
  if (protection?.value === "false") {
    out.push({
      rule: RECOVERY_DISABLED,
      resourceAddress: address,
      line: protection.line,
      setting: "deletion_protection",
      written: protection.value,
      loses: "can be destroyed by an apply, and Cloud SQL deletes its automated backups with it",
      fix: "Set `deletion_protection = true`, or remove the line where the environment is short-lived by design and say so.",
    });
  }
  const engine = own.get("database_version")?.value ?? "";
  // A variable engine could be either, and each has its own argument.
  const argument = engine.startsWith('"MYSQL')
    ? "binary_log_enabled"
    : /^"(POSTGRES|SQLSERVER)/.test(engine)
      ? "point_in_time_recovery_enabled"
      : null;
  if (!argument) return out;
  for (const settings of parseBlocks(resource.body, ["settings"])) {
    const settingsLine = resource.bodyLine + settings.bodyLine - 1;
    const edition = settingsOf(settings.body, settingsLine).get("edition");
    // Enterprise Plus turns it on by itself, and a variable edition may be Enterprise Plus.
    const onByDefault = edition !== undefined && edition.value !== '"ENTERPRISE"';
    for (const backup of parseBlocks(settings.body, ["backup_configuration"])) {
      const backupLine = settingsLine + backup.bodyLine - 1;
      const values = settingsOf(backup.body, backupLine);
      // Backups that are off, or may be, are Checkov's and Trivy's finding.
      if (values.get("enabled")?.value !== "true") continue;
      const pitr = values.get(argument);
      if (pitr ? pitr.value !== "false" : onByDefault) continue;
      out.push({
        rule: pitr ? RECOVERY_DISABLED : RECOVERY_NOT_CONFIGURED,
        resourceAddress: address,
        line: pitr?.line ?? settingsLine + backup.line - 1,
        setting: `settings.backup_configuration.${argument}`,
        written: pitr?.value ?? null,
        loses:
          "can only be restored to its last daily backup, so up to a day of writes can be lost",
        fix: `Set \`${argument} = true\`. It stores transaction logs, which cost storage, and turning it on restarts an existing instance.`,
      });
    }
  }
  return out;
}

/** Every recovery setting in one file that is off and that no upstream scanner reports. */
export function findRecoveryGaps(hcl: string): RecoverySite[] {
  const out: RecoverySite[] = [];
  for (const resource of parseBlocks(hcl, ["resource"])) {
    const [type = "", name = ""] = resource.labels;
    // Reading the arguments walks the body, so it is done only where it can find something:
    // on a judged type, and, where only a written value counts, when the name is there at all.
    const written = NEEDS_THE_WORD.get(type);
    if (written ? !resource.body.includes(written) : !JUDGED_WHEN_ABSENT.has(type)) continue;
    const address = `${type}.${name}`;
    const own = settingsOf(resource.body, resource.bodyLine);
    if (REPLICA_ARGUMENTS.some((a) => own.has(a))) continue;

    if (FINAL_SNAPSHOT.has(type)) {
      const skip = own.get("skip_final_snapshot");
      if (skip?.value === "true") {
        out.push({
          rule: RECOVERY_DISABLED,
          resourceAddress: address,
          line: skip.line,
          setting: "skip_final_snapshot",
          written: skip.value,
          loses:
            "is deleted without a last snapshot, so what changed since the last backup is gone",
          fix: "Set `skip_final_snapshot = false` and a `final_snapshot_identifier`, which is then required.",
        });
      }
    } else if (type === "aws_secretsmanager_secret") {
      const window = own.get("recovery_window_in_days");
      if (window?.value === "0") {
        out.push({
          rule: RECOVERY_DISABLED,
          resourceAddress: address,
          line: window.line,
          setting: "recovery_window_in_days",
          written: window.value,
          loses: "is deleted at once and cannot be restored",
          fix: "Remove the line for the default of 30 days, or set 7 to 30.",
        });
      }
    } else if (type === "aws_elasticache_replication_group") {
      const kept = own.get("snapshot_retention_limit");
      if (!kept || kept.value === "0") {
        out.push({
          rule: kept ? RECOVERY_DISABLED : RECOVERY_NOT_CONFIGURED,
          resourceAddress: address,
          line: kept?.line ?? resource.line,
          setting: "snapshot_retention_limit",
          written: kept?.value ?? null,
          loses: "keeps no snapshots, so its data cannot be restored",
          fix: `Set \`snapshot_retention_limit\` if the cache holds data that cannot be rebuilt; a pure cache does not need it. ${RETENTION_FIX}`,
        });
      }
    } else if (type === "google_firestore_database") {
      const pitr = own.get("point_in_time_recovery_enablement");
      if (!pitr || pitr.value === '"POINT_IN_TIME_RECOVERY_DISABLED"') {
        out.push({
          rule: pitr ? RECOVERY_DISABLED : RECOVERY_NOT_CONFIGURED,
          resourceAddress: address,
          line: pitr?.line ?? resource.line,
          setting: "point_in_time_recovery_enablement",
          written: pitr?.value ?? null,
          loses: "can be read back for the past hour only, not the past seven days",
          fix: 'Set `point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_ENABLED"`. It is charged as extra storage. A `google_firestore_backup_schedule` keeps copies for longer.',
        });
      }
    } else if (type === "google_sql_database_instance") {
      out.push(...cloudSqlSites(resource, own, address));
    }
  }
  return out;
}

/** Scan an already-read tree into native concerns. Pure; no I/O of its own. */
export function scanRecovery(files: readonly SourceFile[]): Concern[] {
  return files.flatMap(({ path, hcl }) =>
    findRecoveryGaps(hcl).map((site) =>
      buildConcern({
        source: NATIVE_SOURCE,
        rule: site.rule,
        file: path,
        line: site.line,
        severity: BAND_SEVERITY[site.rule === RECOVERY_DISABLED ? "review-required" : "advisory"],
        category: "correctness",
        evidence: `${site.resourceAddress} ${site.loses} (\`${site.setting}\` is ${
          site.written === null ? "not set, and its default is off" : `set to \`${site.written}\``
        })`,
        remediation_hint: `${site.fix} A restore still has to be tested: a setting is not proof of recovery.`,
      }),
    ),
  );
}
