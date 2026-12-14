// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Test fixtures: the external findings a CSPM feed of OCSF detection findings
 * (Prowler's format) stands for, so a test can write its live-cloud findings
 * the way such a feed does. Only the failing findings the tests build are
 * read: the rule, the uid, the title, the severity, the first resource and the
 * cloud account and region.
 */

import type { ExternalFinding } from "#src/mcp/terraform/cspm";
import type { Severity } from "#src/mcp/terraform/types";

/** OCSF `type_uid` of a created detection finding. */
export const DETECTION_FINDING_CREATE = 200401;

interface OcsfFinding {
  metadata?: { event_code?: string };
  severity?: string;
  status_detail?: string;
  finding_info?: { title?: string; uid?: string };
  resources?: Array<{ uid?: string; name?: string; type?: string; region?: string }>;
  cloud?: { provider?: string; account?: { uid?: string }; region?: string };
}

const SEVERITY_BY_NAME: Record<string, Severity> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  informational: "info",
};

/** The external finding each OCSF finding in `raw` reports. */
export function externalFindingsFromOcsf(raw: readonly unknown[]): ExternalFinding[] {
  return (raw as OcsfFinding[]).map((finding) => {
    const ruleId = finding.metadata?.event_code?.trim() ?? "";
    const uid = finding.finding_info?.uid?.trim();
    const message = finding.status_detail?.trim();
    const resource = finding.resources?.[0];
    const region = resource?.region ?? finding.cloud?.region;
    return {
      rule_id: ruleId,
      ...(uid ? { uid } : {}),
      provider: finding.cloud?.provider?.trim().toLowerCase() || "prowler",
      severity: SEVERITY_BY_NAME[finding.severity?.trim().toLowerCase() ?? ""] ?? "medium",
      title: finding.finding_info?.title?.trim() || ruleId,
      ...(message ? { message } : {}),
      resource: {
        ...(resource?.uid ? { arn: resource.uid, uid: resource.uid } : {}),
        ...(resource?.name ? { id: resource.name } : {}),
        ...(resource?.type ? { cloud_type: resource.type } : {}),
        ...(finding.cloud?.account?.uid ? { account: finding.cloud.account.uid } : {}),
        ...(region ? { region } : {}),
      },
    };
  });
}
