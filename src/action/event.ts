// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the Action reads from the workflow event: the repository's visibility, the pull
 * request a run belongs to, and whether the checked-out tree may be executed.
 */

import { readFileSync } from "node:fs";

export type Visibility = "public" | "private" | "internal";

/** The event payload: an object, or null when the file is missing or not JSON. */
export type Payload = Record<string, unknown> | null;

const obj = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;

const str = (v: unknown): string | undefined =>
  typeof v === "string" && v.trim() !== "" ? v.trim() : undefined;

export function readPayload(path: string | undefined): Payload {
  if (!path) return null;
  try {
    return obj(JSON.parse(readFileSync(path, "utf8"))) ?? null;
  } catch {
    return null;
  }
}

/**
 * The repository's visibility as the event states it. One it does not state is `public`:
 * treating an unknown repository as private would publish a public one's weak spots.
 */
export function visibilityOf(payload: Payload): Visibility {
  const repository = obj(payload?.repository);
  const visibility = repository?.visibility;
  if (visibility === "public" || visibility === "private" || visibility === "internal") {
    return visibility;
  }
  if (repository?.private === true) return "private";
  return "public";
}

export interface PullRequestInfo {
  number: number;
  baseRef: string;
  baseSha: string;
  headSha: string | undefined;
  /** the head is in another repository, or the event cannot say it is not */
  fromFork: boolean;
}

/** The pull request of a `pull_request` run, or null on any other event. */
export function pullRequestOf(
  eventName: string | undefined,
  payload: Payload,
): PullRequestInfo | null {
  if (eventName !== "pull_request") return null;
  const pr = obj(payload?.pull_request);
  const base = obj(pr?.base);
  const head = obj(pr?.head);
  const number = pr?.number;
  const baseRef = str(base?.ref);
  const baseSha = str(base?.sha);
  if (typeof number !== "number" || !baseRef || !baseSha) return null;
  const baseRepo = str(obj(base?.repo)?.full_name);
  const headRepo = str(obj(head?.repo)?.full_name);
  return {
    number,
    baseRef,
    baseSha,
    headSha: str(head?.sha),
    // a deleted fork has no head repository, which reads as a fork too
    fromFork: !baseRepo || !headRepo || baseRepo !== headRepo,
  };
}

/**
 * Events that carry no text or code an outsider controls, started by someone the workflow
 * chose. An allow-list: an event GitHub adds later is untrusted until someone decides.
 */
const OWN_CODE_EVENTS: ReadonlySet<string> = new Set([
  "push",
  "schedule",
  "workflow_dispatch",
  "repository_dispatch",
  "merge_group",
]);

/**
 * Why the checked-out tree must not be executed (terraform init and validate start the
 * providers it names), or undefined when it may be. `auto` trusts a run on the repository's
 * own code: the events above, and a pull request from a branch of the same repository.
 */
export function untrustedReason(
  trustTree: "auto" | "true" | "false",
  eventName: string | undefined,
  payload: Payload,
): string | undefined {
  if (trustTree === "true") return undefined;
  if (trustTree === "false") return "the trust-tree input is false";
  const pr = pullRequestOf(eventName, payload);
  if (pr) return pr.fromFork ? `pull request #${pr.number} comes from a fork` : undefined;
  if (eventName && OWN_CODE_EVENTS.has(eventName)) return undefined;
  return `the ${eventName ?? "unknown"} event may check out code the repository did not review`;
}
