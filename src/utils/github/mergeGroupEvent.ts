// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import { liveEnv } from "#src/utils/processEnv";

/**
 * What a `merge_group` run (GitHub merge queue) knows about the change it checks.
 *
 * GitHub's payload schema for the event (`merge_group.base_sha`, `base_ref`, `head_sha`, `head_ref`):
 * `base_sha` is "the SHA of the merge group's parent commit" and `base_ref` "the full ref of the
 * branch the merge group will be merged into". The run's `GITHUB_SHA` and `GITHUB_REF` are the
 * group's head, a commit on a `gh-readonly-queue/<branch>/pr-N-<sha>` branch whose parent is
 * `base_sha`, and `GITHUB_BASE_REF` is empty (it is set for pull requests only). `base_sha` is the
 * base branch's tip, or the head of the merge group queued ahead of this one.
 */
export interface MergeGroupRunContext {
  /** the branch the group merges into, without `refs/heads/`: `main`. */
  baseRef: string;
  /** the group's parent commit: what the queue's change is judged against. */
  baseSha: string;
  /** the group's head commit, when the payload carries it. */
  headSha?: string;
}

type Json = Record<string, unknown>;

const obj = (v: unknown): Json | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : undefined;
const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const BRANCH_PREFIX = "refs/heads/";

/**
 * The merge group of a `merge_group` payload, or undefined on any other event and when the payload
 * does not name a branch and a full commit id for the base: a base that cannot be named is one the
 * caller must not guess.
 */
export function parseMergeGroupEvent(
  eventName: string | undefined,
  raw: unknown,
): MergeGroupRunContext | undefined {
  if (eventName !== "merge_group") return undefined;
  const group = obj(obj(raw)?.merge_group);
  const fullRef = str(group?.base_ref);
  const baseSha = str(group?.base_sha)?.toLowerCase();
  if (!fullRef?.startsWith(BRANCH_PREFIX) || !baseSha || !OBJECT_ID.test(baseSha)) {
    return undefined;
  }
  const baseRef = fullRef.slice(BRANCH_PREFIX.length);
  if (baseRef === "") return undefined;
  const headSha = str(group?.head_sha)?.toLowerCase();
  return { baseRef, baseSha, ...(headSha && OBJECT_ID.test(headSha) ? { headSha } : {}) };
}

/** {@link parseMergeGroupEvent} over the runner's event file; undefined when unreadable. */
export function readMergeGroupEvent(
  env: NodeJS.ProcessEnv = liveEnv(),
): MergeGroupRunContext | undefined {
  if (env.GITHUB_EVENT_NAME !== "merge_group" || !env.GITHUB_EVENT_PATH) return undefined;
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf-8"));
  } catch {
    return undefined;
  }
  return parseMergeGroupEvent(env.GITHUB_EVENT_NAME, raw);
}
