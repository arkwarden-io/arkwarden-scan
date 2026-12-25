// SPDX-License-Identifier: AGPL-3.0-only

import { describe, expect, it } from "vitest";
import { AzureDevOpsClient } from "#src/host/azureDevOps/client";
import { GitLabClient } from "#src/host/gitlab/client";
import { appendMarkers } from "#src/host/markers";
import type { GitHostClient, GitHostWriter } from "#src/host/types";

/**
 * What holds for every adapter that writes to a host: a method changes only what it was asked to
 * change, and a thread's properties (what a run resolves its earlier threads by) are believed only
 * on a thread the token's own identity wrote.
 */

type Adapter = GitHostClient & GitHostWriter;

const US = "11111111-1111-1111-1111-111111111111";
const THEM = "22222222-2222-2222-2222-222222222222";
const SHA = "a".repeat(40);
const MARK = { "arkwarden.findingsGate": "4" };

const ADO = "/fabrikam/proj/_apis/git/repositories/repo";
const GL = "/api/v4/projects/7";

/** `METHOD path` with its body; the query is part of it where it carries the change. */
type Write = [string, unknown?];

interface Host {
  readonly name: string;
  readonly build: (fetch: typeof globalThis.fetch) => Adapter;
  /** what each read answers; `draft` is the pull request's current state */
  readonly reads: (draft: boolean) => Record<string, unknown>;
  /** every writing method: what to call, and the writes that call may make */
  readonly writes: Record<string, [(c: Adapter) => Promise<unknown>, Write[]][]>;
}

const HOSTS: Host[] = [
  {
    name: "Azure DevOps",
    build: (fetch) =>
      new AzureDevOpsClient({
        baseUrl: "https://dev.azure.com/fabrikam",
        project: "proj",
        repositoryId: "repo",
        auth: { type: "bearer", token: "t" },
        fetch,
      }),
    reads: () => ({
      "/fabrikam/_apis/connectionData": { authenticatedUser: { id: US.toUpperCase() } },
      [`${ADO}/pullRequests/22/iterations`]: {
        value: [{ id: 1, sourceRefCommit: { commitId: SHA } }],
      },
      [`${ADO}/pullRequests/22/threads`]: {
        value: [
          [5, US],
          [6, THEM],
        ].map(([id, author]) => ({
          id,
          status: "active",
          properties: { "arkwarden.findingsGate": { $type: "System.String", $value: "4" } },
          comments: [{ id: 1, author: { id: author }, content: "report", commentType: "text" }],
        })),
      },
    }),
    writes: {
      createPullRequest: [
        [
          (c) => c.createPullRequest({ head: "h", base: "main", title: "T", body: "B" }),
          [
            [
              `POST ${ADO}/pullrequests`,
              {
                sourceRefName: "refs/heads/h",
                targetRefName: "refs/heads/main",
                title: "T",
                description: "B",
                isDraft: false,
              },
            ],
          ],
        ],
      ],
      updatePullRequest: [
        [
          (c) => c.updatePullRequest(22, { title: "T" }),
          [[`PATCH ${ADO}/pullRequests/22`, { title: "T" }]],
        ],
        [
          (c) => c.updatePullRequest(22, { body: "B" }),
          [[`PATCH ${ADO}/pullRequests/22`, { description: "B" }]],
        ],
        [
          (c) => c.updatePullRequest(22, { state: "closed" }),
          [[`PATCH ${ADO}/pullRequests/22`, { status: "abandoned" }]],
        ],
        [
          (c) => c.updatePullRequest(22, { draft: true }),
          [[`PATCH ${ADO}/pullRequests/22`, { isDraft: true }]],
        ],
      ],
      addLabels: [
        [(c) => c.addLabels(22, ["x"]), [[`POST ${ADO}/pullRequests/22/labels`, { name: "x" }]]],
      ],
      requestReviewers: [
        [
          (c) => c.requestReviewers(22, [THEM]),
          [[`POST ${ADO}/pullRequests/22/reviewers`, [{ id: THEM }]]],
        ],
      ],
      createThread: [
        [
          (c) => c.createThread(22, { body: "B" }),
          [
            [
              `POST ${ADO}/pullRequests/22/threads`,
              { comments: [{ parentCommentId: 0, content: "B", commentType: 1 }], status: 1 },
            ],
          ],
        ],
      ],
      replyToThread: [
        [
          (c) => c.replyToThread(22, 5, "B"),
          [
            [
              `POST ${ADO}/pullRequests/22/threads/5/comments`,
              { content: "B", parentCommentId: 1, commentType: 1 },
            ],
          ],
        ],
      ],
      setThreadResolved: [
        [
          (c) => c.setThreadResolved(22, 5, true),
          [[`PATCH ${ADO}/pullRequests/22/threads/5`, { status: 2 }]],
        ],
      ],
      setStatus: [
        [
          (c) => c.setStatus(22, { name: "n", state: "success", description: "d" }),
          [
            [
              `POST ${ADO}/pullRequests/22/statuses`,
              { state: "succeeded", description: "d", context: { name: "n", genre: "arkwarden" } },
            ],
          ],
        ],
      ],
    },
  },
  {
    name: "GitLab",
    build: (fetch) =>
      new GitLabClient({ apiUrl: "https://gitlab.com/api/v4", projectId: "7", token: "t", fetch }),
    reads: (draft) => ({
      "/api/v4/user": { username: "us" },
      [`${GL}/merge_requests/22`]: {
        title: draft ? "Draft: Old" : "Old",
        draft,
        reviewers: [{ id: 3 }],
        diff_refs: { base_sha: SHA, start_sha: SHA, head_sha: SHA },
      },
      [`${GL}/merge_requests/22/discussions`]: [
        [5, "us"],
        [6, "them"],
      ].map(([id, author]) => ({
        id: `d${id}`,
        notes: [{ id, author: { username: author }, body: appendMarkers("report", MARK) }],
      })),
    }),
    writes: {
      createPullRequest: [
        [
          (c) => c.createPullRequest({ head: "h", base: "main", title: "T", body: "B" }),
          [
            [
              `POST ${GL}/merge_requests`,
              { source_branch: "h", target_branch: "main", title: "T", description: "B" },
            ],
          ],
        ],
      ],
      updatePullRequest: [
        [
          (c) => c.updatePullRequest(22, { title: "T" }),
          [[`PUT ${GL}/merge_requests/22`, { title: "T" }]],
        ],
        [
          (c) => c.updatePullRequest(22, { body: "B" }),
          [[`PUT ${GL}/merge_requests/22`, { description: "B" }]],
        ],
        [
          (c) => c.updatePullRequest(22, { state: "closed" }),
          [[`PUT ${GL}/merge_requests/22`, { state_event: "close" }]],
        ],
        [
          (c) => c.updatePullRequest(22, { draft: true }),
          [[`PUT ${GL}/merge_requests/22`, { title: "Draft: Old" }]],
        ],
      ],
      addLabels: [
        [(c) => c.addLabels(22, ["x"]), [[`PUT ${GL}/merge_requests/22`, { add_labels: "x" }]]],
      ],
      requestReviewers: [
        [
          (c) => c.requestReviewers(22, ["4"]),
          [[`PUT ${GL}/merge_requests/22`, { reviewer_ids: [3, 4] }]],
        ],
      ],
      createThread: [
        [
          (c) => c.createThread(22, { body: "B" }),
          [[`POST ${GL}/merge_requests/22/discussions`, { body: "B" }]],
        ],
      ],
      replyToThread: [
        [
          (c) => c.replyToThread(22, 5, "B"),
          [[`POST ${GL}/merge_requests/22/discussions/d5/notes`, { body: "B" }]],
        ],
      ],
      setThreadResolved: [
        [
          (c) => c.setThreadResolved(22, 5, true),
          [[`PUT ${GL}/merge_requests/22/discussions/d5?resolved=true`]],
        ],
      ],
      setStatus: [
        [
          (c) => c.setStatus(22, { name: "n", state: "success", description: "d" }),
          [
            [
              `POST ${GL}/statuses/${SHA}`,
              { state: "success", name: "arkwarden/n", description: "d" },
            ],
          ],
        ],
      ],
    },
  },
];

function adapter(host: Host, draft = false) {
  const writes: Write[] = [];
  const reads = host.reads(draft);
  const client = host.build((async (input: URL | string, init: RequestInit = {}) => {
    const url = new URL(String(input));
    const method = init.method ?? "GET";
    if (method === "GET") {
      const reply = reads[url.pathname];
      return new Response(JSON.stringify(reply ?? {}), { status: reply === undefined ? 599 : 200 });
    }
    url.searchParams.delete("api-version");
    const route = `${method} ${url.pathname}${url.search}`;
    writes.push(typeof init.body === "string" ? [route, JSON.parse(init.body)] : [route]);
    return new Response(JSON.stringify({ id: 9, iid: 22, notes: [{ id: 9 }] }), { status: 200 });
  }) as typeof fetch);
  return { client, writes };
}

describe.each(HOSTS)("$name adapter", (host) => {
  it("has a case here for every method that writes", () => {
    const methods = Object.getOwnPropertyNames(Object.getPrototypeOf(adapter(host).client)).filter(
      (name) => /^(create|update|add|request[A-Z]|reply|set|delete|remove)/.test(name),
    );
    expect(methods.sort()).toEqual(Object.keys(host.writes).sort());
  });

  it.each(Object.entries(host.writes))("%s changes only what it was asked to", async (_, cases) => {
    for (const [call, expected] of cases) {
      const { client, writes } = adapter(host);
      await call(client);
      expect(writes).toEqual(expected);
    }
  });

  it.each([true, false])("keeps draft = %s when only the title changes", async (draft) => {
    const { client, writes } = adapter(host, draft);
    await client.updatePullRequest(22, { title: "New" });
    const body = writes[0]?.[1] as { title: string; isDraft?: boolean };
    expect(body.isDraft).toBeUndefined();
    // GitLab says "draft" in the title; Azure DevOps has a field, which is left alone
    expect(body.title).toBe(draft && host.name === "GitLab" ? "Draft: New" : "New");
  });

  it("believes the properties of its own threads only", async () => {
    const { client } = adapter(host);
    const threads = await client.listThreads(22);
    expect(threads.map((t) => [t.id, t.properties])).toEqual([
      [5, MARK],
      [6, {}],
    ]);
  });
});
