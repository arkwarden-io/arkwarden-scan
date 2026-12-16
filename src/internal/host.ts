// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `@arkwarden/scan/internal/host`: for ArkWarden's own packages; may change in
 * any release. No semver guarantee.
 *
 * The CI host layer the gate reports through. `detectHost` tells GitHub
 * Actions, GitLab CI and Azure Pipelines apart from the environment and reads
 * the run's context. The GitLab and Azure DevOps clients, logs and stdio guards
 * are what the gate posts its status and notes with there; `GitHostClient`,
 * `GitHostWriter` and `CiLog` are the shapes every host implements, and the
 * markers tag the notes a run writes so a later run updates them.
 * `readPullRequestEvent` reads a GitHub pull request event file.
 * `reportGateToGitLab` and `reportGateToAzureDevOps` post a gate's verdict to
 * those hosts, and `gitlabProjectVisibility` and `azureDevOpsProjectVisibility`
 * say whether the project is public.
 */

export { AzureDevOpsClient } from "#src/host/azureDevOps/client";
export { azureDevOpsCiContext } from "#src/host/azureDevOps/context";
export {
  azureDevOpsProjectVisibility,
  reportGateToAzureDevOps,
} from "#src/host/azureDevOps/gateReport";
export { AzureDevOpsLog } from "#src/host/azureDevOps/log";
export { guardStdio, type StdioGuard } from "#src/host/azureDevOps/stdio";
export { detectHost } from "#src/host/detect";
export type { Env } from "#src/host/env";
export { GitLabClient } from "#src/host/gitlab/client";
export { gitlabCiContext } from "#src/host/gitlab/context";
export { gitlabProjectVisibility, reportGateToGitLab, tokenOf } from "#src/host/gitlab/gateReport";
export { GitLabLog, OUTPUTS_FILE } from "#src/host/gitlab/log";
export { guardGitLabStdio } from "#src/host/gitlab/stdio";
export { appendMarkers, readMarkers } from "#src/host/markers";
export {
  AnchorNotInDiffError,
  type CiLog,
  type GitHostClient,
  type GitHostKind,
  type GitHostWriter,
  type HostCapabilities,
  type HostChangedFile,
  type HostChangeStatus,
  type HostCreatedPullRequest,
  type HostPullRequest,
  type HostRepository,
  type HostThread,
  type NewPullRequest,
  type NewStatus,
  type NewThread,
  type PullRequestUpdate,
  StaleStatusError,
} from "#src/host/types";
export { readPullRequestEvent } from "#src/utils/github/pullRequestEvent";
