// SPDX-License-Identifier: AGPL-3.0-or-later
import { existsSync } from "node:fs";
import { runnerEnv } from "#src/utils/processEnv";

export const isGitHubActions = !!runnerEnv.GITHUB_ACTIONS;

// detect if running inside Docker container (CI tests run in Docker with host env vars)
export const isInsideDocker = existsSync("/.dockerenv");
