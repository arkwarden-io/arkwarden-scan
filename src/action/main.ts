// SPDX-License-Identifier: AGPL-3.0-only
/** The Action's entry point, bundled into `action/dist/index.mjs`. */

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { errorMessage } from "@arkwarden/core/errors";
import { readRequireSandbox } from "#src/action/inputs";
import { runAction } from "#src/action/run";
import { Workflow } from "#src/action/workflow";
import { installScanSandbox } from "#src/mcp/sandboxHost";
import { installScanLogger } from "#src/utils/log";
import { liveEnv } from "#src/utils/processEnv";

// the Action's own logger; importing the library installs none
installScanLogger();

const stdout = (text: string): void => {
  process.stdout.write(text);
};

// its sandbox host, bound once before any command runs; importing the library binds none. A bad
// require-sandbox input fails the run here, never leaves the sandbox optional.
try {
  installScanSandbox({ requireSandbox: readRequireSandbox(liveEnv()) });
} catch (error) {
  new Workflow(liveEnv(), stdout).annotate({ level: "error", message: errorMessage(error) });
  process.exit(1);
}

// the bundle is action/dist/index.mjs and the source src/action/main.ts: two levels below the root
const actionRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

process.exitCode = await runAction({ env: liveEnv(), stdout, actionRoot });
