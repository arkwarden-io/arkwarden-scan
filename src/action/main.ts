// SPDX-License-Identifier: AGPL-3.0-or-later
/** The Action's entry point, bundled into `action/dist/index.mjs`. */

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runAction } from "#src/action/run";
import { installScanSandbox } from "#src/mcp/sandboxHost";
import { installScanLogger } from "#src/utils/log";
import { liveEnv } from "#src/utils/processEnv";

// the Action's own logger; importing the library installs none
installScanLogger();
// its sandbox host, bound once before any command runs; importing the library binds none
installScanSandbox();

// the bundle is action/dist/index.mjs and the source src/action/main.ts: two levels below the root
const actionRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

process.exitCode = await runAction({
  env: liveEnv(),
  stdout: (text) => {
    process.stdout.write(text);
  },
  actionRoot,
});
