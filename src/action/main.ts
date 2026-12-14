// SPDX-License-Identifier: AGPL-3.0-or-later
/** The Action's entry point, bundled into `action/dist/index.mjs`. */

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runAction } from "#src/action/run";
import { installScanLogger } from "#src/utils/log";
import { liveEnv } from "#src/utils/processEnv";

// the Action's own logger; importing the library installs none
installScanLogger();

// the bundle is action/dist/index.mjs and the source src/action/main.ts: two levels below the root
const actionRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

process.exitCode = await runAction({
  env: liveEnv(),
  stdout: (text) => {
    process.stdout.write(text);
  },
  actionRoot,
});
