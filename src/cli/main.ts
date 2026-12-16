#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
/** The `arkwarden-scan` executable: `bin` in package.json points here (built to dist/cli/main.js). */

import { errorMessage } from "@arkwarden/core/errors";
import { EXIT, runScanCli } from "#src/cli/scan";
import { installScanSandbox, parseRequireSandbox, REQUIRE_SANDBOX_ENV } from "#src/mcp/sandboxHost";
import { installScanLogger } from "#src/utils/log";
import { liveEnv } from "#src/utils/processEnv";

// the command's own logger; importing the library installs none
installScanLogger();

try {
  // its sandbox host, bound once before any command runs; importing the library binds none. A
  // bad ARKWARDEN_REQUIRE_SANDBOX ends the run here with no verdict, never with the sandbox optional.
  installScanSandbox({
    requireSandbox: parseRequireSandbox(liveEnv()[REQUIRE_SANDBOX_ENV], REQUIRE_SANDBOX_ENV),
  });
  process.exitCode = await runScanCli({ args: process.argv.slice(2) });
} catch (error) {
  console.error(`arkwarden-scan: ${errorMessage(error)}`);
  process.exitCode = EXIT.NO_VERDICT;
}
