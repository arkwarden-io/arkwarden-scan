#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
/** The `arkwarden-scan` executable: `bin` in package.json points here (built to dist/cli/main.js). */

import { errorMessage } from "@arkwarden/core/errors";
import { EXIT, runScanCli } from "#src/cli/scan";
import { installScanLogger } from "#src/utils/log";

// the command's own logger; importing the library installs none
installScanLogger();

try {
  process.exitCode = await runScanCli({ args: process.argv.slice(2) });
} catch (error) {
  console.error(`arkwarden-scan: ${errorMessage(error)}`);
  process.exitCode = EXIT.NO_VERDICT;
}
