// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Secret redaction for every log sink.
 *
 * Registering ArkWarden's own minted-token prefix is an import-time side effect
 * on purpose: this module is imported by `#src/utils/log`, which every sink call
 * goes through, so the prefix is always registered before the first line is
 * redacted. Do NOT add `"sideEffects": false` to package.json — esbuild would drop
 * this call and `akw_` tokens would print in cleartext on stderr and local sinks.
 */
import { registerTokenPrefix } from "@arkwarden/core/redact";
import { TOKEN_PREFIX } from "#src/brand";

registerTokenPrefix(TOKEN_PREFIX);

export {
  _resetRegisteredSecrets,
  redactSecrets,
  registerSecret,
} from "@arkwarden/core/redact";
