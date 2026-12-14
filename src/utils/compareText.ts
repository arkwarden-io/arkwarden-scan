// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Order two strings by UTF-16 code unit: the same on every machine. `localeCompare` follows the
 * process's locale and ICU data, so a sort with it can order the same findings, files or keys
 * differently on two hosts, and output or a hash built from that order changes with them.
 */
export function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
