// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the Action and the command may show, given the repository's visibility.
 *
 * Anyone can read a public repository's job logs, job summaries and annotations, and a pull or
 * merge request's threads. A finding's rule, file, resource and message together are a map of
 * where the repository is weak, so on a public repository (or one whose visibility is unknown)
 * the findings a comparison shows the change introduced are named, because they are already in
 * the diff and the author needs them to fix it, and everything else is counted: the backlog, the
 * suppressions and the waivers. With no comparison nothing is known to be introduced, so
 * everything is counted. `details: full` names everything; `details: counts` counts everything,
 * the introduced findings too. The SARIF file and the outputs are the same either way.
 */

import type { Visibility } from "#src/action/event";
import type { Details } from "#src/action/inputs";

/**
 * How much of the findings a surface may name:
 *
 * - `all`: every finding, with the gaps and notes that name files.
 * - `introduced`: the findings the run's comparison shows are new (`introducedFindings`), and
 *   counts for the rest.
 * - `none`: counts only.
 */
export type FindingDetail = "all" | "introduced" | "none";

export function findingDetail(visibility: Visibility, details: Details): FindingDetail {
  if (details === "full") return "all";
  if (details === "counts") return "none";
  return visibility === "public" ? "introduced" : "all";
}
