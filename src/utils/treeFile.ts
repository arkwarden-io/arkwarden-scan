// SPDX-License-Identifier: AGPL-3.0-only
// Writing a file the user named, which may be inside a tree somebody else wrote.

import { lstatSync, realpathSync, writeFileSync } from "node:fs";
import { join, parse, relative, resolve, sep } from "node:path";
import { writeHarnessFile } from "@arkwarden/sandbox/seal";
import { treeRoots } from "#src/utils/engineProgram";

/**
 * Whether `target` lies in one of `trees`. Throws where a part of it that the tree holds is a
 * symlink: the tree's author chose where that link goes.
 */
function reachesTree(target: string, trees: readonly string[]): boolean {
  let at = parse(target).root;
  let inTree = false;
  for (const part of relative(at, target).split(sep)) {
    const parent = realpathSync(at);
    at = join(at, part);
    const entry = lstatSync(at, { throwIfNoEntry: false });
    if (trees.some((tree) => parent === tree || parent.startsWith(join(tree, sep)))) {
      inTree = true;
      if (entry?.isSymbolicLink()) throw new Error(`${at} is a symlink; refusing to write it`);
    }
    if (!entry) break;
  }
  return inTree;
}

/**
 * Write `content` to `path`. Inside the scanned directory, the working directory or the
 * checkout around either, a symlink on the way and a file with more than one link are refused,
 * so a committed link cannot make the write land elsewhere. A path outside them is the user's
 * own and is written as it is.
 */
export function writeTreeFile(path: string, content: string, scanned: string): void {
  const target = resolve(path);
  const trees = [resolve(scanned), ...treeRoots([scanned, process.cwd()])].map((tree) =>
    realpathSync(tree),
  );
  if (reachesTree(target, trees)) writeHarnessFile(target, content, 0o644);
  else writeFileSync(target, content);
}
