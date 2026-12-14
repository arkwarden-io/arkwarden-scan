// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The scanner code logs as it goes (what ran, what it skipped, why a root was not validated),
 * and those lines can name files, rules and resources. While it runs, the Action wraps the
 * process's two writers:
 *
 * - `withhold`: nothing the scan prints reaches the log. Used where the log is public and the
 *   workflow did not ask for full detail.
 * - `neutralise`: every line reaches the log, with anything that would start a workflow
 *   command broken up and known secret shapes redacted, so text from the tree can only ever
 *   be text.
 *
 * The Action's own lines (counts, annotations, outputs) go through `trusted`, which writes to
 * the real stdout.
 */

import { neutralisingLineWriter } from "#src/utils/log";
import { redactSecrets } from "#src/utils/redact";

export type GuardMode = "withhold" | "neutralise";

type Write = typeof process.stdout.write;

export interface ActionStdioGuard {
  /** write to the real stdout, bypassing the guard */
  trusted(text: string): void;
  /** how many bytes the guard withheld */
  withheld(): number;
  /** flush what is pending and put the writers back */
  restore(): void;
}

export function guardActionStdio(mode: GuardMode): ActionStdioGuard {
  const originals: [NodeJS.WriteStream, Write][] = [
    [process.stdout, process.stdout.write],
    [process.stderr, process.stderr.write],
  ];
  const realStdout = process.stdout.write.bind(process.stdout) as (text: string) => boolean;
  let dropped = 0;
  const writers: { flush(): void }[] = [];
  for (const [stream, original] of originals) {
    const raw = original.bind(stream) as (text: string) => boolean;
    const lines = neutralisingLineWriter((text) => {
      raw(redactSecrets(text));
    });
    writers.push(lines);
    stream.write = ((chunk: unknown, encodingOrCallback?: unknown, callback?: unknown) => {
      const text =
        typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("utf8");
      if (mode === "withhold") dropped += Buffer.byteLength(text);
      else lines.push(text);
      const done = typeof encodingOrCallback === "function" ? encodingOrCallback : callback;
      if (typeof done === "function") (done as () => void)();
      return true;
    }) as Write;
  }
  return {
    trusted: (text) => {
      realStdout(text);
    },
    withheld: () => dropped,
    restore: () => {
      for (const w of writers) w.flush();
      for (const [stream, original] of originals) stream.write = original;
    },
  };
}
