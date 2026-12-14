// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The runner protocol, small enough to own: step outputs and the job summary are files the
 * runner names, annotations and log lines are workflow commands on stdout.
 *
 * Text that came from the scanned tree must never start a workflow command. A command is a
 * line that starts with `::` (after whitespace), or carries the legacy `##[` anywhere, so every
 * plain log line goes through `neutraliseWorkflowCommands`, and an annotation's message and
 * properties are escaped the way the runner unescapes them, which keeps them on one line.
 */

import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";
import { neutraliseWorkflowCommands } from "#src/utils/log";
import { redactSecrets } from "#src/utils/redact";

export interface Annotation {
  level: "error" | "warning" | "notice";
  message: string;
  title?: string;
  file?: string;
  line?: number;
}

const escapeData = (s: string): string =>
  s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

const escapeProperty = (s: string): string =>
  escapeData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

export class Workflow {
  private readonly env: NodeJS.ProcessEnv;
  /** writes straight to the runner: the only path for the commands built here */
  private readonly stdout: (text: string) => void;
  private readonly append: (path: string, text: string) => void;

  constructor(
    env: NodeJS.ProcessEnv,
    stdout: (text: string) => void,
    append: (path: string, text: string) => void = (path, text) =>
      appendFileSync(path, text, "utf8"),
  ) {
    this.env = env;
    this.stdout = stdout;
    this.append = append;
  }

  /** A log line the runner shows as text, whatever it contains. */
  info(text: string): void {
    for (const line of redactSecrets(text).split(/\r\n|\r|\n/)) {
      this.stdout(`${neutraliseWorkflowCommands(line)}\n`);
    }
  }

  annotate(a: Annotation): void {
    // escaping keeps the command on one line; the legacy `##[` form is acted on anywhere in a
    // line, so it is broken up as well
    const clean = (text: string) => neutraliseWorkflowCommands(redactSecrets(text));
    const props = [
      a.title !== undefined ? `title=${escapeProperty(clean(a.title))}` : "",
      a.file !== undefined ? `file=${escapeProperty(clean(a.file))}` : "",
      a.line !== undefined ? `line=${a.line}` : "",
    ].filter(Boolean);
    const head = props.length > 0 ? `${a.level} ${props.join(",")}` : a.level;
    this.stdout(`::${head}::${escapeData(clean(a.message))}\n`);
  }

  /**
   * A step output. The value goes in a heredoc with a delimiter no value can contain, so a
   * value cannot write a second output.
   */
  setOutput(name: string, value: string): void {
    const file = this.env.GITHUB_OUTPUT;
    if (!file) {
      this.info(`output ${name}=${value}`);
      return;
    }
    let delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;
    while (value.includes(delimiter)) delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;
    this.append(file, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
  }

  /** Append Markdown to the job summary; a no-op outside a runner. */
  summary(markdown: string): void {
    const file = this.env.GITHUB_STEP_SUMMARY;
    if (file) this.append(file, `${markdown}\n`);
  }
}
