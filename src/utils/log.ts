// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Logging utilities that work well in both local and GitHub Actions environments
 */

import { AsyncLocalStorage } from "node:async_hooks";
import * as core from "@actions/core";
import { setLogger, log as sharedLog } from "@arkwarden/core/logger";
import pc from "picocolors";
import { table } from "table";
import { isGitHubActions, isInsideDocker } from "#src/utils/globals";
import { actionEnv, runnerEnv } from "#src/utils/processEnv";
import { redactSecrets } from "#src/utils/redact";

// --- log prefix via AsyncLocalStorage ---

type LogContext = { prefix: string };

const logContext = new AsyncLocalStorage<LogContext>();

/** run `fn` with every log line prefixed by `prefix` (e.g. "[task-label]") in magenta */
export function withLogPrefix<T>(prefix: string, fn: () => Promise<T>): Promise<T> {
  return logContext.run({ prefix }, fn);
}

function prefixLines(message: string): string {
  const ctx = logContext.getStore();
  if (!ctx) return message;
  const colored = `${pc.magenta(ctx.prefix)} `;
  return message
    .split("\n")
    .map((line) => `${colored}${line}`)
    .join("\n");
}

/** plain-text prefix (no ANSI) for GitHub Actions group names */
function prefixPlain(name: string): string {
  const ctx = logContext.getStore();
  if (!ctx) return name;
  return `${ctx.prefix} ${name}`;
}

// --- log sink ----------------------------------------------------------------

type LogSink = "actions" | "stderr";

let sink: LogSink = "actions";

/**
 * Route ALL log output to stderr instead of `@actions/core` (which writes to
 * stdout). Required before starting a stdio MCP server: stdout is the JSON-RPC
 * channel there, and a single stray diagnostic line corrupts the framing.
 * The GitHub Action path never calls this — its sink stays `@actions/core`.
 */
export function setLogSink(next: LogSink): void {
  sink = next;
}

/**
 * Break the framing of any line that the runner would read as a workflow command.
 *
 * The runner parses stdout line by line and `core.info` does not escape. A tool result that
 * spans several lines (a failing shell command echoing attacker-chosen text) could otherwise
 * carry `::save-state`, `::stop-commands::` or `::add-mask::`. The runner trims the line with
 * .NET's whitespace rules before it looks for `::`, so any Unicode whitespace may lead it, and
 * the legacy `##[` form is found ANYWHERE in a line. A zero-width space inside the marker
 * leaves the text readable and the line inert. Other mid-line `::` (`a::b`, an IPv6 address)
 * is not a command and stays as it was.
 */
export function neutraliseWorkflowCommands(text: string): string {
  return (
    text
      // biome-ignore lint/suspicious/noControlCharactersInRegex: the control characters ARE the point — .NET trims them as whitespace
      .replace(/(^|[\r\n\u0085\u2028\u2029])([\s\u0085\u001c-\u001f]*)::/g, "$1$2:\u200b:")
      .replace(/##\[/g, "#\u200b#[")
  );
}

// the characters the runner (.NET) ends a line at
const TRAILING_PARTIAL_LINE = /[^\r\n\u0085\u2028\u2029]*$/;
const MAX_HELD_LINE = 64 * 1024;

/**
 * {@link neutraliseWorkflowCommands} for a raw stream (a subprocess's stdout) that arrives in
 * arbitrary chunks. A command can be split across chunks, so only COMPLETE lines are released;
 * the partial tail waits for its newline or for `flush()`. A line that never ends is released
 * past 64 KiB with a zero-width space at the cut, so no marker can straddle it: the runner sees
 * the joined line, and `#`/`:` either side of the cut must not rejoin into `##[` or `::`.
 */
export function neutralisingLineWriter(write: (text: string) => void): {
  push(chunk: string): void;
  flush(): void;
} {
  let pending = "";
  return {
    push(chunk) {
      pending += chunk;
      const start = pending.search(TRAILING_PARTIAL_LINE);
      if (start > 0) {
        write(neutraliseWorkflowCommands(pending.slice(0, start)));
        pending = pending.slice(start);
      }
      if (pending.length > MAX_HELD_LINE) {
        write(`${neutraliseWorkflowCommands(pending)}\u200b`);
        pending = "";
      }
    },
    flush() {
      if (pending) write(neutraliseWorkflowCommands(pending));
      pending = "";
    },
  };
}

/**
 * info-level line via the active sink.
 *
 * Scrub secret-shaped substrings here, at the single sink primitive, so redaction
 * is truly sink-independent. `formatArgs` already redacts the `info`/`success`/`debug`
 * lines, but `box`/`table`/`separator`/`group` build their content directly and reach
 * the sink through this function without passing through `formatArgs` — without this
 * pass a secret printed via `scanLog.box(...)` would leak in cleartext on stderr/local.
 * `redactSecrets` is idempotent and allocation-light on the no-secret path, so the
 * double-pass on the already-redacted lines is cheap.
 */
function emitInfo(line: string): void {
  const safe = neutraliseWorkflowCommands(redactSecrets(line));
  if (sink === "stderr") {
    process.stderr.write(`${safe}\n`);
    return;
  }
  core.info(safe);
}

const isRunnerDebugEnabled = () => core.isDebug();

const isLocalDebugEnabled = () =>
  actionEnv.LOG_LEVEL === "debug" || runnerEnv.ACTIONS_STEP_DEBUG === "true";

const isDebugEnabled = () => isLocalDebugEnabled() || isRunnerDebugEnabled();

/** timestamp prefix for debug mode — empty string when debug is off */
function ts(): string {
  return isDebugEnabled() ? `[${new Date().toISOString()}] ` : "";
}

/**
 * Format arguments into a single string for logging.
 *
 * The joined line is passed through {@link redactSecrets} so secret-shaped
 * substrings are scrubbed regardless of the active sink — `core.setSecret` only masks
 * on the GitHub `actions` sink, leaving stderr (every stdio MCP server) and local dev
 * unmasked.
 */
function formatArgs(args: unknown[]): string {
  const joined = args
    .map((arg) => {
      if (typeof arg === "string") return arg;
      if (arg instanceof Error) return `${arg.message}\n${arg.stack}`;
      return JSON.stringify(arg);
    })
    .join(" ");
  return redactSecrets(joined);
}

/**
 * Start a collapsed group (GitHub Actions) or regular group (local)
 */
function startGroup(name: string): void {
  const prefixed = prefixPlain(name);
  if (sink === "stderr") {
    emitInfo(`▼ ${prefixed}`);
    return;
  }
  if (isGitHubActions) {
    core.startGroup(prefixed);
  } else {
    console.group(prefixed);
  }
}

/**
 * End a collapsed group
 */
function endGroup(): void {
  if (sink === "stderr") return;
  if (isGitHubActions) {
    core.endGroup();
  } else {
    console.groupEnd();
  }
}

/**
 * Run a callback within a collapsed group
 */
function group(name: string, fn: () => void): void {
  startGroup(name);
  fn();
  endGroup();
}

/**
 * Print a formatted box with text (for console output)
 */
function boxString(
  text: string,
  options?: {
    title?: string;
    maxWidth?: number;
    indent?: string;
    padding?: number;
  },
): string {
  const { title, maxWidth = 80, indent = "", padding = 1 } = options || {};

  const lines = text.trim().split("\n");
  const wrappedLines: string[] = [];

  for (const line of lines) {
    if (line.length <= maxWidth - padding * 2) {
      wrappedLines.push(line);
    } else {
      const words = line.split(" ");
      let currentLine = "";

      for (const word of words) {
        const testLine = currentLine ? `${currentLine} ${word}` : word;
        if (testLine.length <= maxWidth - padding * 2) {
          currentLine = testLine;
        } else {
          if (currentLine) {
            wrappedLines.push(currentLine);
            currentLine = "";
          }
          // wrap long words by breaking them into chunks
          const maxLineLength = maxWidth - padding * 2;
          let remainingWord = word;
          while (remainingWord.length > maxLineLength) {
            wrappedLines.push(remainingWord.substring(0, maxLineLength));
            remainingWord = remainingWord.substring(maxLineLength);
          }
          currentLine = remainingWord;
        }
      }

      if (currentLine) {
        wrappedLines.push(currentLine);
      }
    }
  }

  const maxLineLength = Math.max(...wrappedLines.map((line) => line.length));
  const contentBoxWidth = maxLineLength + padding * 2;

  // ensure box width is at least as wide as the title line when title exists
  const titleLineLength = title ? ` ${title} `.length : 0;
  const boxWidth = Math.max(contentBoxWidth, titleLineLength);

  let result = "";

  if (title) {
    const titleLine = ` ${title} `;
    const titlePadding = Math.max(0, boxWidth - titleLine.length);
    result += `${indent}┌${titleLine}${"─".repeat(titlePadding)}┐\n`;
  }

  if (!title) {
    result += `${indent}┌${"─".repeat(boxWidth)}┐\n`;
  }

  for (const line of wrappedLines) {
    const paddedLine = line.padEnd(maxLineLength);
    result += `${indent}│${" ".repeat(padding)}${paddedLine}${" ".repeat(padding)}│\n`;
  }

  result += `${indent}└${"─".repeat(boxWidth)}┘`;

  return result;
}

/**
 * Print a formatted box with text
 */
function box(
  text: string,
  options?: {
    title?: string;
    maxWidth?: number;
  },
): void {
  const boxContent = boxString(text, options);
  emitInfo(prefixLines(boxContent));
}

/**
 * Overwrite the job summary with the given text.
 * Skips if:
 * - Not in GitHub Actions
 * - Running inside Docker (CI tests inherit host env vars but can't access host paths)
 * - GITHUB_STEP_SUMMARY not set
 */
export async function writeSummary(text: string): Promise<void> {
  if (!isGitHubActions) return;

  // CI tests run in Docker with GITHUB_ACTIONS=true inherited from host,
  // but the GITHUB_STEP_SUMMARY path points to a host filesystem location
  // that doesn't exist inside the container
  if (isInsideDocker) return;

  if (!runnerEnv.GITHUB_STEP_SUMMARY) return;

  // LLM02: the job summary includes raw agent output — scrub secrets before it
  // lands in the durable GitHub Actions step summary. Idempotent + no-op on clean text.
  await core.summary.addRaw(redactSecrets(text)).write({ overwrite: true });
}

/**
 * Print a formatted table using the table package
 */
function printTable(
  rows: Array<Array<{ data: string; header?: boolean } | string>>,
  options?: {
    title?: string;
  },
): void {
  const { title } = options || {};

  // Convert rows to string arrays for the table package
  const tableData = rows.map((row) =>
    row.map((cell) => {
      if (typeof cell === "string") {
        return cell;
      }
      return cell.data;
    }),
  );

  const formatted = table(tableData);

  if (title) {
    emitInfo(prefixLines(`\n${title}`));
  }
  emitInfo(prefixLines(`\n${formatted}\n`));
}

/**
 * Print a separator line
 */
function separator(length: number = 50): void {
  const separatorText = "─".repeat(length);
  emitInfo(prefixLines(separatorText));
}

/** Call each function argument, so its text is only built when it will be logged. */
function resolveLazy(args: unknown[]): unknown[] {
  return args.map((arg) => (typeof arg === "function" ? (arg as () => unknown)() : arg));
}

/**
 * The scanner's own logger: the job log through `@actions/core`, or stderr after
 * `setLogSink("stderr")`, with secrets redacted, workflow commands neutralised
 * and a timestamp outside CI. The `arkwarden-scan` command and the Action
 * install it ({@link installScanLogger}); a library consumer never gets it
 * unless it asks.
 */
export const scanLog = {
  /** Print info message */
  info: (...args: unknown[]): void => {
    emitInfo(prefixLines(`${ts()}${formatArgs(args)}`));
  },

  /** Print a warning message. Use only for warnings that should be displayed in the job summary. */
  warning: (...args: unknown[]): void => {
    if (sink === "stderr") {
      emitInfo(prefixLines(`${ts()}warning: ${formatArgs(args)}`));
      return;
    }
    core.warning(prefixLines(`${ts()}${formatArgs(args)}`));
  },

  /** Print an error message. Use only for errors that should be displayed in the job summary. */
  error: (...args: unknown[]): void => {
    if (sink === "stderr") {
      emitInfo(prefixLines(`${ts()}error: ${formatArgs(args)}`));
      return;
    }
    core.error(prefixLines(`${ts()}${formatArgs(args)}`));
  },

  /** Print success message */
  success: (...args: unknown[]): void => {
    emitInfo(prefixLines(`${ts()}» ${formatArgs(args)}`));
  },

  /**
   * Print debug message (only when debug mode is enabled). An argument that is a
   * function is called to produce its text, and only when the message will be
   * printed — pass `() => JSON.stringify(bigEvent)` so a large value is not
   * serialised on every call when debug is off.
   */
  debug: (...args: unknown[]): void => {
    if (sink === "actions" && isRunnerDebugEnabled()) {
      core.debug(prefixLines(formatArgs(resolveLazy(args))));
      return;
    }
    if (isLocalDebugEnabled()) {
      emitInfo(prefixLines(`${ts()}[DEBUG] ${formatArgs(resolveLazy(args))}`));
    }
  },

  /** Print a formatted box with text */
  box,

  /** Print a formatted table using the table package */
  table: printTable,

  /** Print a separator line */
  separator,

  /** Start a collapsed group (GitHub Actions) or regular group (local) */
  startGroup,

  /** End a collapsed group */
  endGroup,

  /** Run a callback within a collapsed group */
  group,

  /** Log tool call information to console with formatted output */
  toolCall: ({ toolName, input }: { toolName: string; input: unknown }): void => {
    const inputFormatted = formatJsonValue(input);
    const output = inputFormatted !== "{}" ? `» ${toolName}(${inputFormatted})` : `» ${toolName}()`;

    scanLog.info(output.trimEnd());
  },
};

/**
 * What the scanner's modules log through: `@arkwarden/core`'s logger, which
 * forwards each call to whatever logger the host installed with that package's
 * `setLogger`. Importing the library installs none, so a consumer's own logger
 * stays in place and receives the scanner's output too (redacting it is that
 * logger's job); with none installed, `@arkwarden/core` keeps quiet but for
 * warnings and errors on stderr. An argument that is a function is passed on as
 * it is: `scanLog` calls it only when the message will be printed.
 */
export const log = {
  info: (...args: unknown[]): void => sharedLog.info(...args),
  warning: (...args: unknown[]): void => sharedLog.warning(...args),
  error: (...args: unknown[]): void => sharedLog.error(...args),
  success: (...args: unknown[]): void => sharedLog.success(...args),
  debug: (...args: unknown[]): void => sharedLog.debug(...args),
};

/**
 * Install {@link scanLog} as the logger `@arkwarden/core` forwards to, so the
 * scanner's modules and the shared packages (`retry`, `spawn`, the sandbox)
 * write to the job log. Only the entry points call it: `src/cli/main.ts` and
 * `src/action/main.ts`. The sink switch (`setLogSink("stderr")`) applies to
 * that output too, because `scanLog` does the writing.
 */
export function installScanLogger(): void {
  setLogger(scanLog);
}

/**
 * Format a value as JSON, using compact format for simple values and pretty-printed for complex ones
 */
export function formatJsonValue(value: unknown): string {
  const compact = JSON.stringify(value);
  return compact.length > 80 || compact.includes("\n") ? JSON.stringify(value, null, 2) : compact;
}

/**
 * Format a multi-line string with proper indentation for tool call output
 * First line has the label, subsequent lines are indented 4 spaces
 */
export function formatIndentedField(label: string, content: string): string {
  if (!content.includes("\n")) {
    return `  ${label}: ${content}\n`;
  }

  const lines = content.split("\n");
  let formatted = `  ${label}: ${lines[0]}\n`;
  for (let i = 1; i < lines.length; i++) {
    formatted += `    ${lines[i]}\n`;
  }
  return formatted;
}
