// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The scanner versions are written out by hand in the Dockerfile and in the CI templates
 * customers copy. No updater reads ARG-shaped pins, so nothing keeps them equal except this
 * test: a bump that lands in one place and not the others fails here instead of leaving the
 * image and the shipped templates on different tools.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(repoRoot, rel), "utf8");

/** The lines of `text` that are not comments (YAML, shell and Dockerfile all use `#`). */
const executable = (text: string): string =>
  text
    .split("\n")
    .filter((l) => !l.trimStart().startsWith("#"))
    .join("\n");

const dockerfile = read("Dockerfile");

function dockerArg(name: string): string {
  const value = new RegExp(`^ARG ${name}=(\\S+)`, "m").exec(dockerfile)?.[1];
  if (!value) throw new Error(`Dockerfile has no ARG ${name}`);
  return value;
}

const NODE = dockerArg("NODE_VERSION");
const TF = dockerArg("TF_VERSION");
const TFLINT = dockerArg("TFLINT_VERSION");
const TRIVY = dockerArg("TRIVY_VERSION");
const CHECKOV = dockerArg("CHECKOV_VERSION");
const BETTERLEAKS = dockerArg("BETTERLEAKS_VERSION");
/** The uv release the image copies its binary from (the tag before the digest). */
const UV = /^COPY --from=ghcr\.io\/astral-sh\/uv:(\S+)@sha256:/m.exec(dockerfile)?.[1] ?? "";
/** The Python the requirements file is compiled for (`--python-version` in its header). */
const REQUIREMENTS_PYTHON =
  /--python-version (\d+\.\d+)\b/.exec(read("docker/checkov-requirements.txt"))?.[1] ?? "";

const engineMajor = /\d+/.exec(
  (JSON.parse(read("package.json")) as { engines: { node: string } }).engines.node,
)?.[0];

const TEMPLATES = ["templates/azure-pipelines.yml", "templates/gitlab-ci.yml"];

/** Where a template finds the requirements file: the release asset it downloaded to its working directory. */
const SHIPPED_REQUIREMENTS = "checkov-requirements.txt";

/** The ArkWarden Scan release assets a template downloads; each has its sha256 written in the template. */
const RELEASE_ASSETS = ["arkwarden-scan.mjs", "checkov-requirements.txt"];

/** The value of a `NAME: "value"` variable in a template. */
function templateVar(text: string, name: string): string | undefined {
  return new RegExp(`^\\s+${name}: "([^"]+)"`, "m").exec(text)?.[1];
}

describe("the Dockerfile's pins", () => {
  it("are in the shape this test expects (guards the parser)", () => {
    expect(NODE).toMatch(/^\d+\.\d+\.\d+$/);
    expect(TF).toMatch(/^\d+\.\d+\.\d+$/);
    expect(TFLINT).toMatch(/^v\d+\.\d+\.\d+$/);
    expect(TRIVY).toMatch(/^v\d+\.\d+\.\d+$/);
    expect(CHECKOV).toMatch(/^\d+\.\d+\.\d+$/);
    expect(UV).toMatch(/^\d+\.\d+\.\d+$/);
    expect(REQUIREMENTS_PYTHON).toMatch(/^3\.\d+$/);
  });

  it("install the node major the package requires", () => {
    expect(NODE.split(".")[0]).toBe(engineMajor);
  });

  it("are asserted after the install, whole-line, so an off-pin tool fails the build", () => {
    const assertion = /^RUN node --version(?:[^\n]*\\\n)*[^\n]*/m.exec(dockerfile)?.[0] ?? "";
    for (const expected of [
      `node --version | grep -qxF "v\${NODE_VERSION}"`,
      `grep -qxF "Terraform v\${TF_VERSION}"`,
      `grep -qxF "TFLint version \${TFLINT_VERSION#v}"`,
      `grep -qxF "Version: \${TRIVY_VERSION#v}"`,
      `grep -qxF "\${BETTERLEAKS_VERSION}"`,
      `grep -qxF "\${CHECKOV_VERSION}"`,
    ]) {
      expect(assertion, expected).toContain(expected);
    }
    expect(dockerfile.lastIndexOf("ln -s /opt/checkov/bin/checkov")).toBeLessThan(
      dockerfile.indexOf(assertion),
    );
  });

  it("pin the base image and uv by digest", () => {
    expect(dockerfile).toMatch(/^FROM [^\s@]+:[^\s@]+@sha256:[0-9a-f]{64}$/m);
    expect(dockerfile).toMatch(/^COPY --from=[^\s@]+:[^\s@]+@sha256:[0-9a-f]{64} \/uv /m);
  });
});

describe("the image runs the arkwarden-scan command", () => {
  const code = executable(dockerfile);

  it("contains the release bundle and nothing resolved at build time", () => {
    // --chmod: the release build hands the bundle over as an artifact, which drops the executable bit.
    expect(code).toContain(
      "COPY --chmod=0755 dist-cli/arkwarden-scan.mjs /usr/local/lib/arkwarden-scan/",
    );
    expect(code).toContain(
      "ln -s /usr/local/lib/arkwarden-scan/arkwarden-scan.mjs /usr/local/bin/arkwarden-scan",
    );
    expect(code).not.toMatch(/\b(?:npm|npx|pnpm|yarn|corepack)\b/);
    expect(read(".dockerignore")).toContain("!dist-cli/arkwarden-scan.mjs");
  });

  it("starts the command as a non-root user, and asserts it is there", () => {
    const lines = code.split("\n");
    expect(lines).toContain('ENTRYPOINT ["arkwarden-scan"]');
    const user = lines.findIndex((l) => /^USER \S+$/.test(l));
    expect(user).toBeGreaterThan(-1);
    expect(lines[user]).not.toMatch(/^USER (?:root|0)\b/);
    // nothing after USER switches back to root
    expect(lines.slice(user + 1).filter((l) => /^USER /.test(l))).toHaveLength(0);
    expect(code).toMatch(/arkwarden-scan --version \| grep -qxE/);
  });

  it("has no route back to root: no sudo, no sudoers rule, the data dir made at build time", () => {
    // the comments say why; the instructions below must not undo it
    expect(code).not.toMatch(/\bsudo\b|sudoers|NOPASSWD/);
    expect(code).not.toMatch(/apt-get install[^\n]*(?:\\\n[^\n]*)*\n?\s*(?:sudo|doas)\b/);
    expect(code).toContain("install -d -m 0700 -o arkwarden -g arkwarden /var/lib/arkwarden");
    const workflow = executable(read(".github/workflows/docker.yml"));
    expect(workflow).toContain("NOPASSWD");
    expect(workflow).toContain("! command -v sudo");
  });

  it("pins the same Betterleaks release and hashes as the Action", () => {
    const pins = read("src/action/toolPins.ts");
    expect(/const BETTERLEAKS = "([^"]+)"/.exec(pins)?.[1]).toBe(BETTERLEAKS);
    const hashes = pins
      .slice(pins.indexOf("betterleaks: {"))
      .match(/sha256: "([0-9a-f]{64})"/g)
      ?.map((m) => /"(.*)"/.exec(m)?.[1]);
    expect(hashes).toEqual([
      dockerArg("BETTERLEAKS_SHA256_AMD64"),
      dockerArg("BETTERLEAKS_SHA256_ARM64"),
    ]);
  });
});

describe("the image installs nothing by piping a remote script into a shell", () => {
  // Every download is a release asset at a pinned version with a pinned sha256, never `curl | sh`.
  const code = executable(dockerfile);

  it("has no `curl ... | sh` or `| bash` anywhere", () => {
    expect(code).not.toMatch(/\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b/);
  });

  it("pins a 64-hex sha256 for each architecture of node, terraform, tflint and trivy", () => {
    for (const tool of ["NODE", "TF", "TFLINT", "TRIVY", "BETTERLEAKS"]) {
      for (const arch of ["AMD64", "ARM64"]) {
        expect(dockerArg(`${tool}_SHA256_${arch}`), `${tool}_SHA256_${arch}`).toMatch(
          /^[0-9a-f]{64}$/,
        );
      }
    }
    expect(code.match(/curl -fsSL/g)).toHaveLength(5);
    expect(code.match(/sha256sum -c -/g)).toHaveLength(5);
  });

  it("takes no checksum from the host that serves the asset (no SHA256SUMS / checksums.txt fetch)", () => {
    expect(code).not.toMatch(/SHA256SUMS|checksums\.txt|\.sums/);
  });
});

describe("every tool the image installs ships its licence", () => {
  // The ARG prefix of each tool's version pin, and the tool's name under /usr/share/licenses.
  const TOOLS: Record<string, string> = {
    NODE: "node",
    TF: "terraform",
    TFLINT: "tflint",
    TRIVY: "trivy",
    BETTERLEAKS: "betterleaks",
    CHECKOV: "checkov",
  };
  // Release assets with no licence file in them; THIRD_PARTY_NOTICES.md says where the text is.
  const NO_TEXT_IN_ASSET = new Set(["tflint"]);
  const code = executable(dockerfile);
  const notices = read("THIRD_PARTY_NOTICES.md");
  const pinned = [...dockerfile.matchAll(/^ARG ([A-Z0-9]+)_VERSION=/gm)].map((m) => m[1] ?? "");

  it("knows every pinned tool, so a new one cannot ship without a licence step", () => {
    for (const prefix of pinned) {
      expect(
        TOOLS[prefix],
        `ARG ${prefix}_VERSION: add it to TOOLS and ship its licence`,
      ).toBeDefined();
    }
    expect([...pinned].sort()).toEqual(Object.keys(TOOLS).sort());
  });

  it("copies each licence text into the image and lists the tool in THIRD_PARTY_NOTICES.md", () => {
    for (const [prefix, tool] of Object.entries(TOOLS)) {
      const dest = `/usr/share/licenses/${tool}`;
      expect(notices, tool).toContain(`\`${prefix}_VERSION\``);
      if (NO_TEXT_IN_ASSET.has(tool)) {
        expect(code, `${tool} now ships a licence: drop it from NO_TEXT_IN_ASSET`).not.toContain(
          dest,
        );
        continue;
      }
      // a line that puts a file there, not only the `mkdir`
      const copies = code.split("\n").filter((l) => l.includes(dest) && !l.includes("mkdir"));
      expect(copies, tool).not.toHaveLength(0);
      expect(notices, tool).toContain(`${dest}/`);
    }
  });

  it("names the TFLint tag the image installs where it points at TFLint's licence", () => {
    expect(notices).toContain(`/tflint/blob/${TFLINT}/LICENSE`);
  });
});

describe("checkov's dependency tree is pinned by hash", () => {
  const requirements = read("docker/checkov-requirements.txt");
  // one entry per requirement: a "name==version" line and its continuation lines
  const entries = requirements
    .split(/\n(?=\S)/)
    .map((e) => e.trim())
    .filter((e) => e && !e.startsWith("#"));

  it("pins the same checkov the Dockerfile asserts", () => {
    expect(/^checkov==([\d.]+)/m.exec(requirements)?.[1]).toBe(CHECKOV);
  });

  it("pins every requirement exactly and with at least one sha256", () => {
    expect(entries.length).toBeGreaterThan(1);
    for (const entry of entries) {
      expect(entry, entry.split("\n")[0]).toMatch(/^[A-Za-z0-9._-]+==[^\s;]+/);
      expect(entry, entry.split("\n")[0]).toMatch(/--hash=sha256:[0-9a-f]{64}/);
    }
  });

  it("is installed with --require-hashes from that file", () => {
    expect(dockerfile).toContain(
      "COPY docker/checkov-requirements.txt /tmp/checkov-requirements.txt",
    );
    expect(dockerfile).toMatch(
      /uv pip install [^\n]*--require-hashes[^\n]*-r \/tmp\/checkov-requirements\.txt/,
    );
  });

  // checkov pins asteval==1.0.6 exactly, below the sandbox-escape fixes in 1.0.9, so the file is
  // compiled with an override and installed as the complete set it is, without re-resolving.
  it("pins asteval at 1.0.9 or later", () => {
    const version = /^asteval==(\d+)\.(\d+)\.(\d+)/m.exec(requirements);
    expect(version, "asteval pin").not.toBeNull();
    const [major = 0, minor = 0, patch = 0] = (version ?? []).slice(1).map(Number);
    expect(major * 1e6 + minor * 1e3 + patch).toBeGreaterThanOrEqual(1_000_009);
  });

  it("is installed with --no-deps, since the override conflicts with checkov's own pin", () => {
    expect(dockerfile).toMatch(
      /uv pip install [^\n]*--no-deps[^\n]*-r \/tmp\/checkov-requirements\.txt/,
    );
  });
});

describe.each(TEMPLATES)("%s", (file) => {
  const text = read(file);
  const code = executable(text);

  it("installs the same terraform, tflint, trivy and checkov as the Dockerfile", () => {
    expect(templateVar(text, "TERRAFORM_VERSION")).toBe(TF);
    expect(templateVar(text, "TERRAFORM_SHA256")).toBe(dockerArg("TF_SHA256_AMD64"));
    expect(templateVar(text, "TFLINT_VERSION")).toBe(TFLINT.replace(/^v/, ""));
    expect(templateVar(text, "TFLINT_SHA256")).toBe(dockerArg("TFLINT_SHA256_AMD64"));
    expect(templateVar(text, "TRIVY_VERSION")).toBe(TRIVY.replace(/^v/, ""));
    expect(templateVar(text, "TRIVY_SHA256")).toBe(dockerArg("TRIVY_SHA256_AMD64"));
  });

  it("installs Checkov only from the shipped requirements file, by hash and without resolving", () => {
    // shell line continuations folded, so one command is one line
    const commands = code.replace(/\\\n\s*/g, " ");
    const installs = commands.match(/^.*\bpip install\b.*$/gm) ?? [];
    expect(installs).toHaveLength(1);
    const [install = ""] = installs;
    expect(install).toMatch(/^\s*\S*uv pip install /);
    expect(install).toContain("--require-hashes");
    expect(install).toContain("--no-deps");
    expect(install).toContain(`-r ${SHIPPED_REQUIREMENTS}`);
    // the version comes from that file, so the template pins no second copy of it
    expect(text).not.toMatch(/checkov==|CHECKOV_VERSION/);
    // the file is the release asset the template has already downloaded and checked
    const check = commands.indexOf(
      `echo "\${CHECKOV_REQUIREMENTS_SHA256}  checkov-requirements.txt" | sha256sum --check --strict`,
    );
    expect(check).toBeGreaterThan(-1);
    expect(check).toBeLessThan(commands.indexOf(install));
  });

  it("builds Checkov's venv with the Dockerfile's uv and the Python the file is resolved for", () => {
    expect(templateVar(text, "UV_VERSION")).toBe(UV);
    expect(templateVar(text, "UV_SHA256")).toMatch(/^[0-9a-f]{64}$/);
    expect(templateVar(text, "CHECKOV_PYTHON_VERSION")).toMatch(
      new RegExp(`^${REQUIREMENTS_PYTHON.replace(".", "\\.")}\\.\\d+$`),
    );
    expect(code).toContain(
      `curl -sSfLo uv.tar.gz "https://github.com/astral-sh/uv/releases/download/\${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz"`,
    );
    expect(code).toContain(`echo "\${UV_SHA256}  uv.tar.gz" | sha256sum --check --strict`);
    expect(code).toMatch(/uv venv [^\n]*--managed-python --python "\$\{CHECKOV_PYTHON_VERSION\}"/);
  });

  it("runs the node major the package requires", () => {
    const majors = [...text.matchAll(/versionSpec: "(\d+)\.x"|image: node:(\d+)-/g)].map(
      (m) => m[1] ?? m[2],
    );
    expect(majors.length).toBeGreaterThan(0);
    for (const major of majors) expect(major).toBe(engineMajor);
  });

  it("pins every container image by digest", () => {
    for (const [line] of text.matchAll(/image: \S+/g)) {
      expect(line).toMatch(/@sha256:[0-9a-f]{64}$/);
    }
  });

  it("checks every download, commented-out ones included, against a pinned sha256", () => {
    const downloads = text.match(/curl -sSfLo/g) ?? [];
    const checks = text.match(/sha256sum --check --strict/g) ?? [];
    expect(downloads.length).toBeGreaterThanOrEqual(7);
    expect(checks).toHaveLength(downloads.length);
    expect(text).not.toMatch(/\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b/);
    expect(text).not.toMatch(/SHA256SUMS|checksums\.txt/);
    for (const [, sha] of text.matchAll(/echo "([^"$]+) {2}\S+" \| sha256sum/g)) {
      expect(sha).toMatch(/^[0-9a-f]{64}$/);
    }
    for (const name of ["BLASTMAP_SHA256"]) {
      expect(new RegExp(`${name}: "[0-9a-f]{64}"`).test(text), name).toBe(true);
    }
  });

  it("installs the bundled command of an exact release the release PR moves, never an npm tree", () => {
    expect(text).toMatch(/ARKWARDEN_SCAN_VERSION: "\d+\.\d+\.\d+" # x-release-please-version/);
    // no package manager resolves a dependency range in the job that runs terraform init
    expect(code).not.toMatch(/\bnpm (?:install|i|ci|exec|root)\b|\bnpx\b|\bpnpm\b|\byarn\b/);
    expect(code).toContain(
      `release="https://github.com/arkwarden-io/arkwarden-scan/releases/download/v\${ARKWARDEN_SCAN_VERSION}"`,
    );
    for (const asset of RELEASE_ASSETS) {
      expect(code).toContain(`curl -sSfLo ${asset} "\${release}/${asset}"`);
    }
    // each is checked against a sha256 written in the template, which the release PR pins
    // (release-pin.yml) and the release re-checks (release.yml): no hash comes from the release
    expect(code).not.toMatch(/\.sha256\b/);
    expect(code).toContain(
      `echo "\${ARKWARDEN_SCAN_SHA256}  arkwarden-scan.mjs" | sha256sum --check --strict`,
    );
    expect(code).toContain(
      `echo "\${CHECKOV_REQUIREMENTS_SHA256}  checkov-requirements.txt" | sha256sum --check --strict`,
    );
    expect(templateVar(text, "ARKWARDEN_SCAN_SHA256")).toMatch(/^[0-9a-f]{64}$/);
    expect(templateVar(text, "CHECKOV_REQUIREMENTS_SHA256")).toMatch(/^[0-9a-f]{64}$/);
    const config = JSON.parse(read("release-please-config.json")) as {
      packages: Record<string, { "extra-files"?: string[] }>;
    };
    expect(config.packages["."]?.["extra-files"]).toContain(file);
  });

  it("calls arkwarden-scan with the CLI's flags only, and reports to its own platform", () => {
    const contract = new Set([
      "--format",
      "--sarif",
      "--report-to",
      "--base",
      "--trust-tree",
      "--write-baseline",
      "--flavor",
    ]);
    // the invocation, folded YAML (`>`) included: from `arkwarden-scan ` to the end of the step
    const call = /arkwarden-scan "[^"]+"(?:[^\n]*)(?:\n\s+--[^\n]*)*/.exec(code)?.[0] ?? "";
    expect(call).not.toBe("");
    for (const [flag] of call.matchAll(/--[a-z-]+/g)) {
      expect(contract.has(flag), flag).toBe(true);
    }
    const platform = file.includes("azure") ? "azure-devops" : "gitlab";
    expect(call).toContain(`--report-to ${platform}`);
    expect(call).toContain("--sarif ");
  });
});

describe("the templates' Checkov install", () => {
  const [first = "", ...rest] = TEMPLATES.map(read);

  it("pins the same uv download and Python in every template", () => {
    for (const name of ["UV_VERSION", "UV_SHA256", "CHECKOV_PYTHON_VERSION"]) {
      for (const text of rest) expect(templateVar(text, name), name).toBe(templateVar(first, name));
    }
  });

  it("reads a requirements file the release publishes (and the npm package still ships it)", () => {
    const { files } = JSON.parse(read("package.json")) as { files: string[] };
    expect(files).toContain("docker/checkov-requirements.txt");
  });
});

describe("the release publishes the assets the templates download", () => {
  const text = read(".github/workflows/release.yml");
  const job = (name: string): string =>
    new RegExp(`^  ${name}:\\n((?:(?:    |\\s*$).*\\n?)*)`, "m").exec(text)?.[1] ?? "";

  it("builds them in the read-only job and stops when they are not what the templates pin", () => {
    const build = job("build");
    expect(build).toContain("pnpm build:cli release-out");
    expect(build).toContain("node scripts/pin-templates.mjs --check release-out");
    expect(build.indexOf("build:cli")).toBeLessThan(build.indexOf("pin-templates.mjs --check"));
    expect(build).not.toMatch(/id-token|packages: write|contents: write/);
  });

  it("has the release PR pin them, from a same-repository release branch only", () => {
    const pin = executable(read(".github/workflows/release-pin.yml"));
    expect(pin).toContain("node scripts/pin-templates.mjs --write");
    expect(pin).toContain("startsWith(github.head_ref, 'release-please--')");
    expect(pin).toContain("github.event.pull_request.head.repo.full_name == github.repository");
    expect(pin).not.toContain("pull_request_target");
    expect(pin).toContain("persist-credentials: false");
    expect(pin).not.toContain("persist-credentials: true");
  });

  it("keeps the token away from the repository's code: build reads, pin only pushes", () => {
    const text = read(".github/workflows/release-pin.yml");
    const job = (name: string): string =>
      new RegExp(`^  ${name}:\\n((?:(?:    |\\s*$).*\\n?)*)`, "m").exec(text)?.[1] ?? "";
    const build = job("build");
    const pin = job("pin");
    // the job that installs and builds has a read-only token and sees no secret
    expect(build).toContain("pnpm install --frozen-lockfile --ignore-scripts");
    expect(build).toMatch(/permissions:\n\s+contents: read\n/);
    expect(build).not.toMatch(/secrets\.|contents: write|git push|extraheader/);
    // the job that pushes runs nothing from the repository
    expect(pin).not.toMatch(/\b(?:pnpm|npm|npx|node|setup-node|pnpm\/action-setup)\b/);
    expect(pin).not.toContain("scripts/");
    // the token is on the push step alone, and every git call turns hooks and fsmonitor off
    expect(pin.match(/secrets\.RELEASE_PLEASE_TOKEN/g)).toHaveLength(1);
    const pushStep = /- name: Push the pin[\s\S]*$/.exec(pin)?.[0] ?? "";
    expect(pushStep).toContain("secrets.RELEASE_PLEASE_TOKEN");
    expect(
      pushStep.match(/git -c core\.hooksPath=\/dev\/null -c core\.fsmonitor=false/g),
    ).toHaveLength(1);
    expect(pin).toContain("commit --no-verify");
    // only the two templates are taken from the artifact
    expect(pin).toContain("./templates ./templates/azure-pipelines.yml ./templates/gitlab-ci.yml");
  });

  it("lists every handed-over file in SHA256SUMS and rejects any extra one, in each job that reads them", () => {
    const build = job("build");
    expect(build).toContain(
      "sha256sum -- *.tgz arkwarden-scan.mjs checkov-requirements.txt THIRD_PARTY_LICENSES.txt > SHA256SUMS",
    );
    const listing = 'cut -c67- SHA256SUMS | LC_ALL=C sort)"';
    expect(job("publish")).toContain(listing);
    expect(job("publish")).toContain("grep -vxF SHA256SUMS");
    expect(job("publish")).toContain('[ "$' + '{#files[@]}" = "5" ]');
    const imageBuild = job("image-build");
    expect(imageBuild).toContain(listing);
    expect(imageBuild).toContain("grep -vxF SHA256SUMS");
    expect(imageBuild).toContain("for f in arkwarden-scan.mjs THIRD_PARTY_LICENSES.txt");
  });

  it("attaches every asset from the publish job, which builds nothing", () => {
    const publish = job("publish");
    expect(publish).toContain("gh release upload");
    for (const asset of [...RELEASE_ASSETS, "THIRD_PARTY_LICENSES.txt", "SHA256SUMS"]) {
      expect(publish).toContain(asset);
    }
    expect(publish).not.toMatch(/pnpm|npm (?:install|ci)/);
  });

  it("bundles the command with the version written in, for --version", () => {
    expect(read("scripts/build-cli.mjs")).toContain("__ARKWARDEN_SCAN_VERSION__");
    expect(read("src/cli/scan.ts")).toContain("__ARKWARDEN_SCAN_VERSION__");
  });
});

describe("the image is pushed from the release workflow only", () => {
  const workflows = readdirSync(join(repoRoot, ".github/workflows")).filter((f) =>
    /\.ya?ml$/.test(f),
  );

  it("no other workflow pushes an image or holds packages: write", () => {
    for (const file of workflows.filter((f) => f !== "release.yml")) {
      const text = executable(read(`.github/workflows/${file}`));
      expect(text, file).not.toMatch(/docker push|packages: write|ghcr\.io/);
    }
  });

  it("the PR build only builds", () => {
    const text = executable(read(".github/workflows/docker.yml"));
    expect(text).toContain("docker build");
    expect(text).not.toMatch(/docker (?:push|login)|--push/);
  });

  it("release.yml builds read-only and pushes from a job that builds nothing", () => {
    const text = read(".github/workflows/release.yml");
    const job = (name: string): string =>
      new RegExp(`^  ${name}:\\n((?:(?:    |\\s*$).*\\n?)*)`, "m").exec(text)?.[1] ?? "";
    const build = job("image-build");
    const publish = job("image-publish");
    expect(build).toContain("docker build");
    expect(build).toMatch(/permissions:\n\s+contents: read\n/);
    expect(build).not.toMatch(/packages: write|id-token|docker push/);
    expect(publish).toContain("docker push");
    expect(publish).toContain("packages: write");
    // the owner has not cleared publishing an image with Terraform (BUSL-1.1) inside: nothing
    // is pushed unless the repository variable says so
    expect(publish.split("\n    steps:")[0]).toContain("vars.PUBLISH_IMAGE == 'true'");
    expect(publish).not.toMatch(/docker (?:buildx )?build\b|actions\/checkout/);
    // never `latest`: the version and the vN / vN.M floats only
    expect(executable(text)).not.toMatch(/:latest\b/);
  });
});

/**
 * The SARIF log names every finding, its file and its line. On a public project anyone who can
 * read a pipeline can download its artifacts, so each template keeps the log from anonymous
 * readers: GitLab by `artifacts:access`, Azure Pipelines by publishing it only on a private
 * project or when the run opts in.
 */
describe("the SARIF artifact is kept from anonymous readers", () => {
  /** Each `artifacts:` block of `text`: the key's line and the lines indented below it. */
  const artifactBlocks = (text: string): string[] =>
    [...text.matchAll(/^([ #]*?)( *)artifacts:\n((?:\1\2 {2,}\S.*\n?)*)/gm)].map((m) => m[3] ?? "");

  describe("templates/gitlab-ci.yml", () => {
    const text = read("templates/gitlab-ci.yml");
    const code = executable(text);

    it("lets only Developers and up download the scan job's SARIF, and lets it expire", () => {
      const blocks = artifactBlocks(code).filter((b) => b.includes("arkwarden-scan.sarif"));
      expect(blocks).toHaveLength(1);
      const [block = ""] = blocks;
      expect(block).toMatch(/^ +access: developer$/m);
      expect(block).toMatch(/^ +expire_in: \d+ (?:days?|weeks?)$/m);
    });

    it("keeps every artifact, the commented-out Blastmap map's included, to Developers", () => {
      const blocks = artifactBlocks(text);
      expect(blocks.length).toBeGreaterThanOrEqual(2);
      for (const block of blocks) expect(block).toMatch(/^[ #]+access: developer$/m);
      // `artifacts:public` would undo it (and GitLab refuses it beside `access`)
      expect(text).not.toMatch(/^[ #]*(?:public:|access: ["']?all\b)/m);
    });
  });

  describe("templates/azure-pipelines.yml", () => {
    const text = read("templates/azure-pipelines.yml");
    const code = executable(text);
    /** The step that starts at `marker`, up to the blank line that ends it. */
    const step = (marker: string): string => {
      const start = code.indexOf(marker);
      expect(start, marker).toBeGreaterThan(-1);
      const end = code.indexOf("\n\n", start);
      return code.slice(start, end === -1 ? undefined : end);
    };

    it("takes publishSarif as a parameter: auto by default, or always or never", () => {
      const parameters = /^parameters:\n((?: +.*\n)*)/m.exec(code)?.[1] ?? "";
      expect(parameters).toContain("- name: publishSarif");
      expect(parameters).toMatch(/^ +type: string$/m);
      expect(parameters).toMatch(/^ +default: auto$/m);
      expect(parameters).toMatch(/^ +values: \[auto, always, never\]$/m);
    });

    it("publishes the SARIF only when the project is private (auto) or the run asks (always)", () => {
      const publishes = code.match(/- task: PublishPipelineArtifact@\d+/g) ?? [];
      expect(publishes).toHaveLength(1);
      const publish = step("- task: PublishPipelineArtifact@");
      expect(publish).toContain("artifact: CodeAnalysisLogs");
      const condition = (/^( *)condition: >-\n((?:\1 {2,}\S.*\n?)+)/m.exec(publish)?.[2] ?? "")
        .replace(/\s+/g, " ")
        .trim();
      expect(condition).toBe(
        `and(succeededOrFailed(), or(eq('\${{ parameters.publishSarif }}', 'always'), ` +
          `and(eq('\${{ parameters.publishSarif }}', 'auto'), ` +
          `eq(variables['ARKWARDEN_PROJECT_PRIVATE'], 'true'))))`,
      );
    });

    it("reads the visibility first, with the job token, as a read-only variable that unknown leaves false", () => {
      const visibilityStep = step(`- \${{ if eq(parameters.publishSarif, 'auto') }}:`);
      expect(visibilityStep).toContain("SYSTEM_ACCESSTOKEN: $(System.AccessToken)");
      expect(visibilityStep).toContain(
        `/_apis/git/repositories/\${BUILD_REPOSITORY_ID}?api-version=`,
      );
      expect(visibilityStep).toContain(".project.visibility");
      // only these two words are private; the fallback is public
      expect(visibilityStep).toMatch(/^ +private \| organization\) private=true ;;$/m);
      expect(visibilityStep).toMatch(/^ +\*\) private=false\b.*;;$/m);
      expect(visibilityStep).not.toMatch(/set -[a-z]*e/);
      expect(visibilityStep).toContain(
        'echo "##vso[task.setvariable variable=ARKWARDEN_PROJECT_PRIVATE;isreadonly=true]$private"',
      );
      // set there and nowhere else, and before anything else runs
      expect(text.match(/ARKWARDEN_PROJECT_PRIVATE;/g)).toHaveLength(1);
      expect(code).not.toMatch(/^\s+(?:- name: )?ARKWARDEN_PROJECT_PRIVATE:?/m);
      expect(code.indexOf(visibilityStep)).toBeLessThan(code.indexOf("releases/download"));
      expect(code.indexOf(visibilityStep)).toBeLessThan(code.indexOf('arkwarden-scan "'));
    });
  });
});
