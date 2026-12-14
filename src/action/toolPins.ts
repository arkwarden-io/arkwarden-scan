// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The scanner versions the Action installs, each pinned with the sha256 of its release asset
 * for both Linux architectures GitHub hosts runners on.
 *
 * One set of versions: these are the versions and hashes the project's Docker image and CI
 * templates install (`Dockerfile`, `templates/`). `toolPins.test.ts` holds them equal when those
 * files are in the tree. Bump a version and both its hashes together, from the release's own
 * published checksums, and check the download against them before committing.
 *
 * Checkov is installed by uv, at the pinned version, with every dependency pinned by version and
 * sha256 in `docker/checkov-requirements.txt` (installed with `--no-deps --require-hashes`), into
 * a Python that uv itself downloads and checks against the hashes built into the pinned uv
 * release.
 */

export type Arch = "amd64" | "arm64";

interface PinnedAsset {
  url: string;
  sha256: string;
}

export interface PinnedTool {
  version: string;
  assets: Record<Arch, PinnedAsset>;
}

const TERRAFORM = "1.17.3";
const TFLINT = "0.66.0";
const TRIVY = "0.76.2";
const UV = "0.13.14";
const BETTERLEAKS = "2.0.0-rc.1";

export const TOOL_PINS = {
  terraform: {
    version: TERRAFORM,
    assets: {
      amd64: {
        url: `https://releases.hashicorp.com/terraform/${TERRAFORM}/terraform_${TERRAFORM}_linux_amd64.zip`,
        sha256: "c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510",
      },
      arm64: {
        url: `https://releases.hashicorp.com/terraform/${TERRAFORM}/terraform_${TERRAFORM}_linux_arm64.zip`,
        sha256: "f776c79bfd8ab9c2ddef36a2a2c27b8b44f9cd0ab56f7e6ce1e39e5884a985db",
      },
    },
  },
  tflint: {
    version: TFLINT,
    assets: {
      amd64: {
        url: `https://github.com/terraform-linters/tflint/releases/download/v${TFLINT}/tflint_linux_amd64.zip`,
        sha256: "22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e",
      },
      arm64: {
        url: `https://github.com/terraform-linters/tflint/releases/download/v${TFLINT}/tflint_linux_arm64.zip`,
        sha256: "1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e",
      },
    },
  },
  trivy: {
    version: TRIVY,
    assets: {
      amd64: {
        url: `https://github.com/aquasecurity/trivy/releases/download/v${TRIVY}/trivy_${TRIVY}_Linux-64bit.tar.gz`,
        sha256: "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf",
      },
      arm64: {
        url: `https://github.com/aquasecurity/trivy/releases/download/v${TRIVY}/trivy_${TRIVY}_Linux-ARM64.tar.gz`,
        sha256: "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3",
      },
    },
  },
  uv: {
    version: UV,
    assets: {
      amd64: {
        url: `https://github.com/astral-sh/uv/releases/download/${UV}/uv-x86_64-unknown-linux-gnu.tar.gz`,
        sha256: "7102a7a85acbd33cd847451ead0b1e955ce28029e17ddb6bcc2bbc35f8fa2595",
      },
      arm64: {
        url: `https://github.com/astral-sh/uv/releases/download/${UV}/uv-aarch64-unknown-linux-gnu.tar.gz`,
        sha256: "491d65a789c851fd4c05d7bcd053086bcfd0c949f4bacf80dff267da2d2b16bc",
      },
    },
  },
  betterleaks: {
    version: BETTERLEAKS,
    assets: {
      amd64: {
        url: `https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS}/betterleaks_${BETTERLEAKS}_linux_x64.tar.gz`,
        sha256: "ccbbf68d0a403af44ed5d118c495d20c06bbf39d09129d2ae733d69aa9242404",
      },
      arm64: {
        url: `https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS}/betterleaks_${BETTERLEAKS}_linux_arm64.tar.gz`,
        sha256: "88e96e09b0c44dd45c2991173340e035850a700040f8fa894cb53f745b4cb56b",
      },
    },
  },
} as const satisfies Record<string, PinnedTool>;

/** Checkov's version; its dependency tree is pinned in the requirements file. */
export const CHECKOV_VERSION = "3.3.22";

/** The Python uv installs Checkov into (one of the builds the pinned uv lists, hash-checked). */
export const CHECKOV_PYTHON = "3.13.18";

/** The requirements file, relative to the repository root. */
export const CHECKOV_REQUIREMENTS = "docker/checkov-requirements.txt";
