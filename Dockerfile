# ArkWarden Scan image: the `arkwarden-scan` command (the bundled release file, every npm
# dependency inside it) with Node and the scanners it runs (Terraform, TFLint, Trivy, Checkov,
# Betterleaks), each at a pinned version. The entrypoint is the command, run as a non-root user.
#
# Build it after `pnpm build:cli dist-cli`: the image copies that bundle. CI builds it
# (.github/workflows/docker.yml) so the version assertion at the end runs on every change to
# its inputs, and builds nothing else. release.yml pushes it to ghcr.io only on a release and
# only when the repository variable PUBLISH_IMAGE is `true` (docs/RELEASING.md says why).
#
# Pinned by digest (the :26.04 tag is for humans, the @sha256 is the authoritative pin) so a
# re-tagged or compromised upstream image cannot be substituted. Bump both together:
# `docker buildx imagetools inspect public.ecr.aws/docker/library/ubuntu:26.04`. The image is the
# Docker official one, pulled from AWS's mirror of it (same digests) because Docker Hub's
# token service has refused GitHub runners' anonymous pulls mid-release.
FROM public.ecr.aws/docker/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ENV DEBIAN_FRONTEND=noninteractive

# What the installers below and the scanners need, and nothing else: curl, unzip and xz-utils
# fetch and unpack the release assets, python3 runs Checkov, git is what `terraform init`
# uses for git module sources and what a scan compares a base ref with. There is no sudo in the
# image (see the end of this file).
RUN apt-get update -qq \
    && apt-get install -qq -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        python3 \
        unzip \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Every download below is an upstream release asset at a pinned version, checked against a
# sha256 written here, one per architecture, so no remote script runs as root at build time
# and a re-pointed download (an asset AND a sums file served from the same place) fails the
# build. The hashes come from each release's published checksums: nodejs.org SHASUMS256.txt;
# HashiCorp's SHA256SUMS, whose .sig is checked against the key with fingerprint
# C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F; TFLint's checksums.txt (cosign keyless
# signature); Trivy's checksums file; GitHub also shows each asset's digest. Bump a version and
# its two hashes together; the build stops on any mismatch.
#
# These pins are HAND-MAINTAINED: Dependabot's Docker support covers `FROM` images, not
# ARG-shaped version pins. test/dockerfileToolPins.test.ts keeps them equal to every other place
# they are written (the CI templates in templates/), and the assertion at the end of this file
# fails the image when a tool resolves off-pin, so a stale pin breaks the build instead of
# silently installing floating-latest.

# Node, for the `arkwarden-scan` CLI. Keep the major in step with package.json `engines`. Its
# LICENSE (Node's own and its bundled dependencies') goes to /usr/share/licenses/node/.
ARG NODE_VERSION=24.24.0
ARG NODE_SHA256_AMD64=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
ARG NODE_SHA256_ARM64=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31
RUN case "$(dpkg --print-architecture)" in \
        amd64) NODE_ARCH=x64; NODE_SHA256="${NODE_SHA256_AMD64}" ;; \
        arm64) NODE_ARCH=arm64; NODE_SHA256="${NODE_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -o /tmp/node.tar.xz \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner \
    && rm /tmp/node.tar.xz \
    && mkdir -p /usr/share/licenses/node \
    && mv /usr/local/LICENSE /usr/share/licenses/node/LICENSE \
    && rm /usr/local/README.md /usr/local/CHANGELOG.md

# The scanners. Each tool's licence text goes to /usr/share/licenses/<tool>/, taken from the
# asset that installs it (THIRD_PARTY_NOTICES.md lists them). TFLint's release zip carries none.
#
# The tool version has to be pinned, not just fetched: trivy's old upstream
# installer defaulted to floating-latest (the exposure behind the March 2026 backdoored-trivy
# window), which is why the assertion below stays. TFLint ships no install script from v0.65.0
# on, so its release zip is fetched and verified directly.
#
# Checkov is pinned with `==` and lives in its own venv (/opt/checkov): Ubuntu 26.04 ships
# python3-packaging, which pip cannot replace. uv (pinned by image digest below) builds that venv
# and installs Checkov into it, and needs neither python3-venv nor pip in the image. Its
# dependency tree is pinned too, by version and sha256 (docker/checkov-requirements.txt,
# installed with --require-hashes), so a re-pointed or newly published dependency fails the
# build instead of landing in the image. --no-deps installs that file as the complete set it is:
# it overrides Checkov's exact asteval pin (see its header).
ARG TF_VERSION=1.17.3
ARG TF_SHA256_AMD64=c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510
ARG TF_SHA256_ARM64=f776c79bfd8ab9c2ddef36a2a2c27b8b44f9cd0ab56f7e6ce1e39e5884a985db
ARG TFLINT_VERSION=v0.66.0
ARG TFLINT_SHA256_AMD64=22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e
ARG TFLINT_SHA256_ARM64=1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e
ARG TRIVY_VERSION=v0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
# Betterleaks (MIT) is the secret scanner of `--flavor full`; src/action/toolPins.ts pins the
# same release and hashes (test/dockerfileToolPins.test.ts keeps them equal).
ARG BETTERLEAKS_VERSION=2.0.0-rc.1
ARG BETTERLEAKS_SHA256_AMD64=ccbbf68d0a403af44ed5d118c495d20c06bbf39d09129d2ae733d69aa9242404
ARG BETTERLEAKS_SHA256_ARM64=88e96e09b0c44dd45c2991173340e035850a700040f8fa894cb53f745b4cb56b
ARG CHECKOV_VERSION=3.3.22

# The CI templates download this same uv release to install Checkov from the same requirements
# file (test/dockerfileToolPins.test.ts keeps the versions equal): bump their UV_SHA256 with it.
COPY --from=ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 /uv /usr/local/bin/uv
COPY docker/checkov-requirements.txt /tmp/checkov-requirements.txt

RUN ARCH="$(dpkg --print-architecture)" \
    && case "${ARCH}" in \
        amd64) TF_SHA256="${TF_SHA256_AMD64}"; TFLINT_SHA256="${TFLINT_SHA256_AMD64}" ;; \
        arm64) TF_SHA256="${TF_SHA256_ARM64}"; TFLINT_SHA256="${TFLINT_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://releases.hashicorp.com/terraform/${TF_VERSION}/terraform_${TF_VERSION}_linux_${ARCH}.zip" -o /tmp/terraform.zip \
    && echo "${TF_SHA256}  /tmp/terraform.zip" | sha256sum -c - \
    && unzip -q /tmp/terraform.zip terraform -d /usr/local/bin \
    && unzip -q /tmp/terraform.zip LICENSE.txt -d /usr/share/licenses/terraform \
    && rm /tmp/terraform.zip \
    && curl -fsSL "https://github.com/terraform-linters/tflint/releases/download/${TFLINT_VERSION}/tflint_linux_${ARCH}.zip" -o /tmp/tflint.zip \
    && echo "${TFLINT_SHA256}  /tmp/tflint.zip" | sha256sum -c - \
    && unzip -q /tmp/tflint.zip -d /usr/local/bin \
    && rm /tmp/tflint.zip \
    && case "${ARCH}" in \
        amd64) TRIVY_ASSET="Linux-64bit"; TRIVY_SHA256="${TRIVY_SHA256_AMD64}" ;; \
        arm64) TRIVY_ASSET="Linux-ARM64"; TRIVY_SHA256="${TRIVY_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/${TRIVY_VERSION}/trivy_${TRIVY_VERSION#v}_${TRIVY_ASSET}.tar.gz" -o /tmp/trivy.tar.gz \
    && echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && mkdir -p /usr/share/licenses/trivy \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/share/licenses/trivy LICENSE \
    && rm /tmp/trivy.tar.gz \
    && case "${ARCH}" in \
        amd64) BETTERLEAKS_ASSET="x64"; BETTERLEAKS_SHA256="${BETTERLEAKS_SHA256_AMD64}" ;; \
        arm64) BETTERLEAKS_ASSET="arm64"; BETTERLEAKS_SHA256="${BETTERLEAKS_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/betterleaks_${BETTERLEAKS_VERSION}_linux_${BETTERLEAKS_ASSET}.tar.gz" -o /tmp/betterleaks.tar.gz \
    && echo "${BETTERLEAKS_SHA256}  /tmp/betterleaks.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/betterleaks.tar.gz -C /usr/local/bin betterleaks \
    && mkdir -p /usr/share/licenses/betterleaks \
    && tar -xzf /tmp/betterleaks.tar.gz -C /usr/share/licenses/betterleaks LICENSE \
    && rm /tmp/betterleaks.tar.gz \
    && UV_PYTHON_DOWNLOADS=never uv venv --quiet --python /usr/bin/python3 /opt/checkov \
    && uv pip install --quiet --no-cache --no-deps --require-hashes --python /opt/checkov/bin/python -r /tmp/checkov-requirements.txt \
    && rm /tmp/checkov-requirements.txt /usr/local/bin/uv \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
    && mkdir -p /usr/share/licenses/checkov \
    && cp /opt/checkov/lib/python3*/site-packages/checkov-"${CHECKOV_VERSION}".dist-info/licenses/LICENSE \
        /usr/share/licenses/checkov/LICENSE

# The command: the bundle `pnpm build:cli dist-cli` writes, which the release also attaches to its
# GitHub Release (the CI templates install that same file). Every dependency is inside it, so
# nothing is resolved at build time. A symlink keeps it a module: node decides ESM from the
# real path's `.mjs`.
COPY --chmod=0755 dist-cli/arkwarden-scan.mjs /usr/local/lib/arkwarden-scan/arkwarden-scan.mjs
COPY dist-cli/THIRD_PARTY_LICENSES.txt /usr/share/licenses/arkwarden-scan/THIRD_PARTY_LICENSES.txt
RUN ln -s /usr/local/lib/arkwarden-scan/arkwarden-scan.mjs /usr/local/bin/arkwarden-scan

# Fail the BUILD if any tool resolved to something other than its pin. Installers fail *open*
# (an unrecognised version argument silently yields latest), so without this the pins could
# regress to floating and nothing would say so. Whole-line matches, so a pin of 1.17.3 is not
# satisfied by 1.17.30.
RUN node --version | grep -qxF "v${NODE_VERSION}" \
    && terraform version | head -1 | grep -qxF "Terraform v${TF_VERSION}" \
    && tflint --version | head -1 | grep -qxF "TFLint version ${TFLINT_VERSION#v}" \
    && trivy --version | head -1 | grep -qxF "Version: ${TRIVY_VERSION#v}" \
    && betterleaks version | head -1 | grep -qxF "${BETTERLEAKS_VERSION}" \
    && checkov --version | tail -1 | grep -qxF "${CHECKOV_VERSION}" \
    && arkwarden-scan --version | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+'

# The command runs as an unprivileged user, and the image has no sudo and no sudoers entry.
#
# Why no sudo: the sandbox around `terraform validate` and the scanners (@arkwarden/sandbox, and
# scannerNetns.ts) runs through `sudo env ... unshare ... bash -c <a generated script>` and
# `sudo unshare --net -- setpriv ... env -i ... <scanner>`: arbitrary programs, arguments and
# environment as root, which no sudoers rule can restrict to fixed argument shapes, so offering it
# would make the user no different from root (`NOPASSWD: ALL`). Root itself is no alternative: the
# sandbox refuses to run as root (its seals could be undone from inside), so root would run the
# providers `terraform init` loads from an untrusted tree with no sandbox at all.
#
# What follows. Without `--trust-tree` the tree is someone else's code, here and anywhere: Trivy and
# Checkov (and TFLint, with `--flavor full`) run with config the engine writes, never the tree's
# own, and the native rules run; `terraform init` and `validate` do not run, so the verdict is
# inconclusive, never a pass. With `--trust-tree`, outside CI (a `docker run` on a workstation)
# they run directly in the container, as the same command does on the host. In CI, where the
# sandbox must wrap them, they run only where the container lets the user create namespaces
# itself (the sandbox's unprivileged `unshare` path) and are reported as not run elsewhere, which
# also makes the verdict inconclusive. For a full gate of a tree you do not control on a CI host,
# use the GitHub Action or the CI templates, which run on a runner user with sudo.
#
# The one thing the engine would otherwise ask sudo for at run time, its fenced data directory
# (`mkdir`, `chown`, `chmod 700` of /var/lib/arkwarden), is made here, owned by the user.
#
# Mount the tree to scan at /workspace:
# `docker run --rm -v "$PWD:/workspace" <image> /workspace`.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin arkwarden \
    && install -d -m 0700 -o arkwarden -g arkwarden /var/lib/arkwarden \
    && install -d -m 0755 -o arkwarden -g arkwarden /workspace
USER arkwarden
WORKDIR /workspace
ENTRYPOINT ["arkwarden-scan"]
