# ArkWarden Scan toolchain image: Node and the scanners ArkWarden Scan runs (Terraform,
# TFLint, Trivy, Checkov), each at a pinned version.
#
# CI builds this image (.github/workflows/docker.yml) so the version assertion at the end
# runs on every change to its inputs. Nothing pushes or publishes it.
#
# Pinned by digest (the :26.04 tag is for humans, the @sha256 is the authoritative pin) so a
# re-tagged or compromised upstream image cannot be substituted. Bump both together:
# `docker buildx imagetools inspect ubuntu:26.04` (or the Docker Hub tags API).
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

ENV DEBIAN_FRONTEND=noninteractive

# What the installers below and the scanners need, and nothing else: curl, unzip and xz-utils
# fetch and unpack the release assets, python3 runs Checkov, and git is what `terraform init`
# uses for git module sources and what a scan compares a base ref with.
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
    && UV_PYTHON_DOWNLOADS=never uv venv --quiet --python /usr/bin/python3 /opt/checkov \
    && uv pip install --quiet --no-cache --no-deps --require-hashes --python /opt/checkov/bin/python -r /tmp/checkov-requirements.txt \
    && rm /tmp/checkov-requirements.txt /usr/local/bin/uv \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
    && mkdir -p /usr/share/licenses/checkov \
    && cp /opt/checkov/lib/python3*/site-packages/checkov-"${CHECKOV_VERSION}".dist-info/licenses/LICENSE \
        /usr/share/licenses/checkov/LICENSE

# Fail the BUILD if any tool resolved to something other than its pin. Installers fail *open*
# (an unrecognised version argument silently yields latest), so without this the pins could
# regress to floating and nothing would say so. Whole-line matches, so a pin of 1.17.3 is not
# satisfied by 1.17.30.
RUN node --version | grep -qxF "v${NODE_VERSION}" \
    && terraform version | head -1 | grep -qxF "Terraform v${TF_VERSION}" \
    && tflint --version | head -1 | grep -qxF "TFLint version ${TFLINT_VERSION#v}" \
    && trivy --version | head -1 | grep -qxF "Version: ${TRIVY_VERSION#v}" \
    && checkov --version | tail -1 | grep -qxF "${CHECKOV_VERSION}"
