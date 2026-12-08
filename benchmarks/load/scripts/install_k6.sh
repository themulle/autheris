#!/usr/bin/env bash
# Installs a pinned k6 release (linux-amd64) into a target directory. The tarball is verified against a pinned
# sha256 before it is extracted; any mismatch fails the install.
# Usage: install_k6.sh [target-bin-dir]   (default: $HOME/.local/bin)
set -euo pipefail

K6_VERSION="1.0.0"
K6_SHA256="5eb2236bc76a3c5cced12aaf0fd76c4b1ceac5ea040c70388a3d272b46595b59"
K6_URL="https://github.com/grafana/k6/releases/download/v${K6_VERSION}/k6-v${K6_VERSION}-linux-amd64.tar.gz"

TARGET="${1:-${HOME}/.local/bin}"
[ -n "${K6_SHA256}" ] || { echo "ERROR: no pinned sha256" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${WORK}/k6.tar.gz" "${K6_URL}"
echo "${K6_SHA256}  ${WORK}/k6.tar.gz" | sha256sum -c - >/dev/null || { echo "ERROR: k6 checksum mismatch" >&2; exit 1; }

tar -xzf "${WORK}/k6.tar.gz" -C "${WORK}" --strip-components=1 "k6-v${K6_VERSION}-linux-amd64/k6"
mkdir -p "${TARGET}"
install -m 0755 "${WORK}/k6" "${TARGET}/k6"
"${TARGET}/k6" version
