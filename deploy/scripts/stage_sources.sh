#!/usr/bin/env bash
# Copies the sources of this checkout into deploy/src_build, the build context of the benchmark gateway image.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${ROOT_DIR}/.." && pwd)"
TARGET_DIR="${ROOT_DIR}/src_build"

if [ ! -d "${REPO_ROOT}/src/Autheris.Api" ]; then
    echo "[stage_sources] ERROR: ${REPO_ROOT} is not an Autheris checkout." >&2
    exit 1
fi

# Staged anew on every run, so that the image never contains an older state of the sources.
rm -rf "${TARGET_DIR}"
mkdir -p "${TARGET_DIR}"
tar -C "${REPO_ROOT}" --exclude='bin' --exclude='obj' -cf - src Directory.Build.props NuGet.config global.json | tar -C "${TARGET_DIR}" -xf -

echo "[stage_sources] Staged the sources of ${REPO_ROOT} in ${TARGET_DIR}."
