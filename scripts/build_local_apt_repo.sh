#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APT_REPO="${ROOT_DIR}/dist/aptrepo"

bash "${ROOT_DIR}/scripts/build_deb.sh" >/dev/null
mkdir -p "${APT_REPO}"
cp "${ROOT_DIR}"/dist/seraphim-audit_*_all.deb "${APT_REPO}/"

(
  cd "${APT_REPO}"
  if command -v dpkg-scanpackages >/dev/null 2>&1; then
    dpkg-scanpackages . /dev/null > Packages
  else
    echo "dpkg-scanpackages tidak ditemukan. Install dpkg-dev untuk membuat repo APT." >&2
    exit 1
  fi
  gzip -9c Packages > Packages.gz
)

echo "${APT_REPO}"

