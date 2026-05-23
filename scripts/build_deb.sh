#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 - <<'PY'
from seraphim_audit import __version__
print(__version__)
PY
)"
PKG_NAME="seraphim-audit"
TMP_PARENT="$(mktemp -d "${TMPDIR:-/tmp}/${PKG_NAME}.XXXXXX")"
BUILD_ROOT="${TMP_PARENT}/${PKG_NAME}_${VERSION}_all"
DIST_DIR="${ROOT_DIR}/dist"
trap 'rm -rf "${TMP_PARENT}"' EXIT

mkdir -p "${BUILD_ROOT}/DEBIAN"
mkdir -p "${BUILD_ROOT}/usr/bin"
mkdir -p "${BUILD_ROOT}/usr/lib/${PKG_NAME}"
mkdir -p "${BUILD_ROOT}/usr/share/doc/${PKG_NAME}"

cp -r "${ROOT_DIR}/seraphim_audit" "${BUILD_ROOT}/usr/lib/${PKG_NAME}/"
find "${BUILD_ROOT}/usr/lib/${PKG_NAME}" -type d -name __pycache__ -prune -exec rm -rf {} +
find "${BUILD_ROOT}/usr/lib/${PKG_NAME}" -type f -name '*.pyc' -delete
cp "${ROOT_DIR}/README.md" "${BUILD_ROOT}/usr/share/doc/${PKG_NAME}/README.md"
cp "${ROOT_DIR}/LICENSE" "${BUILD_ROOT}/usr/share/doc/${PKG_NAME}/copyright"
cp "${ROOT_DIR}/SECURITY.md" "${BUILD_ROOT}/usr/share/doc/${PKG_NAME}/SECURITY.md"
cp "${ROOT_DIR}/CHANGELOG.md" "${BUILD_ROOT}/usr/share/doc/${PKG_NAME}/CHANGELOG.md"

cat > "${BUILD_ROOT}/usr/bin/${PKG_NAME}" <<'SH'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/usr/lib/seraphim-audit")
from seraphim_audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
SH
chmod 0755 "${BUILD_ROOT}/usr/bin/${PKG_NAME}"

cat > "${BUILD_ROOT}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.10)
Maintainer: Barik (seraphimhub)
Homepage: https://github.com/seraphimhub/seraphim-audit
Description: Authorized non-destructive website security audit CLI
 Seraphim Audit checks DNS, TLS, HTTP security headers, cookies, CORS,
 HTML forms, mixed content, passive secret-pattern exposure, and produces
 text, JSON, or Markdown reports for defensive security work.
EOF

chmod 0755 "${BUILD_ROOT}/DEBIAN"
chmod 0644 "${BUILD_ROOT}/DEBIAN/control"
find "${BUILD_ROOT}" -type d -exec chmod 0755 {} +
find "${BUILD_ROOT}/usr/lib/${PKG_NAME}" -type f -exec chmod 0644 {} +
find "${BUILD_ROOT}/usr/share/doc/${PKG_NAME}" -type f -exec chmod 0644 {} +
chmod 0755 "${BUILD_ROOT}/usr/bin/${PKG_NAME}"

mkdir -p "${DIST_DIR}"
dpkg-deb --build --root-owner-group "${BUILD_ROOT}" "${DIST_DIR}/${PKG_NAME}_${VERSION}_all.deb"
echo "${DIST_DIR}/${PKG_NAME}_${VERSION}_all.deb"
