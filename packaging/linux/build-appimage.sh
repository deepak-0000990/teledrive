#!/usr/bin/env bash
set -euo pipefail

# Build a Linux AppDir (and AppImage if `appimagetool` is installed) for Tele2Drive-RS CLI.
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
APP_DIR="${ROOT_DIR}/dist/Tele2Drive-RS.AppDir"

cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release -p tele2drive-cli

rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/usr/bin" "${APP_DIR}/usr/share/applications"
cp "${ROOT_DIR}/target/release/tele2drive" "${APP_DIR}/usr/bin/tele2drive"
cp "${ROOT_DIR}/packaging/linux/tele2drive.desktop" "${APP_DIR}/tele2drive.desktop"
cp "${ROOT_DIR}/packaging/linux/tele2drive.desktop" "${APP_DIR}/usr/share/applications/"

cat > "${APP_DIR}/AppRun" <<'EOF'
#!/usr/bin/env sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/tele2drive" "$@"
EOF
chmod +x "${APP_DIR}/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  appimagetool "${APP_DIR}" "${ROOT_DIR}/dist/Tele2Drive-RS-x86_64.AppImage"
  echo "Built ${ROOT_DIR}/dist/Tele2Drive-RS-x86_64.AppImage"
else
  echo "Prepared AppDir at ${APP_DIR} (install appimagetool to pack into .AppImage)"
fi
