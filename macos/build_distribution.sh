#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
VERSION="4.3.2"
ARCH="arm64"
DMG_NAME="ServerHub-${VERSION}-arm64-test.dmg"
PKG_NAME="ServerHub-${VERSION}-${ARCH}.pkg"
OUTPUT_DIR="${1:-$ROOT/.build/distribution}"
BUILD_APP="${SERVERHUB_BUILD_APP:-$ROOT/macos/build_app.sh}"
DITTO="${SERVERHUB_DITTO:-/usr/bin/ditto}"
PLUTIL="${SERVERHUB_PLUTIL:-/usr/bin/plutil}"
CODESIGN="${SERVERHUB_CODESIGN:-/usr/bin/codesign}"
HDIUTIL="${SERVERHUB_HDIUTIL:-/usr/bin/hdiutil}"
PKGBUILD="${SERVERHUB_PKGBUILD:-/usr/bin/pkgbuild}"
PRODUCTBUILD="${SERVERHUB_PRODUCTBUILD:-/usr/bin/productbuild}"
XATTR="${SERVERHUB_XATTR:-/usr/bin/xattr}"
SHASUM="${SERVERHUB_SHASUM:-/usr/bin/shasum}"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "$ARCH" ]]; then
  printf 'error: distribution builds require Apple Silicon macOS\n' >&2
  exit 2
fi
[[ -x "$BUILD_APP" ]] || { printf 'error: build script is not executable: %s\n' "$BUILD_APP" >&2; exit 2; }
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd -P)"

APP_NEW="$OUTPUT_DIR/.ServerHub.app.new"
APP_OLD="$OUTPUT_DIR/.ServerHub.app.old"
DMG_NEW="$OUTPUT_DIR/.$DMG_NAME.new"
SHA_NEW="$OUTPUT_DIR/.$DMG_NAME.sha256.new"
PKG_NEW="$OUTPUT_DIR/.$PKG_NAME.new"
PKG_SHA_NEW="$OUTPUT_DIR/.$PKG_NAME.sha256.new"
TXT_NEW="$OUTPUT_DIR/.INSTALL.txt.new"
WORK="$(mktemp -d "$OUTPUT_DIR/.serverhub-distribution.XXXXXX")"
cleanup() { rm -rf "$WORK" "$APP_NEW" "$DMG_NEW" "$SHA_NEW" "$PKG_NEW" "$PKG_SHA_NEW" "$TXT_NEW"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

archive_sha256() {
  "$SHASUM" -a 256 "$1" | cut -d ' ' -f 1
}

publish_outputs() {
  local final="$OUTPUT_DIR/ServerHub.app"
  if [[ ! -e "$final" && -d "$APP_OLD" ]]; then
    mv "$APP_OLD" "$final"
  fi
  rm -rf "$APP_NEW" "$DMG_NEW" "$SHA_NEW" "$PKG_NEW" "$PKG_SHA_NEW" "$TXT_NEW"
  "$DITTO" --norsrc --noextattr "$APP" "$APP_NEW"
  (cd "$WORK" && "$SHASUM" -a 256 "$DMG_NAME") > "$SHA_NEW"
  mv "$DMG_STAGED" "$DMG_NEW"
  (cd "$WORK" && "$SHASUM" -a 256 "$PKG_NAME") > "$PKG_SHA_NEW"
  mv "$PKG_STAGED" "$PKG_NEW"
  cp "$INSTALL_TEXT" "$TXT_NEW"
  rm -rf "$APP_OLD"
  [[ -e "$final" ]] && mv "$final" "$APP_OLD"
  if ! mv "$APP_NEW" "$final"; then
    [[ ! -d "$APP_OLD" ]] || mv "$APP_OLD" "$final"
    printf 'error: could not move the new ServerHub.app into place\n' >&2
    return 1
  fi
  rm -rf "$APP_OLD"
  mv -f "$DMG_NEW" "$OUTPUT_DIR/$DMG_NAME"
  mv -f "$SHA_NEW" "$OUTPUT_DIR/$DMG_NAME.sha256"
  mv -f "$PKG_NEW" "$OUTPUT_DIR/$PKG_NAME"
  mv -f "$PKG_SHA_NEW" "$OUTPUT_DIR/$PKG_NAME.sha256"
  mv -f "$TXT_NEW" "$OUTPUT_DIR/INSTALL.txt"
}

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
printf 'Building serverhub-rs (%s)...\n' "$ARCH"
cargo build --release --manifest-path "$ROOT/rust/Cargo.toml"
RUST_BIN="$ROOT/rust/target/release/serverhub-rs"
[[ -x "$RUST_BIN" ]] || { printf 'error: serverhub-rs binary missing: %s\n' "$RUST_BIN" >&2; exit 2; }

INSTALL_ROOT="$WORK/install"
APP="$INSTALL_ROOT/ServerHub.app"
RUNTIME="$APP/Contents/Resources/ServerHubRuntime"
mkdir -p "$INSTALL_ROOT"

printf 'Building native application bundle...\n'
SERVERHUB_BUILD_DIR="$WORK/native-build" "$BUILD_APP" "$APP"
mkdir -p "$RUNTIME"
rm -f "$APP/Contents/Resources/install-root.txt"
"$PLUTIL" -replace CFBundleShortVersionString -string "$VERSION" "$APP/Contents/Info.plist"
"$PLUTIL" -replace CFBundleVersion -string "$VERSION" "$APP/Contents/Info.plist"

cp "$RUST_BIN" "$RUNTIME/serverhub-rs"
chmod 755 "$RUNTIME/serverhub-rs"
for path in static templates services.yaml.example; do
  [[ -e "$ROOT/$path" ]] || { printf 'error: missing runtime input: %s\n' "$path" >&2; exit 2; }
  "$DITTO" --norsrc --noextattr "$ROOT/$path" "$RUNTIME/$path"
done
find "$RUNTIME" -name '.DS_Store' -delete

"$XATTR" -cr "$APP"
"$CODESIGN" --force --deep --sign - "$APP"
"$CODESIGN" --verify --deep --strict "$APP"

INSTALL_TEXT="$WORK/INSTALL.txt"
cat > "$INSTALL_TEXT" <<'TXT'
ServerHub 4.3.2 Apple Silicon 测试版 / Test Build

要求 / Requirements: Apple Silicon Mac, macOS 13 or newer.
安装 / Install: 将 ServerHub.app 拖入 Applications，然后启动。
首次打开 / First open: 此测试版未经过 Apple 公证。请右键点按应用并选择“打开”；
或在“系统设置 → 隐私与安全性”中允许打开。
数据 / Data: 配置与密钥保存在 ~/Library/Application Support/ServerHub。
TXT

DMG_ROOT="$WORK/dmg-root"
mkdir -p "$DMG_ROOT"
"$DITTO" --norsrc --noextattr "$APP" "$DMG_ROOT/ServerHub.app"
cp "$INSTALL_TEXT" "$DMG_ROOT/安装说明-INSTALL.txt"
ln -s /Applications "$DMG_ROOT/Applications"
DMG_STAGED="$WORK/$DMG_NAME"
"$HDIUTIL" create -quiet -volname "ServerHub $VERSION" -srcfolder "$DMG_ROOT" \
  -ov -format UDZO "$DMG_STAGED"

PKG_ROOT="$WORK/pkg-root"
PKG_SCRIPTS="$WORK/pkg-scripts"
PKG_RESOURCES="$WORK/pkg-resources"
mkdir -p "$PKG_ROOT" "$PKG_SCRIPTS" "$PKG_RESOURCES"
"$DITTO" --norsrc --noextattr "$APP" "$PKG_ROOT/ServerHub.app"
chmod -R u+rwX,go+rX "$PKG_ROOT/ServerHub.app"

COMPONENT_PLIST="$WORK/component.plist"
cat > "$COMPONENT_PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <dict>
    <key>BundleHasStrictIdentifier</key>
    <true/>
    <key>BundleIsRelocatable</key>
    <false/>
    <key>BundleIsVersionChecked</key>
    <true/>
    <key>BundleOverwriteAction</key>
    <string>upgrade</string>
    <key>RootRelativeBundlePath</key>
    <string>ServerHub.app</string>
  </dict>
</array>
</plist>
PLIST

cat > "$PKG_SCRIPTS/preinstall" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
pkill -x ServerHub 2>/dev/null || true
sleep 0.3 || true
rm -rf /Applications/ServerHub.app
exit 0
SH
chmod 755 "$PKG_SCRIPTS/preinstall"

cat > "$PKG_SCRIPTS/postinstall" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ -d /Applications/ServerHub.app ]]; then
  chmod -R u+rwX,go+rX /Applications/ServerHub.app
  xattr -dr com.apple.quarantine /Applications/ServerHub.app 2>/dev/null || true
fi
exit 0
SH
chmod 755 "$PKG_SCRIPTS/postinstall"

cat > "$PKG_RESOURCES/welcome.txt" <<TXT
ServerHub ${VERSION} (Apple Silicon macOS)

将安装自包含的 ServerHub.app（内置纯 Rust 后端 serverhub-rs 与 Web 静态资源）到 /Applications/ServerHub.app。
Installs self-contained ServerHub.app (with bundled serverhub-rs and Web SPA assets) to /Applications/ServerHub.app.

要求 / Requirements: Apple Silicon Mac, macOS 13.0 or newer.
数据目录 / State & Config: ~/Library/Application Support/ServerHub
TXT

COMPONENT_PKG="$WORK/ServerHub-component.pkg"
"$PKGBUILD" \
  --root "$PKG_ROOT" \
  --component-plist "$COMPONENT_PLIST" \
  --scripts "$PKG_SCRIPTS" \
  --identifier "local.serverhub.app" \
  --version "$VERSION" \
  --install-location "/Applications" \
  "$COMPONENT_PKG"

DIST_XML="$WORK/distribution.xml"
cat > "$DIST_XML" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>ServerHub ${VERSION}</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
  <domains enable_localSystem="true"/>
  <volume-check>
    <allowed-os-versions>
      <os-version min="13.0"/>
    </allowed-os-versions>
  </volume-check>
  <welcome file="welcome.txt" mime-type="text/plain"/>
  <choices-outline>
    <line choice="default">
      <line choice="local.serverhub.app"/>
    </line>
  </choices-outline>
  <choice id="default"/>
  <choice id="local.serverhub.app" visible="false">
    <pkg-ref id="local.serverhub.app"/>
  </choice>
  <pkg-ref id="local.serverhub.app" version="${VERSION}" onConclusion="none">ServerHub-component.pkg</pkg-ref>
</installer-gui-script>
XML

PKG_STAGED="$WORK/$PKG_NAME"
"$PRODUCTBUILD" \
  --distribution "$DIST_XML" \
  --package-path "$WORK" \
  --resources "$PKG_RESOURCES" \
  "$PKG_STAGED"

publish_outputs
printf 'Built %s\n' "$OUTPUT_DIR/$DMG_NAME"
printf 'SHA-256 %s\n' "$(archive_sha256 "$OUTPUT_DIR/$DMG_NAME")"
printf 'Built %s\n' "$OUTPUT_DIR/$PKG_NAME"
printf 'SHA-256 %s\n' "$(archive_sha256 "$OUTPUT_DIR/$PKG_NAME")"
