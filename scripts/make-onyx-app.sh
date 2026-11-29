#!/bin/bash
# Build ONYX.app — a clickable macOS launcher for ARTEX.
#
#   scripts/make-onyx-app.sh [DEST_DIR]
#
# Produces <DEST_DIR>/ONYX.app (default: ~/Desktop) — a double-clickable app with the
# ONYX gem icon that opens this checkout's ./artex.command launcher in Terminal. The
# launcher's absolute path is baked in from wherever this repo is checked out, so the
# app keeps working after you move it to the Dock or /Applications.
#
# macOS only. Uses the system tools sips + iconutil (no Pillow/Python needed) and the
# committed icon art at scripts/onyx/onyx.png. To change the artwork, edit/rerun
# scripts/onyx/make-icon.py (needs Pillow) to regenerate that PNG, then run this again.
#
# The app is a convenience shortcut and is intentionally NOT committed to the repo.
set -eu

[ "$(uname -s)" = "Darwin" ] || { echo "ONYX.app is a macOS launcher; this builder only runs on macOS." >&2; exit 1; }

case "${1:-}" in
	-h|--help) awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"; exit 0 ;;
esac

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
PNG="$REPO_ROOT/scripts/onyx/onyx.png"
LAUNCHER="$REPO_ROOT/artex.command"
DEST="${1:-$HOME/Desktop}"
APP="$DEST/ONYX.app"

[ -f "$PNG" ] || { echo "icon art not found: $PNG" >&2; exit 1; }
[ -f "$LAUNCHER" ] || echo "note: launcher $LAUNCHER not present yet — the app will point at it anyway." >&2
command -v sips >/dev/null && command -v iconutil >/dev/null || { echo "need sips + iconutil (macOS)." >&2; exit 1; }
mkdir -p "$DEST"

# --- icon: PNG -> .iconset -> .icns ------------------------------------------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
ISET="$TMP/onyx.iconset"; mkdir -p "$ISET"
mk(){ sips -z "$1" "$1" "$PNG" --out "$ISET/$2" >/dev/null; }
mk 16  icon_16x16.png
mk 32  icon_16x16@2x.png
mk 32  icon_32x32.png
mk 64  icon_32x32@2x.png
mk 128 icon_128x128.png
mk 256 icon_128x128@2x.png
mk 256 icon_256x256.png
mk 512 icon_256x256@2x.png
mk 512 icon_512x512.png
cp "$PNG" "$ISET/icon_512x512@2x.png"
iconutil -c icns "$ISET" -o "$TMP/onyx.icns"

# --- bundle ------------------------------------------------------------------
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$TMP/onyx.icns" "$APP/Contents/Resources/onyx.icns"

cat > "$APP/Contents/MacOS/onyx" <<SH
#!/bin/bash
LAUNCHER="$LAUNCHER"
if [ -x "\$LAUNCHER" ]; then
	open "\$LAUNCHER"
else
	osascript -e 'display alert "ONYX" message "The ARTEX launcher was not found at $LAUNCHER. Has the project folder moved or been renamed?" as critical'
fi
SH
chmod +x "$APP/Contents/MacOS/onyx"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key><string>ONYX</string>
	<key>CFBundleDisplayName</key><string>ONYX</string>
	<key>CFBundleExecutable</key><string>onyx</string>
	<key>CFBundleIconFile</key><string>onyx</string>
	<key>CFBundleIdentifier</key><string>ai.plts.onyx.launcher</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>1.0</string>
	<key>CFBundleVersion</key><string>1</string>
	<key>LSMinimumSystemVersion</key><string>11.0</string>
	<key>NSHighResolutionCapable</key><true/>
	<key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
</dict>
</plist>
PLIST

printf 'APPL????' > "$APP/Contents/PkgInfo"
touch "$APP"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP" 2>/dev/null || true

echo "Built: $APP"
echo "It launches: $LAUNCHER"
echo "First run: right-click -> Open (unsigned app) once, then double-click as usual."
