#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.1.0-beta.1}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PROJECT="$ROOT_DIR/GortControl/GortControl.xcodeproj"
DERIVED_DATA="${DERIVED_DATA:-/tmp/gort-release-derived}"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$DIST_DIR/dmg-stage"
RW_DMG="$DIST_DIR/GortControl-${VERSION}-rw.dmg"
OUT_DMG="$DIST_DIR/GortControl-${VERSION}.dmg"
VOL_NAME="GORT Control ${VERSION}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"

echo "==> Building Release (arm64 + x86_64) for GortControl & gortctl..."
xcodebuild \
  -project "$PROJECT" \
  -scheme GortControl \
  -configuration Release \
  -derivedDataPath "$DERIVED_DATA" \
  ONLY_ACTIVE_ARCH=NO \
  ARCHS="arm64 x86_64" \
  build | tail -n 10

xcodebuild \
  -project "$PROJECT" \
  -scheme gortctl \
  -configuration Release \
  -derivedDataPath "$DERIVED_DATA" \
  ONLY_ACTIVE_ARCH=NO \
  ARCHS="arm64 x86_64" \
  build | tail -n 10

PRODUCTS="$DERIVED_DATA/Build/Products/Release"
APP_SRC="$PRODUCTS/GortControl.app"
HELPER_SRC="$PRODUCTS/GortMenuHelper.app"
CLI_SRC="$PRODUCTS/gortctl"

for path in "$APP_SRC" "$HELPER_SRC" "$CLI_SRC"; do
  if [[ ! -e "$path" ]]; then
    echo "error: missing build product: $path" >&2
    exit 1
  fi
done

echo "==> Staging DMG contents in $STAGE_DIR..."
rm -rf "$STAGE_DIR" "$RW_DMG" "$OUT_DMG" "$OUT_DMG.sha256"
mkdir -p "$STAGE_DIR" "$DIST_DIR"

cp -R "$APP_SRC" "$STAGE_DIR/GortControl.app"
mkdir -p "$STAGE_DIR/GortControl.app/Contents/Library/LoginItems"
cp -R "$HELPER_SRC" "$STAGE_DIR/GortControl.app/Contents/Library/LoginItems/GortMenuHelper.app"
cp "$CLI_SRC" "$STAGE_DIR/gortctl"
chmod 755 "$STAGE_DIR/gortctl"
ln -s /Applications "$STAGE_DIR/Applications"

cat > "$STAGE_DIR/README.txt" <<EOF
GORT Control ${VERSION}
=======================

Independent, open-source monitor and control stack for the B810i iSCSI SAN.

Contents
--------
- GortControl.app   macOS SwiftUI dashboard (with embedded GortMenuHelper.app)
- gortctl           Command-line inspection & discovery tool

Installation
------------
1. Drag GortControl.app onto Applications.
2. This beta build is ad-hoc signed (no Apple Developer ID certificate).
   If macOS Gatekeeper blocks launch after downloading, run:

     xattr -cr /Applications/GortControl.app

   (or open System Settings -> Privacy & Security -> Open Anyway).

3. Optional CLI install:

     sudo install -m 755 gortctl /usr/local/bin/gortctl
     xattr -cr /usr/local/bin/gortctl
     gortctl status --demo

Requirements
------------
- macOS 26.0 or later (Apple Silicon or Intel)
- Read-only mode is enabled by default; writes require explicit opt-in.
EOF

echo "==> Re-signing embedded helper, app bundle, and CLI (identity: $SIGN_IDENTITY)..."
TMP_ENT="$(mktemp -d /tmp/gort-ent.XXXXXX)"
trap 'rm -rf "$TMP_ENT"' EXIT

extract_clean_entitlements() {
  local target="$1"
  local plist="$2"
  codesign -d --entitlements - --xml "$target" > "$plist" 2>/dev/null || true
  if [[ -s "$plist" ]]; then
    /usr/libexec/PlistBuddy -c "Delete :com.apple.security.get-task-allow" "$plist" 2>/dev/null || true
  fi
}

HELPER_DST="$STAGE_DIR/GortControl.app/Contents/Library/LoginItems/GortMenuHelper.app"
APP_DST="$STAGE_DIR/GortControl.app"

extract_clean_entitlements "$HELPER_SRC" "$TMP_ENT/helper.plist"
extract_clean_entitlements "$APP_SRC" "$TMP_ENT/app.plist"

if [[ -s "$TMP_ENT/helper.plist" ]]; then
  codesign --force --sign "$SIGN_IDENTITY" --entitlements "$TMP_ENT/helper.plist" "$HELPER_DST"
else
  codesign --force --sign "$SIGN_IDENTITY" "$HELPER_DST"
fi

if [[ -s "$TMP_ENT/app.plist" ]]; then
  codesign --force --sign "$SIGN_IDENTITY" --entitlements "$TMP_ENT/app.plist" "$APP_DST"
else
  codesign --force --sign "$SIGN_IDENTITY" "$APP_DST"
fi

codesign --force --sign "$SIGN_IDENTITY" "$STAGE_DIR/gortctl"

codesign --verify --deep --strict --verbose=2 "$APP_DST"
codesign --verify --strict --verbose=2 "$STAGE_DIR/gortctl"

echo "==> Creating DMG..."
hdiutil create \
  -volname "$VOL_NAME" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDRW \
  "$RW_DMG" >/dev/null

# Best-effort Finder window layout (non-fatal in headless environments).
if MOUNT_INFO="$(hdiutil attach -readwrite -noverify -noautoopen "$RW_DMG" 2>/dev/null)"; then
  MOUNT_DEV="$(echo "$MOUNT_INFO" | awk '/\/Volumes\// {print $1; exit}')"
  MOUNT_DIR="$(echo "$MOUNT_INFO" | sed -n 's/.*\(\/Volumes\/.*\)/\1/p' | head -n 1)"
  if [[ -n "$MOUNT_DIR" ]]; then
    osascript <<APPLESCRIPT >/dev/null 2>&1 || true
tell application "Finder"
  tell disk "$VOL_NAME"
    open
    set current view of container window to icon view
    set toolbar visible of container window to false
    set statusbar visible of container window to false
    set the bounds of container window to {200, 140, 820, 520}
    set viewOptions to the icon view options of container window
    set arrangement of viewOptions to not arranged
    set icon size of viewOptions to 96
    set position of item "GortControl.app" of container window to {165, 165}
    set position of item "Applications" of container window to {455, 165}
    set position of item "gortctl" of container window to {165, 315}
    set position of item "README.txt" of container window to {455, 315}
    close
    open
    update without registering applications
    delay 1
  end tell
end tell
APPLESCRIPT
    sync
    hdiutil detach "$MOUNT_DEV" -quiet || hdiutil detach "$MOUNT_DIR" -force -quiet || true
  fi
fi

hdiutil convert "$RW_DMG" -format UDZO -imagekey zlib-level=9 -ov -o "$OUT_DMG" >/dev/null
rm -f "$RW_DMG"

echo "==> Verifying DMG..."
hdiutil verify "$OUT_DMG"
(cd "$DIST_DIR" && shasum -a 256 "$(basename "$OUT_DMG")" > "$(basename "$OUT_DMG").sha256")

echo "==> Done:"
ls -lh "$OUT_DMG" "$OUT_DMG.sha256"
cat "$OUT_DMG.sha256"
