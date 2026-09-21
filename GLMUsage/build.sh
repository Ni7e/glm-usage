#!/bin/bash
# Build GLMUsage.app (ad-hoc signed, no external dependencies).
set -euo pipefail
cd "$(dirname "$0")"

APP="dist/GLMUsage.app"
mkdir -p "$APP/Contents/MacOS"

cp Resources/Info.plist "$APP/Contents/Info.plist"

swiftc -O -swift-version 5 \
  -target arm64-apple-macos13.0 \
  Sources/main.swift \
  -o "$APP/Contents/MacOS/GLMUsage"

codesign --force --sign - "$APP" 2>/dev/null
echo "Built $APP"
