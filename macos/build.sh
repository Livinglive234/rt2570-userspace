#!/bin/sh
# Build "RT2570 Wi-Fi.app" (menu bar app with rt2570d inside). Run from the repo root
# after building the daemon: cmake --build build && macos/build.sh
set -e
cd "$(dirname "$0")/.."
APP="build/RT2570 Wi-Fi.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
swiftc -O -swift-version 5 -target "$(uname -m)-apple-macos12" -o "$APP/Contents/MacOS/RT2570WiFi" macos/RT2570WiFi.swift
cp build/rt2570d "$APP/Contents/MacOS/rt2570d"
cp macos/Info.plist "$APP/Contents/Info.plist"
codesign --force --sign - "$APP/Contents/MacOS/rt2570d"
codesign --force --sign - "$APP"
echo "built $APP"
