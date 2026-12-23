#!/usr/bin/env sh
# Lightweight Gradle bootstrapper. Downloads the pinned distribution on first run.
set -eu
APP_HOME=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GRADLE_VERSION="8.9"
DIST_DIR="${GRADLE_USER_HOME:-$HOME/.gradle}/wrapper/dists/gradle-${GRADLE_VERSION}-bin/local"
GRADLE_BIN="$DIST_DIR/gradle-${GRADLE_VERSION}/bin/gradle"
if [ ! -x "$GRADLE_BIN" ]; then
  mkdir -p "$DIST_DIR"
  ZIP="$DIST_DIR/gradle-${GRADLE_VERSION}-bin.zip"
  if command -v curl >/dev/null 2>&1; then
    [ -f "$ZIP" ] || curl -fL "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" -o "$ZIP"
    [ -f "$ZIP.sha256" ] || curl -fL "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip.sha256" -o "$ZIP.sha256"
  elif command -v wget >/dev/null 2>&1; then
    [ -f "$ZIP" ] || wget -O "$ZIP" "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip"
    [ -f "$ZIP.sha256" ] || wget -O "$ZIP.sha256" "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip.sha256"
  else echo "curl or wget is required to download Gradle ${GRADLE_VERSION}" >&2; exit 1; fi
  if command -v sha256sum >/dev/null 2>&1; then
    EXPECTED=$(awk '{print $1}' "$ZIP.sha256")
    ACTUAL=$(sha256sum "$ZIP" | awk '{print $1}')
    [ "$EXPECTED" = "$ACTUAL" ] || { echo "Gradle distribution SHA-256 mismatch" >&2; exit 1; }
  else
    echo "sha256sum is required to verify the Gradle distribution." >&2
    exit 1
  fi
  unzip -q -o "$ZIP" -d "$DIST_DIR"
fi
exec "$GRADLE_BIN" -p "$APP_HOME" "$@"
