#!/usr/bin/env bash
# Project-local Gradle launcher.
#
# Homebrew's openjdk@21 is keg-only: it is not on PATH and does not register with
# /usr/libexec/java_home, so bare `./gradlew` cannot find a JVM to start itself
# (macOS /usr/bin/java is a stub that just prints "Unable to locate a Java Runtime").
# This script pins JAVA_HOME for the launcher without touching your shell profile.
#
# Usage:  ./build.sh shadowJar
#         ./build.sh clean build
#         ./build.sh jarPath
set -euo pipefail

CANDIDATES=(
  "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
  "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home"
  "/usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
)

if [[ -z "${JAVA_HOME:-}" || ! -x "${JAVA_HOME:-}/bin/javac" ]]; then
  for c in "${CANDIDATES[@]}"; do
    if [[ -x "$c/bin/javac" ]]; then
      export JAVA_HOME="$c"
      break
    fi
  done
fi

if [[ -z "${JAVA_HOME:-}" || ! -x "$JAVA_HOME/bin/javac" ]]; then
  echo "error: no JDK 21 found. Install one with:" >&2
  echo "  brew install openjdk@21" >&2
  exit 1
fi

cd "$(dirname "$0")"
exec ./gradlew "$@"
