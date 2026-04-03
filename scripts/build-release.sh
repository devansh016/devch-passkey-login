#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_SLUG="$(basename "$ROOT_DIR")"

VERSION="${1:-}"
if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -nE "s/^define\( 'PASSKEY_LOGIN_VERSION', '([^']+)' \);$/\1/p" "$ROOT_DIR/devch-passkey-login.php" | head -n1)"
fi
if [[ -z "$VERSION" ]]; then
  VERSION="dev"
fi

RELEASE_NAME="${PLUGIN_SLUG}"
ZIP_NAME="${RELEASE_NAME}-${VERSION}.zip"
BUILD_DIR="$ROOT_DIR/.release-build"
mkdir -p "$BUILD_DIR"
WORK_DIR="$(mktemp -d "$BUILD_DIR/.work-XXXXXX")"
STAGE_DIR="$WORK_DIR/$RELEASE_NAME"
ZIP_PATH="$ROOT_DIR/$ZIP_NAME"

echo "Preparing release: $RELEASE_NAME"

mkdir -p "$STAGE_DIR"

cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# Copy runtime plugin files into a clean staging directory.
rsync -a "$ROOT_DIR/" "$STAGE_DIR/" \
  --delete \
  --exclude '.git/' \
  --exclude '.github/' \
  --exclude '.vscode/' \
  --exclude '.idea/' \
  --exclude '.release-build/' \
  --exclude 'node_modules/' \
  --exclude 'tests/' \
  --exclude 'tmp/' \
  --exclude '*.log' \
  --exclude '*.zip' \
  --exclude 'phpcs.xml.dist' \
  --exclude 'phpunit.xml*' \
  --exclude '.phpcs.xml*' \
  --exclude '.editorconfig' \
  --exclude '.gitignore' \
  --exclude '.gitattributes' \
  --exclude '.DS_Store' \
  --exclude 'scripts/'

# Remove hidden files/folders from staged release (WordPress.org guideline friendly).
find "$STAGE_DIR" -mindepth 1 -name '.*' -exec rm -rf {} +

# Install production dependencies only.
if [[ -f "$STAGE_DIR/composer.json" ]]; then
  if ! command -v composer >/dev/null 2>&1; then
    echo "Composer is required to build the release package." >&2
    exit 1
  fi

  (
    cd "$STAGE_DIR"
    composer install \
      --no-dev \
      --optimize-autoloader \
      --classmap-authoritative \
      --no-interaction \
      --no-progress
  )

  # Keep composer.json for distribution metadata; remove lock file from release package.
  rm -f "$STAGE_DIR/composer.lock"
fi

# Remove common development artifacts from vendor packages.
if [[ -d "$STAGE_DIR/vendor" ]]; then
  find "$STAGE_DIR/vendor" -type d \( \
    -name '.github' -o \
    -name 'test' -o -name 'tests' -o -name 'Test' -o -name 'Tests' -o \
    -name 'doc' -o -name 'docs' -o \
    -name 'example' -o -name 'examples' -o \
    -name 'benchmark' -o -name 'benchmarks' \
  \) -prune -exec rm -rf {} +

  find "$STAGE_DIR/vendor" -type f \( \
    -name 'composer.lock' -o \
    -name '.editorconfig' -o \
    -name '.gitattributes' -o \
    -name '.gitignore' -o \
    -name 'phpunit.xml' -o \
    -name 'phpunit.xml.dist' \
  \) -delete
fi

# Run hidden-file cleanup again after dependency install.
find "$STAGE_DIR" -mindepth 1 -name '.*' -exec rm -rf {} +
find "$STAGE_DIR" -name '.DS_Store' -delete

rm -f "$ZIP_PATH"
(
  cd "$WORK_DIR"
  zip -qr "$ZIP_PATH" "$RELEASE_NAME"
)

echo "Release ZIP created: $ZIP_PATH"
