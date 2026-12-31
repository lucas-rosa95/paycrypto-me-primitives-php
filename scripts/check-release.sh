#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/php-images.sh

# Mechanical checks complement the required human architectural review.
canonical=docs/canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md
test -s "$canonical"
test -s LICENSE
grep -Fq "./$canonical" README.md
python3 scripts/check-doc-links.py

# Ensure Dockerfile's fallback ARG PHP_IMAGE stays synchronized with scripts/php-images.sh.
expected_php_image=$(php_image "$DEV_PHP_VERSION")
dockerfile_php_image=$(sed -n 's/^ARG PHP_IMAGE=//p' Dockerfile)
if [[ -z "$dockerfile_php_image" || "$dockerfile_php_image" != "$expected_php_image" ]]; then
    echo "Dockerfile ARG PHP_IMAGE ($dockerfile_php_image) does not match scripts/php-images.sh DEV_PHP_VERSION=$DEV_PHP_VERSION ($expected_php_image)." >&2
    exit 1
fi

# Warn (or fail in CI) if .gitattributes has uncommitted changes because git archive reads HEAD.
if [[ -n "$(git status --porcelain -- .gitattributes)" ]]; then
    if [[ "${CI:-}" == "true" ]]; then
        echo 'Uncommitted changes in .gitattributes are not allowed in CI (git archive inspects HEAD).' >&2
        exit 1
    fi
    echo 'Warning: .gitattributes has uncommitted changes; git archive HEAD validates committed attributes only.' >&2
fi

# Validate the actual Git archive with a strict positive allowlist.
archive_list=$(git archive HEAD | tar -tf -)
for required in composer.json LICENSE README.md "$canonical"; do
    grep -Fxq "$required" <<< "$archive_list"
done

allowed_pattern='^(composer\.json|LICENSE|README\.md|src(/.*)?|docs(/|/README\.md|/GUIDE-RELEASE\.md|/canonicals(/.*)?|/specifications(/.*)?|/protocols(/.*)?)?)$'
disallowed=$(grep -Ev "$allowed_pattern" <<< "$archive_list" || true)
if [[ -n "$disallowed" ]]; then
    echo 'Unexpected or development files leaked into the release archive:' >&2
    printf '%s\n' "$disallowed" >&2
    exit 1
fi
if grep -Eq '(^|/)\.' <<< "$archive_list"; then
    echo 'Dotfiles leaked into the release archive.' >&2
    exit 1
fi
if ! grep -Eq '^src/.*\.php$' <<< "$archive_list"; then
    echo 'Release archive contains no PHP source files under src/.' >&2
    exit 1
fi

# Extract git archive HEAD and fail on any broken symlink.
archive_tmp=$(mktemp -d)
trap 'rm -rf "$archive_tmp"' EXIT
git archive HEAD | tar -xf - -C "$archive_tmp"
broken_symlinks=$(find "$archive_tmp" -type l ! -exec test -e {} \; -print)
if [[ -n "$broken_symlinks" ]]; then
    echo 'Broken symlinks found in the release archive:' >&2
    printf '%s\n' "$broken_symlinks" >&2
    exit 1
fi

echo 'Documentation references, Dockerfile image pin, and Git distribution archive verified.'
