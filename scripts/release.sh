#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/php-images.sh

usage() {
    echo 'Usage: bash scripts/release.sh -v X.Y.Z [--git] [--dry-run]'
    echo 'Default: validate only. --git creates an annotated tag locally (never pushes).'
}
version=''
tag_release=0
dry_run=0
while (($#)); do
    case "$1" in
        -v) version="${2:?Missing version}"; shift 2 ;;
        --git) tag_release=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { usage >&2; exit 1; }
test -z "$(git status --porcelain)" || { echo 'Commit all changes before releasing.' >&2; exit 1; }
branch=$(git symbolic-ref --quiet --short HEAD)
[[ "$branch" == main ]] || { echo 'Release must run from main.' >&2; exit 1; }
if git show-ref --verify --quiet "refs/tags/v$version"; then
    echo "Tag v$version already exists." >&2
    exit 1
fi
revision=$(git rev-parse HEAD)
echo "Release v$version from $branch at $revision"
if ((dry_run)); then
    echo "Would verify mirror policy, docs/archive, and run Composer CI + --no-dev dist consumer smoke in isolated PHP ${PHP_VERSIONS[*]} containers."
    ((tag_release == 0)) || echo "Would create annotated tag v$version locally (push manually: git push --atomic upstream main \"refs/tags/v$version\")."
    exit 0
fi
python3 scripts/test-mirror-gitlab.py
bash scripts/check-release.sh

# Each runtime gets its own checkout/vendor tree; validation never changes the
# developer's installed dependencies or creates root-owned files in the repo.
release_tmp=$(mktemp -d /tmp/primitives-release.XXXXXX)
built_images=()
cleanup() {
    local img
    for img in "${built_images[@]}"; do
        docker image rm -f "$img" >/dev/null 2>&1 || true
    done
    rm -rf "$release_tmp"
}
trap cleanup EXIT

for php_version in "${PHP_VERSIONS[@]}"; do
    checkout="$release_tmp/php-$php_version"
    image_tag="paycrypto-me-primitives:release-$php_version"
    # A checkout preserves modes and symlinks and includes test tooling excluded
    # from distribution archives. Build only the revision that will be tagged.
    git clone --quiet --local --no-hardlinks . "$checkout"
    git -C "$checkout" checkout --quiet --detach "$revision"
    docker build --build-arg "PHP_IMAGE=$(php_image "$php_version")" \
        -t "$image_tag" "$checkout"
    built_images+=("$image_tag")
    docker run --rm --user "$(id -u):$(id -g)" \
        -e COMPOSER_HOME=/tmp/composer -v "$checkout:/workspace" \
        "$image_tag" sh -c \
        'composer install --no-interaction --prefer-dist && composer ci && bash scripts/check-consumer-dist.sh'
done
test "$(git rev-parse HEAD)" = "$revision"
test -z "$(git status --porcelain)"
if ((tag_release)); then
    git tag -a "v$version" -m "Release v$version" "$revision"
    echo "Created annotated tag v$version at $revision."
    echo "Push manually when ready: git push --atomic upstream main \"refs/tags/v$version\""
else
    echo "Validated v$version at $revision (no tag created; re-run with --git to tag)."
    echo "After tagging, push manually: git push --atomic upstream main \"refs/tags/v$version\""
fi
echo "Verify indexing at https://packagist.org/packages/paycrypto-me/primitives (requires repository registration/webhook)."
