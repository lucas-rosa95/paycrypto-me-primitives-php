#!/usr/bin/env bash
# Proposed Baseline v0 prototype (Issue #53): deterministic commit-addressed
# source distribution. Not wired into release.sh or CI pending maintainer review.
set -euo pipefail

usage() {
    echo 'Usage: bash scripts/source-archive.sh REVISION OUTPUT.tar.gz'
    echo 'Builds paycrypto-me-primitives-php-<commit>.tar.gz from an exact Git commit.'
}

if (($# != 2)); then
    usage >&2
    exit 1
fi

revision=$1
output=$2
# Resolve the user-supplied output path before changing to the repository root.
case $output in
    /*) ;;
    *) output="$PWD/$output" ;;
esac
cd "$(dirname "$0")/.."
export LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1

commit=$(git rev-parse --verify "${revision}^{commit}")
source_date_epoch=$(git show -s --format=%ct "$commit")
prefix="paycrypto-me-primitives-php-$commit"

output_dir=$(dirname "$output")
mkdir -p "$output_dir"
tmp_archive=$(mktemp "$output_dir/.source-archive.XXXXXX")
trap 'rm -f -- "$tmp_archive"' EXIT

# Git's tar writer fixes entry order, ownership (0/0), timestamps (commit
# time), and export-ignore filtering; tar.umask normalizes file modes.
# gzip -n omits name and timestamp; -9 fixes the compression level.
git -c tar.umask=0022 archive --format=tar --prefix="$prefix/" "$commit" \
    | gzip -n -9 > "$tmp_archive"
mv -- "$tmp_archive" "$output"

digest=$(sha256sum "$output" | awk '{print $1}')
echo "revision=$commit"
echo "source_date_epoch=$source_date_epoch"
echo "archive=$output"
echo "sha256=$digest"
echo "git_version=$(git --version)"
echo "gzip_version=$(gzip --version | sed -n '1p')"
