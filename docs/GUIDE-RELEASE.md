# Release guide

Releases use Git tags as the version source. Never add a `version` field to `composer.json` or commit `vendor/`.

## Release procedure

1. **Review impact:** check API compatibility, tests, and architectural impact. Revise the canonical architecture via repository governance instructions when behavior or decisions change. The [release check](../scripts/check-release.sh) verifies the canonical file, its `README.md` link, doc paths, and distribution archive; verify semantic consistency separately.
2. **Commit on `main`:** commit all release changes (including changelog/docs) and review the target SHA. The release script requires a clean working tree, prints the exact commit, and creates no version-bump commit (the tag is the version).
3. **Preview:** `bash scripts/release.sh -v 0.1.0 --git --dry-run`.
4. **Validate:** `bash scripts/release.sh -v 0.1.0`. Checks mirror policy, archive, Dockerfile image pin, and docs, installs dev dependencies in isolated temporary directories, and runs the full `composer ci` gate suite (`validate`, `check-platform-reqs`, `lint`, `cs`, `analyse`, `deptrac`, `deps`, `invariants`, `spec-gates`, `test`, `example`, `budget`) plus the `--no-dev` dist-archive consumer smoke check (`scripts/check-consumer-dist.sh`) on real PHP 8.3, 8.4, and 8.5. All gates must pass; no skip flags exist.
5. **Tag:** `bash scripts/release.sh -v 0.1.0 --git` (validates and creates an annotated tag locally; never pushes).
6. **Push:** `git push --atomic upstream main refs/tags/v0.1.0` (push manually after verifying the local tag; `scripts/release.sh` does not push).
7. **Packagist:** register the public repository once, enable automatic updates, and confirm indexing at <https://packagist.org/packages/paycrypto-me/primitives>. Push does not prove indexing; if delayed, check Packagist update status before re-releasing. Never move a published tag.

## Runtime matrix and container notes

- **CI parity:** GitHub Actions runs the same PHP 8.3, 8.4, and 8.5 `composer ci` gate suite (`validate`, `check-platform-reqs`, `lint`, `cs`, `analyse`, `deptrac`, `deps`, `invariants`, `spec-gates`, `test`, `example`, `budget`), `--no-dev` dist-archive consumer smoke check (`scripts/check-consumer-dist.sh`), mirror-policy check, and dedicated `release-hygiene` archive check (Docker network access is needed to download tooling). PHP 8.3 is the supported consumer baseline; the matrix supplies runtime proof beyond Composer's platform pin.
- **No `composer.lock`:** intentionally ignored for libraries; each validation resolves dev tools fresh within constraints (Docker image pins do not freeze Composer resolution). Consumers lock versions in their own applications.
- **Image pins:** setup, CI, and release read PHP versions and image digests from `scripts/php-images.sh`. Keep `Dockerfile`'s fallback PHP image aligned with the default dev version (used only for direct builds without a build arg). Composer's image is pinned in `Dockerfile` across all flows.
- **UID/GID:** CI runs as the runner's UID/GID so mounted checkouts stay writable. Local dev defaults to `1000:1000`; on other hosts pass `--user "$(id -u):$(id -g)" -e COMPOSER_HOME=/tmp/composer` to `docker compose run`.
