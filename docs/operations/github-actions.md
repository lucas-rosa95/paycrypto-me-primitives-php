# GitHub Actions dependency pinning

[Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53) tracks the supply-chain baseline evaluation and Phase 1 workflow hardening. This procedure covers external GitHub Actions used by repository workflows.

## Current inventory (2026-12-18)

| Workflow / job | Action | Pinned commit | Version | Credentials |
|---|---|---|---|---|
| [ci.yml](../../.github/workflows/ci.yml) / `mirror-policy` | `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` | `persist-credentials: false` |
| [ci.yml](../../.github/workflows/ci.yml) / `runtimes` | `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` | `persist-credentials: false` |
| [ci.yml](../../.github/workflows/ci.yml) / `quality` | `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` | `persist-credentials: false` |
| [gitlab-mirror.yml](../../.github/workflows/gitlab-mirror.yml) / `mirror` | `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` | `persist-credentials: false` |

- No other external Actions or reusable workflows are referenced (2026-12-18). Both workflows declare top-level `permissions: contents: read`; the mirror job's only write target is GitLab via its dedicated repository secret, and it needs no GitHub write token.
- All checkout steps receive read-only GitHub token permissions. `persist-credentials: false` prevents `actions/checkout` from leaving `GITHUB_TOKEN` in local Git configuration for later steps.
- Repository ruleset and branch-protection gaps remain owner-side decisions tracked in Issue #53: no classic `main` protection; ruleset `29714161` enforces only deletion/non-fast-forward prevention; `allowed_actions: all`; `sha_pinning_required: false`; default workflow permissions are `read`.
- **Node.js 20 advisory (CI run 50335971925, 2026-12-18):** GitHub annotates `actions/checkout@v4.4.0` as targeting Node.js 20 and forces Node.js 24; all jobs pass. A major-version upgrade (for example upstream `v7.0.1`, which targets Node.js 24) requires reviewing upstream breaking changes under the update procedure and is not part of this pin-matching change.

## Updating a pinned Action

1. Confirm the current pin and target release. `gh api repos/actions/checkout/git/ref/tags/v4.4.0` shows whether the ref points directly to a commit or to an annotated tag object; when it is a tag object, peel it with `git ls-remote https://github.com/actions/checkout 'refs/tags/v4.4.0^{}'`. Pin the peeled **commit SHA**, never a tag or branch name. Review upstream release notes and security advisories for the target version.
2. Update every occurrence in `.github/workflows/ci.yml` and `.github/workflows/gitlab-mirror.yml` plus the readable `# vX.Y.Z` comment. Keep `persist-credentials: false` and least-privilege permissions.
3. Run `python3 scripts/test-mirror-gitlab.py`, `bash scripts/check-release.sh`, `python3 scripts/check-doc-links.py`, and a YAML parse of the changed workflows. Open a reviewed PR and wait for CI on `runtimes`, `mirror-policy`, and both PHP quality jobs.
4. Record the old/new commit SHA, upstream version, review, and CI run in the PR and Issue. Update this inventory when the pin changes.

Dependabot or other dependency-update automation is deferred under Issue #53; manual reviewed updates cover the current single Action. Do not change repository rulesets, `allowed_actions`, or `sha_pinning_required` as part of an Action pin update; those are owner/governance decisions.

References: [actions/checkout](https://github.com/actions/checkout) and [GitHub Actions security hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions).
