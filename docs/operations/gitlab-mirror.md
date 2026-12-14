# GitLab recovery mirror

Coordination and live deployment evidence: [Issue #42](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/42).

GitHub is the sole development authority. The [workflow](../../.github/workflows/gitlab-mirror.yml) copies consolidated Git history from `https://github.com/paycrypto-me/paycrypto-me-primitives-php.git` to `git@gitlab.com:paycrypto-me/paycrypto.me-primitives-php-mirror.git` via the [reconciliation script](../../scripts/mirror-gitlab.py) (system Git + Python stdlib). As repository infrastructure within existing architectural boundaries, it requires no new PIP under the [Materiality Gate](../specifications/paycrypto-pip-specification-v1.0.md#2-the-materiality-gate).

## Policy and execution

- **Scope:** copies only `refs/heads/main` and `refs/tags/*` with full reachable objects (including annotated and off-main tags). Feature branches, PR refs, and internal refs are excluded; server-hidden refs cannot be audited via `ls-remote`.
- **Ref rules:** `main` advances fast-forward only (rewinds/divergence fail). Tags are added or left identical by tag object ID (not peeled commit); conflicting tags fail and destination-only tags are retained. Unexpected advertised destination refs fail closed without pruning.
- **Fetch & atomic push:** each run fetches into a fresh bare repo with explicit refspecs (no shallow clones or filters); checkout provides the script from authoritative `main` only. One atomic push sends `main` and tags together without `--force`, `--mirror`, or `--prune`. Any rejection or missing server atomic support fails closed; server ref locking protects against concurrent writes.
- **Concurrency & verification:** a single concurrency group covers all triggers without cancelling in-progress runs (pending runs may be coalesced). Source refs are verified before and after push, and destination refs after push; source changes mid-run fail without rollback and require a rerun (no distributed transaction across providers).
- **Schedule:** runs on pushes to `main`/tags, manual dispatch from `main`, and daily at **04:23 UTC** (`23 4 * * *`). GitHub may delay/drop scheduled runs, omit bulk tag-push events, or disable schedules after 60 days of inactivity — verify run freshness rather than assuming a 24-hour RPO.

## Security and destination settings

- **Secret & SSH:** uses only repository secret `PAYCRYPTO_ME_GITLAB_MIRROR`, written to a temp identity (`700` dir / `600` file) and deleted on exit plus in an `always()` cleanup step (abrupt runner loss relies on hosted runner disposal; host SSH config is untouched). SSH uses isolated config, no agent, batch mode, strict host verification, and no TOFU/keyscan.
- **Pinned host key:** ED25519 key from [GitLab's official host-key docs](https://docs.gitlab.com/user/gitlab_com/#ssh-known_hosts-entries) (verified 2026-10-21), fingerprint `SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8`. Host-key rotation fails closed until a maintainer verifies the replacement and reviews a workflow update.
- **Workflow permissions:** `contents: read`; official checkout is SHA-pinned with credentials unpersisted; public source fetch needs no credential; fork runs and PR triggers are disabled; manual dispatch must target `main`. Repository writers who can modify workflows remain inside the secret trust boundary.
- **GitLab destination settings (Settings → Repository):**
  - Keep the dedicated deploy key enabled with write access ([deploy-key rules](https://docs.gitlab.com/user/project/deploy_keys/)).
  - If `main` is protected, grant the key **Allowed to push and merge** (keep force pushes disabled).
  - For matching protected tag patterns, grant **Allowed to create** with a project-member owner having read access ([protected-tag rules](https://docs.gitlab.com/user/project/protected_tags/#allow-deploy-keys-to-create-protected-tags)); avoid broad contributor grants.
  - Push uses `-o ci.skip` ([GitLab push options](https://docs.gitlab.com/topics/git/commit/#push-options)) to skip push pipelines without altering commits (does not disable MR pipelines/integrations; owners may separately disable destination CI/CD and Auto DevOps).

## First activation and verification

Stage A used local checks only; [Issue #42](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/42) records authorized activation, successful runs, and independent ref comparison. For the live mirror, use [monitoring and recovery](#monitoring-and-recovery). For initial deployment of a fresh mirror:

1. Obtain approval for GitHub publication **and** the first GitLab sync (merging to `main` can trigger the first push immediately). Record work in a General Issue linked to the PR.
2. Confirm destination permissions, secret availability (without recreating/exposing it), and absence of unexpected destination refs.
3. Merge via PR and watch the **GitLab mirror** run (or dispatch manually):
   ```sh
   gh workflow run gitlab-mirror.yml --ref main --repo paycrypto-me/paycrypto-me-primitives-php
   gh run list --workflow gitlab-mirror.yml --repo paycrypto-me/paycrypto-me-primitives-php
   gh run watch RUN_ID --exit-status --repo paycrypto-me/paycrypto-me-primitives-php
   ```
4. Compare public refs independently (read-only, no key required):
   ```sh
   git ls-remote --refs https://github.com/paycrypto-me/paycrypto-me-primitives-php.git refs/heads/main 'refs/tags/*'
   git ls-remote --refs https://gitlab.com/paycrypto-me/paycrypto.me-primitives-php-mirror.git
   ```
   Confirm `main` and all source tags match identically, destination-only tags are expected, and no unexpected refs exist (rerun if source advanced mid-check). Record the Actions run URL and verified `main` SHA in the Issue/PR rather than duplicating transient status here.

## Monitoring and recovery

- **Inspection:** monitor runs on the [Actions workflow page](https://github.com/paycrypto-me/paycrypto-me-primitives-php/actions/workflows/gitlab-mirror.yml). All Git/network/protection/conflict/verification errors fail the job. Check Actions notification preferences and last-run age (no external alert service). Manual dispatch reconciles and writes; it is not read-only.
- **Divergence / rewrites:** first preserve the destination in an offline clone/bundle, then compare object IDs and ancestry against GitHub (authorized rewrite, accidental destination write, stale run, or credential/protection error). Rerun transient errors after fixing; stop and obtain a reviewed decision for rewrites/conflicts (workflow never forces, deletes, or relaxes protection). Rewrites entirely between observations that never displaced a mirrored ref cannot be detected from current refs alone.
- **Deploy-key rotation:** generate a dedicated key, register its public half with write and protected-ref permissions, replace the **same** GitHub secret, run and verify reconciliation, then revoke the old key and delete obsolete private copies. Never log or attach private material.
- **Recovery during a GitHub outage:**
  ```sh
  git init recovered-primitives
  cd recovered-primitives
  git fetch --no-tags https://gitlab.com/paycrypto-me/paycrypto.me-primitives-php-mirror.git \
    refs/heads/main:refs/heads/main 'refs/tags/*:refs/tags/*'
  git fsck --full
  git switch main
  ```
  Preserve this copy before publishing to a separately owner-approved replacement remote; the workflow never pushes GitLab → GitHub.

## Coverage limits

- **Excluded:** unmerged branches not reachable from `main`/tags, GitHub Issues/PRs/Actions logs/release assets/settings, and LFS payloads or submodule repos (Git preserves only pointers; no LFS existed in history at implementation — adding LFS requires a new coverage review).
- **Mutability:** the mirror is a mutable replica, not an immutable backup. Retained deleted tags may preserve removed GitHub data; deleting them requires a separate reviewed decision.

## Local validation

Run `python3 scripts/test-mirror-gitlab.py` (also run by CI) for offline integration tests over temporary Git repos covering creation, idempotence, full history, off-main annotated/lightweight/nested tags, excluded refs, fast-forward, deleted/conflicting tags, rewinds, divergence, unexpected refs, atomic server rejection/absence, missing `main`, unavailable source, and source/destination races. Also run `python3 scripts/check-doc-links.py` and `actionlint`. Local checks do not prove live GitLab push authorization.

**2026-10-21 baseline probe:** GitHub default branch was `main` with zero advertised tags, rulesets, or branch protection; public GitLab advertised no refs, empty protected branches, and HTTP 403 on protected tags. Effective deploy-key permissions and destination CI/Auto DevOps remain owner-side checks.

References: [Git push atomicity and ref rules](https://git-scm.com/docs/git-push), [Actions concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency), and [workflow event limitations](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows).
