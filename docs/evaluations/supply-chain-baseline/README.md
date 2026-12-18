# Supply-Chain Integrity Baseline Evaluation and Staged Adoption Plan

> **Status (2026-12-17):** Proposed, non-canonical evaluation and incremental plan for [Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53), published as draft [PR #57](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/57) from `lucas-rosa95:work/issue-53-supply-chain-baseline`. Material choices remain open; no production tag, GitHub Release, or Packagist publication is proposed or authorized.
>
> **Authority:** Not a PIP, domain canonical, or authorization to change workflows, repository settings, release behavior, or publishing state. Ordinary repository infrastructure within accepted boundaries needs no new PIP; stop and assess materiality separately if implementation reveals a new normative architectural guarantee or governed authority change.
>
> **Inspected baseline:** `upstream/main` at `74cab7c1fb56a704c1df55ec1ec60029548a2b28` (2026-12-17), plus the prototype [`scripts/source-archive.sh`](../../../scripts/source-archive.sh), explicitly marked as not wired into release or CI.
>
> **Phase 1 update (2026-12-18):** draft [PR #60](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/60) at `b0c1a18a28e69db8a498176a48a8d3fc4549ff90`, based on `upstream/main` `5a8af5ecfb030199c13e790c493f3d57f7f5cfbb`, pins all four `actions/checkout` references to `11d5960a326750d5838078e36cf38b85af677262` (`v4.4.0`), disables persisted credentials, and documents the update procedure in `docs/operations/github-actions.md`; CI run [50336511920](https://github.com/paycrypto-me/paycrypto-me-primitives-php/actions/runs/50336511920) passed all four jobs. No §7 decision is frozen; the `v4.4.0` Node.js 20 advisory remains a separate upgrade review.
>
> **Phase 2 prep update (2026-12-18):** draft [PR #62](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/62) at `4ef461373499081e2f8dcebdae3866ba338fa12f` excludes `.agents` from export and rejects `.agents/` leaks, removing the dangling tooling symlink. Three clean-environment builds and GitHub's `.tar.gz`/ZIPball then share canonical manifest `c20ae9e0e663ba5f11e6a610c6ee9ed0fdd9c36565dc50665d29d1bef3e111cc` over 258 entries; CI run [50350877586](https://github.com/paycrypto-me/paycrypto-me-primitives-php/actions/runs/50350877586) passed all four jobs. No §7 decision is frozen; real Composer/Packagist dist validation remains open.

---

## 1. Recommendation at a glance

**Baseline v0 (proposed, smallest useful slice):**

| Slice | Proposed action | Scope boundary |
|---|---|---|
| Harden existing workflows | Pin the two mutable `actions/checkout@v4` references in CI to the already-used full commit SHA (`11d5960a326750d5838078e36cf38b85af677262`, `v4.4.0`), disable persisted checkout credentials where unnecessary, and document the reviewed update procedure. | Preserve existing permissions and gates. |
| One deterministic source artifact | Produce a commit-addressed `paycrypto-me-primitives-php-<commit>.tar.gz` from `git archive` with fixed metadata and `gzip -n -9`, plus SHA-256 evidence. | Source archive only; not Composer/Packagist ZIP delivery, CI images, APT packages, or fresh dependency resolution. |
| GitHub-native provenance | After maintainer authorization, add a small `workflow_dispatch` workflow on a trusted ref that rebuilds the artifact and creates a GitHub/Sigstore SLSA build-provenance attestation; demonstrate positive and negative `gh attestation verify` controls. | No untrusted PR/fork trigger and no production release or publication. |
| Integrate evidence without process duplication | Document artifact scope, reproduction, verification policy, trust assumptions, and limitations in the release guide and documentation map once accepted. | Keep fresh-resolution Composer CI and the no-lockfile policy unchanged. |

**Adoption classification summary:**

| Candidate | Classification | Baseline v0 treatment |
|---|---|---|
| SLSA v1.2 Build/Source tracks | **Adopt now (selective); defer formal level claims** | Use Build v1.2 requirements as gap checklist and SLSA provenance predicate via GitHub attestations; no Build L2/L3 or Source Track claim from an attestation alone. |
| Reproducible Builds | **Adopt now (bounded scope)** | Deterministic commit-addressed `.tar.gz`, metadata/toolchain scope, two-environment byte comparison, content manifest comparison; defer CI images/hermetic builds. |
| GitHub Artifact Attestations | **Adopt now (proposed; live trial permission-gated)** | Native provenance via pinned `actions/attest@v4.2.2` and `gh attestation verify`; reuse Sigstore via GitHub, no second signing stack. |
| Sigstore / Cosign | **Reject for Baseline v0 (revisit on trigger)** | GitHub attestations already use Sigstore Public Good Instance signing/transparency; standalone Cosign duplicates identity/verification tooling without demonstrated non-GitHub demand. |
| in-toto | **Adopt now (format only); defer standalone tooling** | Consume in-toto Statement/SLSA predicate compatibility through GitHub's native attestation bundle; deploy no extra CLI/service. |
| CycloneDX / CycloneDX PHP Composer | **Defer with rationale** | Trial worked technically but described a time-varying resolved dev graph, not source package or runtime graph; runtime-only output was empty. Revisit when runtime deps, pinning policy, or consumer needs justify an SBOM. |
| SPDX | **Defer with rationale** | Viable standard, but no comparable first-class PHP/Composer generator evidenced; avoid dual formats. Revisit with SBOM adoption or concrete consumer requirement. |
| OpenSSF Scorecard | **Defer with rationale (advisory only)** | Trial exposed useful findings and a false-negative mode (`--file-mode=archive` missed workflows hidden by `.gitattributes export-ignore`). Do not gate CI or add external assurance now. |
| diffoscope | **Defer with rationale (on-demand diagnostic only)** | Byte/hash comparison plus canonical manifest sufficed for observed comparisons; use only for unexplained divergence, not as a baseline dependency. |

Until [§7](#7-decisions-requested-from-maintainer) decisions are agreed, the workflow draft, artifact naming, packaging toolchain scope, and release integration remain proposals.

---

## 2. Baseline observations at `74cab7c` (2026-12-17)

### 2.1 Existing controls and gaps

| Area | Observed at inspected revision/date | Implication |
|---|---|---|
| CI workflows | [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) has top-level `permissions: contents: read`. `mirror-policy` pins `actions/checkout` to `11d5960a326750d5838078e36cf38b85af677262` with `persist-credentials: false`. `runtimes` and `quality` still use mutable `actions/checkout@v4` without `persist-credentials: false`. | Two mutable action references and persisted credentials in read-only jobs are the immediate hardening targets. |
| External references inventory | Only four external `uses:` references exist, all `actions/checkout`; no reusable workflows or other Actions. [`.github/workflows/gitlab-mirror.yml`](../../../.github/workflows/gitlab-mirror.yml) already uses the pinned SHA and unpersisted credentials. | Small inventory; no hidden action dependency expansion. |
| Mirror | [GitLab mirror](../../operations/gitlab-mirror.md) copies Git history only; release assets and attestations are outside its coverage. | GitLab is a recovery path, not an independent builder or attestation store. |
| Repository settings | Public repository, default branch `main`. Ruleset `Branch Protection Rule` (active, default branch only) enforces only ref deletion prevention and non-fast-forward prevention; no required status checks or required PR reviews were observed. Classic branch protection returned 404. Actions permissions: `allowed_actions: all`, `sha_pinning_required: false`, default workflow permissions `read`; no tag protection/immutable release configured. | Builder trust remains repository write access. These gaps are reported, not changed here; changing rules is an owner-side governance action. |
| Release/archive tooling | [`.gitattributes`](../../../.gitattributes) export-ignores dev/tooling paths; [`scripts/check-release.sh`](../../../scripts/check-release.sh) validates required files, exclusions, docs, and `git archive HEAD` contents. [`scripts/release.sh`](../../../scripts/release.sh) validates a tag candidate in pinned PHP images and creates annotated tags; it produces no source artifact digest or provenance. | Reuse export rules and archive checks; add deterministic packaging and provenance without duplicating validation. |
| Runtime/toolchain pins | PHP and Composer image digests are pinned in [`scripts/php-images.sh`](../../../scripts/php-images.sh) and [`Dockerfile`](../../../Dockerfile). `apt-get install git unzip` resolves time-dependent packages. Composer lockfiles are intentionally not versioned; CI resolves dev dependencies fresh. | Source archive byte reproducibility is independent from APT/Composer resolution; those limits must stay explicit and separate. |
| Releases/Packagist | GitHub API reported no tags and no releases; `https://repo.packagist.org/p2/paycrypto-me/primitives.json` returned HTTP 404, and Packagist returned `Package not found` (2026-12-17). | Real Composer/Packagist dist-path validation is unavailable. GitHub's commit-addressed archive is a bounded proxy only; consumer-path validation stays open. |
| Existing evidence | Local gates passed at the inspected revision: `python3 scripts/test-mirror-gitlab.py` (16 tests) and `bash scripts/check-release.sh`. No deterministic artifact reproduction, attestation, SBOM, or Scorecard integration was present. | The baseline starts from a clean, test-covered repository state without changing active PIP-0003/C4 work. |

### 2.2 Overlap map

- **SLSA + Reproducible Builds + GitHub attestations + in-toto + Sigstore:** SLSA supplies requirements and the provenance predicate; in-toto supplies the Statement/bundle format; GitHub provides OIDC-based signing/transparency through Sigstore and stores attestations; Reproducible Builds supplies metadata discipline and reproduction checks—complementary layers, not five products to deploy.
- **CycloneDX + SPDX:** overlapping SBOM formats; select one if SBOM adoption later occurs.
- **Scorecard + existing CI/mirror checks:** external heuristics over pinned dependencies, token permissions, workflow patterns, and branch protection, not runtime correctness or archive reproducibility.
- **diffoscope:** diagnostic addition to simple comparison, not a reproducibility mechanism by itself.

---

## 3. Candidate evaluation

Versions, revisions, and documentation were checked on 2026-12-17; maintenance posture is reported as observed then, not as a guarantee. No host package installations were performed: trials used temporary directories and pre-existing local container images, with the Scorecard binary in `/tmp/opencode`.

### 3.1 SLSA (Build and Source tracks)

- **Versions/docs consulted:** SLSA v1.2 (`v1.2` tag commit `19e4e2f005f871270c4f555fc47afecfb37f3efe`), pages [Build track basics](https://slsa.dev/spec/v1.2/build-track-basics), [Build requirements](https://slsa.dev/spec/v1.2/build-requirements), [Distributing provenance](https://slsa.dev/spec/v1.2/distributing-provenance), [Verifying artifacts](https://slsa.dev/spec/v1.2/verifying-artifacts), [Source requirements](https://slsa.dev/spec/v1.2/source-requirements), and [Assessing build platforms](https://slsa.dev/spec/v1.2/assessing-build-platforms).
- **Fit and incremental benefit:** Build L1/L2 map to consistent packaging on a GitHub-hosted runner with platform-signed provenance; Build L3 requires hardened isolation (for example, reusable-workflow separation per GitHub's documentation). Source adds source provenance and organizational controls (L1 version control through L4 two-party review). No PHP/Composer dependency; verification uses `gh attestation verify` against `https://slsa.dev/provenance/v1`. It supplies the gap checklist and provenance predicate; formal compliance adds little value today for a simple commit-based PHP archive.
- **Maintenance, trust, and cost:** Approved specification maintained by the SLSA framework/OpenSSF community; it defines claims and verifier expectations, not a hosted service. Trust depends on the build platform, signing identity, consumer policy, and repository controls; provenance is not proof that an artifact is secure. No runtime cost or new PHP dependency; effort is investigation, workflow/script/docs, and verification controls. Formal level claims need requirement evidence and a trusted builder; no hosted purchase is required.
- **Evidence and limits:** GitHub docs state artifact attestations by themselves provide SLSA v1.0 Build Level 2, and reusable workflows can help reach Build Level 3 ([artifact attestations concepts](https://docs.github.com/en/actions/concepts/security/artifact-attestations)). Those claims concern a configured builder and are not automatically proven here; no live trial has occurred.
- **Classification:** **Adopt now (selective requirements and predicate); defer formal Build L2/L3 and Source Track claims.** Revisit L3/reusable workflow when the release process needs stronger isolation or more maintainers/automation share the builder; revisit Source Track if organizational branch protection/review controls and source attestations are adopted.

### 3.2 Reproducible Builds

- **Versions/docs consulted:** [Definition](https://reproducible-builds.org/docs/definition/), [Archive metadata](https://reproducible-builds.org/docs/archives/), and [`SOURCE_DATE_EPOCH` specification revision 1.2 (2026-09-23)](https://reproducible-builds.org/specs/source-date-epoch/).
- **Fit and incremental benefit:** A Git-exported source tree is the smallest useful artifact. `git archive` fixes entry order, ownership, and commit-derived timestamps while honoring `.gitattributes export-ignore`; `tar.umask` normalization and `gzip -n -9` fix remaining metadata. No PHP/Composer runtime dependency or network is added. It directly addresses byte reproducibility and gives verifiers a stable artifact to bind to provenance; trial evidence is in [§4.1](#41-deterministic-source-archive-reproduction).
- **Maintenance, trust, and cost:** Community standard/practices, not a service/library. Reproduction assumes the same commit/tree, declared tool behavior, and trusted Git/gzip toolchain; it does not prove source correctness or third-party tool resolution. One shell script uses Git, gzip, and `sha256sum`; no new permissions, secrets, or hosted cost. Verification uses standard tools and an optional canonical manifest.
- **Limitations and exclusions:** `SOURCE_DATE_EPOCH` is not read by `git archive`; commit time controls timestamps (see [§4.1](#41-deterministic-source-archive-reproduction)). Reproducible CI images, APT package resolution, Composer/Packagist ZIP delivery, and reproducible dependency graphs are outside this baseline.
- **Classification:** **Adopt now (bounded source-archive scope).** Defer hermetic/reproducible CI images, pinned APT resolution, reproducible dependency graphs, and independent continuous rebuilding until a concrete need appears.

### 3.3 GitHub Artifact Attestations

- **Versions/docs consulted:** GitHub docs [Using artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), [Concepts](https://docs.github.com/en/actions/concepts/security/artifact-attestations), [Offline verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline), [Managing attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/manage-attestations), [SLSA L3 reusable workflow guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating); `actions/attest` `v4.2.2` (release 2026-08-04, tag commit `1e69f48acb82d1966a394da916b4c1698aa569d6`), `action.yml`/README, and GitHub CLI `gh 2.108.0` (`gh attestation verify --help`).
- **Fit and incremental benefit:** `actions/attest` generates in-toto/SLSA build provenance for an exact file digest; public repositories use Sigstore Public Good Instance and public transparency log. `gh attestation verify` checks artifact digest, repository/owner, signer workflow identity, predicate type, source digest/ref, and can require GitHub-hosted runners (`--deny-self-hosted-runners`), with online lookup or offline bundle verification using trusted roots. Delivers signing/transparency/provenance without Cosign or a custom signing service; primary proposed Baseline v0 provenance mechanism.
- **Maintenance, trust, and cost:** Provided by GitHub; action is maintained (v4.2.2, MIT). Trust assumes GitHub Actions OIDC issuance, repository/workflow write-access boundary, GitHub attestation API/storage, and Sigstore Public Good Instance + transparency log availability. At v4.2.2, file subjects (no registry push) need `contents: read`, `id-token: write`, `attestations: write`; `artifact-metadata: write` applies only to artifact metadata storage records (registry push/org artifacts). Public-repo attestations are unsupported on GitHub Enterprise Server; private/internal repositories require GitHub Enterprise Cloud and GitHub's Sigstore instance without a transparency log (per action README/docs).
- **Integration and cost:** One pinned Action after checkout and one job with elevated OIDC/attestation permissions need no secrets/external account; CLI verification needs `gh`, offline needs a trusted-root snapshot. No direct monetary cost observed for public repos; platform availability is a dependency.
- **Limitations:** Attestations bind a digest and build identity, not security quality; GitHub warns to verify them. Repository admins can delete stored attestations, breaking future verification. Offline verification cannot detect repository renames/reuse; trusted-root snapshots do not reveal later key revocation. `gh attestation verify` warns that predicate fields are workflow-controlled while certificate identity and timestamps are signed; policy should pin workflow path, source digest, and hosted-runner requirement. The current ruleset lacks required reviews/status checks, so workflow integrity depends on repository write-access governance.
- **Observed evidence/limits:** Local CLI/action metadata verified; **live attestation creation/verification is not yet run** (requires authorized non-production workflow push/run; see [§5.2](#52-provenance-workflow-draft) and [§6](#6-staged-migration-plan) Phase 3).
- **Classification:** **Adopt now (proposed; live trial gated by maintainer authorization).** Defer reusable-workflow L3 isolation, custom predicates, and SBOM attestations unless separately justified.

### 3.4 Sigstore / Cosign

- **Versions/docs consulted:** Sigstore docs [Overview](https://docs.sigstore.dev/about/overview/), [Security model](https://docs.sigstore.dev/about/security/), [Threat model](https://docs.sigstore.dev/about/threat-model/), and [Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/); `cosign v3.1.6` (release 2026-11-25, tag object `859cd19d53aa3ad500ece5640efdc577e6243afb`, build commit `252f10a80ba871152a12e5ee324ad1e02c85d079`, Apache-2.0).
- **Fit and incremental benefit:** Works standalone via OIDC keyless signing, Fulcio short-lived certificates, Rekor transparency log, and TUF trust root; signs blobs and OCI images. GitHub attestations already use Sigstore's public-good instance and emit bundles verifiable by `gh`. Direct overlap: standalone Cosign adds value only for non-GitHub distribution, custom policy engines, or offline/custom trust-root workflows not supported by `gh`.
- **Maintenance, trust, and cost:** Active OpenSSF project with defined trust root/threat model. Standalone adds dependence on OIDC identity, Fulcio/Rekor availability, transparency-log monitoring, and trust-root updates; deployment/community monitoring is part of its security model. GitHub handles signing/transparency integration for hosted attestations. Standalone adds a CLI/toolchain, signing workflow, identity/policy configuration, verification docs, and custom bundle storage/distribution for blobs/registry-less artifacts; no PHP dependency, but significant duplication.
- **Observed evidence/limits:** Host has `cosign v3.1.6`, but no signing/verification trial ran because native GitHub attestations are the candidate path and none exists yet. No PHP/Composer integration is needed.
- **Classification:** **Reject for Baseline v0 (duplicative).** Revisit if artifacts move outside GitHub, a consumer requires Cosign-native bundles/policy enforcement, or GitHub attestation availability/trust assumptions prove inadequate.

### 3.5 in-toto

- **Versions/docs consulted:** [`in-toto/attestation` v1.2.0](https://github.com/in-toto/attestation/releases/tag/v1.2.0) (release 2026-03-18, tag commit `df02077bf97218a8860a5c534eff1f1381f56984`), [Statement layer v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) (fields `_type`, `subject`, `predicateType`, `predicate`), and vetted predicates documentation.
- **Fit and incremental benefit:** GitHub's `actions/attest` output is a Sigstore bundle containing an in-toto Statement with a SLSA provenance predicate. PHP/Composer projects need no in-toto libraries to consume or produce it; standalone tooling would overlap with GitHub CLI verification and bundle creation.
- **Maintenance, trust, and cost:** Community specification maintained under in-toto; format only, no runtime trust anchor of its own. Trust comes from the envelope/signing mechanism (Sigstore/GitHub). Zero additional effort beyond `actions/attest`/`gh attestation verify`; standalone tooling adds another CLI/attestation lifecycle and storage path without demonstrated need.
- **Observed evidence/limits:** Documented format alignment and action README confirm in-toto format; no standalone tooling trial was warranted.
- **Classification:** **Adopt now (format compatibility through GitHub attestation); defer/reject standalone in-toto deployment** unless a cross-platform attestation workflow or custom predicate toolkit is needed.

### 3.6 CycloneDX / CycloneDX PHP Composer

- **Versions/docs consulted:** [CycloneDX specification 1.7.2](https://github.com/CycloneDX/specification/releases/tag/1.7.2) (2026-09-17; ECMA-424), [CycloneDX PHP Composer `v7.0.0`](https://github.com/CycloneDX/cyclonedx-php-composer/releases/tag/v7.0.0) (2026-12-01, tag commit `39706996613e0f01661421d23337c9cedb499f84`, Apache-2.0, official CycloneDX project), plugin README and Packagist metadata.
- **Fit:** Composer plugin `CycloneDX:make-sbom` integrates with PHP/Composer and outputs CycloneDX JSON/XML (spec 1.1–1.7); `--omit=dev` can exclude development/plugin packages. Requires PHP ^8.3, Composer plugin API ^2.3, and dependencies (`composer/spdx-licenses`, `cyclonedx/cyclonedx-library`, `package-url/packageurl-php`, `opis/*`). As a Composer plugin, installation requires allow-plugins trust and executes plugin code.
- **Scope and incremental limits:** Low friction technically, but output describes *one fresh resolved dev graph*—not source archive contents, runtime PHP dependencies (none), or a consumer-resolved graph. Without a lockfile, versions change over time and cannot be tied deterministically to the source revision; dev-only tools in a consumer-facing SBOM could misrepresent runtime inventory. Binding via `actions/attest --sbom-path` adds an attestation mode without resolving that scope ambiguity.
- **Maintenance, trust, and cost:** Active official OWASP CycloneDX project; recent v7.0.0 adds PHP 8.3+ floor/PHP 8.5 support. A privileged workflow would trust the Composer plugin dependency chain and Packagist resolution; best run in an isolated tool container/step without write permissions. Instrumentation reads `composer.json`, a working lockfile/installed setup, and installed packages.
- **Evidence and trial limits:** Bounded trial (2026-12-17) produced a reproducible JSON SBOM for 27 resolved dev packages; `--omit=dev` yielded **0 components**. Environment, commands, flags, and metadata details are in [§4.3](#43-cyclonedx-sbom-bounded-trial).
- **Classification:** **Defer with rationale.** Revisit when a runtime Composer dependency appears, when lock/pinning policy or consumer SBOM requirements change, or when a concrete use case needs an inventory tied to a declared resolved graph. If adopted, prefer CycloneDX (available PHP tooling) and bind it explicitly to revision/artifact and inventory scope.

### 3.7 SPDX

- **Versions/docs consulted:** [SPDX specification 3.0.1](https://github.com/spdx/spdx-spec/releases/tag/3.0.1) (release 2024-12-17; `v3.1-RC1` 2026-01-24 is a release candidate) and [SPDX spec README](https://github.com/spdx/spdx-spec).
- **Fit and incremental benefit:** Open standard for SBOMs and license/security data, widely supported by external tools. No first-class PHP/Composer generator equivalent to `cyclonedx/cyclonedx-php-composer` was evidenced; `composer/spdx-licenses` maps licenses, not SBOMs. GitHub `actions/attest` accepts SPDX JSON via `sbom-path`, but generation needs another tool not in the current toolchain. No incremental benefit over CycloneDX at current scope, where runtime requires only PHP `^8.3`.
- **Maintenance, trust, and cost:** Active standard under Linux Foundation/SPDX; specification has no runtime trust dependency. Consumer tooling choice determines verification/trust. Higher effort than CycloneDX: needs an external generator tool/container and format governance; emitting both formats duplicates inventory maintenance and can diverge.
- **Observed evidence/limits:** Documentary assessment only; no PHP/Composer SPDX tool was available or trialled. Same source-package/resolved-graph limits as CycloneDX apply.
- **Classification:** **Defer with rationale.** Revisit only if an actual consumer/tooling requirement selects SPDX; choose one SBOM format rather than emitting both.

### 3.8 OpenSSF Scorecard

- **Versions/docs consulted:** [OpenSSF Scorecard `v5.7.0`](https://github.com/ossf/scorecard/releases/tag/v5.7.0) (release 2026-11-19, build commit `d7552fb3cdc05e9f6426177d3328887304fce554`), [securityscorecards.dev](https://securityscorecards.dev/), [checks documentation](https://github.com/ossf/scorecard/blob/main/docs/checks.md), and [`scorecard-action` `v2.6.0`](https://github.com/ossf/scorecard-action/releases/tag/v2.6.0) (annotated tag peeled commit `23f22cd43608bae7a1f1fa2603d7314dee9538a5`) README. Local CLI trial used `scorecard 5.7.0` (`Go 1.27.4`).
- **Fit and incremental benefit:** Automates repository security heuristics (branch protection, code review, pinned dependencies, token permissions, dangerous workflow patterns, testing, etc.) through GitHub API and file scans. It independently flagged the two unpinned `actions/checkout@v4` references and confirmed least-privilege token permissions, giving an advisory snapshot without replacing CI gates. It does not verify reproducibility or provenance; low project-age/contributor/release scores are noisy for a new repository.
- **Maintenance, trust, and cost:** Active OpenSSF project; action publishing uses OIDC `id-token: write`, optional code-scanning upload (`security-events: write`), and external Scorecard API; site docs note admin rights for installation and workflow restrictions. External checks depend on GitHub API visibility and can emit false positives/negatives for new/small repositories. CLI is standalone Go; action adds workflow/permissions, external publication/API dependency, and triage burden. `--file-mode=git` or checkout avoids the archive false negative below; default external service/action behavior may differ.
- **Observed trial (2026-12-17, revision `74cab7c`):**
  - Default `--file-mode=archive` (downloads GitHub archive) reported score `3.2` and `Dangerous-Workflow -1 no workflows found`, `Pinned-Dependencies -1 no dependencies found`, `Token-Permissions -1 No tokens found`. Cause: `.gitattributes` marks `.github export-ignore`, so GitHub archives omit `.github/workflows`; Scorecard never saw the workflows—a concrete false-negative mode for this repository.
  - `--local=.` saw workflows: `Dangerous-Workflow 10`, `Pinned-Dependencies 6` (2 of 4 actions unpinned, `ci.yml:24` and `ci.yml:35`), `Token-Permissions 10`.
  - `--file-mode=git` scored `4.6`: `Pinned-Dependencies 6`, `Branch-Protection 3`, `Token-Permissions 10`, `Dangerous-Workflow 10`, `CI-Tests 10`, plus low/neutral process scores `Code-Review 0`, `Dependency-Update-Tool 0`, `Security-Policy 0`, `SAST 0`, `Maintained 0` (repository younger than 90 days), `Signed-Releases -1` (no releases), `Packaging -1`, `Contributors 0`, `CII-Best-Practices 0`, `Fuzzing 0`, `Vulnerabilities 10`, `License 10`, `Binary-Artifacts 10`.
- **Classification:** **Defer with rationale (advisory only; do not adopt CI gating).** If periodically desired, document a manual `--file-mode=git` run and supplement/track existing repository controls; revisit scheduled action only after repository age/release/governance decisions and false-positive review. No workflow or badge was added.

### 3.9 diffoscope

- **Versions/docs consulted:** [diffoscope.org](https://diffoscope.org/) — latest release **342** (2026-12-11), official container image `registry.salsa.debian.org/reproducible-builds/diffoscope`; reproducible-builds project tooling.
- **Fit and incremental benefit:** Recursively unpacks archives and translates formats to explain metadata/content differences when byte comparison is insufficient; does not itself make builds reproducible. Trial differences (GitHub prefix/mode/compression vs project archive) were fully explained by `tar` metadata and a canonical content manifest without diffoscope; it remains a fallback for unexplained mismatch.
- **Maintenance, trust, and cost:** Active reproducible-builds community tool; larger Python/container toolchain than the baseline's Git/gzip/Python stdlib tools. Routine container use adds supply-chain surface. No normal-baseline integration: on-demand run only for divergence; no production dependency or CI permission proposed.
- **Observed evidence/limits:** Documentary evaluation only; no diffoscope run was needed because all differences had known metadata/compression causes. Bounded trigger: if two runs from the same declared toolchain produce different bytes, preserve both archives and use diffoscope to identify differing bytes/metadata before changing anything.
- **Classification:** **Defer with rationale (on-demand diagnostic only).** Do not install or make it a baseline/CI dependency unless diagnosis is needed.

---

## 4. Bounded trials and evidence

All trials were read-only with respect to the repository (temporary clones/copies/containers only). Commands are reproducible starting points; container image names were pre-existing local images, not new project dependencies.

### 4.1 Deterministic source archive reproduction

| Field | Observed value |
|---|---|
| Tested revision | `74cab7c1fb56a704c1df55ec1ec60029548a2b28` |
| Commit timestamp / `SOURCE_DATE_EPOCH` equivalent | `1797271709` (`2026-12-14T15:08:29-03:00`) |

**Proposed command (prototype):**

```sh
bash scripts/source-archive.sh 74cab7c1fb56a704c1df55ec1ec60029548a2b28 /tmp/source.tar.gz
```

The prototype runs from a clean checkout:

```sh
set -euo pipefail
commit=74cab7c1fb56a704c1df55ec1ec60029548a2b28
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
  git -c tar.umask=0022 archive --format=tar \
      --prefix="paycrypto-me-primitives-php-$commit/" "$commit" | gzip -n -9
```

It prints revision, commit epoch, archive path, SHA-256, and tool versions.

**Reproduction matrix (observed):**

| Environment | Path / timezone / locale / umask | Toolchain | `tar` SHA-256 | `.tar.gz` SHA-256 |
|---|---|---|---|---|
| Clean bare clone A (host) | separate path / UTC / `C` / `022` | Git `2.56.1`, gzip `1.15` | `33b64291…c641752` | `d1e17ad3…ec2638c` |
| Clean bare clone B (host) | separate path / Pacific/Auckland / `C.UTF-8` / `077` | Git `2.56.1`, gzip `1.15` | `33b64291…c641752` | `d1e17ad3…ec2638c` |
| Clean clone + prototype script A/B | varied path/TZ/locale/umask | Git `2.56.1`, gzip `1.15` | — | `d1e17ad3…ec2638c` |
| Container `paycrypto-plugin-release-tools:0.4.3` | mounted clean clone | Git `2.47.3`, GNU tar `1.35`, gzip `1.13` | `33b64291…c641752` | `d1e17ad3…ec2638c` |
| Container `primitives-php83-m05-gmp:latest` | mounted clean clone | Git `2.39.5`, GNU tar `1.34`, gzip `1.12` | `33b64291…c641752` | `d1e17ad3…ec2638c` |

Full hashes and sizes:

- Uncompressed tar: `33b64291ba1162d5ffd1eca281077f2c7eb45fde107ff42590be7a293c641752` (3,563,520 bytes)
- Compressed `.tar.gz`: `d1e17ad367d4b25c91e2373cf758cb182113e304d1af6c3099ccdf499ec2638c` (1,343,760 bytes)
- Actual bytes were compared with `cmp`, not only hashes; no divergence was normalized away.

**Observed archive metadata:** root directory entry titled `paycrypto-me-primitives-php-<commit>/`; 256 content entries (38 directories, 217 files, 1 symlink `.agents/skills/diagram-artifacts -> ../../tools/skills/diagram-artifacts`); files/directories `0644`/`0755` (symlink `0777`), owner/group `root/root` (`0/0`), all mtimes equal to commit epoch `1797271709`; `.gitattributes export-ignore` removes `.github`, `tests`, `tools`, `scripts`, caches, lockfile, and Docker/dev files. `bash scripts/check-release.sh` passes on this tree and validates the same export content/exclusions.

**`SOURCE_DATE_EPOCH` note:** Setting `SOURCE_DATE_EPOCH=0` did not change `git archive` output timestamps; commit time is the deterministic timestamp source. Git 2.39.5 in the older container rejects `git archive --mtime` (exit 129), so the script intentionally relies on default commit timestamp rather than `--mtime`.

**Reproducibility scope and limits:**

- Scope: commit-addressed `.tar.gz`, clean Git checkout/bare clone, Linux GNU environment, and recorded Git/gzip toolchains; tool versions are part of generation output/evidence.
- Compression bytes are implementation-dependent in principle; if Git/gzip changes and output diverges, stop and re-evaluate rather than rewriting bytes. Identical bytes from tested versions is evidence, not a universal guarantee.
- Artifact contains no dependency install, lockfile, generated code, or network fetch; it does not reproduce Composer dev resolution or runtime containers.

### 4.2 Content equivalence with GitHub commit archive (bounded proxy)

Downloaded `https://github.com/paycrypto-me/paycrypto-me-primitives-php/archive/74cab7c1fb56a704c1df55ec1ec60029548a2b28.tar.gz` (HTTP 200) on 2026-12-17.

- GitHub archive outer SHA-256: `047b1fce99933cb024935ed87e202f699961b97d113522b7ff4347ab3901f796` (1,348,735 bytes). Bytes differ from the project archive because GitHub's compression settings/`tar.umask` differ and GitHub may regenerate/cache archives.
- **Canonical content manifest:** strip one top-level prefix and ignore the root directory entry; key by relative path; record type (`dir`/`file`/`symlink`), file content SHA-256 (or symlink target), and semantic executable class (`0755` if any executable bit, else `0644`); ignore raw group-write bits, uid/gid, and mtime; sort by path; hash the serialization.
- Result for both archives: **identical canonical manifest SHA-256 `3c2284bf7bb12eb013acfffd943eb3b809d153f6948e1d28b5ef6b8283c7d61c`**, 256 entries, same paths/types/content/symlink target/executable class.
- Observed metadata differences: GitHub archive uses modes `0664`/`0775` (dir `0775`, symlink `0777`) due to its tar umask, while project archive uses normalized `0644`/`0755` (`0777` symlink); both use prefix `paycrypto-me-primitives-php-74cab7c…/`, owner/group `root/root`, and mtime `1797271709`. Both include the root directory member.
- This demonstrates extracted-content equivalence for the GitHub commit-addressed proxy, **not** direct byte reproducibility of GitHub archives or the Composer/Packagist dist path. [GitHub source archive docs](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives) state compression settings may change over time and recommend commit IDs for content stability. Packagist returned 404 on 2026-12-17, so real consumer-path validation stays open (trigger: after authorized registration/publication).

#### GitHub ZIPball discrepancy and Phase 2 export correction (2026-12-18)

- **ZIPball finding at `74cab7c`:** GitHub's commit `.tar.gz` matched the project archive as recorded above, but the GitHub ZIPball (`https://api.github.com/repos/paycrypto-me/paycrypto-me-primitives-php/zipball/74cab7c1fb56a704c1df55ec1ec60029548a2b28`, SHA-256 `81b7d4405d44e16cf9c6b7bf812da842e7bf0c42b8ce7052a8e1cbd2263d0356`) differed in one entry: `.agents/skills/diagram-artifacts` was a regular `0777` file containing `../../tools/skills/diagram-artifacts` instead of a symlink. The symlink was already dangling because `tools/` is export-ignored.
- **Phase 2 correction:** draft [PR #62](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/62) at `4ef461373499081e2f8dcebdae3866ba338fa12f` adds `.agents export-ignore` and a `.agents/` leak check in `scripts/check-release.sh`. At that revision the 258-entry archive (37 directories, 221 files, 0 symlinks) matched across host (Git `2.56.1`/gzip `1.15`), `paycrypto-plugin-release-tools:0.4.3` (Git `2.47.3`/gzip `1.13`), `primitives-php83-m05-gmp:latest` (Git `2.39.5`/gzip `1.12`), GitHub `.tar.gz`, and GitHub ZIPball.
- **Phase 2 hashes:** project `.tar.gz` SHA-256 `07cf307604ff46b4e15a4b27043dbeb72f09918fe6168bc7460755d91c4a1b9b` (1,373,662 bytes), uncompressed tar SHA-256 `c18f9a139580f4b29e1256f0278ae4558f8c04f264ba5e68065a2f4269df4772` (3,573,760 bytes), GitHub `.tar.gz` outer SHA-256 `db1240b0fc9c4d5c5ffd5de6096557db2844e312b1cd5692546cec30c6cda620`, ZIPball outer SHA-256 `61ef9639fc375b2a9dbbd21ba752ac60e696270e73fb18097a1fa16620064b54`; all five share canonical manifest SHA-256 `c20ae9e0e663ba5f11e6a610c6ee9ed0fdd9c36565dc50665d29d1bef3e111cc`. GitHub archive URLs served the fork revision while PR #62 is open; outer bytes remain compressor-dependent.

### 4.3 CycloneDX SBOM bounded trial

- **Environment:** existing container `paycrypto-plugin-release-tools:0.4.3` (`PHP 8.3.36`, `Composer 2.11.2 2026-11-10`, `Git 2.47.3`, `Python 3.13.5`), temporary repository copy; no host or repository modification.
- **Commands (summary):**

  ```sh
  composer install --no-interaction --prefer-dist --no-progress
  composer global config --no-plugins allow-plugins.cyclonedx/cyclonedx-php-composer true
  composer global require --no-interaction cyclonedx/cyclonedx-php-composer:7.0.0
  composer CycloneDX:make-sbom --output-format=JSON --spec-version=1.6 \
    --mc-version=0.0.0 --output-reproducible --validate --output-file=/tmp/sbom.json
  composer CycloneDX:make-sbom --output-format=JSON --omit=dev --output-file=/tmp/sbom-runtime.json
  ```

- **Observed results:**
  - Fresh resolution created a temporary `composer.lock` (not added to the repository) with 27 dev packages (`phpunit/phpunit 10.5.67`, `phpstan/phpstan 2.4.0`, etc.); plugin `v7.0.0` installed globally in isolated `COMPOSER_HOME` with its dependencies (`cyclonedx/cyclonedx-library v5.1.0`, `opis/*`, `package-url/packageurl-php 2.1.0`, `composer/spdx-licenses 1.6.0`).
  - Full SBOM (spec 1.6 deterministic flag): 27 components; root `paycrypto-me/primitives`, type `application`, name `primitives`; two runs one second apart were byte-identical (`18b2cb36…141f315`; full SHA-256 `18b2cb36072964e8defc5fac3173729019185eb653ecb79f210490a37141f315`), serial/timestamp removed, generator tool entries missing plugin/library versions.
  - Default run (no `--mc-version`, spec 1.5, serial/timestamp present): `bom-ref` `paycrypto-me/primitives-1.0.0.0`; `metadata.component` omitted `version` and used unversioned purl. With `--mc-version=0.0.0` (spec 1.6), version/purl showed `0.0.0`.
  - `--omit=dev`: 0 components; dependencies reference only root; runtime requires only PHP `^8.3` (not represented as a component).
- **Conclusion:** Accurate for the *resolved dev tool graph*, not a source-package/runtime inventory; without a lockfile, resolution changes over time. Adds plugin trust/SBOM maintenance without consumer benefit today; defer until runtime dependencies/lock policy/consumer need changes.

### 4.4 OpenSSF Scorecard bounded trial

- **Environment:** downloaded official `scorecard v5.7.0` Linux/amd64 binary to `/tmp/opencode` (not installed); read-only API/file scans against repository revision `74cab7c`; authenticated with existing `gh` token.
- **Commands (summary):**

  ```sh
  scorecard --repo=github.com/paycrypto-me/paycrypto-me-primitives-php --show-details --format json
  scorecard --local=. --show-details --format json
  scorecard --repo=github.com/paycrypto-me/paycrypto-me-primitives-php --file-mode=git --show-details --format json
  ```

- **Observed results:** detailed scores are in [§3.8](#38-openssf-scorecard). Default archive mode scored `3.2` with a workflow false negative; local/git modes saw workflows, and `--file-mode=git` scored `4.6` (including branch protection `3` and expected low new/no-release scores).
- **Conclusion:** Useful as an optional advisory diagnostic, not a CI gate or blocker; future runs must use `--file-mode=git` or a checkout scan and triage new-project noise.

### 4.5 Not trialled / remaining limitations

- **Live GitHub attestation creation and positive/negative verification:** not run; requires authorized non-production branch/workflow push and runner execution. Only bounded trial needing a live GitHub run; workflow hardening and release integration also await agreement.
- **Packagist/Composer dist path:** package unregistered (HTTP 404); actual Composer-delivered ZIP unavailable. GitHub commit archive was only a content-equivalence proxy. ZIPball equivalence is recorded for the draft PR #62 revision in §4.2; real Packagist consumer-path validation stays open.
- **Standalone Sigstore/Cosign, in-toto tooling, SPDX, diffoscope:** documentary assessment only; no justified trial/installation. Diffoscope only for unexplained byte divergence.
- **CI container/gateway runtime:** [PR #57 CI run `50090644882`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/actions/runs/50090644882) passed all four jobs (`PHP 8.3 quality checks`, `PHP 8.4 quality checks`, `mirror-policy`, `runtimes`) at `52c1806491309db4c90b10f9e09e6641370f2a8b` (2026-12-17); local mirror/release checks passed. Preserve existing gates in implementation phases.

---

## 5. Proposed Baseline v0

> This section is a design proposal for maintainer agreement; only the prototype script exists. The workflow YAML below is a draft for review and is not active.

### 5.1 Artifact contract

| Field | Proposed Baseline v0 value |
|---|---|
| Source revision | Exact full commit SHA (resolved from ref/tag before packaging); never a mutable branch name in the prefix. |
| Artifact filename/prefix | `paycrypto-me-primitives-php-<full-commit-sha>.tar.gz` with single top-level prefix `paycrypto-me-primitives-php-<full-commit-sha>/` (commit-addressed, matches GitHub commit archive prefix; see §7). |
| Content selection | Git tree export with `.gitattributes export-ignore`; no generated files, vendor, tests, tools, scripts, `.agents`, or `.github` leaks. |
| Metadata | `git archive` order; owner/group `root/root` (`0/0`); mtime = committer timestamp (`%ct`); modes normalized via `-c tar.umask=0022` (`0644`/`0755`, symlink `0777`); no extra root metadata changes. |
| Compression | `gzip -n -9` (no filename/timestamp; explicit level). |
| Toolchain | Git and GNU gzip on Linux; record versions and commit epoch each build; tested Git 2.39.5–2.56.1 and GNU gzip 1.12–1.13–1.15; no network/PHP runtime dependency. |
| Command | `bash scripts/source-archive.sh <revision> <output.tar.gz>` prints revision, epoch, path, SHA-256, and tool versions. |
| Verification | Compare SHA-256 and bytes; validate required/excluded files with release checks; compare canonical manifest across different wrappers (GitHub archive/Packagist later). Use `cmp`/SHA-256 first; diffoscope only for unexplained divergence. |
| Explicit non-claims | Not byte-identical to GitHub/Packagist ZIP delivery; not a reproduced Composer dev dependency graph; not a hermetic build or reproducible CI container. |

### 5.2 Provenance workflow draft

**Proposed workflow identity:** `.github/workflows/source-artifact.yml`, triggered initially by `workflow_dispatch` only, run from a trusted ref selected by a maintainer (e.g. `main` for a non-production trial; never pull-request/fork events). The job is confined to the authoritative repository, uses a GitHub-hosted runner, read-only top-level permissions, and job-level write permissions only for OIDC/attestation:

```yaml
name: Source artifact provenance

on:
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: source-artifact-${{ github.ref }}
  cancel-in-progress: false

jobs:
  source-artifact:
    if: github.repository == 'paycrypto-me/paycrypto-me-primitives-php'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - name: Checkout exact revision
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
          fetch-depth: 1

      - name: Build deterministic source archive
        id: archive
        shell: bash
        run: |
          set -euo pipefail
          sha=$(git rev-parse HEAD)
          out="$RUNNER_TEMP/paycrypto-me-primitives-php-$sha.tar.gz"
          bash scripts/source-archive.sh "$sha" "$out"
          echo "artifact=$out" >> "$GITHUB_OUTPUT"
          echo "source_sha=$sha" >> "$GITHUB_OUTPUT"

      - name: Create SLSA build provenance attestation
        uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2
        with:
          subject-path: ${{ steps.archive.outputs.artifact }}
```

Notes for review:

- No upload/release step is needed for the trial: verifiers regenerate identical bytes from the same commit and check the digest against GitHub-stored attestations. A downloadable trial artifact needs a separately reviewed pinned upload step; no release publishing here.
- `artifact-metadata: write` is omitted because this is a file subject with no registry push/storage record; required permissions are `contents: read`, `id-token: write`, `attestations: write` (see §3.3).
- Tag/Release trigger expansion is deferred to Phase 4 and requires explicit release authorization.

**Verification policy (proposed command, once a live attestation exists):**

```sh
gh attestation verify "$archive" \
  --repo paycrypto-me/paycrypto-me-primitives-php \
  --signer-workflow paycrypto-me/paycrypto-me-primitives-php/.github/workflows/source-artifact.yml \
  --source-digest "$commit" \
  --predicate-type https://slsa.dev/provenance/v1 \
  --deny-self-hosted-runners \
  --format json
```

- `--repo` binds the attestation to the upstream repository; `--signer-workflow` pins signing workflow path; `--source-digest` checks the certificate's source repository digest; `--deny-self-hosted-runners` enforces hosted-runner provenance; `--predicate-type` pins SLSA provenance v1; `--format json` preserves certificate/source/predicate evidence. A future/gh-version-specific optional `@<ref>` on `--signer-workflow` can pin the ref too; source commit pinning remains mandatory.
- Online verification fetches from the GitHub API and checks transparency-log evidence. Offline verification needs `gh attestation download` bundle plus `gh attestation trusted-root`; without repository-ID checking it cannot detect repository renames/reuse, as GitHub documents.

**Positive and negative trial controls (Phase 3 exit evidence):**

| Control | Required outcome |
|---|---|
| **Positive:** verify untouched reproducible archive with exact command above | Pass; preserve artifact SHA-256, source commit, workflow run/attestation URL, `gh` version, toolchain output, and JSON verification summary. |
| **Tampered artifact:** change one byte/append data to a copy | Fail (digest mismatch). |
| **Wrong identity:** verify untouched archive with wrong `--signer-workflow` path (and/or wrong `--repo`) | Fail identity/repository policy. |
| **Wrong source revision:** verify untouched archive with a different `--source-digest` | Fail source revision policy. |
| **Wrong predicate type:** verify untouched archive with a non-SLSA predicate type | Fail predicate policy. |
| Unexpected trial results | Record honestly; no production tag, GitHub Release, or Packagist publication is part of the trial. |

### 5.3 Workflow dependency hardening (Phase 1 change)

- Pin `runtimes` and `quality` checkout steps in [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) to `11d5960a326750d5838078e36cf38b85af677262` (`v4.4.0`) with a readable comment, matching mirror-policy and GitLab mirror pins.
- Add `persist-credentials: false`; all jobs are read-only and need no persisted Git credential.
- Keep existing `permissions: contents: read`, runner labels, matrix, Docker/Composer gates, and mirror behavior unchanged.
- **Reviewed update procedure:** resolve each release tag to a full commit SHA (peeled commit SHA for annotated tags), review upstream release/diff, update every occurrence plus comment, run `python3 scripts/test-mirror-gitlab.py` and `bash scripts/check-release.sh`, and record review/CI in the PR. Dependency-update automation (e.g. Dependabot) is deferred; manual reviewed updates suffice for one action.
- Repository setting gaps reported in §2.1 remain out of scope; tightening them is a separate owner/governance decision.

### 5.4 Documentation and release integration (Phase 4 change, after agreement)

- In Phase 4, replace the current non-active pointer in [`docs/GUIDE-RELEASE.md`](../../GUIDE-RELEASE.md) with operations covering canonical source archive, SHA-256/manifest verification, metadata/toolchain scope, attestation policy and negative controls, trust/limits, and how an authorized release attaches/preserves artifact, digest, and evidence. Keep source/tag, packaging, validation, and publishing distinct.
- Preserve fresh-resolution compatibility CI and intentional absence of `composer.lock`; record that bounded verification (`PHP 8.3.36`/`Composer 2.11.2`, 27 freshly resolved dev packages on 2026-12-17) is not a reproducible dependency graph. Keep APT/time-dependent resolution, Composer resolution, and source archive reproducibility separate.
- Update [`docs/README.md`](../../README.md) map and, when accepted, link Issue #53 and evidence/review records; no duplicate Issue history or parallel governance system.
- GitLab mirror stays recovery-only without release assets/attestations. Packagist indexing/publication is independent and needs explicit authorization; validate real Packagist dist equivalence only when available.

### 5.5 SLSA comparison and claimed guarantees

| SLSA area | Proposed Baseline v0 status | Claim boundary |
|---|---|---|
| Build L1 (provenance exists, consistent process, distributed) | Planned through deterministic script + GitHub attestation API + documented verification command. | Once live trial succeeds, state only that this provenance exists for the exact artifact/commit; distribution via GitHub API/CLI is available. |
| Build L2 (hosted platform, authentic provenance, consumer verification) | Design uses GitHub-hosted runner, platform-signed OIDC/Sigstore provenance, pinned workflow/source revision verification. | GitHub docs state artifact attestations by themselves provide SLSA v1.0 Build Level 2; do not self-certify L2 merely because an attestation exists. Record live positive/negative evidence and review before any formal claim. |
| Build L3 (hardened/isolated builder, unforgeable provenance) | Not implemented: build and attestation run in the same non-reusable workflow; repository write-access boundary is not isolated by reusable workflow. | No L3 claim. Defer reusable-workflow/hardened-builder design until justified. |
| Source Track (L1–L4) | Repository uses Git/VCS (L1 practice), commit pinning and export rules; no source provenance attestations, enforced required reviews/status checks, or two-party review controls observed. | No Source Track level claim. Defer; owner-side ruleset review is separate. |

Trust boundary summary: provenance proves the GitHub workflow/repository/source commit signed that exact artifact digest on a hosted runner; it does not prove absence of vulnerabilities, correct code, safe dependencies, or trustworthy future repository writers. GitLab mirror carries no evidence. `gh` predicate fields are workflow-controlled; verification policy must rely on certificate identity, source digest, subject digest, and transparency timestamps.

---

## 6. Staged migration plan

Each phase is independently reviewable and may be deferred without blocking active PIP-0003 work. No phase authorizes a production tag, GitHub Release, or Packagist publication by itself.

| Phase | Small deliverable | Entry/preconditions | Exit criteria / evidence |
|---|---|---|---|
| **0 — Proposal agreement** | This evaluation + prototype script in draft PR #57 | Issue #53 review; maintainer available for material choices | Explicit decisions recorded for §7 items (at minimum artifact naming/prefix, toolchain scope, live trial location/workflow identity, release-trigger boundary); no production changes. |
| **1 — Workflow dependency hardening** | Pin two `actions/checkout@v4` refs in `ci.yml`, add `persist-credentials: false`; document update procedure; report settings gaps in Issue | Phase 0 agreement; existing CI green baseline | Diff limited to pins/credentials/docs; `test-mirror-gitlab.py` and `check-release.sh` pass; PR CI green; no mirror/behavior change. |
| **2 — Deterministic source artifact + verification** | Adopt/adjust `scripts/source-archive.sh`; add content/manifest verification as needed; document generation and two-environment reproduction | Phase 0 naming/toolchain decisions; Phase 1 (or parallel if file-disjoint) | One documented command outputs `.tar.gz` + SHA-256 + tool versions; two clean environments (varied path/TZ/locale/umask) byte-identical; release checks pass on archive content; manifest comparison documented; Packagist gap recorded; no release workflow/tag change. |
| **3 — Provenance workflow + non-production trial** | Add pinned `source-artifact.yml` (`workflow_dispatch` only) with least-privilege job permissions; run authorized non-production trial | Phase 2 merged; maintainer authorizes trial ref/location and workflow identity; permissions confirmed | Positive verification with exact repository/workflow/source-digest/hosted-runner policy; negative controls (tampered artifact, wrong identity/source digest/predicate) rejected; evidence preserved in Issue/PR with run/attestation URLs, SHA-256, tool versions, `gh` version; no production tag/release/Packagist. If authorization unavailable, record blocked gate; do not claim success. |
| **4 — Release integration and docs** | Integrate active procedure into `docs/GUIDE-RELEASE.md` and update `docs/README.md` (proposal already non-active); when authorized, wire publication of artifact/digest/evidence and validate consumer path | Phase 3 accepted evidence; separate maintainer authorization for release/publishing behavior | Release guide complete, doc-link gate passes, independent review complete, fresh-resolution CI/no-lockfile preserved; first authorized release verifies published artifact/attestation/evidence and Packagist dist content equivalence when available. |

**Deferred follow-ups and explicit triggers:**

- **SBOM (CycloneDX preferred if adopted):** runtime Composer deps appear; lock/pinning policy changes; consumer/regulatory need for a declared inventory; or SBOM attestation at a declared scope. Re-run trial; choose one format.
- **SLSA Build L3 / reusable workflow / hermetic builder / pinned CI images or APT:** untrusted/shared build steps, multiple maintainers needing stronger isolation, distribution beyond GitHub, or reproducibility drift/audit requiring stronger controls. Record before expanding scope.
- **Standalone Cosign / custom Sigstore policy:** non-GitHub distribution, offline verification beyond `gh attestation`, or incident/policy requirement. Do not duplicate signatures before a trigger.
- **Scorecard advisory run/action:** periodic maintainer request after more history/releases/governance decisions; use `--file-mode=git` or checkout including `.github`; never gate CI on heuristics.
- **diffoscope:** first unexplained byte divergence from the same declared toolchain; preserve both archives and run the official container.
- **Branch/tag protection, immutable releases, dependency-update automation:** owner-side governance; report gaps without silently changing repository rules.

---

## 7. Decisions requested from maintainer

| # | Decision | Options, recommendation, and constraint |
|---|---|---|
| 1 | **Artifact naming/prefix** | Approve commit-addressed `paycrypto-me-primitives-php-<full-sha>.tar.gz` + matching prefix (recommended for immutability and direct content comparison with GitHub commit archives), or version-addressed naming (e.g. `...-<version>/`)? Changing naming later changes bytes/digests and requires re-attestation. |
| 2 | **Packaging toolchain scope** | Accept recorded Linux Git/GNU gzip versions/evidence with drift re-verification (recommended now), or require a pinned packaging container/image before adoption? No new runtime dependency either way. |
| 3 | **Live trial authorization** | Approve non-production `workflow_dispatch` in `paycrypto-me/paycrypto-me-primitives-php` (preferred for final workflow/repository identity) or fork-only mechanics trial (does not prove upstream verifier identity/policy); confirm `source-artifact.yml` path, trusted ref, and OIDC/attestation permissions. No tag/release/Packagist output. |
| 4 | **Release boundary** | Keep provenance `workflow_dispatch`-only until explicit release authorization, or plan tag-triggered release path now? Decide whether/how authorized releases publish artifact, SHA-256, and attestation evidence (e.g. Release assets plus retained bundle) and whether tag protection/immutable releases are considered. |
| 5 | **Prototype script** | Accept `scripts/source-archive.sh` as starting point (possibly renamed/revised), and whether Phase 2 integrates archive verification into `check-release.sh` or a separate check. |
| 6 | **Deferred items confirmation** | Confirm deferral of SBOM (CycloneDX/SPDX), Scorecard workflow/gating, standalone Cosign/in-toto tooling, diffoscope, and dependency-update automation under the triggers above; confirm repository ruleset/tag protection remains out of scope or handled separately. |

---

## 8. Acceptance mapping to Issue #53

| Issue #53 requirement | Proposal / evidence status |
|---|---|
| Inventory/pin external Actions, least privilege, unpersist credentials, verify CI/mirror preserved | Inventory complete; controls/gaps observed; Phase 1 patch in draft [PR #60](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/60) at `b0c1a18`; pending review/merge. |
| Select/document one deterministic source artifact and command; reproduce in two clean environments; vary path/time/locale | Prototype + trial byte-identical (SHA-256) across environments/toolchains; GitHub-proxy canonical manifest comparison complete; Packagist blocked (404); Phase 2 export correction in draft [PR #62](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/62) at `4ef461373499081e2f8dcebdae3866ba338fa12f` with review/merge pending. |
| Check exported content against release checks | `check-release.sh` passes and archive matches export rules; draft [PR #62](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/62) adds the `.agents/` leak check and was verified against GitHub `.tar.gz`/ZIPball at `4ef4613`; integration pending review. |
| Verifiable provenance for exact artifact and source revision; positive + negative verification evidence | Workflow drafted with pinned action/least privilege; live trial **not run** (authorization/permission gate)—no verification claim yet. |
| Compare achieved controls with SLSA v1.2; report only substantiated guarantees | Map in §5.5; no formal level claimed; L2 evidence awaits trial/review. |
| Update release guide/docs map; preserve fresh resolution/no lockfile; record limitations | Both link this evaluation as non-active; active procedure integration pending Phase 4; limitations recorded and fresh-resolution/no-lockfile preserved. |
| No production tag/release/Packagist; no architectural redesign/governance replacement | Maintained: no tag, Release, Packagist registration, namespace/module, or PIP; trail in Issue #53, draft PR #57, and this evaluation. |

---

## 9. References consulted (2026-12-17)

Versioned candidate specs, tools, and official pages are linked inline in §3–§4. Additional base and verification references:

- **SLSA v1.2:** <https://slsa.dev/spec/v1.2/> (tag `v1.2`, commit `19e4e2f005f871270c4f555fc47afecfb37f3efe`).
- **in-toto Statement v1:** [specification](https://github.com/in-toto/attestation/blob/v1.2.0/spec/v1/statement.md) (commit `df02077bf97218a8860a5c534eff1f1381f56984`).
- **GitHub CLI verification manual:** <https://cli.github.com/manual/gh_attestation_verify> (`gh 2.108.0`).
- **Repository records:** [Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53), [draft PR #57](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/57), [draft PR #60](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/60), [draft PR #62](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/62), [Release guide](../../GUIDE-RELEASE.md), [GitLab mirror operations](../../operations/gitlab-mirror.md), [documentation map](../../README.md), [Public Architecture Canonical v1.1 §12–13](../../canonicals/public-architecture/paycrypto-public-architecture-canonical-v1.1.md#12-supply-chain-assurance-relationship).
