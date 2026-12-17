# Supply-Chain Integrity Baseline Evaluation and Staged Adoption Plan

> **Status:** Proposed (2026-12-17) — research, bounded local trials, and a draft incremental plan for [Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53). Material choices remain open for explicit maintainer agreement. No production tag, GitHub Release, or Packagist publication is proposed or authorized by this document.
>
> **Authority:** Non-canonical pre-adoption evaluation and implementation proposal. It is **not** a PIP, a domain canonical, or authorization to change workflows, repository settings, release behavior, or publishing state. Ordinary repository infrastructure within accepted boundaries needs no new PIP; if implementation reveals a normative architectural guarantee or a governed authority change, stop that part and assess materiality separately.
>
> **Inspected baseline:** `upstream/main` at `74cab7c1fb56a704c1df55ec1ec60029548a2b28` (2026-12-17). The local worktree branch also contains one proposed prototype script, [`scripts/source-archive.sh`](../../../scripts/source-archive.sh), explicitly marked as not wired into release or CI.

---

## 1. Recommendation at a glance

**Baseline v0 (proposed, smallest useful slice):**

1. **Harden existing workflows:** pin the two mutable `actions/checkout@v4` references in CI to the already-used full commit SHA (`11d5960a326750d5838078e36cf38b85af677262`, `v4.4.0`), disable persisted checkout credentials where unnecessary, and document the reviewed update procedure. Preserve existing permissions and gates.
2. **One deterministic source artifact:** produce a commit-addressed `paycrypto-me-primitives-php-<commit>.tar.gz` from `git archive` with fixed metadata and `gzip -n -9`, plus SHA-256 evidence. Reproduction is scoped to the source archive only, not Composer/Packagist ZIP delivery, CI images, APT packages, or fresh dependency resolution.
3. **GitHub-native provenance:** after maintainer authorization, add a small `workflow_dispatch` workflow on a trusted ref that rebuilds the artifact and creates a GitHub/Sigstore SLSA build-provenance attestation; demonstrate positive and negative `gh attestation verify` controls. No untrusted PR/fork trigger and no production release or publication.
4. **Integrate evidence without process duplication:** document artifact scope, reproduction, verification policy, trust assumptions, and limitations in the release guide and documentation map once the baseline is accepted. Keep fresh-resolution Composer CI and the no-lockfile policy unchanged.

**Adoption classification summary:**

| Candidate | Classification | Baseline v0 treatment |
|---|---|---|
| SLSA v1.2 Build/Source tracks | **Adopt now (selective); defer formal level claims** | Use Build v1.2 requirements as a gap checklist and the SLSA provenance predicate through GitHub attestations. Do not claim Build L2/L3 or Source Track compliance solely because an attestation exists. |
| Reproducible Builds | **Adopt now (bounded scope)** | Deterministic commit-addressed `.tar.gz`, documented metadata/toolchain scope, two-environment byte comparison, and extracted-content manifest comparison. Defer reproducible CI images/hermetic builds. |
| GitHub Artifact Attestations | **Adopt now (proposed; live trial permission-gated)** | Native provenance via `actions/attest@v4.2.2` (pinned SHA) and `gh attestation verify`; reuse Sigstore through GitHub instead of a second signing stack. |
| Sigstore / Cosign | **Reject for Baseline v0 (revisit on trigger)** | GitHub attestations already use Sigstore Public Good Instance signing/transparency. Standalone Cosign duplicates signing identity and verification tooling without a demonstrated non-GitHub demand. |
| in-toto | **Adopt now (format only); defer standalone tooling** | Consume in-toto Statement/SLSA predicate compatibility through GitHub's native attestation bundle; deploy no additional in-toto CLI or service. |
| CycloneDX / CycloneDX PHP Composer | **Defer with rationale** | Bounded trial worked technically but described a time-varying resolved dev graph, not the source package or runtime graph; runtime-only output was empty. Revisit when runtime dependencies, pinning policy, or consumer needs justify an SBOM. |
| SPDX | **Defer with rationale** | Viable standard, but no comparable first-class PHP/Composer generator was evidenced; avoid dual formats. Revisit jointly with SBOM adoption or a concrete consumer requirement. |
| OpenSSF Scorecard | **Defer with rationale (advisory only)** | Trial exposed useful findings and a concrete false-negative mode (`--file-mode=archive` missed workflows hidden by `.gitattributes export-ignore`). Do not gate CI or add an external assurance integration now. |
| diffoscope | **Defer with rationale (on-demand diagnostic only)** | Byte/hash comparison plus a canonical manifest was sufficient for all observed comparisons. Use diffoscope only if an unexplained divergence needs diagnosis; not a baseline dependency. |

**Decisions requiring explicit agreement before implementation** are listed in [§7](#7-decisions-requested-from-maintainer). Until agreed, the workflow draft, artifact naming, packaging toolchain scope, and release integration remain proposals rather than frozen design.

---

## 2. Baseline observations at `74cab7c` (2026-12-17)

### 2.1 Existing controls and gaps

| Area | Observed at inspected revision/date | Implication |
|---|---|---|
| CI workflows | [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) has top-level `permissions: contents: read`. `mirror-policy` pins `actions/checkout` to `11d5960a326750d5838078e36cf38b85af677262` with `persist-credentials: false`. `runtimes` and `quality` still use mutable `actions/checkout@v4` without `persist-credentials: false`. | Two mutable action references and persisted credentials in read-only jobs are the immediate hardening targets. |
| External references inventory | Only four external `uses:` references exist, all `actions/checkout`; no reusable workflows or other Actions. [`.github/workflows/gitlab-mirror.yml`](../../../.github/workflows/gitlab-mirror.yml) already uses the pinned SHA and unpersisted credentials. | Small inventory; no hidden action dependency expansion. |
| Mirror | [GitLab mirror](../../operations/gitlab-mirror.md) copies Git history only; release assets and attestations are outside its coverage. | GitLab is a recovery path, not an independent builder or attestation store. |
| Repository settings | Public repository, default branch `main`. Ruleset `Branch Protection Rule` (active, default branch only) enforces only ref deletion prevention and non-fast-forward prevention; no required status checks or required PR reviews were observed. Classic branch protection returned 404. Actions permissions: `allowed_actions: all`, `sha_pinning_required: false`, default workflow permissions `read`. | Builder trust remains repository write access. These gaps are reported, not changed here; changing rules is an owner-side governance action. |
| Release/archive tooling | [`.gitattributes`](../../../.gitattributes) export-ignores dev/tooling paths; [`scripts/check-release.sh`](../../../scripts/check-release.sh) validates required files, exclusions, docs, and `git archive HEAD` contents. [`scripts/release.sh`](../../../scripts/release.sh) validates a tag candidate in pinned PHP images and creates annotated tags; it produces no source artifact digest or provenance. | Reuse export rules and archive checks; add deterministic packaging and provenance without duplicating validation. |
| Runtime/toolchain pins | PHP and Composer image digests are pinned in [`scripts/php-images.sh`](../../../scripts/php-images.sh) and [`Dockerfile`](../../../Dockerfile). `apt-get install git unzip` resolves time-dependent packages. Composer lockfiles are intentionally not versioned; CI resolves dev dependencies fresh. | Source archive byte reproducibility is independent from APT/Composer resolution; those limits must stay explicit and separate. |
| Releases/Packagist | GitHub API reported no tags and no releases; `https://repo.packagist.org/p2/paycrypto-me/primitives.json` returned HTTP 404, and Packagist returned `Package not found` (2026-12-17). | Real Composer/Packagist dist-path validation is unavailable. GitHub's commit-addressed archive is a bounded proxy only; consumer-path validation stays open. |
| Existing evidence | Local gates passed at the inspected revision: `python3 scripts/test-mirror-gitlab.py` (16 tests) and `bash scripts/check-release.sh`. No deterministic artifact reproduction, attestation, SBOM, or Scorecard integration was present. | The baseline starts from a clean, test-covered repository state without changing active PIP-0003/C4 work. |

### 2.2 Overlap map

- **SLSA + Reproducible Builds + GitHub attestations + in-toto + Sigstore:** SLSA supplies requirements and the provenance predicate; in-toto supplies the Statement/bundle format; GitHub supplies OIDC-based signing/transparency through Sigstore and stores the attestation; Reproducible Builds supplies the artifact metadata discipline and reproduction check. They are complementary layers, not five separate products to deploy.
- **CycloneDX + SPDX:** overlapping SBOM formats; only one should be selected if SBOM adoption later occurs.
- **Scorecard + existing CI/mirror checks:** Scorecard checks some existing controls (pinned dependencies, token permissions, workflow patterns, branch protection) and adds external heuristics, not runtime correctness or archive reproducibility.
- **diffoscope:** diagnostic replacement/addition to simple comparison, not a reproducibility mechanism by itself.

---

## 3. Candidate evaluation

Versions, revisions, and documentation were checked on 2026-12-17. Candidate maintenance posture is reported as observed on that date, not as a guarantee. "No host installation" was preserved; container trials used existing local images.

### 3.1 SLSA (Build and Source tracks)

- **Version/docs consulted:** SLSA v1.2 (`v1.2` tag commit `19e4e2f005f871270c4f555fc47afecfb37f3efe`), pages [Build track basics](https://slsa.dev/spec/v1.2/build-track-basics), [Build requirements](https://slsa.dev/spec/v1.2/build-requirements), [Distributing provenance](https://slsa.dev/spec/v1.2/distributing-provenance), [Verifying artifacts](https://slsa.dev/spec/v1.2/verifying-artifacts), [Source requirements](https://slsa.dev/spec/v1.2/source-requirements), and [Assessing build platforms](https://slsa.dev/spec/v1.2/assessing-build-platforms).
- **Fit:** Build track L1/L2 requirements map to a consistent packaging command on a GitHub-hosted runner with platform-generated signed provenance; Build L3 requires hardened isolation (for example, reusable-workflow separation per GitHub's documentation). Source track adds source provenance and organizational controls (L1 version control through L4 two-party review). No PHP/Composer-specific dependency; verification uses `gh attestation verify` against `https://slsa.dev/provenance/v1`.
- **Maintenance/security posture and trust:** Approved specification maintained by the SLSA framework/OpenSSF community. It defines claims and verifier expectations, not a hosted service. Trust depends on the build platform, signing identity, consumer policy, and repository controls; provenance is not proof that the artifact is secure.
- **Integration effort/dependencies/permissions/cost:** No runtime cost or new PHP dependency. Effort is investigation, workflow/script changes, documentation, and verification controls. Formal level claims would require careful requirement evidence and a trusted builder design; no hosted service purchase is required.
- **Overlap and incremental benefit:** Provides the vocabulary and gap checklist for the whole baseline, and the provenance predicate consumed through GitHub attestations. Formal compliance adds little value today for a PHP source archive produced by a simple commit-based packaging step.
- **Observed evidence/limits:** GitHub documentation states artifact attestations by themselves provide SLSA v1.0 Build Level 2, and reusable workflows can help reach Build Level 3 ([artifact attestations concepts](https://docs.github.com/en/actions/concepts/security/artifact-attestations)). Those claims are about a configured builder; they are not automatically proven by this proposal. No live trial has occurred.
- **Classification:** **Adopt now (selective requirements and predicate); defer formal Build L2/L3 and Source Track claims.** Revisit L3/reusable workflow when the release process needs stronger isolation or more maintainers/automation share the builder; revisit Source Track if organizational branch protection/review controls and source attestations are adopted.

### 3.2 Reproducible Builds

- **Version/docs consulted:** [Definition](https://reproducible-builds.org/docs/definition/), [Archive metadata](https://reproducible-builds.org/docs/archives/), and [`SOURCE_DATE_EPOCH` specification revision 1.2 (2026-09-23)](https://reproducible-builds.org/specs/source-date-epoch/).
- **Fit:** A Git-exported source tree is the smallest useful artifact. `git archive` already fixes entry order, ownership, and commit-derived timestamps while honoring `.gitattributes export-ignore`; explicit `tar.umask` normalization and `gzip -n -9` fix the remaining archive metadata. No PHP/Composer runtime dependency is added, and the packaging step needs no network.
- **Maintenance/security posture and trust:** Community standard/practices, not a service or library dependency. Reproduction assumes the same commit/tree, declared tool behavior, and trusted Git/gzip toolchain; it does not prove source correctness or reproduce third-party tool resolution.
- **Integration effort/dependencies/permissions/cost:** Low: one shell script using Git, gzip, and `sha256sum`; no new permissions, secrets, or hosted cost. Verification can use standard table tools and an optional canonical manifest.
- **Overlap and incremental benefit:** Directly addresses the byte-reproducibility requirement and gives verifiers a stable artifact to bind to provenance. The trial already demonstrated byte-identical output across clean environments and Git/gzip versions (see [§4](#4-bounded-trials-and-evidence)).
- **Limitations:** `SOURCE_DATE_EPOCH` is not read by `git archive`; the commit timestamp is used (the trial confirmed setting `SOURCE_DATE_EPOCH=0` had no effect). Older Git 2.39.5 does not support `git archive --mtime`, so the script does not rely on it. Compressed bytes can theoretically vary if a toolchain changes its compression implementation; the declared scope must record tool versions and re-run reproduction evidence when they change. Reproducible CI images, APT package resolution, and Composer/Packagist ZIP delivery are outside this baseline.
- **Classification:** **Adopt now (bounded source-archive scope).** Defer hermetic/reproducible CI images, pinned APT resolution, reproducible dependency graphs, and independent continuous rebuilding until a concrete need appears.

### 3.3 GitHub Artifact Attestations

- **Version/docs consulted:** GitHub docs [Using artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), [Concepts](https://docs.github.com/en/actions/concepts/security/artifact-attestations), [Offline verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline), [Managing attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/manage-attestations), [SLSA L3 reusable workflow guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating); `actions/attest` `v4.2.2` (release 2026-08-04, tag commit `1e69f48acb82d1966a394da916b4c1698aa569d6`), `action.yml`/README, and GitHub CLI `gh 2.108.0` (`gh attestation verify --help`).
- **Fit:** `actions/attest` generates in-toto/SLSA build provenance for an exact file digest; public repositories use the Sigstore Public Good Instance and public transparency log. `gh attestation verify` checks artifact digest, source repository/owner, signer workflow identity, predicate type, source digest/ref, and can require a GitHub-hosted runner (`--deny-self-hosted-runners`). It supports online lookup and offline bundle verification with trusted roots.
- **Maintenance/security posture and trust:** Provided by GitHub; action is maintained (v4.2.2, MIT). Trust assumptions include GitHub Actions OIDC issuance, repository/workflow write-access boundary, GitHub attestation API/storage, and Sigstore Public Good Instance + transparency log availability. Action behavior observed at v4.2.2: for file subjects (no registry push), job permissions are `contents: read`, `id-token: write`, `attestations: write`; `artifact-metadata: write` is only relevant to storage records/registry pushes. Public-repository attestations are not supported on GitHub Enterprise Server; private/internal repositories require GitHub Enterprise Cloud and use GitHub's Sigstore instance without a transparency log (per action README/docs).
- **Integration effort/dependencies/permissions/cost:** Small workflow addition using one pinned Action after checkout; one job with elevated OIDC/attestation permissions, no secrets or external account. CLI verification requires `gh`; offline verification also needs a trusted-root snapshot. No direct monetary cost observed for public repositories; platform availability is a dependency.
- **Overlap and incremental benefit:** Delivers signing/transparency/provenance without introducing Cosign or a custom signing service; the attestation uses in-toto/SLSA formats. It is the primary provenance mechanism proposed for Baseline v0.
- **Limitations:** Attestations bind a digest and build identity, not security quality. GitHub docs warn to verify attestations to realize benefit. GitHub stores attestations and repository admins can delete them; deleting an attestation breaks future verification. Offline bundle verification cannot detect repository renames/reuse, and trusted-root snapshots do not reveal later key revocation. `gh attestation verify` warns that predicate fields are workflow-controlled while certificate identity and verified timestamps are signed; policy should pin workflow path/source digest and hosted-runner requirement. Current repository ruleset lacks required reviews/status checks, so workflow integrity depends on repository write-access governance.
- **Observed evidence/limits:** Local CLI capability and action metadata verified; **live attestation creation/verification is not yet run** because it requires pushing/running a non-production workflow under an authorized identity. See [§5.2](#52-provenance-workflow-draft) and [§6](#6-staged-migration-plan) Phase 3.
- **Classification:** **Adopt now (proposed; live trial gated by maintainer authorization).** Defer reusable-workflow L3 isolation, custom predicates, and SBOM attestations unless separately justified.

### 3.4 Sigstore / Cosign

- **Version/docs consulted:** Sigstore docs [Overview](https://docs.sigstore.dev/about/overview/), [Security model](https://docs.sigstore.dev/about/security/), [Threat model](https://docs.sigstore.dev/about/threat-model/), and [Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/); `cosign v3.1.6` (release 2026-11-25, tag object `859cd19d53aa3ad500ece5640efdc577e6243afb`, build commit `252f10a80ba871152a12e5ee324ad1e02c85d079`, Apache-2.0).
- **Fit:** Works standalone via OIDC keyless signing, Fulcio short-lived certificates, Rekor transparency log, and TUF trust root; also signs blobs and OCI images. GitHub artifact attestations already use Sigstore's public-good instance for public repositories and emit Sigstore bundles verifiable by `gh`.
- **Maintenance/security posture and trust:** Active OpenSSF project with a defined trust root/threat model. Standalone deployment adds dependence on OIDC identity, Fulcio/Rekor availability, transparency-log monitoring, and trust-root updates; deployment/community monitoring is part of the security model. GitHub handles signing/transparency integration for hosted attestations, reducing project operational surface.
- **Integration effort/dependencies/permissions/cost:** New CLI/toolchain, signing workflow, identity/policy configuration, and verification documentation; for blobs/registry-less artifacts, custom bundle storage/distribution is needed. No PHP dependency, but significant duplication for the same platform.
- **Overlap and incremental benefit:** Direct overlap with GitHub Artifact Attestations. Standalone Cosign would only add distinct value for non-GitHub distribution targets, custom policy engines, or offline/custom trust-root workflows not supported by `gh`.
- **Observed evidence/limits:** Host has `cosign v3.1.6`, but no signing/verification trial was run because native GitHub attestations are the candidate path and no attestation exists yet. No PHP/Composer integration is needed.
- **Classification:** **Reject for Baseline v0 (duplicative).** Revisit if artifacts move outside GitHub, a consumer requires Cosign-native bundles/policy enforcement, or GitHub attestation availability/trust assumptions prove inadequate.

### 3.5 in-toto

- **Version/docs consulted:** [`in-toto/attestation` v1.2.0](https://github.com/in-toto/attestation/releases/tag/v1.2.0) (release 2026-03-18, tag commit `df02077bf97218a8860a5c534eff1f1381f56984`), [Statement layer v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) (fields `_type`, `subject`, `predicateType`, `predicate`), and vetted predicates documentation.
- **Fit:** GitHub's `actions/attest` output is a Sigstore bundle containing an in-toto Statement with a SLSA provenance predicate. PHP/Composer projects do not need in-toto libraries to consume or produce this format.
- **Maintenance/security posture and trust:** Community specification maintained under in-toto; format only, no runtime trust anchor of its own. Trust is provided by the envelope/signing mechanism (Sigstore/GitHub).
- **Integration effort/dependencies/permissions/cost:** Zero additional effort beyond using `actions/attest`/`gh attestation verify`; deploying standalone in-toto tooling would add another CLI/attestation lifecycle and storage path without a demonstrated need.
- **Overlap and incremental benefit:** The format is already used; standalone tooling overlaps with GitHub CLI attestation verification and bundle creation.
- **Observed evidence/limits:** Documented format alignment and GitHub action README confirm in-toto format; no standalone tooling trial warranted.
- **Classification:** **Adopt now (format compatibility through GitHub attestation); defer/reject standalone in-toto deployment** unless a cross-platform attestation workflow or custom predicate toolkit is needed.

### 3.6 CycloneDX / CycloneDX PHP Composer

- **Version/docs consulted:** [CycloneDX specification 1.7.2](https://github.com/CycloneDX/specification/releases/tag/1.7.2) (2026-09-17; ECMA-424), [CycloneDX PHP Composer `v7.0.0`](https://github.com/CycloneDX/cyclonedx-php-composer/releases/tag/v7.0.0) (2026-12-01, tag commit `39706996613e0f01661421d23337c9cedb499f84`, Apache-2.0, official CycloneDX project), plugin README and Packagist metadata.
- **Fit:** Composer plugin `CycloneDX:make-sbom` integrates directly with PHP/Composer and outputs CycloneDX JSON/XML (spec 1.1–1.7); `--omit=dev` can exclude development/plugin packages. Requires PHP ^8.3, Composer plugin API ^2.3, and dependencies (`composer/spdx-licenses`, `cyclonedx/cyclonedx-library`, `package-url/packageurl-php`, `opis/*`). It uses a Composer plugin, so installation requires allow-plugins trust and executes plugin code.
- **Maintenance/security posture and trust:** Active official OWASP CycloneDX project, recent v7.0.0 release adding PHP 8.3+ floor/PHP 8.5 support. Trust surface if used in a privileged workflow: Composer plugin dependency chain and Packagist resolution; best run in an isolated tool container/step without write permissions. Instrumentation reads `composer.json`, a working lockfile/installed setup, and installed packages.
- **Bounded trial (observed 2026-12-17):** In an isolated container (`PHP 8.3.36`, `Composer 2.11.2`), a temporary copy of the repository resolved 27 dev packages fresh, generated a temporary lockfile (never added to the repository), installed `cyclonedx/cyclonedx-php-composer v7.0.0` globally in an isolated `COMPOSER_HOME`, and produced JSON with `--spec-version=1.6 --mc-version=0.0.0 --output-reproducible --validate`. Result: 27 components, all dev dependencies; two runs one second apart were byte-identical (`18b2cb36072964e8defc5fac3173729019185eb653ecb79f210490a37141f315`). `--omit=dev` produced **0 components** and only the root component (runtime requirement is only PHP `^8.3`). Root metadata defaults to version `1.0.0` unless overridden; generator tool entries lacked plugin/library versions. See [§4.3](#43-cyclonedx-sbom-bounded-trial).
- **Incremental benefit/scope limits:** Technically low-friction, but the output describes *one fresh resolved dev graph*, not the source archive contents, not runtime PHP dependencies (none), and not a consumer-resolved graph. Without a lockfile, component versions change over time and cannot be deterministically tied to the source revision; including dev-only tools in a consumer-facing SBOM could misrepresent runtime inventory. Binding it to the artifact via `actions/attest --sbom-path` would add another attestation mode and maintenance without resolving that scope ambiguity.
- **Classification:** **Defer with rationale.** Revisit when a runtime Composer dependency appears, when lock/pinning policy or consumer SBOM requirements change, or when a concrete use case needs an inventory tied to a declared resolved graph. If adopted, prefer CycloneDX (available PHP tooling) and bind it explicitly to revision/artifact and inventory scope.

### 3.7 SPDX

- **Version/docs consulted:** [SPDX specification 3.0.1](https://github.com/spdx/spdx-spec/releases/tag/3.0.1) (release 2024-12-17; `v3.1-RC1` 2026-01-24 is a release candidate) and [SPDX spec README](https://github.com/spdx/spdx-spec).
- **Fit:** Open standard for SBOMs and license/security data; supports CycloneDX-like component inventories and is widely supported by external SBOM tools. No first-class PHP/Composer generator equivalent to `cyclonedx/cyclonedx-php-composer` was evidenced; `composer/spdx-licenses` provides license-list mapping, not an SBOM generator. GitHub `actions/attest` accepts SPDX JSON via `sbom-path`, but generation would require another tool (for example, a general-purpose SBOM generator not in the current toolchain).
- **Maintenance/security posture and trust:** Active standard under Linux Foundation/SPDX; specification itself has no runtime trust dependency. Consumer tooling choice determines verification/trust.
- **Integration effort/dependencies/permissions/cost:** Higher than CycloneDX here: would need external generator tooling/container and format governance; generating both formats duplicates inventory maintenance and can diverge.
- **Overlap and incremental benefit:** Same SBOM requirement as CycloneDX; no incremental benefit over CycloneDX at current scope, and current runtime dependency graph is only PHP `^8.3`.
- **Observed evidence/limits:** Documentary assessment only; no PHP/Composer SPDX tool was available or trialled. Same source-package/resolved-graph scope limits as CycloneDX apply.
- **Classification:** **Defer with rationale.** Revisit only if an actual consumer/tooling requirement selects SPDX; choose one SBOM format rather than emitting both.

### 3.8 OpenSSF Scorecard

- **Version/docs consulted:** [OpenSSF Scorecard `v5.7.0`](https://github.com/ossf/scorecard/releases/tag/v5.7.0) (release 2026-11-19, build commit `d7552fb3cdc05e9f6426177d3328887304fce554`), [securityscorecards.dev](https://securityscorecards.dev/), [checks documentation](https://github.com/ossf/scorecard/blob/main/docs/checks.md), and [`scorecard-action` `v2.6.0`](https://github.com/ossf/scorecard-action/releases/tag/v2.6.0) (annotated tag peeled commit `23f22cd43608bae7a1f1fa2603d7314dee9538a5`) README. Local CLI trial used `scorecard 5.7.0` (`Go 1.27.4`).
- **Fit:** Automates repository security heuristics (branch protection, code review, pinned dependencies, token permissions, dangerous workflow patterns, testing, etc.) through GitHub API and file scans. Relevant overlap: it independently flagged the two unpinned `actions/checkout@v4` references and showed token permissions are least-privilege.
- **Maintenance/security posture and trust:** Active OpenSSF project; action publishing uses OIDC `id-token: write`, optional code-scanning upload (`security-events: write`), and external Scorecard API; site documentation notes admin rights for installation and action has workflow restrictions. External checks depend on GitHub API visibility and can emit false positives/negatives, especially for new/small repositories.
- **Observed trial (2026-12-17, revision `74cab7c`):**
  - Default `--file-mode=archive` (downloads GitHub archive) reported score `3.2` and `Dangerous-Workflow -1 no workflows found`, `Pinned-Dependencies -1 no dependencies found`, `Token-Permissions -1 No tokens found`. Cause: `.gitattributes` marks `.github export-ignore`, so GitHub archives omit `.github/workflows`; Scorecard never saw the workflows. This is a concrete false-negative mode for this repository.
  - `--local=.` saw workflows: `Dangerous-Workflow 10`, `Pinned-Dependencies 6` (2 of 4 actions unpinned, `ci.yml:24` and `ci.yml:35`), `Token-Permissions 10`.
  - `--file-mode=git` reported score `4.6`: `Pinned-Dependencies 6`, `Branch-Protection 3`, `Token-Permissions 10`, `Dangerous-Workflow 10`, `CI-Tests 10`, plus low/neutral process scores such as `Code-Review 0`, `Dependency-Update-Tool 0`, `Security-Policy 0`, `SAST 0`, `Maintained 0` (repository younger than 90 days), `Signed-Releases -1` (no releases), `Packaging -1`, `Contributors 0`, `CII-Best-Practices 0`, `Fuzzing 0`, `Vulnerabilities 10`, `License 10`, `Binary-Artifacts 10`.
- **Integration effort/dependencies/permissions/cost:** CLI is a standalone Go binary; action adds workflow/permission requirements (`id-token: write`, optionally `security-events: write`), external publication/API dependency, and ongoing triage. Running with `--file-mode=git` or local checkout avoids the archive false negative but is not how the default external service/action necessarily scans.
- **Incremental benefit/limits:** Useful periodic advisory snapshot and independent confirmation of pinning/protection gaps; low project-age/contributor/release scores are noisy or expected at this stage and should not block work. It does not verify artifact reproducibility or provenance and does not replace existing CI gates.
- **Classification:** **Defer with rationale (advisory only; do not adopt CI gating).** If periodically desired, document a manual `--file-mode=git` run and supplement/track existing repository controls; revisit scheduled action only after repository age/release/governance decisions and false-positive review. No workflow or badge was added.

### 3.9 diffoscope

- **Version/docs consulted:** [diffoscope.org](https://diffoscope.org/) — latest release **342** (2026-12-11), official container image `registry.salsa.debian.org/reproducible-builds/diffoscope`; reproducible-builds project tooling.
- **Fit:** Recursively unpacks archives and translates many formats for deep difference explanation. Useful when two archive files differ and byte comparison cannot explain which metadata/content field changed. Does not itself make builds reproducible.
- **Maintenance/security posture and trust:** Active reusable-builds community tool; large Python/container toolchain compared with the baseline's Git/gzip/Python stdlib tools. Running an external diagnostic container adds supply-chain surface if made routine.
- **Integration effort/dependencies/permissions/cost:** No integration required for normal baseline; on-demand container run only when diagnosing a divergence. No production dependency or CI permission proposed.
- **Overlap and incremental benefit:** Minimal overlap with simple byte/hash comparison; our trial differences (GitHub prefix/mode/compression vs project canonical archive) were fully explained by `tar` metadata and a canonical content manifest without diffoscope. Diffoscope remains valuable as a fallback when a future unexplained mismatch occurs.
- **Observed evidence/limits:** Documentary evaluation only; no diffoscope run was needed because all observed differences were explained by known metadata/compression settings. Bounded trigger: if two runs from the same declared toolchain produce different bytes, preserve both archives and use diffoscope to identify the differing bytes/metadata before changing anything.
- **Classification:** **Defer with rationale (on-demand diagnostic only).** Do not install or make it a baseline/CI dependency unless diagnosis is needed.

---

## 4. Bounded trials and evidence

All trials were read-only with respect to the repository (temporary clones/copies/containers only). Commands below are reproducible starting points; container image names were local pre-existing images, not new project dependencies.

### 4.1 Deterministic source archive reproduction

**Tested revision:** `74cab7c1fb56a704c1df55ec1ec60029548a2b28`
**Commit timestamp / `SOURCE_DATE_EPOCH` equivalent:** `1797271709` (`2026-12-14T15:08:29-03:00`)
**Proposed command (prototype):**

```sh
bash scripts/source-archive.sh 74cab7c1fb56a704c1df55ec1ec60029548a2b28 /tmp/source.tar.gz
```

The prototype runs, from a clean checkout:

```sh
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
  git -c tar.umask=0022 archive --format=tar \
      --prefix="paycrypto-me-primitives-php-$commit/" "$commit" | gzip -n -9
```

and prints revision, commit epoch, archive path, SHA-256, Git version, and gzip version. It uses no network and no new PHP runtime dependency.

**Reproduction matrix (observed):**

| Environment | Path / timezone / locale / umask | Toolchain | `tar` SHA-256 | `.tar.gz` SHA-256 |
|---|---|---|---|---|
| Clean bare clone A (host) | separate path / UTC / `C` / `022` | Git `2.56.1`, gzip `1.15` | `33b64291…c641752` | `d1e17ad3…ec2638c` |
| Clean bare clone B (host) | separate path / Pacific/Auckland / `C.UTF-8` / `077` | Git `2.56.1`, gzip `1.15` | `33b64291…c641752` | `d1e17ad3…ec2638c` |
| Clean clone + prototype script A/B | varied path/TZ/locale/umask | Git `2.56.1`, gzip `1.15` | — | `d1e17ad3…ec2638c` |
| Container `paycrypto-plugin-release-tools:0.4.3` | mounted clean clone | Git `2.47.3`, GNU tar `1.35`, gzip `1.13` | `33b64291…c641752` | `d1e17ad3…ec2638c` |
| Container `primitives-php83-m05-gmp:latest` | mounted clean clone | Git `2.39.5`, GNU tar `1.34`, gzip `1.12` | `33b64291…c641752` | `d1e17ad3…ec2638c` |

Full hashes:
- Uncompressed tar: `33b64291ba1162d5ffd1eca281077f2c7eb45fde107ff42590be7a293c641752` (3,563,520 bytes)
- Compressed `.tar.gz`: `d1e17ad367d4b25c91e2373cf758cb182113e304d1af6c3099ccdf499ec2638c` (1,343,760 bytes)
- Actual bytes compared with `cmp`, not only hashes. No divergence was normalized away.

**Observed archive metadata:** root directory entry titled `paycrypto-me-primitives-php-<commit>/`; 256 content entries (38 directories, 217 files, 1 symlink `.agents/skills/diagram-artifacts -> ../../tools/skills/diagram-artifacts`); files/directories `0644`/`0755` (symlink `0777`), owner/group `root/root` (`0/0`), all mtimes equal to commit epoch `1797271709`; `.gitattributes export-ignore` removes `.github`, `tests`, `tools`, `scripts`, caches, lockfile, and Docker/dev files. `bash scripts/check-release.sh` passes on this tree and validates the same export content/exclusions.

**`SOURCE_DATE_EPOCH` note:** Setting `SOURCE_DATE_EPOCH=0` did not change `git archive` output timestamps; commit time is the deterministic timestamp source. Git 2.39.5 in the older container rejects `git archive --mtime` (exit 129), so the script intentionally relies on default commit timestamp rather than `--mtime`.

**Reproducibility scope and limits:**
- Scope: commit-addressed `.tar.gz`, clean Git checkout/bare clone, Linux GNU environment, Git/gzip toolchains recorded above. Recording tool versions is part of the artifact generation output/evidence.
- Compression bytes are implementation-dependent in principle; if Git/gzip versions change and output diverges, stop and re-evaluate rather than rewriting bytes. The tested versions produced identical bytes, but that is evidence, not a universal guarantee.
- The artifact contains no dependency install, lockfile, generated code, or network fetch; it does not reproduce Composer dev resolution or runtime containers.

### 4.2 Content equivalence with GitHub commit archive (bounded proxy)

Downloaded `https://github.com/paycrypto-me/paycrypto-me-primitives-php/archive/74cab7c1fb56a704c1df55ec1ec60029548a2b28.tar.gz` (HTTP 200) on 2026-12-17.

- GitHub archive outer SHA-256: `047b1fce99933cb024935ed87e202f699961b97d113522b7ff4347ab3901f796` (1,348,735 bytes). Bytes differ from the project archive because GitHub's compression settings/`tar.umask` differ and GitHub may regenerate/cache archives.
- **Canonical content manifest** normalized: strip single top-level prefix and ignore root directory entry; key by relative path; record type (`dir`/`file`/`symlink`), file content SHA-256 (or symlink target), and semantic executable class (`0755` if any executable bit, else `0644`); ignore raw group-write bits, uid/gid, and mtime; sort by path; hash the serialization.
- Result for both archives: **identical canonical manifest SHA-256 `3c2284bf7bb12eb013acfffd943eb3b809d153f6948e1d28b5ef6b8283c7d61c`**, 256 entries, same paths/types/content/symlink target/executable class.
- Observed metadata differences: GitHub archive uses modes `0664`/`0775` (dir `0775`, symlink `0777`) due to its tar umask, while project archive uses normalized `0644`/`0755` (`0777` symlink); both use prefix `paycrypto-me-primitives-php-74cab7c…/`, owner/group `root/root`, and mtime `1797271709`. Both archives include the root directory member.
- This demonstrates extracted-content equivalence for the GitHub commit-addressed proxy, **not** direct byte reproducibility of GitHub archives and **not** the Composer/Packagist dist path. [GitHub source archive docs](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives) state exact compression settings may change over time and recommend commit IDs for content stability. Packagist returned 404 for this package on 2026-12-17, so real consumer-path validation remains open (trigger: after registration/publication authorized).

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
  - Fresh resolution created a temporary `composer.lock` with 27 dev packages (`phpunit/phpunit 10.5.67`, `phpstan/phpstan 2.4.0`, etc.); plugin `v7.0.0` installed globally with its dependency graph (`cyclonedx/cyclonedx-library v5.1.0`, `opis/*`, `package-url/packageurl-php 2.1.0`, `composer/spdx-licenses 1.6.0`).
  - Full SBOM (spec 1.6, deterministic flag): 27 components, root component `paycrypto-me/primitives`, type `application`, name `primitives`; two runs one second apart were byte-identical (`18b2cb36…141f315`), with serial/timestamp removed by the reproducible flag and generator tool entries lacking plugin/library versions.
  - Default run (no `--mc-version`) warned root version unresolved and defaulted to `1.0.0`; root metadata had no version in one mode.
  - Runtime-only `--omit=dev`: 0 components; dependencies only reference root; runtime Composer requires only PHP `^8.3` (not represented as a component).
- **Conclusion:** Accurate for the *resolved dev tool graph* under the trial environment, but not a source-package or runtime dependency inventory; without a lockfile, resolution changes over time. It would add toolchain/plugin trust and SBOM maintenance without a consumer-facing benefit today. Defer; revisit when runtime dependencies/lock policy/consumer need changes.

### 4.4 OpenSSF Scorecard bounded trial

- **Environment:** downloaded official `scorecard v5.7.0` Linux/amd64 binary to `/tmp/opencode` (not installed); read-only API/file scans against repository revision `74cab7c`; authenticated with existing `gh` token.
- **Commands (summary):**

  ```sh
  scorecard --repo=github.com/paycrypto-me/paycrypto-me-primitives-php --show-details --format json
  scorecard --local=. --show-details --format json
  scorecard --repo=github.com/paycrypto-me/paycrypto-me-primitives-php --file-mode=git --show-details --format json
  ```

- **Observed results:** see [§3.8](#38-openssf-scorecard). Default archive mode reported `3.2` and missed workflows because `.github` is export-ignored; local/git modes reported `6` pinned-dependencies (two mutable checkout refs) and `10` token permissions; `--file-mode=git` overall `4.6`, including branch-protection `3` and several expected low scores for a new/no-release repository.
- **Conclusion:** Useful as an optional advisory diagnostic, not a CI gate or baseline blocker; any future run must account for the archive false negative (use `--file-mode=git` or a checkout-based scan) and triage new-project noise.

### 4.5 Not trialled / remaining limitations

- **Live GitHub attestation creation and positive/negative verification:** not run; requires an authorized non-production branch/workflow push and runner execution. This is the only minimum-baseline acceptance item not yet evidenced; do not claim it implemented.
- **Packagist/Composer dist path:** package not registered (HTTP 404); actual Composer-delivered ZIP was not available. GitHub commit archive was used only as content-equivalence proxy.
- **Standalone Sigstore/Cosign, in-toto tooling, SPDX, diffoscope:** documentary assessment only; no adoption need or trigger justified a trial/installation. Diffoscope would be used only if an unexplained byte divergence occurs.
- **CI container/gateway runtime:** existing GitHub CI status was not re-run from this local worktree during research; local mirror tests and release checks passed. Preserve existing gates in implementation phases.

---

## 5. Proposed Baseline v0

> This section is a concrete design proposal for maintainer agreement, not an implemented change beyond the prototype script. The workflow YAML below is a draft for review; it is not active.

### 5.1 Artifact contract

| Field | Proposed Baseline v0 value |
|---|---|
| Source revision | Exact full commit SHA (resolved from ref/tag before packaging); never a mutable branch name inside the archive prefix. |
| Artifact filename/prefix | `paycrypto-me-primitives-php-<full-commit-sha>.tar.gz` with single top-level prefix `paycrypto-me-primitives-php-<full-commit-sha>/` (commit-addressed, matches GitHub commit archive prefix; see open decision §7). |
| Content selection | Git tree export with `.gitattributes export-ignore`; no generated files, vendor, tests, tools, scripts, or `.github` leaks. |
| Metadata | `git archive` order; owner/group `root/root` (`0/0`); mtime = commit committer timestamp (`%ct`); modes normalized via `-c tar.umask=0022` (`0644`/`0755`, symlink `0777`); no extra root metadata changes. |
| Compression | `gzip -n -9` (no filename/timestamp; explicit level). |
| Toolchain | Git and GNU gzip on Linux; record versions and commit epoch on every build; tested scope Git 2.39.5–2.56.1 and GNU gzip 1.12–1.13–1.15. No network; no PHP runtime dependency. |
| Command | `bash scripts/source-archive.sh <revision> <output.tar.gz>` prints revision, epoch, path, SHA-256, and tool versions. |
| Verification | Compare SHA-256 and bytes; validate required/excluded files with release checks; compare canonical manifest when comparing different wrappers (GitHub archive/Packagist later). Use simple `cmp`/SHA-256 first; diffoscope only for unexplained divergences. |
| Explicit non-claims | Not byte-identical to GitHub or Packagist ZIP delivery; not a reproduced Composer dev dependency graph; not a hermetic build or reproducible CI container. |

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
- No artifact upload/release step is required for the trial: because the archive is reproducible, a verifier can regenerate the identical bytes from the same commit and verify the digest against the attestation stored by GitHub. If maintainers want a downloadable trial artifact, add a pinned upload step as a separately reviewed change; do not add release publishing here.
- `artifact-metadata: write` is omitted because this is a file subject with no registry push/storage record. GitHub docs list `contents: read`, `id-token: write`, `attestations: write` for artifact attestations; action README's extra permission applies to artifact metadata storage records (registry push/org artifacts).
- Trigger expansion to tags/Release is deliberately deferred to Phase 4 and requires explicit release authorization.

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

- `--repo` binds the attestation to the upstream repository; `--signer-workflow` pins the signing workflow path; `--source-digest` checks the certificate's source repository digest against the expected commit; `--deny-self-hosted-runners` enforces hosted-runner provenance; `--predicate-type` explicitly pins SLSA provenance v1. `--format json` preserves certificate/source/predicate evidence. (A future/gh-version-specific optional `@<ref>` suffix on `--signer-workflow` can pin the ref too; source commit pinning remains mandatory.)
- Online verification fetches attestations from GitHub API and checks transparency-log evidence. Offline verification requires `gh attestation download` bundle plus `gh attestation trusted-root`, and cannot detect repository renames/reuse without checking repository ID as documented by GitHub.

**Positive and negative trial controls (Phase 3 exit evidence):**

1. **Positive:** verify untouched reproducible archive with exact command above; preserve artifact SHA-256, source commit, workflow run/attestation URL, `gh` version, toolchain output, and JSON verification summary.
2. **Tampered artifact:** change one byte/append data to a copy; verification must fail (digest mismatch).
3. **Wrong identity:** verify untouched archive with wrong `--signer-workflow` path (and/or wrong `--repo`); verification must fail identity/repository policy.
4. **Wrong source revision:** verify untouched archive with a different `--source-digest`; verification must fail source revision policy.
5. **Wrong predicate type:** verify with a non-SLSA predicate type; verification must fail predicate policy.
6. Record unexpected passes/failures honestly; no production tag, GitHub Release, or Packagist publication is part of the trial.

### 5.3 Workflow dependency hardening (Phase 1 change)

- Pin `runtimes` and `quality` checkout steps in [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) to `11d5960a326750d5838078e36cf38b85af677262` (`v4.4.0`) with a readable comment, matching the existing mirror-policy and GitLab mirror pins.
- Add `persist-credentials: false` to those checkout steps; all jobs are read-only and need no persisted Git credential.
- Keep existing `permissions: contents: read`, runner labels, matrix, Docker/Composer gates, and mirror behavior unchanged.
- **Reviewed update procedure:** when updating an action, resolve the release tag to a full commit SHA (for annotated tags, use the peeled commit SHA), review upstream release/diff, update every occurrence plus comment, run `python3 scripts/test-mirror-gitlab.py` and `bash scripts/check-release.sh`, and record the review/CI result in the PR. Dependency-update automation (e.g. Dependabot) is deferred; manual reviewed updates are sufficient for one action.
- **Observed settings to report, not alter:** default-branch ruleset currently only blocks deletion/non-fast-forward; no required status checks/reviews; `sha_pinning_required: false`; no tag protection/immutable release configured. Whether to tighten these is a separate owner/governance decision.

### 5.4 Documentation and release integration (Phase 4 change, after agreement)

- Add an operations section to [`docs/GUIDE-RELEASE.md`](../../GUIDE-RELEASE.md) covering: canonical source archive command, SHA-256/manifest verification, expected metadata/toolchain scope, attestation verification policy and negative controls, trust assumptions/limits, and how an authorized release would attach/preserve the artifact, digest, and verification evidence. Keep source/tag, packaging, validation tests, and publishing responsibilities distinct.
- Preserve the existing fresh-resolution compatibility CI and intentional absence of `composer.lock`; document that the bounded verification run used PHP `8.3.36`/Composer `2.11.2` with freshly resolved dev dependencies (27 packages on 2026-12-17) and that this is not a reproducible dependency graph. Keep APT/time-dependent resolution, Composer fresh resolution, and source archive reproducibility as separate limitation statements.
- Update [`docs/README.md`](../../README.md) map and, when implementation is accepted, link the owning Issue #53 and future evidence/review records. Do not duplicate Issue history or create a parallel governance system.
- GitLab mirror remains recovery-only; it does not preserve release assets or attestations. Packagist indexing/publication remains an independent step and requires explicit authorization; real Packagist dist content equivalence is validated only when available.

### 5.5 SLSA comparison and claimed guarantees

| SLSA area | Proposed Baseline v0 status | Claim boundary |
|---|---|---|
| Build L1 (provenance exists, consistent process, distributed) | Planned through deterministic script + GitHub attestation API + documented verification command. | Once live trial succeeds, state only that this provenance exists for the exact artifact/commit; distribution via GitHub API/CLI is available. |
| Build L2 (hosted platform, authentic provenance, consumer verification) | Design uses GitHub-hosted runner, platform-signed OIDC/Sigstore provenance, pinned workflow/source revision verification. | GitHub docs state artifact attestations by themselves provide SLSA v1.0 Build Level 2; do not self-certify L2 merely because an attestation exists. Record live positive/negative evidence and review before any formal claim. |
| Build L3 (hardened/isolated builder, unforgeable provenance) | Not implemented: build and attestation run in the same non-reusable workflow; repository write-access boundary is not isolated by reusable workflow. | No L3 claim. Defer reusable-workflow/hardened-builder design until justified. |
| Source Track (L1–L4) | Repository uses Git/VCS (L1 practice), commit pinning and export rules; no source provenance attestations, enforced required reviews/status checks, or two-party review controls observed. | No Source Track level claim. Defer; owner-side ruleset review is separate. |

Trust boundary summary: provenance proves the GitHub workflow/repository/source commit signed that exact artifact digest on a hosted runner; it does not prove absence of vulnerabilities, correct code, safe dependencies, or trustworthiness of future repository writers. GitLab mirror does not carry evidence. `gh` predicate fields are workflow-controlled; verification policy must rely on certificate identity, source digest, subject digest, and transparency timestamps.

---

## 6. Staged migration plan

Each phase is independently reviewable and may be deferred without blocking active PIP-0003 work. No phase authorizes a production tag, GitHub Release, or Packagist publication by itself.

| Phase | Small deliverable | Entry/preconditions | Exit criteria / evidence |
|---|---|---|---|
| **0 — Proposal agreement** | This evaluation + prototype script (uncommitted worktree draft for review) | Issue #53 review; maintainer available for material choices | Explicit decisions recorded for §7 items (at minimum artifact naming/prefix, toolchain scope, live trial location/workflow identity, release-trigger boundary). No production changes. |
| **1 — Workflow dependency hardening** | Pin two `actions/checkout@v4` refs in `ci.yml`, add `persist-credentials: false`; document update procedure; report settings gaps in Issue | Phase 0 agreement; existing CI green baseline | Diff limited to pins/credentials/docs; `test-mirror-gitlab.py` and `check-release.sh` pass; PR CI green; no mirror/behavior change. |
| **2 — Deterministic source artifact + verification** | Adopt/adjust `scripts/source-archive.sh`; add content/manifest verification as needed; document generation and two-environment reproduction | Phase 0 artifact naming/toolchain decisions; Phase 1 (or parallel if file-disjoint) | One documented command outputs `.tar.gz` + SHA-256 + tool versions; two clean environments (varied path/TZ/locale/umask) byte-identical; release checks pass on archive content; manifest comparison method documented; Packagist gap recorded; no release workflow/tag change. |
| **3 — Provenance workflow + non-production trial** | Add pinned `source-artifact.yml` (workflow_dispatch only) with least-privilege job permissions; run authorized non-production trial | Phase 2 merged; maintainer authorizes trial ref/location and workflow identity; permissions confirmed | Positive verification with exact repository/workflow/source digest/hosted-runner policy; negative controls (tampered artifact, wrong identity, wrong source digest, wrong predicate) rejected; evidence preserved in Issue/PR with run/attestation URLs, SHA-256, tool versions, `gh` version; no production tag/release/Packagist. If authorization unavailable, record blocked gate and do not claim success. |
| **4 — Release integration and docs** | Integrate the active procedure into `docs/GUIDE-RELEASE.md` and update `docs/README.md` status/evidence (the current proposal is already linked as non-active); when authorized, wire release publication of artifact/digest/evidence and validate consumer path | Phase 3 accepted evidence; separate maintainer authorization for release/publishing behavior | Release guide complete, doc-link gate passes, independent review completed, fresh-resolution CI/no-lockfile preserved; on first authorized release, published artifact/attestation/evidence verified and Packagist dist content equivalence checked when available. |

**Deferred follow-ups and explicit triggers:**

- **SBOM (CycloneDX preferred if adopted):** runtime Composer dependencies appear; lock/pinning policy changes; consumer/regulatory requirement for a declared inventory; or need to attest SBOM at a declared scope. Re-run trial and choose one format (avoid dual CycloneDX/SPDX).
- **SLSA Build L3 / reusable workflow / hermetic builder / pinned CI images or APT:** release process gains untrusted or shared build steps, multiple maintainers need stronger isolation, distribution extends beyond GitHub, or reproducibility drift/audit requires stronger controls. Record before expanding scope.
- **Standalone Cosign / custom Sigstore policy:** non-GitHub distribution, offline verification needs beyond `gh attestation`, or incident/policy requirement. Do not duplicate existing signatures before a trigger.
- **Scorecard advisory run/action:** periodic maintainer request after repository has more history/releases/governance decisions; use `--file-mode=git` or an environment that includes `.github`; never gate CI on heuristics.
- **diffoscope:** first unexplained byte divergence from the same declared toolchain; preserve both archives and run the official diagnostic container.
- **Branch/tag protection, immutable releases, dependency-update automation:** owner-side governance decision; report gaps now without silently applying repository rule changes.

---

## 7. Decisions requested from maintainer

1. **Artifact naming/prefix:** approve commit-addressed `paycrypto-me-primitives-php-<full-sha>.tar.gz` + matching prefix for Baseline v0 (recommended for immutability and direct content comparison with GitHub commit archives), or require version-addressed naming (e.g. `...-<version>/`)? Changing naming later changes bytes/digests and requires re-attestation.
2. **Packaging toolchain scope:** accept recorded Linux Git/GNU gzip versions/evidence with drift re-verification (recommended now), or require a pinned packaging container/image before adoption? No new runtime dependency is proposed either way.
3. **Live trial authorization:** approve a non-production `workflow_dispatch` trial in `paycrypto-me/paycrypto-me-primitives-php` (preferred for final workflow/repository identity) or a fork-only mechanics trial (which does not prove upstream verifier identity/policy); confirm workflow path `source-artifact.yml`, trusted ref, and available OIDC/attestation permissions. No tag/release/Packagist publication will occur.
4. **Release boundary:** keep the provenance workflow `workflow_dispatch` only until explicit release authorization, or plan a tag-triggered release path now? Also decide whether/how an authorized release publishes artifact, SHA-256, and attestation evidence (e.g. GitHub Release assets plus retained bundle) and whether tag protection/immutable releases are considered.
5. **Prototype script:** accept `scripts/source-archive.sh` as the starting point (possibly renamed/revised) and whether Phase 2 integrates archive verification into `check-release.sh` or a separate check.
6. **Deferred items confirmation:** confirm deferral of SBOM (CycloneDX/SPDX), Scorecard workflow/gating, standalone Cosign/in-toto tooling, diffoscope, and dependency-update automation under the triggers above. Confirm repository ruleset/tag protection changes remain out of scope or will be handled separately.

---

## 8. Acceptance mapping to Issue #53

| Issue #53 requirement | Proposal / evidence status |
|---|---|
| Inventory/pin external Actions, least privilege, unpersist credentials, verify CI/mirror preserved | Inventory complete; proposed Phase 1 pin patch; current controls/gaps observed; implementation pending agreement. |
| Select/document one deterministic source artifact and command; reproduce in two clean environments; vary path/time/locale | Prototype script + trial completed locally with byte-identical SHA-256 across environments/toolchains; canonical manifest comparison to GitHub commit archive proxy complete; Packagist path blocked (404); formal Phase 2 merge pending. |
| Check exported content against release checks | `check-release.sh` passes at revision and archive content matches export rules; document/implement integration in Phase 2. |
| Verifiable provenance for exact artifact and source revision; positive + negative verification evidence | GitHub-native workflow drafted with pinned action and least-privilege permissions; live trial **not run** (authorization/permission gate) — no positive/negative verification claim yet. |
| Compare achieved controls with SLSA v1.2; report only substantiated guarantees | Gap/claim mapping provided in §5.5; no formal level claimed; L2 evidence awaits trial/review. |
| Update release guide/docs map; preserve fresh resolution/no lockfile; record limitations | Documentation map links this evaluation and the release guide links it as explicitly non-active; active procedure integration and behavior changes remain pending Phase 4 agreement; explicit limitations recorded and fresh-resolution/no-lockfile behavior preserved. |
| No production tag/release/Packagist; no architectural redesign/governance replacement | Maintained: no tag, Release, Packagist registration, namespace/module, or PIP created; findings remain in Issue #53 trail and this linked evaluation. |

---

## 9. References consulted (2026-12-17)

- **SLSA v1.2** (tag `v1.2`, commit `19e4e2f005f871270c4f555fc47afecfb37f3efe`): <https://slsa.dev/spec/v1.2/>, [build track basics](https://slsa.dev/spec/v1.2/build-track-basics), [build requirements](https://slsa.dev/spec/v1.2/build-requirements), [verifying artifacts](https://slsa.dev/spec/v1.2/verifying-artifacts), [distributing provenance](https://slsa.dev/spec/v1.2/distributing-provenance), [source requirements](https://slsa.dev/spec/v1.2/source-requirements), [assessing build platforms](https://slsa.dev/spec/v1.2/assessing-build-platforms).
- **Reproducible Builds:** [definition](https://reproducible-builds.org/docs/definition/), [archive metadata](https://reproducible-builds.org/docs/archives/), [`SOURCE_DATE_EPOCH` spec rev. 1.2](https://reproducible-builds.org/specs/source-date-epoch/).
- **GitHub Artifact Attestations:** [concepts](https://docs.github.com/en/actions/concepts/security/artifact-attestations), [usage](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), [offline verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline), [managing attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/manage-attestations), [reusable-workflow L3 guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating), [GitHub source archives](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives); `actions/attest v4.2.2` (`1e69f48acb82d1966a394da916b4c1698aa569d6`); GitHub CLI `2.108.0` `gh attestation verify --help` and manual <https://cli.github.com/manual/gh_attestation_verify>.
- **Sigstore/Cosign:** [overview](https://docs.sigstore.dev/about/overview/), [security model](https://docs.sigstore.dev/about/security/), [threat model](https://docs.sigstore.dev/about/threat-model/), [Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/); Cosign `v3.1.6` (tag object `859cd19d53aa3ad500ece5640efdc577e6243afb`, build commit `252f10a80ba871152a12e5ee324ad1e02c85d079`).
- **in-toto:** [v1.2.0 release](https://github.com/in-toto/attestation/releases/tag/v1.2.0) (commit `df02077bf97218a8860a5c534eff1f1381f56984`), [Statement v1](https://github.com/in-toto/attestation/blob/v1.2.0/spec/v1/statement.md).
- **CycloneDX:** [spec 1.7.2](https://github.com/CycloneDX/specification/releases/tag/1.7.2), [cyclonedx-php-composer v7.0.0](https://github.com/CycloneDX/cyclonedx-php-composer/releases/tag/v7.0.0) (commit `39706996613e0f01661421d23337c9cedb499f84`), README at `v7.0.0`.
- **SPDX:** [spec 3.0.1](https://github.com/spdx/spdx-spec/releases/tag/3.0.1), [`spdx/spdx-spec` README](https://github.com/spdx/spdx-spec).
- **OpenSSF Scorecard:** [v5.7.0](https://github.com/ossf/scorecard/releases/tag/v5.7.0), [checks docs](https://github.com/ossf/scorecard/blob/main/docs/checks.md), [securityscorecards.dev](https://securityscorecards.dev/), [scorecard-action v2.6.0](https://github.com/ossf/scorecard-action/releases/tag/v2.6.0) README.
- **diffoscope:** <https://diffoscope.org/> (release 342, 2026-12-11), official container image `registry.salsa.debian.org/reproducible-builds/diffoscope`.
- **Repository records:** [Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53), [Release guide](../../GUIDE-RELEASE.md), [GitLab mirror operations](../../operations/gitlab-mirror.md), [documentation map](../../README.md), [Public Architecture Canonical v1.1 §12–13](../../canonicals/public-architecture/paycrypto-public-architecture-canonical-v1.1.md#12-supply-chain-assurance-relationship).
