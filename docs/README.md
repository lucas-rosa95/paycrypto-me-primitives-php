# PayCrypto.Me Primitives — Documentation Map

Directs human and agent readers to the single owning record for each decision, review, and procedure.

## Repository operations

- [GitLab recovery mirror](operations/gitlab-mirror.md) — synchronization policy, security settings, recovery, and local validation. Authorized activation, live runs, and independent ref comparison are recorded in [Issue #42](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/42).
- [Release guide](GUIDE-RELEASE.md) — tag-based release validation, archive checks, and Packagist publishing.

## Current structure

```text
README.md
docs/
├── GUIDE-RELEASE.md
├── operations/gitlab-mirror.md
├── canonicals/
│   ├── primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md
│   └── public-architecture/paycrypto-public-architecture-canonical-v1.1.md
├── evaluations/
│   └── ai-workflows/                # Complete non-canonical evaluations (Issue #49 / PR #51)
│       ├── README.md                # Index and final verdicts
│       ├── EXECUTION-PLAN.md        # 6-phase playbook and gates
│       ├── issue-6-external-gate-spec.md
│       ├── evo-feasibility-study.md
│       └── issue-49-open-code-review.md
├── specifications/
│   └── paycrypto-pip-specification-v1.0.md
├── protocols/
│   └── primitives/
│       └── COUNTER-PROOF-REPORT-v1.5.md
└── pips/
    ├── PIP-0003/
    │   ├── PIP-0003.md              # Approved capability proposal (reader copy)
    │   ├── EXECUTION-PLAN.md        # Active execution status and roadmap
    │   ├── M00/                     # Planning baseline, research, and reviews
    │   ├── M01/                     # Contract draft, report, and diagrams
    │   ├── M02/                     # Accepted O01–O06 protocol record and O07 probes
    │   ├── M03/                     # Reviewed ECC, CKDpub, and hash/conversion research
    │   ├── M04/                     # Reviewed codec, admission, and definition research
    │   ├── M05/                     # Active: C1–C6, PR #83 (Candidate A) & PR #85 (Issue #50) merged; Issue #87 API freeze in review
    │   └── reviews/                 # Pre-M04 execution audit
    ├── PIP00010/                    # Historical receiving-entry proposal (superseded by PIP00061)
    └── PIP00061/                    # Approved supersession of PIP00010 (fb7b461, PR #63 at e0e8b34)

archives/                            # Ignored, local to the archiving checkout
└── pips/
    ├── PIP-0001/
    └── PIP-0002/

tools/
└── skills/
    ├── diagram-artifacts/
    ├── domain-canonical-engineering/
    └── canonical-document-governance/
```

## Authority and purpose

| Question | Owning record | Current scope |
|---|---|---|
| Approved capability and boundaries | [PIP-0003 at approved revision](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/72c4fa1f0a2c9449a93071b55bf20f85b0008621/docs/pips/PIP-0003/PIP-0003.md) and [PIP00061 at `fb7b461`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/fb7b46101c48f2a1b945ffad3e927fa8a9fb055e/docs/pips/PIP00061/PIP00061.md) (superseding [PIP00010](pips/PIP00010/PIP00010.md)) | Single stateless public-only generic address derivation boundary (account cataloging & receiving policy returned to Core per `PIP00061`). |
| Active execution status and next gate | [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state) | M00–M04 research/reviews complete. **M05 in progress:** C1–C6 merged ([Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58) / [PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38), `408/408`; [Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66) / [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3), dual-model `APPROVE` at `722fcf4`, `668/668` at merge; hardened & merged to `1,328/1,328` via [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b) under [Issue #70](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/70); residual hardening merged to `1,511/1,511` via [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226) under [Issue #74](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/74)); `PIP00061` merged ([PR #63](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/63) at [`e0e8b34`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e0e8b345d1ebf4964315708dd3582246114197df)). Under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) & [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) (both closed `completed`; merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69), head `51b6ef2`), **Optimized Candidate A** (`< 128 KiB` cold zero-static setup) and boundary invariants (`?SetupDiagnostic` + Policy P3 `ProviderBoundary`) are agreed and merged. Under [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) (closed `completed`, 2026-12-28; merged via [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at [`68de53c`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/68de53c1804329440c22d5d8478897fc83bacf66), `opencode-go/glm-5.4` `APPROVE` at `824a9ba`, head `7f9126b`; [issue-50-refresh/README.md](pips/PIP-0003/M05/issue-50-refresh/README.md)), **production providers and rolling PHP policy are jointly selected** (`simplito/elliptic-php 1.0.13`, `tuupola/base58 2.2.0` `PhpEncoder`, `bitwasp/bech32 0.0.1`, rolling `php: ^8.3`, matrix `8.3/8.4/8.5`; `cjpgdk` deferred). **Concrete public PHP API freeze** is in review under [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) ([PUBLIC-API-FREEZE.md](pips/PIP-0003/M05/PUBLIC-API-FREEZE.md)); **M06 Entry** is next once merged. |
| Accepted protocol semantics | [M02 O01–O06](pips/PIP-0003/M02/M02-PROTOCOL.md) | Exact path without advancement, strict 6-version admission, complete nodes, and owned failures *(historical receiving `[0, index]` superseded by [PIP00061](pips/PIP00061/PIP00061.md))*. |
| Composition agreements and PHP proposals | [M05 decision status](pips/PIP-0003/M05/PHP-CONTRACTS.md#reading-and-decision-status), [M05 visual flow index](pips/PIP-0003/M05/PHP-CONTRACTS.md#visual-counter-proofs-for-joint-review), [C2 review record](pips/PIP-0003/M05/PHP-CONTRACTS.md#independent-review-and-follow-up), [C3 checkpoint](pips/PIP-0003/M05/PHP-CONTRACTS.md#c3-joint-checkpoint--semantic-compatibility), [C4 checkpoint](pips/PIP-0003/M05/PHP-CONTRACTS.md#c4-joint-checkpoint--composition-granularity), [C5 checkpoint](pips/PIP-0003/M05/PHP-CONTRACTS.md#c5-joint-checkpoint--ownership--extension), [C6 checkpoint](pips/PIP-0003/M05/PHP-CONTRACTS.md#c6-joint-checkpoint--setup--runtime), and [Issue #69 Candidate A decision](pips/PIP-0003/M05/PHP-CONTRACTS.md#issue-69-joint-architectural-decision--optimized-candidate-a-core) | C1 merged ([PR #44](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/44) at [`ee542e9`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/ee542e905b1b83f662356091bb2b4e59254186f5)); C2 approved at `cf8d9ad` and merged ([PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46) at [`fe02905`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fe029050e746069e8f3f27a2899a294f8a5ae080)); C3 approved ([Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52#issuecomment-7706669374)) and merged ([PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e)); C4 approved at `970ee39` ([Issue #55](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55#issuecomment-7812518945)) and merged ([PR #56](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/56) at [`d771d9d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/d771d9d0abf2aeefdfe232ff173ded14d903e80e)); C5 approved at `97c7c72`/`2e57483` ([Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58#issuecomment-7857294421), `408/408`) and merged ([PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38)); C6 approved at `722fcf4` ([Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66#issuecomment-7877769854), `668/668`), merged ([PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3)), hardened to `1,328/1,328` via [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b) ([Issue #70](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/70)), and residual-hardened & merged to `1,511/1,511` via [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226) ([Issue #74](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/74)); Issue #69 Optimized Candidate A & Issue #48 boundary invariants merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69). See [C2 review cases](pips/PIP-0003/M05/PHP-CONTRACTS.md#remaining-joint-work). |
| Provider/runtime selection & refresh | [M05 assessment](pips/PIP-0003/M05/README.md) · [Issue #50 refresh & joint decision](pips/PIP-0003/M05/issue-50-refresh/README.md) | **Agreed & merged (2026-12-28, [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) closed; [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at [`68de53c`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/68de53c1804329440c22d5d8478897fc83bacf66)):** `simplito/elliptic-php 1.0.13`, `tuupola/base58 2.2.0` (`PhpEncoder`), `bitwasp/bech32 0.0.1` (`cjpgdk` deferred), rolling `php: ^8.3`, matrix `8.3/8.4/8.5`; `paragonie/ecc 2.6.1` & `cardano-php/bech32 1.1.0` swap candidates. |
| Visual explanations and fitness limits | [M05 visual index](pips/PIP-0003/M05/PHP-CONTRACTS.md#visual-counter-proofs-for-joint-review), [fitness evidence](pips/PIP-0003/M05/PHP-CONTRACTS.md#exploratory-reuse-fitness-challenges--outside-pip-0003-delivery), [fitness-lab visual guide](pips/PIP-0003/M05/fitness-lab/README.md), and [real-crypto & multi-chain evidence](pips/PIP-0003/M05/fitness-lab/REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md) (**Optimized Candidate A selected** via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69)) | Lifecycle, admission, policy flows, and compatible reuse. Symbolic and multi-chain fitness packs do not expand PIP-0003 production delivery beyond Bitcoin `p2pkh`/`p2sh-p2wpkh`/`p2wpkh` (`PIP00061`). |
| AI-workflow evaluations (complete) | [Evaluation index](evaluations/ai-workflows/README.md), [OpenCodeReview report](evaluations/ai-workflows/issue-49-open-code-review.md), [`evo` study](evaluations/ai-workflows/evo-feasibility-study.md) | Non-canonical pre-adoption evaluations ([Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)): OpenCodeReview `v1.14.11` (**reject** CI & Delegation; optional local Native supplement only); `evo-hq/evo v0.8.0` (**reject** for stateful engineering workflows). |

Coordination anchors: [Issue #3](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/3) (PIP-0003), [Issue #41](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41) (C1), [Issue #45](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45) (C2), [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48) (closed; C6 observability/boundary invariants via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at `e5b2838`), [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) (closed; M05 provider refresh & joint provider/runtime selection via [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at `68de53c`, `glm-5.4` `APPROVE` at `824a9ba`), [Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52) (C3), [Issue #55](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55) (C4), [Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58) (C5 / [PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at `06282e1`), [Issue #61](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/61) (PIP00061), [Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66) (C6 / [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at `13cc593`), [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) (closed; M05 architectural fitness — Optimized Candidate A selected via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at `e5b2838`), and [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) (M05 public API freeze candidate / [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88), in review). Historical M01 drafts, [earlier plan review](pips/PIP-0003/M00/reviews/plan-first-capability-canonical-alignment.md), and [pre-M04 audit](pips/PIP-0003/reviews/pre-m04-audit-2026-10-17.md) retain bounded historical scopes rather than current implementation claims.

## Drafting and maintaining documentation

Follow the [documentation maintenance gate](../AGENTS.md#documentation-maintenance-gate) whenever adding/moving documents or updating status, evidence, or review conclusions. Repair incoming links in the same PR and use revision-pinned links for relocated issued artifacts.

## Approved PIP-0003 revision navigation

The [approved PIP-0003 revision](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/72c4fa1f0a2c9449a93071b55bf20f85b0008621/docs/pips/PIP-0003/PIP-0003.md) keeps its original relative links; the [current reader copy](pips/PIP-0003/PIP-0003.md) repairs navigation without changing approved boundaries.

| Historical target in PIP-0003 | Current location or pinned historical revision |
|---|---|
| `milestones/M01-CONTRACTS.md`, `milestones/diagrams/README.md` | [M01 contract draft](pips/PIP-0003/M01/M01-CONTRACTS.md), [M01 diagrams](pips/PIP-0003/M01/diagrams/README.md) |
| `milestones/M01.md` | [M01 milestone at `96707dd`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/96707dd/docs/pips/PIP-0003/milestones/M01.md) |
| `../../research/*` (provider research, delegation inventory, probe pack, worksheet, composition proposal) | [Provider research](pips/PIP-0003/M00/research/public-address-provider-research.md), [delegation inventory](pips/PIP-0003/M00/research/delegation-inventory.md), [probe pack](pips/PIP-0003/M00/research/provider-refresh-2026-10-02/README.md), [candidate worksheet](pips/PIP-0003/M00/research/public-address-candidate-worksheet.md), [composition proposal](pips/PIP-0003/M00/research/public-address-composition-proposal.md) |
| `../../reviews/bitwasp-public-derivation/README.md`, `../../reviews/plan-first-capability-canonical-alignment.md` | [BitWasp investigation](pips/PIP-0003/M00/reviews/bitwasp-public-derivation/README.md), [plan review](pips/PIP-0003/M00/reviews/plan-first-capability-canonical-alignment.md) |
| `cp-executor-2026-10-03-171445.md`, `2026-10-04-011735.md`, `2026-10-06-210959.md` | [First M00 report](pips/PIP-0003/M00/cp-executor-2026-10-03-171445.md), [second M00 report](pips/PIP-0003/M00/cp-executor-2026-10-04-011735.md), [M01 report](pips/PIP-0003/M01/cp-executor-2026-10-06-210959.md) |
| `EXECUTION-CONTEXT.md`, `COUNTER-PROOF-TEMPLATES.md`, `MILESTONE-HANDOFF-TEMPLATE.md`, `snapshots/README.md` | [Execution context](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/95e83842ed9f4a577998e49851449230f56f56b2/docs/pips/PIP-0003/EXECUTION-CONTEXT.md), [report templates](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/95e83842ed9f4a577998e49851449230f56f56b2/docs/pips/PIP-0003/COUNTER-PROOF-TEMPLATES.md), [handoff template](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/95e83842ed9f4a577998e49851449230f56f56b2/docs/pips/PIP-0003/MILESTONE-HANDOFF-TEMPLATE.md), [snapshot index](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/95e83842ed9f4a577998e49851449230f56f56b2/docs/pips/PIP-0003/snapshots/README.md) |

## Directory roles and historical baselines

- **`README.md`:** public entry point. **`docs/canonicals/`:** authoritative architecture references. **`docs/specifications/`:** project-wide governance (does not replace domain canonicals). **`docs/protocols/primitives/`:** operational reporting (canonical owns CP meaning). **`tools/skills/`:** reusable engineering/governance methods (not Primitives architecture).
- **PIP lifecycle & archival:** new material work originates in an Issue (`PIPxxxxx` derived from Issue number); separate Execution Plans are created only when justified. After Issue closure, archive the entire workspace into the ignored project-root `archives/pips/` in a separate housekeeping commit; Git history is the durable shared recovery path.
- **Historical `SHA256SUMS` manifests (verify against pinned Git revisions, not live HEAD):**
  - **PIP-0001** (5 files) and **PIP-0002** (21 files): archived locally after closure; verify PIP-0001 via its [assessed snapshot](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/55b4a7bcbee1916801ef2c8387b11ee2650d456e/docs/pips/PIP-0001/SNAPSHOT.md) and PIP-0002 against `55b4a7bcbee1916801ef2c8387b11ee2650d456e`.
  - **PIP-0003 package** (pre-v0.2): package manifest identifies `95e83842ed9f4a577998e49851449230f56f56b2`; former embedded plan is recoverable at `247f1f1`. M00 `research/` and `reviews/` include early PIP-0002 investigations relocated for access without changing authorship or authority.

## Current authoritative set

- **Architecture:** [Public Architecture v1.1](canonicals/public-architecture/paycrypto-public-architecture-canonical-v1.1.md) (domain map) and [Primitives Canonical Architecture Reference v1.8](canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md) (Primitives internals).
- **Governance and evidence:** [PayCrypto.Me PIP Specification v1.0](specifications/paycrypto-pip-specification-v1.0.md) and [Primitives Counter-Proof Report Protocol v1.5](protocols/primitives/COUNTER-PROOF-REPORT-v1.5.md).
- **Engineering methods:** [Domain Canonical Engineering v1.1](../tools/skills/domain-canonical-engineering/README.md), [Canonical Document Governance v1.1](../tools/skills/canonical-document-governance/README.md), and [Diagram Artifacts](../tools/skills/diagram-artifacts/SKILL.md).

Superseded canonicals, cross-domain v1.0, older skill/CP revisions, and exploratory conceptual reports are outside this authoritative set.
