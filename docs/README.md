# PayCrypto.Me Primitives — Documentation Map

Directs human and agent readers to the single owning record for each decision, review, and procedure.

## Repository operations

- [GitLab recovery mirror](operations/gitlab-mirror.md) — synchronization policy, security settings, recovery, and local validation. Authorized activation, live runs, and independent ref comparison are recorded in [Issue #42](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/42).
- [Release guide](GUIDE-RELEASE.md) — tag-based release validation, archive checks, and Packagist publishing.
- [Supply-chain baseline evaluation (proposed)](evaluations/supply-chain-baseline/README.md) — [Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53) candidate evaluation, bounded trials, and staged adoption plan; non-canonical proposal, not active release policy pending maintainer decisions.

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
│   ├── ai-workflows/                # Complete non-canonical evaluations (Issue #49 / PR #51)
│   │   ├── README.md                # Index and final verdicts
│   │   ├── EXECUTION-PLAN.md        # 6-phase playbook and gates
│   │   ├── issue-6-external-gate-spec.md
│   │   ├── evo-feasibility-study.md
│   │   └── issue-49-open-code-review.md
│   └── supply-chain-baseline/       # Non-canonical supply-chain baseline proposal (Issue #53)
│       └── README.md                # Candidate evaluation and staged adoption plan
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
    │   ├── M05/                     # Active: C1–C3 merged; C4–C6 & provider/runtime freeze open
    │   └── reviews/                 # Pre-M04 execution audit
    └── PIP00010/                    # Approved receiving-entry proposal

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
| Approved capability and boundaries | [PIP-0003 at approved revision](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/72c4fa1f0a2c9449a93071b55bf20f85b0008621/docs/pips/PIP-0003/PIP-0003.md) and [PIP00010](pips/PIP00010/PIP00010.md) | Public-only generic address derivation and separately approved receiving entry point. |
| Active execution status and next gate | [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state) | M00–M04 research/reviews complete. **M05 in progress:** C1–C3 merged ([Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52) / [PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e)); **C4** is next. M06–M09 remain downstream. |
| Accepted protocol semantics | [M02 O01–O06](pips/PIP-0003/M02/M02-PROTOCOL.md) | Exact path without advancement, strict 6-version admission, complete nodes, receiving `[0, index]`, and owned failures. |
| Composition agreements and PHP proposals | [M05 decision status](pips/PIP-0003/M05/PHP-CONTRACTS.md#reading-and-decision-status), [C2 review record](pips/PIP-0003/M05/PHP-CONTRACTS.md#independent-review-and-follow-up), and [C3 checkpoint](pips/PIP-0003/M05/PHP-CONTRACTS.md#c3-joint-checkpoint--semantic-compatibility) | C1 merged ([PR #44](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/44) at [`ee542e9`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/ee542e905b1b83f662356091bb2b4e59254186f5)); C2 approved at `cf8d9ad` and merged ([PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46) at [`fe02905`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fe029050e746069e8f3f27a2899a294f8a5ae080)); C3 approved ([Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52#issuecomment-7706669374)) and merged ([PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e)). See [C2 review cases](pips/PIP-0003/M05/PHP-CONTRACTS.md#remaining-joint-work). |
| Provider/runtime comparison | [M05 assessment](pips/PIP-0003/M05/README.md) | Three pinned graphs, 84 bounded commands (PHP 8.2–8.5), and four language controls; provider/runtime selection and consumer constraints remain open. |
| Visual explanations and fitness limits | [M05 visual index](pips/PIP-0003/M05/PHP-CONTRACTS.md#visual-counter-proofs-for-joint-review) and [fitness evidence](pips/PIP-0003/M05/PHP-CONTRACTS.md#exploratory-reuse-fitness-challenges--outside-pip-0003-delivery) | Lifecycle, admission, policy flows, and compatible reuse. Symbolic probes do not qualify future Taproot/CashAddr support. |
| AI-workflow evaluations (complete) | [Evaluation index](evaluations/ai-workflows/README.md), [OpenCodeReview report](evaluations/ai-workflows/issue-49-open-code-review.md), [`evo` study](evaluations/ai-workflows/evo-feasibility-study.md) | Non-canonical pre-adoption evaluations ([Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)): OpenCodeReview `v1.14.11` (**reject** CI & Delegation; optional local Native supplement only); `evo-hq/evo v0.8.0` (**reject** for stateful engineering workflows). |
| Supply-chain baseline proposal | [Supply-chain baseline evaluation](evaluations/supply-chain-baseline/README.md) | Non-canonical pre-adoption proposal ([Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53)): Baseline v0 candidates classified, bounded archive/SBOM/Scorecard trials recorded, and decisions/live provenance trial remain open. |

Coordination anchors: [Issue #3](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/3) (PIP-0003), [Issue #41](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41) (C1), [Issue #45](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45) (C2), [Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52) (C3); subsequent C4–C6 stages use separate Issues, work branches, and PRs. Historical M01 drafts, [earlier plan review](pips/PIP-0003/M00/reviews/plan-first-capability-canonical-alignment.md), and [pre-M04 audit](pips/PIP-0003/reviews/pre-m04-audit-2026-10-17.md) retain their bounded historical scopes rather than current implementation claims.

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
