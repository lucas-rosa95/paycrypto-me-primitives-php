# M05 — Composition decisions and PHP contract proposals

**Status & Ownership:** Merged stages — C1–C6 (all merged on `main`; per-stage links, SHAs, and PHP 8.3.36/8.4.27 check counts below):

| Stage | Merged and hardening evidence |
|---|---|
| C1 | **C1** ([Issue #41](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41) / [PR #44](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/44) at [`ee542e9`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/ee542e905b1b83f662356091bb2b4e59254186f5)) |
| C2 | **C2** ([Issue #45](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45) / [PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46) at [`fe02905`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fe029050e746069e8f3f27a2899a294f8a5ae080), approved `cf8d9ad`) |
| C3 | **C3** ([Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52) / [PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e), reviewed `e769858`/`4f9fc71`/`1f0879c`, `195/195` on PHP 8.3.36/8.4.27) |
| C4 | **C4** ([Issue #55](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55) / [PR #56](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/56) at [`d771d9d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/d771d9d0abf2aeefdfe232ff173ded14d903e80e), agreed **2026-12-14**, approved `970ee39`, `355/355` on PHP 8.3.36/8.4.27) |
| C5 | **C5** ([Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58) / [PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38), agreed **2026-12-18**, dual-model `APPROVE` at `97c7c72`/`2e57483`, `408/408` on PHP 8.3.36/8.4.27) |
| C6 | **C6** ([Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66) / [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3), agreed **2026-12-19**, dual-model `APPROVE` at `722fcf4`, `668/668` at merge; hardened & merged via [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b) to `1,328/1,328` on PHP 8.3.36/8.4.27, [Issue #70](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/70); residual hardening merged via [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226) to `1,511/1,511` ([Issue #74](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/74))) |

**Scope & Active Stage:**

Approved [**PIP00061**](../../PIP00061/PIP00061.md) ([Issue #61](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/61), [`fb7b461`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fb7b46101c48f2a1b945ffad3e927fa8a9fb055e), merged via [PR #63](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/63) at [`e0e8b34`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e0e8b345d1ebf4964315708dd3582246114197df), **2026-12-18**) formally supersedes [PIP00010](../../PIP00010/PIP00010.md), restoring the single stateless generic public-address boundary and returning account cataloging plus `[0, index]` receiving policy to Core.

**C1–C6** are all merged and C6 edge cases & residuals hardened ([PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b), [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226)).

**Architectural fitness & boundary invariants agreed & merged:** Under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) and [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) (both closed `completed`; merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69), head `51b6ef2`), **Optimized Candidate A** is jointly selected as the internal protocol-agnostic composition core behind typed public facades (passing `< 128 KiB` PHP-FPM cold per-request setup with zero static variables across all 6 tested protocol families after independent blind double-check remediation and joint optimization; see [Issue #69 joint decision](#issue-69-joint-architectural-decision--optimized-candidate-a-core) and [REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](fitness-lab/REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md)), alongside zero production telemetry/logs/metrics/tracing, closed lazy `?SetupDiagnostic` on `INVALID_DEFINITION` only, and unified Policy P3 `ProviderBoundary` fresh rethrow.

**Provider & rolling PHP runtime selection agreed & merged (2026-12-28):** Under [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) (closed `completed`; merged via [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at [`68de53c`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/68de53c1804329440c22d5d8478897fc83bacf66), `opencode-go/glm-5.4` `APPROVE` at `824a9ba`, head `7f9126b`; [issue-50-refresh/README.md](issue-50-refresh/README.md)), **`simplito/elliptic-php 1.0.13`**, **`tuupola/base58 2.2.0` (`PhpEncoder`)**, and **`bitwasp/bech32 0.0.1`** (`cjpgdk/bech32 0.1.2` deferred; `paragonie/ecc 2.6.1` and `cardano-php/bech32 1.1.0` swap candidates) plus a rolling ~1-year security-horizon floor (**`php: ^8.3`**, matrix **`8.3/8.4/8.5`**) are jointly selected.

**Concrete Public PHP API Freeze merged (2026-12-29, [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) closed / [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at [`2eaf2ca`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/2eaf2caa020b03062c50571ddb9be95713c65c19), dual blind `APPROVE` at `5823a18` / `579701a`):** [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) freezes the public PHP API, internal porting rules, 7 mechanical quality gates, and M06 handoff. No `src/` files are created during M05 Freeze. Where earlier C1–C6 lab drafts below differ on surface names or packaging, [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) is authoritative.

> This document owns composition agreements, historical PHP contract proposals, and downstream acceptance obligations. [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) (merged via [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at [`2eaf2ca`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/2eaf2caa020b03062c50571ddb9be95713c65c19)) owns the frozen concrete PHP API and M06 handoff. [M05/README.md](README.md) owns provider/runtime comparison; [EXECUTION-PLAN.md](../EXECUTION-PLAN.md) owns milestone status. [M02 O01–O06](../M02/M02-PROTOCOL.md), [PIP00061](../../PIP00061/PIP00061.md), and [Canonical v1.8](../../../canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md) remain authoritative.

## Reading and decision status

| Section | Authority & current status |
|---|---|
| [Agreed composition direction](#agreed-composition-direction) | **Agreed (C1, merged).** Independent complete policy flows, direct local bindings, resource scope, single responsibility, ordered semantic connections, failure abort, and audit criteria. |
| [Choice table](#preliminary-choices-for-joint-discussion) | Master status of **C1–C6** (all merged; provider/runtime selected under [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) / [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at `68de53c`). Concrete public PHP API frozen under [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) / [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at [`2eaf2ca`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/2eaf2caa020b03062c50571ddb9be95713c65c19). |
| [Agreed C2 authoring, admission, and ownership](#c2-joint-checkpoint--associative-authoring) | **Agreed (C2, merged).** Associative in-memory authoring, 6 required list fields, occurrence paths, diagnostics, integrated admission, readonly resolved references/nodes, and bound plan ownership. |
| [Agreed C3 semantic compatibility](#c3-joint-checkpoint--semantic-compatibility) | **Agreed & merged (C3, Issue #52 / PR #54 at `8c78af7`).** Bounded $O(N)$ lineage checker + reached-subcomposition verification, whole `ImmutableNetworkDefinition` + field-role enforcement, `PointAdditionOutcome`, and `steps >= 1` reopening gates (`remaining-depth` amended in C4). |
| [Agreed C4 composition granularity](#c4-joint-checkpoint--composition-granularity) | **Agreed & merged (C4, 2026-12-14, Issue #55 / PR #56 at `d771d9d`).** `1A / 2C / 3A / 4A / 5B` capability boundaries, `@network` co-reference on `admit`, 5-step `public-address` (`46` nodes), 4-step `receiving` (superseded by `PIP00061`), Entry/Assembly inspectable descriptors, formal boundary matrix, and M06/C5/C6 notes. |
| [Agreed C5 ownership & extension](#c5-joint-checkpoint--ownership--extension) | **Agreed & merged (C5, 2026-12-18, Issue #58, PR #59 at `06282e1`).** Closed shipped catalogue (`1A`), atomic paired selection (`2A`), hardened source recovery (`3A`), post-`PIP00061` unified `NetworkDefinitions` (`4A`), parameterized `ProviderWiring` (`5A`), `O1–O5`, and complete 6-surface `F3` replay (`408/408`). |
| [Agreed C6 setup & runtime](#c6-joint-checkpoint--setup--runtime) | **Agreed & merged (C6, 2026-12-19, Issue #66, PR #67 at `13cc593`; hardened & merged via PR #72 at `5e134f4` (Issue #70), `1,328/1,328`; residual hardening merged via PR #75 at `add19b3` (Issue #74), `1,511/1,511`).** Direct node-frame executor (`1A`) + sealed `BoundRoutePlan` + mandatory single-read, detached readonly inspection DTOs (`2A`), `INTERNAL_FAILURE` + infinity misuse + `\BadMethodCallException` (`3.1A/3.2A/3.3A`), zero-node gate (`4A`), pre-allocation `AssemblyLimits` (`4B`), and final `F3` replay (`1,511/1,511`). |
| [Issue #69 joint decision — Candidate A](#issue-69-joint-architectural-decision--optimized-candidate-a-core) | **Agreed & merged (Issues #69 & #48 closed `completed`, PR #83 at `e5b2838`, head `51b6ef2`).** Optimized Candidate A selected as internal protocol-agnostic core behind typed public facades; all 6 fault lines + Issue #48 invariants (`?SetupDiagnostic` + Policy P3 `ProviderBoundary`) mandatory pre-freeze; 4 Canonical v1.8 guardrails + PHP-FPM cold `< 128 KiB` zero-static-cache budget verified (`456/456` + `36/36` + `29/29` + `41/41`, `0` stderr on PHP 8.3/8.4/8.5). Candidate B retained as historical lean-scope baseline. |
| [C2 review cases](#remaining-joint-work) & [review record](#independent-review-and-follow-up) | Final C2 verification trail (`ea73d28` → `cf8d9ad` → `fe02905`) and carry-forwards to C3/C5/C6. |
| [Complete composition & intent bindings](#preliminary-complete-composition-and-intent-bindings--c3c4) & [PHP sketches](#entry-points-and-results) | **C4/C5-aligned post-`PIP00061` flow tables; historical PHP sketches.** Concrete entry points, provisioning, failures, and lower capabilities are frozen in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) ([PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at `2eaf2ca`). |
| [Fitness evidence](#exploratory-reuse-fitness-challenges--outside-pip-0003-delivery) & [visual index](#visual-counter-proofs-for-joint-review) | Bounded symbolic wiring checks and contract analysis; do not qualify future Taproot/CashAddr admission, providers, or execution. |
| [Downstream acceptance](#contract-review-and-downstream-acceptance) | M06/M07 implementation and M08/M09 qualification obligations, not passed production tests. |

Each stage uses its own Issue, work branch, and PR. Reopen any earlier agreement jointly with evidence if a later finding contradicts it.

---

## Agreed composition direction

- **Inspectable data:** declarations identify capability/subcomposition references, ordered steps, inputs, parameters, and outputs. Connections satisfy semantic contracts (origin + parameter role); PHP type, byte width, or caller-written labels never suffice. Source data cannot invoke callbacks, vendor classes, or arbitrary methods.
- **Independent flows:** protocol membership never forces one execution root. Policies or candidates with distinct workflows declare independent complete flows and directly reuse compatible resources at any position while keeping their own protocol/network/policy identity. Equivalent parameter variants share one declaration with validated data.
- **Ordered execution:** steps consume declared inputs/parameters or earlier local outputs only. Setup resolves every advertised intent and rejects missing/ambiguous bindings, forward references, and circular declaration/operation dependencies (including intent-completed cycles). Internal bounded iteration (e.g., CKDpub path traversal) is unaffected.
- **Direct local binding:** the three initial Bitcoin policies bind their terminal directly to their local `encode` step (a separate named slot added no guarantee). Other justified binding points may occur anywhere at nested scopes; fixed names, fixed depth, or a universal HASH160 junction must never become executor rules.
- **Complete deterministic outcomes & failure abort:** admitted inputs with functioning capabilities yield a complete immutable result or abort immediately with a documented owned failure — no later stage, partial result, default, alternate provider/policy/key, or index advancement. Invalid CKDpub children fail at the requested index; zero tweak stays valid with updated child metadata. Abort does not promise rollback of arbitrary vendor side effects or memory erasure.
- **Owned boundaries:** Primitives owns contracts, protocol semantics, invariants, composition, and public PHP failures; qualified libraries/runtime facilities supply cryptographic algorithms and standardized codecs, normalized at the adapter boundary without runtime fallback.

Initial delivery covers `p2pkh`, `p2sh-p2wpkh`, and `p2wpkh` on `mainnet`/`testnet` (Taproot, CashAddr, Signet are fitness inputs only). Reviewed definition revisions rebuild validated immutable assemblies; loaded operations are never mutated. Descriptive names (e.g., `BitcoinDefinition`) cannot hide per-coin implementations or per-network constant classes.

### Capability responsibility and boundary decisions

- Each capability owns **one specific, complete semantic responsibility** (not defined by instruction count). Never merge independently meaningful responsibilities merely for cohesion, and never add an executable step just to rename a value or project a field.
- For each material C4 boundary, record purpose, inputs, complete outcome, invariants, failures, consumed resources, and why work belongs inside the capability vs. enclosing composition (completed in [C4 joint checkpoint](#c4-joint-checkpoint--composition-granularity)). Contracted dependencies need not become configurable flow steps.
- **Resource scope** follows responsibility and semantic compatibility, not consumer count: general resources may start shared on first concrete use; local components stay local until compatible use warrants promotion without impersonation (aligned with [AGENTS.md](../../../../AGENTS.md)).

### Separate data responsibilities

| Responsibility | Meaning and boundary |
|---|---|
| Parameter definition | Immutable identifiers, versions, HRPs, and admitted compatibility data; no provider, callback, or execution graph. |
| Composition declaration | Inspectable references, ordered semantic connections, required parameters, and exports; cannot redefine referenced contracts. |
| Intent binding | Explicit map from admitted `(network, policy)` intent to a complete flow, parameters, and local target bindings; prefixes never select intent. |
| Provider wiring | Explicit assembly binding one qualified implementation per required contract, separate from definitions and composition data. |

Schemas establish structure; semantic validation establishes compatible connections and operation invariants. Validated records never retain mutable caller references. No public workflow language, arbitrary extension loader, or universal `mixed -> mixed` stage interface is approved.

![C1–C6 setup and ownership to sealed BoundRoutePlan, 1A node-frame execution, and optional 2A read-only inspection](diagrams/composition-lifecycle.png)

*([Source `.mmd`](diagrams/composition-lifecycle.mmd) · [links table](#visual-counter-proofs-for-joint-review)) — **Synchronized with C4–C6 and `PIP00061`** on 2026-12-27 ([Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)). Both `1A` execution and `2A` inspection branch directly from `2. Verify and seal` (sealed `BoundRoutePlan`): solid arrows follow `derivePublic` (`1A`) to result, while the dashed `2A` branch reads sealed `boundPlans` directly with zero `derivePublic` execution. Lifecycle obligations only — selects no compiler, interpreter, PHP layout, or prelude packaging; structural validation runs no crypto/codec work; receiving-source provisioning was superseded by [PIP00061](../../PIP00061/PIP00061.md).*

### Audit and reproducibility

- Independent auditors can inspect declarations, resolved connections, contracts, and every step-to-capability/provider mapping; reproduce pinned code, dependencies, runtime, inputs, commands, and anchored vectors; and substitute test capabilities at contract boundaries through the **same** validator and executor used in production.
- Auditors choose any owned, native, or vendor boundary to inspect; architecture neither dictates risk rankings nor routes by them. Unit tests and independent vectors/references verify capability behavior beyond routing (test doubles do not qualify providers). Ordinary consumers receive only the documented result or failure.
- Checksums/provenance identify examined artifacts without proving authority or correctness. Record evidence in existing Issue/PR/CI trails where sufficient; concrete inspection/instrumentation belongs to C6. See [root audit principle](../../../../README.md#auditable-by-design) and [CP-11](../../../canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md#cp-11-----independent-evidence-and-verification).

### Concrete flow and semantic connections

For the three initial policies, the shared public flow orders: request/definition admission → extended-key admission (checked decode/common metadata → version eligibility → point validation → intent compatibility; never reordered) → remaining-depth check → exact-path derivation → key HASH160 → selected terminal composition. Only the selected branch executes.

| Connection | Semantic meaning required by consumer |
|---|---|
| Request → key admission | Unchanged serialized public key + explicit validated `(network, policy)`; no inferred intent or coerced path. |
| Key admission → derivation | Complete admitted public node (chain code, version, metadata, compressed key) + path fitting remaining depth. |
| Derivation → key hashing | Final derived compressed public key (`derive.node.publicKey`); full node stays derivation's result. |
| Key hashing → terminal | 20-byte HASH160 of that derived compressed key (explicit semantic origin; not any 20-byte digest). |
| Terminal → public result | Complete address for the same admitted intent/path; context comes from validated request, never encoding inference. |

`HASH160` composes delegated SHA-256 (32-byte binary) → delegated RIPEMD-160 (20-byte binary); surrounding connections keep key-hash vs. redeem-script-hash origins explicit.

| Policy | Shared input | Owned construction & parameter binding | Delegated terminal encoding |
|---|---|---|---|
| `p2pkh` | Derived compressed-key HASH160 | Admitted P2PKH version byte + 20-byte key hash (21 bytes). | Base58Check of 21-byte payload. |
| `p2sh-p2wpkh` | Same key-hash semantics | 22-byte witness redeem script `0x00 0x14` + key hash → HASH160 → admitted P2SH version byte + 20-byte script hash (21 bytes). | Base58Check of 21-byte payload. |
| `p2wpkh` | Same key-hash semantics | Bind derived key hash directly as witness-v0 20-byte program + admitted HRP (no pass-through `program` step). | Qualified SegWit-v0 key-hash encoder. |

*(Superseded by [PIP00061](../../PIP00061/PIP00061.md) at `fb7b461` / `e0e8b34`: receiving previously added ordered `(account, index)` admission and exact `(network, policy, account)` source selection delegating to generic `[0, index]` with logical `(account, 0, index)` coordinates; account cataloging and `[0, index]` receiving policy now belong to Core.)*

![Post-PIP00061 public-address flow: 5B entry and intent router, 5-step admitted body (admit, derive, keyhash, encode, result) and three key-hash terminals totaling 46 M07 nodes](diagrams/bitcoin-current-policy-flow.png)

*([Source `.mmd`](diagrams/bitcoin-current-policy-flow.mmd) · [C4 flow tables](#preliminary-complete-composition-and-intent-bindings--c3c4)) — **Synchronized on 2026-12-27** with C4 `1A/2C/3A/5B` + `A1`/`A2` and `PIP00061` ([Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)); replaces the 2026-10-28 view missing `keyhash` in the shared spine. `encode` is step 4 and `result` step 5. Counts (`7`/`10`/`6` per route; `2 × (7 + 10 + 6) = 46` M07 nodes) verified live via `ShippedAssemblyV6::inspectRoute()` (`PHP 8.3.36` double). `bindAdmitNetworkParameter()` ([source](c4-lab/prelude-receiving-checker.php)) materializes `@network` and `$request.relativePath`; `BoundedLineageChecker` proves `networkOrigin`.*

### Independent policy-flow declarations — agreed C1 direction

Agreed 2026-10-28: admitted intents select complete independent flows without a shared executable root.

| Intent family | Selected flow | Reuse & distinction |
|---|---|---|
| Bitcoin mainnet/testnet (`p2pkh`, `p2sh-p2wpkh`, `p2wpkh`) | Shared key-hash public-address declaration | Admission/derivation, key HASH160, direct terminal binding, result construction. |
| Hypothetical Bitcoin P2TR key-path (fitness only) | Independent Taproot declaration | Compatible admission/derivation, output-key construction, witness-v1/32 Bech32m, result construction; no address key-hash input. |
| Bitcoin Cash (fitness only) | Independent Bitcoin Cash declaration | Compatible resources only; retains BCH identity; no CashAddr qualification. |

![Complete Bitcoin policy declarations reuse compatible resources without a mandatory shared execution root](diagrams/taproot-policy-divergence.png)

*(Independent-flow relationship is agreed; derivation/Taproot capability separation is agreed under C4 (`3A`); current O02 still rejects P2TR.)*

### Schema and execution obligations

1. **Setup rejection:** reject duplicate IDs/bindings, unknown refs/fields, missing inputs, cycles, incompatible semantic connections, and partial/ambiguous assemblies before any provider runs (`INVALID_DEFINITION`).
2. **Operation invariants:** verify admission order, complete-node derivation, policy payload construction, parameter roles, and same-request result context (no skipped validation, relabeled script/key hash, extra branch, or advancing path).
3. **Freeze & explicit wiring:** freeze validated assemblies before serving requests; bind one provider per required contract; reuse declarations across parameter-only network variants.
4. **Runtime checks & mandatory abort:** enforce value contracts at capability boundaries (independently anchored vectors still catch plausible wrong outputs). Failure abort is an invariant — never an `on_error` schema field, `null`/partial return, retry, or fallback. Confirmed infinity is represented by immutable `PointAdditionOutcome` (agreed in C3) and translated immediately by CKDpub to `INVALID_CHILD`; zero tweak remains valid.

---

## Preliminary schema and execution proposal

### Preliminary choices for joint discussion

| Choice | Status & agreed/proposed direction | Still open |
|---|---|---|
| **C1** — Execution model | **Agreed & merged ([PR #44](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/44) at `ee542e9`).** Independent flows, direct local binding, ordered semantic connections, cycle rejection, deterministic outcomes, abort, auditability. | Reopen only on concrete contradiction. |
| **C2** — Authoring & immutable plan | **Agreed & merged ([PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46) at `fe02905`; approved `cf8d9ad`).** Contract-defined signatures, explicit associative in-memory authoring, 6 required list fields, occurrence-path lists, integrated admission, readonly resolved references/nodes, bound operation ownership, assembly-owned receiving workflow *(receiving workflow superseded by [PIP00061](../../PIP00061/PIP00061.md) at `fb7b461` / `e0e8b34`)*. | Outer PHP type and concrete public API. |
| **C3** — Semantic compatibility | **Agreed & merged ([PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e); live-runtime `APPROVE` at `e769858` + `61/61` live rechecks after `4f9fc71`/`1f0879c`, static cross-model `APPROVE` at `1f0879c`, [Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52)).** Bounded $O(N)$ `BoundedLineageChecker` + `verifyCatalogueFlow()`/`verifyCatalogueRoutes()`, whole `ImmutableNetworkDefinition` + C3 field-role enforcement + single-scalar leaf projection, `PointAdditionOutcome` value object for infinity, and `steps >= 1` with 3 reopening gates. | C6 `compressedPublicKey()`-on-infinity & zero-node dispatch semantics (network-definition pairing settled in C5). |
| **C4** — Composition granularity | **Agreed & merged ([PR #56](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/56) at [`d771d9d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/d771d9d0abf2aeefdfe232ff173ded14d903e80e); dual-model `APPROVE` at `970ee39`, [Issue #55](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55)).** `1A` single ordered admission + `@network` co-reference (`A1`); `2C` mandatory pre-HMAC depth guard inside `ckd-public-path` via `$request.relativePath` (`A2`, controlled C3 amendment, `52 -> 46` nodes); `3A` bounded-iteration `ckd-public-path` (internal `deriveChild`, Taproot output-key separate); `4A` 4-step `receiving` (no node shortcut); `5B` Entry/Assembly inspectable entry descriptors verified by unified `BoundedLineageChecker` (`A3`); raw binary internal contracts (`A4`); M06 single-parse `addScalar` note (`B`); rejected `depth>=254` provisioning & prelude-skip anti-optimizations (`C`). *(`4A` receiving, `derive-receiving-address`, and `AccountPublicKeySource` superseded by [PIP00061](../../PIP00061/PIP00061.md) at `fb7b461` / `e0e8b34`.)* | C6 single-source-of-truth dispatch/inspection & `INTERNAL_FAILURE`; M06 Q03/Q05/Q12 production tests. |
| **C5** — Ownership & extension | **Agreed & merged ([PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38); dual-model `APPROVE` at `97c7c72`/`2e57483`, [Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58#issuecomment-7857294421); `408/408` + 45-script regression on PHP 8.3.36/8.4.27).** `1A` refined closed shipped catalogue + non-public `QualificationAssembly` (two-tier doubles); `2A` refined slim 2D `PairedCatalogueSelector`; `3A` hardened `PlanProvenance` + exact streaming SHA-256 + `SourceRecovery` + post-admission `AuditSourceCapture`; `4A` post-`PIP00061` unified `NetworkDefinitions` (`shipped()` vs. `QualificationNetworkDefinitions::fromEntries()`); `5A` hardened parameterized `ProviderWiring` (5 M06 / 6 M07 contracts) + 6-surface `F3` replay; `O1–O5`, `N1–N2`, `AO1–AO5`. | C6 assembly/dispatch integration and M06 production wiring. |
| **C6** — Setup & runtime | **Agreed & merged ([PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3); dual-model `APPROVE` at `722fcf4`, [Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66#issuecomment-7877769854); hardened & merged via [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b) ([Issue #70 final `APPROVE`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/70#issuecomment-8016633113), cross-model `APPROVE` at `bc386ed`) to `1,328/1,328`; residual hardening merged via [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226) ([Issue #74 `APPROVE`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/74#issuecomment-8126484664) at `3e7f9d2`) to `1,511/1,511` + `39/39` M05 probes on PHP 8.3.36/8.4.27).** `1A` `DirectNodeFrameExecutor` + sealed `BoundRoutePlan` + mandatory single-read indexing (`O1/O2`); `2A` detached readonly inspection DTOs (`O3`); `3.1A` `INTERNAL_FAILURE`, `3.2A` `compressedPublicKey()`-on-infinity `INTERNAL_FAILURE`, `3.3A` `\BadMethodCallException` for disabled serialization; `4A` zero-node gate; `4B` pre-allocation `AssemblyLimits`; final `F3` replay + `#[\SensitiveParameter]` trace scan (`CP-1..CP-5`). | M06 `N1` precomputed `$occurrenceKey` and concrete public PHP API freeze ([Issue #69](#issue-69-joint-architectural-decision--optimized-candidate-a-core) Optimized Candidate A & [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) boundary invariants merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69); providers & rolling PHP runtime selected & merged under [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) / [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at [`68de53c`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/68de53c1804329440c22d5d8478897fc83bacf66) / [issue-50-refresh/README.md](issue-50-refresh/README.md)). |

Concrete PHP signatures, failure hierarchy/messages, and provisioning are frozen in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) ([Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) / [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at `2eaf2ca`).

*(C5 open questions — catalogue selection/network pairing, `F3` weak-caller replay, and auditor source recovery — were resolved on 2026-12-18 under [Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58) and merged via [PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38): see [C5 joint checkpoint — ownership & extension](#c5-joint-checkpoint--ownership--extension).)*

---

<a id="c2-joint-checkpoint--two-authoring-finalists"></a>

## C2 joint checkpoint — associative authoring

All agreements below passed final independent review at `cf8d9ad` and merged via [PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46) at [`fe02905`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fe029050e746069e8f3f27a2899a294f8a5ae080). Canonical reference fixture: [authoring-lab/selected.php](authoring-lab/selected.php).

### Agreed authoring grammar & spelling

- **Official input boundary (2026-11-28):** Primitives admits the in-memory PHP associative declaration delivered to it (no JSON/YAML/executable-file loader approved). The author owns pre-delivery writes; admission rejects any repeated unique field visible on receipt (even with identical values). Any future official authoring constructor for a textual step identifier must reject integers (e.g., `step: 123`) in both strict and weak callers.
- **Identifiers:** all Primitives-owned names and references follow the [project identifier convention](../../../../README.md#project-identifier-convention) (precomposed UTF-8 letters first, case-sensitive exact bytes; rejects decomposed accents, combining marks, controls, pictograms, invalid UTF-8).
- **Composition record:** requires `id`, `contract` (both explicit even when equal, e.g., `hash160`), `steps` (ordered, nonempty), and `outputs`. Referenced contracts define input/parameter/output names and semantic types once (2026-11-26); authors never repeat port signatures. Reordering `outputs` entries preserves equivalence; step order is execution order and never repaired.
- **Step record:** requires local `id`, exactly one target category key (`capability`, `composition`, or `intent` → target name), `inputs`, and `parameters`. Repeated resource calls (e.g., `AlgA → hashA → encodeA → algB → hashB → encodeA`) are allowed when each step has a unique local `id`.
- **Bindings & references:** `inputs`, `parameters`, and `outputs` are ordered lists of single-entry maps `['destinationPort' => source]` so repeated destinations remain observable for rejection (initial-letter identifier rule prevents PHP int-key coercion):
  - Input: `['input' => 'bytes']` · Parameter: `['parameter' => 'network']`
  - Earlier step output: `['step' => 'sha', 'output' => 'digest']` (both keys required even for single-output steps)
  - Field projection (single level, advertised immutable field only): `['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']` (or `from` = input/parameter ref). No literals, casts, callbacks, or nested projections.
  - Example (`ripe.inputs` in `hash160`): `[['bytes' => ['step' => 'sha', 'output' => 'digest']]]`.
- **Occurrence choices & selectable record (2026-11-26, 2026-12-02):** the caller passes one whole binding record carrying the declaration identity (`set`, validated via project identifier convention) and its choice list (`targets`). Each choice has exactly `at` (nonempty ordered PHP list of local step IDs from the selected root, e.g., `['right', 'end']`) and `composition`. Repeated `at` paths within one binding set fail even when pointing to the same composition.
- **Receiving workflow ownership *(historical C2 decision; receiving surface superseded by [PIP00061](../../PIP00061/PIP00061.md))*:** authored steps keep only three categories (`capability`, `composition`, `intent`); see the [PIP00061 supersession note](#preliminary-complete-composition-and-intent-bindings--c3c4).

#### Collection presence in the selected authoring form

Joint decision (2026-12-02, 2026-12-09; supersedes earlier 2026-11-26 omission agreements). All six list fields require an explicit list value (`null`, non-list, omission, and unknown/misspelled fields like `tragets` fail at record admission):

| Owner | Required list fields | Meaning of `[]` |
|---|---|---|
| Step | `inputs`, `parameters` | Zero bindings; resolution checks reached contract. |
| Composition | `outputs` | Zero exports; resolution checks reached contract. |
| Selected binding declaration | `targets` (fixture name) | Zero choices; every reached `intent` occurrence still requires a choice. |
| Composition | `steps` | **Rejected** (initial scope requires $\ge 1$ step; zero-step fitness needs C3/C6 reopening). |
| Occurrence choice | `at` | **Rejected** (`empty-occurrence-path`). |

### Agreed admission scope, diagnostics, and immutable plan ownership

- **Integrated construction & first failure (2026-11-28+):** validate normalized leaves while indexing declarations (no separate full source snapshot copy; detach individual leaves as needed). Predictable check sequence aborts on first detected structural failure (e.g., `non-data-leaf`, `non-text-field`, `unknown-root`, `unknown-capability`, `unknown-or-future-output`); contractually ordered checks keep their order. Admitted plans retain no separate full copy of authored source.
- **Catalogue-wide vs. reached-list validation:**
  - **Catalogue-wide:** required fields, list shapes, unknown/missing fields, and unique local sibling step IDs per composition (2026-12-05 — via temporary per-composition set; different compositions may share step IDs).
  - **Reached-list (2026-12-12):** duplicate destination ports within one `inputs`, `parameters`, or `outputs` list reject on any reached occurrence with `duplicate-binding` (even with identical sources); a duplicate confined to an unreached list does not block an unrelated valid root.
- **Required diagnostic guarantees (2026-11-27, 2026-12-02, 2026-12-04, 2026-12-07, 2026-12-09):**
  - *Missing / duplicate occurrence binding:* share one exception class with a read-only reason property (e.g., `missing-occurrence-binding`, independent of message text); message identifies binding declaration (`set`), selected root, and full occurrence path.
  - *Malformed collection (`inputs`/`parameters`/`outputs`):* preserve reason (e.g., `binding-list-required`) and name owning composition, field, and step (when step-level), plus one-based catalogue entry when composition names repeat (`F2`).
  - *Missing step `inputs`/`parameters` (2026-12-07, 2026-12-09):* `missing-map-field` + field, validated composition name, one-based step position, and one-based catalogue entry. Missing composition `outputs` or `id` (2026-12-04, 2026-12-07): `missing-map-field` + field + one-based catalogue entry. Missing step `id` (2026-12-04): `missing-map-field` + composition, field, and one-based step position.
  - *Duplicate local step ID (2026-12-04):* `duplicate-step` + owner, repeated ID, and current one-based step position (first-position scan deferred until maintenance evidence warrants it).
  - *Duplicate composition ID (2026-12-04):* `duplicate-flow` + repeated ID and **both** one-based catalogue positions (zero overhead on valid catalogues; linear key scan only on collision).
  - *Misspelled field names (e.g., `prot`):* standard unknown-field rejection suffices (no suggestion engine).
- **Resolved immutable records & bound operation ownership (2026-12-06, 2026-12-07, 2026-12-08):**
  - *Output origin:* private readonly record `(occurrencePath, outputPort)` created at the producer occurrence during expansion and reused across all consumers/forwards; every reached composition's declared exports are resolved even if ignored by its parent.
  - *Field projection:* private readonly record `(resolvedOrigin, field)` created directly in the resolver's field branch, reusing the producer origin.
  - *Root input / parameter references:* one private readonly reference per root input `(port)` and root parameter `(port, boundContext)` created in the root scope loop and reused across all bindings; attempts to mutate properties fail at the write.
  - *Expanded capability node:* private readonly record `(occurrencePath, capability, resolvedInputs, resolvedParameters)` constructed directly in the expansion loop.
  - *Bound operation ownership:* assembly binds the ordered capability nodes and named export origins as one admitted state inside the operation; inspection returns detached views whose mutation never affects execution. Every public route creating a usable plan (including any future reconstruction route) must run admission; changing wiring requires fresh admission.

### C2 laboratory evidence & historical comparisons

All lab controls below ran offline in Podman on **PHP 8.3.36 and 8.4.27** (`-d opcache.enable_cli=0` for timings). Lab fixtures are structural controls with trusted catalogues — not C3 semantic qualification or production latency budgets.

#### Historical authoring comparisons (superseded by associative selection)

| Comparison / probe | Artifacts & revision | Key findings & why superseded / retained |
|---|---|---|
| Round 1: pair-lists vs. fixed records vs. builder ([probe-authoring.php](probe-authoring.php)) | [pairs.php](authoring-lab/pairs.php) (211 L / 8,676 B), [records.php](authoring-lab/records.php) (148 L / 6,089 B), [builders.php](authoring-lab/builders.php) (113 L / 4,764 B); [Issue #45 checkpoint](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-6476912656); `1e10642` | 73 controls/runtime passed across 8 plans. `records.php` dropped (positional args); `builders.php` & `pairs.php` retained as historical evidence only. Negative control admitted false `SHA256→SHA256` as `hash160` (proving structural != C3). |
| Round 2: associative vs. named typed records ([probe-named-references.php](probe-named-references.php)) | [associative.php](authoring-lab/associative.php), [named-records.php](authoring-lab/named-records.php), [reference-records.php](authoring-lab/reference-records.php); `8fb4c22` | 73 + 49 controls/runtime passed. Typed constructors coerced `step: 123` in weak callers; associative adapter preserved raw types and won human readability review (HASH160 `sha.digest → ripe.bytes`; `from`/`field` grouping accepted). |
| Fixed-field occurrences ([probe-field-occurrences.php](probe-field-occurrences.php)) | 66 new + 122 base controls/runtime; pair-lists, unpacked generators, JSON arrays, DOM/libxml XML control | PHP maps/unpacked maps overwrite duplicate keys before admission; `new StepOutput(...$a, ...$b)` catches cross-fragment repeats; XML rejects duplicate attrs. Settled official input boundary at delivered in-memory data. |
| Step ID weak-caller check ([probe-step-identifier.php](probe-step-identifier.php)) | 122 base + 12 controls/runtime | Associative & `mixed $step` checked constructor reject `123` in strict + weak callers; original typed constructor coerces in weak mode. |
| Earlier omission rules (2026-11-26) | Superseded 2026-12-02 after [reviewer `tragets` finding](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7332968080) | Omitting `inputs`/`parameters`/`outputs`/`targets` formerly meant `[]`; replaced by explicit required list fields to catch silent collection removal/typos immediately. |

#### Selected-form verification, diagnostics, ownership & cost evidence

| Probe / benchmark | Revision / link | Observed evidence (PHP 8.3.36 / 8.4.27) & limits |
|---|---|---|
| Step targets & binding syntax | [probe-step-target.php](probe-step-target.php), [probe-binding-entry.php](probe-binding-entry.php), [probe-projection.php](probe-projection.php), [probe-binding-order.php](probe-binding-order.php), [probe-local-step-text.php](probe-local-step-text.php); [timing comment](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7293389737), [`ae9eb6e`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/commit/ae9eb6e), `99d6cda` | 20 step targets + 5 rejections; 37 binding entries (`'0'` control proved first-letter rule); grouped vs. flat projections median 3.482/3.508 µs (8.3) & 3.688/3.826 µs (8.4); `links()` `array_replace` cut ordering 6.682→4.335 µs (8.3) & 6.487→4.232 µs (8.4) (full `links()`: 22.545→21.859 / 22.742→22.677 µs); identifier profile admitted `revisão`/`krokŠ` and rejected decomposed/invisible UTF-8. |
| Zero-step fitness | [probe-empty-composition.php](probe-empty-composition.php) | 15 controls/runtime; empty `steps` rejected at source admission. Blanket relaxation allows false `hash160` pass-through; reopening requires C3 origin lineage + C6 zero-node delivery. |
| Source retention & integrated admission | [probe-source-retention.php](probe-source-retention.php), [probe-integrated-admission.php](probe-integrated-admission.php); partial reviews [`bdb44db`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7296231658), [`f89154b`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7332968080), [`1541484`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7348006530), `42e5e1f` | Full source snapshot cost 49,680 B (1×) / 397,440 B (8×); integrated vs. snapshot HASH160 peak heap dropped 60,216→12,560 B (normalized, 12,528 initial) and 105,216→57,560 B (with historical adapter); 122 + 25 controls passed; 8 plans matched. |
| Choice boundary & identity cost | [probe-choice-boundary.php](probe-choice-boundary.php) ([orig `052282a`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/052282a/docs/pips/PIP-0003/M05/probe-choice-boundary.php)), [choice-cost.php](authoring-lab/choice-cost.php); `6707182`, `28943b0` | Direct/existing-row/assembled-row medians: boundary 170/652/762 ns (8.3) & 189/682/811 ns (8.4), full admission ~209–213 µs (overlapping). `--identity` (0/1/per-choice checks): 102/406/980 ns (8.3) & 91/356/896 ns (8.4); 64 choices +17.3/+17.9 µs for per-choice vs. once; full row admission 220.5/217.5 µs. |
| Diagnostics & catalogue collisions | [probe-binding-location.php](probe-binding-location.php) ([`7386040`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/commit/7386040b7d401a9326faef152ae8cbafa88c6f11)), [catalogue-location-cost.php](authoring-lab/catalogue-location-cost.php), [probe-duplicate-step.php](probe-duplicate-step.php), [probe-catalogue-collision.php](probe-catalogue-collision.php), [catalogue-cost.php](authoring-lab/catalogue-cost.php), [probe-admission-sweep.php](probe-admission-sweep.php); `9c6d4b8`, `02d3acb`, [step coverage](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7446356332) | 57/76 location controls + 231→242 sweep mutations + 16 duplicate-step controls passed. Direct catalogue-entry forwarding beat wrapped catch on early failure (10.90 vs. 11.91 µs on 8.3; 11.46 vs. 13.15 µs on 8.4; valid pair ~223–227 µs; 256×2 valid ~3.8–3.9 ms, 1×512 ~2.1–2.2 ms). Per-composition step-ID set added ~2.5–2.6 µs on `pair` (ordered map added +5,376 B peak on 256-step list). 1,024-flow catalogue collision key-search: 0.83–28.33 µs (8.3) / 0.84–26.46 µs (8.4) vs. 13.70/13.85 ms full late failure, equal 3,913,160 B valid / 3,903,712 B dup heap. |
| Duplicate destinations scope | [binding-destination-cost.php](authoring-lab/binding-destination-cost.php); `a7ef662`, [repro comment](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7590180630) | Reused map vs. current reader: read/index 125/123 vs. 144/143 µs; `pair` 185/181 vs. 210/206 µs; 6 routes 1,024/1,023 vs. 1,157/1,152 µs (p95 1.10–1.22 ms, heap 91,016 vs. 97,328 B); `pair`+128 flows 1,679/1,668 vs. 1,948/1,947 µs. Unrelated-root control motivated keeping reached-list scope. |
| Plan ownership & views | [probe-plan-view.php](probe-plan-view.php), [plan-comparison-cost.php](authoring-lab/plan-comparison-cost.php), [probe-assembled-plan.php](probe-assembled-plan.php); `59f2199` | Edited inspection copy fails authoring (`flows-not-list`) and leaves bound invocation intact. Stress fixture: 20 acyclic steps expand to 1,024 nodes (vs. 2–11 in reference plans); array equality 0.49/0.46 µs (2 nodes) → 299.87/317.01 µs (1,024 nodes; ~0.05 µs shared ref, ~0.23 µs first-node diff, 304–317 µs final-export diff); 6-node symbolic run 4.82/5.43 µs (7.07/7.29 µs with guard). |
| Resolved origins, projections, root refs & nodes | [probe-resolved-output.php](probe-resolved-output.php), [probe-output-construction.php](probe-output-construction.php), [output-construction-cost.php](authoring-lab/output-construction-cost.php), [probe-resolved-projection.php](probe-resolved-projection.php) ([initial `433608ca`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/433608ca8d7b0ffecd74066b9f4f66c8d6a5f1d9/docs/pips/PIP-0003/M05/probe-resolved-projection.php)), [probe-root-input.php](probe-root-input.php) ([prev `a1d9b299`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/a1d9b29932f6cc4186072bd6f32765f4c9cf4908/docs/pips/PIP-0003/M05/probe-authoring.php)), [probe-root-parameter.php](probe-root-parameter.php), [probe-capability-node.php](probe-capability-node.php), [probe-node-consumption.php](probe-node-consumption.php) | All 56 ports across 8 reference plans are consumed (8/8 root inputs used). Readonly records reject local consumer mutations immediately; timings overlap with tuples across full admission. `--exports` (64 ignored exports): 274,600 B producer vs. 291,880 B retained-use (single table, down from 312,864 B). `--wide` (1 of 128 ports, 1 binding): first-use saved 9,944 B and cut resolution 42.16/42.65→16.88/16.90 µs (full 52.80/65.24→30.74/35.86 µs; 128/128 used added +25,088 B rebuild / +5,688 B indexed). `--projections`: P2PKH peak -272 B (-136 B others). `--root-inputs`: peak -160 B (70,408→70,248 B P2PKH; 57,840→57,680 B HASH160); single catalogue lookup cut P2PKH 261.13→239.63 µs (8.3) & 270.07→251.52 µs (8.4). `--nodes`: direct readonly node saved 270,072 B at 1,024 nodes (1,675,192 vs. 1,945,264 B; P2PKH 68,528 vs. 70,112 B; 64-ignored 240,384 vs. 274,440 B; 1,024 isolated nodes 135,224 vs. 405,560 B, 221/234 vs. 134/142 µs). |
| Six-route assembly baseline & review threshold | [address-assembly-cost.php](authoring-lab/address-assembly-cost.php) (Xeon E5-2680 v4; 2 routes = 16 nodes / depth 2; 6 routes = 52 nodes / depth 3) | **Baseline p95 / peak / retained (Record):** 2 routes (2 reads) 363–463 µs / 53,992 B / 16,200 B; (1 read) 268–338 µs / 53,608 B / 16,200 B. 6 routes (6 reads) 1,355–1,528 µs / 98,248 B / 51,304 B (Array: 1,342–1,518 µs / 111,448 B / 65,032 B); (1 read) 654–736 µs / 97,864 B / 51,304 B (Array: 645–729 µs / 111,064 B / 65,032 B). **Joint lab threshold:** investigate reproducible 6-route p95 `> 2 ms` or incremental peak `> 128 KiB` (`131,072 B`); `--budget-fitness` (+24 KiB string = +28,672 B peak) pushed Array to 139,736–140,120 B while Record stayed at 126,536–126,920 B. One non-reproducing 2.165 ms excursion occurred on per-route Array 8.3 (retests: 1.380/1.355 ms). |

**Reproduce the full 47-script C2+C3+C4+C5+C6 suite** from `docs/pips/PIP-0003/M05` in read-only, network-isolated PHP 8.3.36 and 8.4.27 containers (runs 39 composition probes, `php-boundary-probe.php`, 7 cost drivers, plus 8 extra modes = `55` commands sequentially):

```sh
set -eu
run() { php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0 "$@"; }
for probe in probe-*.php php-boundary-probe.php authoring-lab/*-cost.php; do run "$probe"; done
run probe-binding-location.php --catalogue-position-cost
run authoring-lab/address-assembly-cost.php --budget-fitness
run authoring-lab/choice-cost.php --identity
for mode in --exports --wide --projections --root-inputs --nodes; do
    run authoring-lab/output-construction-cost.php "$mode"
done
```

#### Remaining joint work

**C2 review verification map** (replayed and passed at `cf8d9ad`; `selected-fields.php` + `selected.php` hold the agreed associative fixtures):

| Review question | Agreement & case to replay |
|---|---|
| What does the author supply? | Inspect [selected.php](authoring-lab/selected.php) and [collection inventory](#collection-presence-in-the-selected-authoring-form). Trace `ripe.bytes` → `sha.digest`; contrast absent collection vs. explicit `[]` under a reached contract. |
| Which errors can admission detect? | Start at delivered in-memory data: contrast author-side overwrite vs. two delivered bindings for one destination; apply reached-list destination uniqueness to `pair` vs. `hash160`; compare catalogue-wide sibling step ID coverage. |
| Can an engineer locate a binding or malformed step? | Replay `pair` siblings in [probe-choice-boundary.php](probe-choice-boundary.php) and repeated `hash160` missing-collection controls in [probe-binding-location.php](probe-binding-location.php). |
| What state can a caller change? | Follow private capability nodes and bound plan ownership in [probe-assembled-plan.php](probe-assembled-plan.php): edit an inspection view, invoke the bound operation, and confirm both named exports stay intact (changing wiring requires fresh admission). |

*(Pre-review baseline: `e77c0f9` passed all 29 top-level probes, `php-boundary-probe.php`, and destination comparison on PHP 8.3.36/8.4.27; final review requested at [`390ab0f`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7657484979).)*

#### Independent review and follow-up

The [independent verdict](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7676494701) approved `ea73d28` (merged tree, 31 lab scripts on PHP 8.3.36/8.4.27, 6 adversarial checks) with **zero blockers** and five non-blocking findings, all resolved:

| Finding | Resolution & replay case |
|---|---|
| **F1** — projection fields | Selected projection reader uses exact-field checks: missing `field` names the missing key; extra `typo` / `frmo` name the unknown key ([probe-admission-sweep.php](probe-admission-sweep.php) under `pair`). |
| **F2** — repeated composition names | Sweep moves null `inputs`/`parameters`/`outputs` or duplicate sibling step IDs between two `hash160` entries; reports one-based catalogue entry via current reader index without a second pass. |
| **F3** — weak PHP callers | [probe-choice-boundary.php](probe-choice-boundary.php) rejects `Stringable`/boolean before coercion; secondary string-typed helpers can coerce. **Completed at C5** across all 6 externally callable surfaces ([probe-c5-provisioning-f3.php](probe-c5-provisioning-f3.php)) and **closed at C6** across all C6 construction, inspection, limits, outcome, and invocation routes ([probe-c6-limits-f3.php](probe-c6-limits-f3.php), [c6-lab/weak-caller-f3.php](c6-lab/weak-caller-f3.php)). |
| **F4** — list shape | Shared resolver checks target-list shape even on direct internal calls (`target-list-required` for string-keyed map; separate reasons for associative path vs. empty list). |
| **F5** — review metadata | Issue #45, PR #46, and M05 assessment date provider evidence separately from C2 review. |

The [final independent follow-up](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7676777372) approved `cf8d9adc8d11afdf3eb29ff309da5c99fd6a0779` with **zero blocking or outstanding findings** (all 37 lab scripts, 242 catalogue mutations, 44 choice-boundary controls, doc-link and release gates verified on PHP 8.3.36/8.4.27). **PR #46 merged into `main` at [`fe02905`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fe029050e746069e8f3f27a2899a294f8a5ae080).**

**Remaining boundaries:** C3 verified [projection lineage](#projection-lineage-and-field-roles--verified-in-c3) and [network stability](#network-context-stability--verified-in-c3); C4 settled [capability granularity and entry descriptors](#c4-joint-checkpoint--composition-granularity); C5 settled [source recovery, catalogue selection, and provisioning](#c5-joint-checkpoint--ownership--extension); C6 settled [bound dispatch, inspection, failures, zero-node gate, limits, and final `F3`](#c6-joint-checkpoint--setup--runtime). Concrete public PHP API frozen in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) ([Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) / [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at `2eaf2ca`).

---

## C3 joint checkpoint — semantic compatibility

Joint decisions reached on **2026-12-14** under [Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52), verified by independent live-runtime review (`e769858` + `61/61` live rechecks after `4f9fc71`/`1f0879c`) and static cross-model review (`1f0879c`, [Issue #52 review trail](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52#issuecomment-7706669374)), and merged via [PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e). Lab module: [c3-lab/semantic-checker.php](c3-lab/semantic-checker.php).

### Agreed C3 decisions

1. **Bounded semantic lineage checker (`BoundedLineageChecker`):** adopt a closed catalogue of minimal semantic types (`admitted-public-request`, `network-context`, `p2pkh-version`, `p2sh-version`, `segwit-hrp`, admitted/derived nodes & keys, `hash160-digest`, `witness-v0-keyhash-script`, payloads, `address-text`, `public-address-result`), single-level projections, $O(N)$ `SemanticFact` propagation, exact port coverage, path/duplicate guards (`invalid-node-path`, `duplicate-node-path`), fail-closed `expectedPolicy` (`missing-expected-policy`), reached-subcomposition contract verification (`verifyCatalogueFlow()`), cross-step co-reference, and dead-node rejection. Rejected: coarse width (misses lineage/equal-byte swaps), nominal-only (loses origin across `sha256`/`ripemd160`), and exact templates (breaks renames/wrappers).
2. **Whole `ImmutableNetworkDefinition` + C3 field-role enforcement:** keep the whole immutable definition at root/intent scope (preserving C2's single `key-hash-address` contract), enforce field roles at C3 setup, and project one scalar to leaf capabilities. Requires scalar `readonly` properties, leaf-rebuilt `publicVersions` without PHP int-key coercion (sorted pair list + policy-keyed map + `policyForVersion()`), project identifier validation, non-empty `publicVersions`, policy allowlist, unique policy mappings, private constructor, and disabled `__serialize`/`__unserialize`. Narrow bundles stay viable only if compile-time field absence inside terminals outweighs an assembly bridge.
3. **Explicit `PointAdditionOutcome` value object for confirmed infinity:** `PublicPointOperations::addScalar` returns an immutable `PointAdditionOutcome` (`::finite(string)` enforcing 33-byte `0x02`/`0x03` shape, `::confirmedInfinity()`, `isInfinity()`, `compressedPublicKey()`, disabled serialization) rather than `?string`. **Unbiased trade-off:** symmetric buggy-adapter controls proved that **neither** `?string` nor `PointAdditionOutcome` replaces adapter Q12 negative tests for raw vendor `false`; `PointAdditionOutcome` is chosen strictly for consumer-side safety (blocks weak-caller `null -> ""` coercion and embeds the 33-byte shape invariant) at `+~229–237 ns/edge` (`< 0.1%` of real GMP point multiplication). Finite-curve admission (`admitPoint`) runs **before** returning identity on zero tweak.
4. **Zero-step export origin obligation (fitness only):** keep `steps >= 1` enforced at C2 source admission and C3 setup in initial scope. Any future reopening requires: (a) per-contract opt-in only, (b) C3 export-origin proof that the exported root input (or single-level projection) already satisfies exact output semantic type and active request/network context (blocking raw-text, foreign-context, and `keyHash -> scriptHash` smuggling), and (c) C6 explicit zero-node dispatch semantics.

### C3 laboratory evidence (PHP 8.3.36 & 8.4.27)

All 4 C3 probes (`195/195` checks, 0 `E_ALL` diagnostics) and the full 41-script C2+C3 regression + 8 extra modes passed offline in Podman (`--network=none`, `:ro`) on `localhost/primitives-php83-m05-gmp:latest` and `localhost/primitives-php84-m05-gmp:latest`:

```sh
set -eu
for p in probe-semantic-lineage.php probe-network-stability.php probe-infinity-outcome.php probe-zero-step-origin.php; do
  php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 "$p"
done
```

| Probe | Checks / runtime | Verified behavior & limits |
|---|---:|---|
| [probe-semantic-lineage.php](probe-semantic-lineage.php) | 61 / 61 | Admits 8/8 valid plans + legitimate step renames/wrappers + equal-byte valid P2PKH; rejects `SHA256->SHA256`, `RIPEMD160`-only, nested `outer(SHA256)->inner(RIPEMD160-only labeled hash160)` and cross-catalogue cache poisoning via `verifyCatalogueFlow()`/`verifyCatalogueRoutes()`, `admit.node` swap, equal-byte `p2pkhVersion <-> p2shVersion` swap, `keyhash -> scriptHash`, `scripthash -> P2WPKH program`, wrong HRP, unmatched `remaining-depth` node, unused branch node, missing/mismatched `expectedPolicy`, direct `@network` on leaf, undeclared `'network'` parameter override, nested projection, extra undeclared ports, and duplicate/empty/NUL-colliding `$node->at` paths at setup (`invocations = 0`). |
| [probe-network-stability.php](probe-network-stability.php) | 43 / 43 | Mutable nested object and aliased-array negative controls prove PHP `readonly` alone is insufficient; `ImmutableNetworkDefinition` and narrow bundles resist supplier/reader/array/property/unserialize mutations; enforces project identifier profile, non-empty `publicVersions`, policy allowlist, unique policy mappings, and zero PHP int-key coercion on all-decimal hex (`12345678`); verifies order-independent equivalence and Signet reuse. |
| [probe-infinity-outcome.php](probe-infinity-outcome.php) | 64 / 64 | Parity on `[0, 7]`, valid zero-tweak metadata updates, off-curve `x = p` key + zero tweak rejected with `MALFORMED_INPUT` (`admitCalls = 1`, `tweakAdd = 0`), `admitPoint` vendor-exception -> `PROVIDER_FAILURE`, `I_L >= n`, infinity at all path levels, vendor `false`/malformed/exception -> `PROVIDER_FAILURE`, symmetric buggy-adapter controls, weak-caller `strlen(null)` vs. `\TypeError`, and 10k-edge micro-cost (`+229–237 ns/edge`, `520 B` vs. `376 B` peak). |
| [probe-zero-step-origin.php](probe-zero-step-origin.php) | 27 / 27 | Enforces `steps >= 1` on all 5 initial compositions in C2 and all 5 initial contracts directly in C3 (`hash160`, `public-address`, `key-hash-address`, `make-result`, `two-results`); rejects zero-step and ignored-work false `hash160` even under relaxed switches; proves opt-in selector smuggling controls (`raw-untrusted-text`, `admitted-address-foreign-context`, `keyHash -> scriptHash`) fail C3 export-origin check. |

**Six-route setup budget (5-flow catalogue, 52 nodes, `-d opcache.enable_cli=0`, vs. C2 thresholds `2 ms` / `128 KiB`):**

| Mode | PHP 8.3.36 median / p95 (µs) | PHP 8.4.27 median / p95 (µs) | Incremental peak / retained (B) | Threshold crossings |
|---|---:|---:|---:|---|
| C3 alone (flattened × 6) | `223.91` / `262.23` | `231.49` / `268.96` | `22,760` / `8,024` | None |
| C2 per-route + C3 | `1,645.68` / `1,826.08` | `1,633.78` / `1,771.29` | `98,632` / `51,304` (`+0 B` over C2) | None |
| C2 single-read + C3 (flattened) | `941.12` / `1,060.34` | `930.91` / `1,044.78` | `97,872` / `51,304` (`+0 B` over C2) | None |
| **C2 single-read + C3 catalogue (full reached-subcomposition check)** | **`1,171.11` / `1,278.51`** | **`1,155.88` / `1,281.44`** | **`110,376` / `51,304`** | **None** (`~64%` of `2 ms`, `~20 KiB` below `128 KiB`) |

**C3 carry-forwards:** C4 closed prelude-to-body (`raw-request -> admitted-public-request`) and receiving lineage entries (and amended `remaining-depth` to `2C`) in [C4 joint checkpoint](#c4-joint-checkpoint--composition-granularity); C5 pairs each intent row with its validated `ImmutableNetworkDefinition` and replays `F3` on `fromEntries`; C6 settles whether calling `compressedPublicKey()` on infinity maps to `INVALID_CHILD` or `INTERNAL_FAILURE` and adopts single-read catalogue indexing.

---

## C4 joint checkpoint — composition granularity

Joint decisions reached on **2026-12-14** under [Issue #55](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55) ([joint decision record](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55#issuecomment-7717019613)), verified by independent dual-model review (`APPROVE` at `970ee39`, [Issue #55 final verdict](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55#issuecomment-7812518945)), and merged via [PR #56](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/56) at [`d771d9d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/d771d9d0abf2aeefdfe232ff173ded14d903e80e). Lab modules: [c4-lab/boundary-models.php](c4-lab/boundary-models.php) and [c4-lab/prelude-receiving-checker.php](c4-lab/prelude-receiving-checker.php).

### Agreed C4 decisions (`1A / 2C / 3A / 4A / 5B` + Enhancements A1–A4, B, C)

> **Visual first:** [Post-`PIP00061` `public-address` flow and 3 policy terminals](diagrams/bitcoin-current-policy-flow.png) ([MMD](diagrams/bitcoin-current-policy-flow.mmd) · [SVG](diagrams/bitcoin-current-policy-flow.svg) · [PNG](diagrams/bitcoin-current-policy-flow.png)) and [ordered admission, `2C` pre-HMAC depth guard & CKDpub failure stages](diagrams/admission-and-exact-derivation.png) (collapsible detail in [Failure contract](#failure-contract-and-validation-order)).

1. **`extended-public-key-admission` (`1A` + `A1`):** keep extended-key admission as one complete ordered capability over contracted `Base58Check` and `PublicPointOperations` (proven replaceable in [M04/admission-composition-probe.php](../M04/admission-composition-probe.php)). Reject naive 5-step decomposition (`1B-Naive`, permits M02 O02/O06 compound-fault precedence inversions) and staged-type decomposition (`1B-Staged`, adds 4 single-consumer intermediate types and complicates path-free `AccountPublicKeySource::fromEntries()` provisioning). **Enhancement `A1`:** bind `@network` explicitly on `admit` (`parameters: [['network' => ['parameter' => 'network']]]`) and enforce shared `networkOrigin` from `admit` through terminal `encode` in `BoundedLineageChecker`. Retain Q03/Q12 mixed-invalid runtime tests to verify internal stage order.
2. **`remaining-depth` (`2C` + `A2`, controlled C3 amendment):** fold remaining-depth enforcement into `ckd-public-path` as its mandatory pre-HMAC/ECC guard (`count(path) <= 255 - parent.depth`). Reject `2B` (inside admission breaks path-free provisioning) and reverse the initial `2A` separate-step proposal: `remaining-depth` produced no new value (pass-through returning unchanged `$path`), duplicated the guard already mandatory inside standalone `CkdPublicDerivation::derive()`, and forced `checkedNodeOrigin`/`unmatched-depth-node` state in C3 for a bug class impossible under `2C`. **Enhancement `A2`:** project `$request.relativePath` (`admitted-relative-path`) with `parent.requestOrigin === path.requestOrigin` co-reference, cutting `public-address` from 6 to 5 steps (`52 -> 46` expanded nodes across 6 routes). Historical C2/C3 probes stay untouched and passing.
3. **`ckd-public-path` & Taproot fitness (`3A`):** keep exact-path derivation as one bounded-iteration capability over contracted `HMAC-SHA512`, `Hash160`, and `PublicPointOperations`. Reject `3B` (5 steps/edge exploding to `1,275` steps at length `255`) and `3C` (single-edge `ckd-public-child` + loop, which breaks C1/C2's acyclic DAG or requires `255` length-specialized plans). Retain M02 O01's exact-index single-edge operation (`deriveChild`) as an internal PHP method inside `CkdPublicDerivation`. Hypothetical Taproot output-key construction remains a separate capability (fitness-only; no P2TR admission or O02 change).
4. **`receiving` workflow (`4A`, PIP00010 — *superseded by [PIP00061](../../PIP00061/PIP00061.md)*):** retain 4 steps (`select` → `request` [`receiving-public-request`] → `generic` [bound `derive-public-address`] → `result`). `receiving-public-request` is **not** a pass-through/rename: it constructs the normative PIP00010 path `[0, index]` (fixing branch `0`, blocking caller-supplied branches), analogous to `witness-v0-keyhash-script`. Reject `4B` (`select-and-prepare`, merges index-independent source lookup with pure `[0, index]` protocol construction and hides `selected-account-key` lineage for `1,776 B` retained heap) and reject the prevalidated-node shortcut (breaks direct generic parity under injected provider faults and fails setup).
5. **Raw-prelude vs. admitted-body packaging (`5B` + `A3`):** keep C2 route catalogues rooted at `(admitted-public-request, @network)` with C2's three step categories (`capability`, `composition`, `intent`). Entry/Assembly owns two inspectable structured entry descriptors verified in one unified `BoundedLineageChecker` setup pass:
   - `derive-public-address`: `raw-public-request-admission` → explicit intent router `(networkId, policy) -> (ImmutableNetworkDefinition, verified public-address route + @network)` (aligned with [composition-lifecycle.mmd](diagrams/composition-lifecycle.mmd); rejects missing/swapped routes, omitted `@network` binding, and prelude bypasses).
   - `derive-receiving-address` *(superseded by [PIP00061](../../PIP00061/PIP00061.md))*: `raw-receiving-request-admission` → 4-step receiving workflow calling bound entry `derive-public-address` (rejects direct admitted `public-address` calls, prelude bypasses, foreign origins, and entry cycles).
   - Reject `5A` (modeling `public-address-entry` as a normal C2 `'composition' => 'public-address'` either creates a routing paradox with O06 or hides dynamic 6-route dispatch and drops `@network`) and reject `5C` (adding a 4th C2 step category for two fixed public entries).
6. **Additional agreed contracts & rejected anti-optimizations (`A4`, `B`, `C`):**
   - **`A4` (raw binary internal contracts):** `ExtendedPublicNode` and `CkdPublicDerivation` pass exact binary strings (`4B` version, `4B` parent fingerprint, `32B` chain code, `33B` compressed key); hex conversion stays confined inside adapters requiring hex.
   - **`B` (M06 single-parse `addScalar` note):** validate shape and parse the compressed point **once** inside `PublicPointOperations::addScalar()`; on `tweak === 0`, canonical-check and return `PointAdditionOutcome::finite($compressed)` (`tweakAdd = 0`, preserving C3); on `tweak !== 0`, reuse the parsed point directly for `parsed + tweak*G`.
   - **`C` (explicitly rejected anti-optimizations):** (1) never reject `depth >= 254` keys during `AccountPublicKeySource::fromEntries()` provisioning (must fail at request time with `PATH_BOUNDS` in exact parity with generic `[0, index]`); (2) never skip `raw-public-request-admission` when `receiving` delegates to `derive-public-address` (breaks PIP00010 direct-generic parity and opens an unvalidated bypass surface).

### Formal C4 capability boundary matrix

Active post-`PIP00061` capability boundaries (superseded `PIP00010` receiving rows separated below — [Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)):

| Capability | Purpose & inputs | Complete outcome & invariants | Failures | Consumed resources | Capability vs. composition rationale |
|---|---|---|---|---|---|
| `raw-public-request-admission` | Admit raw `(key, relativePath, network, policy)` before route selection. | Owned `admitted-public-request`. Exact PHP types (no weak-caller coercion), definition equivalence, nonempty int list `1..255` in `0..2^31-1`, policy allowlist, key-text `1..160B`. | `INVALID_DEFINITION`, `PATH_BOUNDS`, `MALFORMED_INPUT`, `UNSUPPORTED_INTENT` | `ImmutableNetworkDefinition`, raw ingress rules | Owns complete raw argument validation before intent routing (`5B` entry prelude); route dispatch and derivation stay outside. |
| `extended-public-key-admission` | Admit serialized key against validated `@network` and explicit `policy`. | Complete immutable `ExtendedPublicNode` (`4B`/`1B`/`4B`/`4B`/`32B`/`33B` raw binary). Strict M02 O02/O06 order: decode → 78B/root metadata → public version → finite point → intent compatibility; shares `networkOrigin` with terminal (`A1`). | `MALFORMED_INPUT`, `UNSUPPORTED_VERSION`, `INCOMPATIBLE_INTENT`, `PROVIDER_FAILURE`, `ENVIRONMENT_FAILURE` | Contracted `Base58Check`, `PublicPointOperations`, `@network` | One ordered admission responsibility reused identically by derivation and eager provisioning (`1A`); internal order cannot be reordered by catalogue wiring. |
| `ckd-public-path` | Derive exact nonempty relative path (`$request.relativePath`) from admitted parent (`2C` + `3A`). | Complete final `ExtendedPublicNode`. Mandatory pre-HMAC capacity guard (`count(path) <= 255 - depth`), bounded iteration over internal `deriveChild()`, valid zero-tweak identity with updated metadata, immediate-parent HASH160 fingerprint, exact-index abort. | `PATH_BOUNDS`, `INVALID_CHILD`, `PROVIDER_FAILURE`, `ENVIRONMENT_FAILURE` | Contracted `HMAC-SHA512`, `Hash160`, `PublicPointOperations` | One variable-length derivation responsibility with standalone bounds safety and internal single-edge iteration; eliminates pass-through `remaining-depth` step (`2C`) and DAG loops (`3A`). |
| `hash160` *(composition)* | Compute 20-byte `HASH160(bytes)` (`sha256` → `ripemd160`). | `hash160-digest` preserving producer `subjectOrigin` and `networkOrigin`. | `PROVIDER_FAILURE`, `ENVIRONMENT_FAILURE` | Delegated `sha256`, `ripemd160` | Shared inspectable composition reused for key hash and witness redeem script hash; C3 lineage prevents cross-subject substitution. |
| `p2pkh-payload`, `witness-v0-keyhash-script`, `p2sh-payload` | Construct owned policy payload/script bytes from derived key/script hash + projected network byte. | Exact 21B P2PKH payload, 22B `0014`+keyHash script, or 21B P2SH payload; enforces `subjectType` and shared `networkOrigin`. | Setup rejection on lineage/role mismatch (`INVALID_DEFINITION`) | Runtime fixed-width bytes, projected `@network` scalar | Agreed C1/C3 distinct protocol constructions; separates owned byte layout from delegated text codecs. |
| `base58check-encode`, `segwit-v0-keyhash-encode` | Encode validated 21B payload or 20B witness-v0 program + lowercase HRP into address text. | Complete `address-text` preserving `requestOrigin`, `networkOrigin`, and `terminalPolicy`. | `PROVIDER_FAILURE`, `ENVIRONMENT_FAILURE` | Delegated Base58Check / SegWit-v0 encoder | Replaceable codec adapter boundaries (`CP-06/07`); P2WPKH binds derived key hash directly with no pass-through step. |
| `public-address-result` | Combine `admitted-public-request` and terminal `address-text`. | Immutable `PublicAddressResult` carrying `(address, network, policy, relativePath)`; excludes keys, chain codes, providers. | Setup rejection on foreign request/network; unexpected runtime mismatch deferred to C6 (`INTERNAL_FAILURE` candidate) | Admitted request, address text | Owns complete public output construction and context isolation. |

**Superseded `PIP00010` receiving capabilities — historical traceability only:** removed from Primitives delivery by approved [PIP00061](../../PIP00061/PIP00061.md) at `fb7b461` / `e0e8b34` ([PR #63](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/63)). Original matrix rows preserved verbatim below; they are **not** active C4/PIP00061 scope.

| Superseded capability | Purpose & inputs | Complete outcome & invariants | Failures | Consumed resources | Capability vs. composition rationale |
|---|---|---|---|---|---|
| `raw-receiving-request-admission` | Admit raw `(network, account, index, policy)` before account lookup. | Owned `admitted-receiving-request`. Exact PHP `int` `account`/`index` in `0..2^31-1` (`account` before `index`), no caller branch. | `INVALID_DEFINITION`, `PATH_BOUNDS`, `MALFORMED_INPUT`, `UNSUPPORTED_INTENT` | `ImmutableNetworkDefinition`, raw ingress rules | Establishes valid receiving coordinates before any source access (`5B` receiving prelude). |
| `account-key-selection` | Resolve admitted `(network, policy, account)` to its retained serialized key. | `selected-account-key` (original serialized string, index-independent, no fallback or cached-node shortcut). | `MISSING_ACCOUNT_MAPPING`, `INVALID_DEFINITION` | Assembly-bound immutable `AccountPublicKeySource::keyFor()` | Pure source selection responsibility independent of `index` (`4A`). |
| `receiving-public-request` | Construct PIP00010 raw generic request from admitted receiving request + `selected-account-key`. | `raw-public-request` with fixed external branch `[0, index]` and unchanged `(key, network, policy)`; no decode or derivation. | Setup rejection on foreign/unselected key (`INVALID_DEFINITION`) | PIP00010 fixed-branch rule | Materializes normative `[0, index]` protocol rule cleanly decoupled from account source lookup (`4A`). |
| `receiving-address-result` | Verify context/path agreement (`network`, `policy`, `[0, index]`) between admitted receiving request and generic result. | Immutable `ReceivingAddressResult` with logical `(account, 0, index)`. | Setup rejection on foreign origin; runtime disagreement provisional `INTERNAL_FAILURE` (C6) | Admitted receiving request, `PublicAddressResult` | Owns receiving-specific parity check and logical-coordinate packaging (`4A`). |

### C4 laboratory evidence (PHP 8.3.36 & 8.4.27)

Both C4 probes (**`355/355` checks**, `0` `E_ALL` diagnostics) and the full **43-script C2+C3+C4 regression + 8 extra modes** passed offline in Podman (`--network=none`, `:ro`) on `localhost/primitives-php83-m05-gmp:latest` and `localhost/primitives-php84-m05-gmp:latest`:

```sh
set -eu
for p in probe-c4-capability-boundaries.php probe-c4-prelude-receiving.php; do
  php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 "$p"
done
```

| Probe | Checks / runtime | Verified behavior & limits |
|---|---:|---|
| [probe-c4-capability-boundaries.php](probe-c4-capability-boundaries.php) | 196 / 196 | Admission `1A` vs. `1B-Naive` (3 compound-fault flips) vs. `1B-Staged` (4 single-consumer intermediate types); `remaining-depth` `2A`/`2B`/`2C` (path-free provisioning, `depth=254` `[0,1]` pre-HMAC `PATH_BOUNDS`, standalone guard, origin comparison); `ckd-public-path` `3A` vs. `3B` (`5`/`15`/`1,275` steps) vs. `3C` (`1`/`3`/`255` steps); single-parse `addScalar` (`B`, including off-curve zero-tweak rejection with `eccCalls=0`); symbolic Taproot output-key fitness (`4/4`, no P2TR admission). |
| [probe-c4-prelude-receiving.php](probe-c4-prelude-receiving.php) | 159 / 159 | Verifies `52 -> 46` route nodes (`2C`), depth-2 nested-intent subcomposition targets and `bindAdmitNetwork: false` `relativePath` projection (`F4`), `30/30` setup rejections with `0` instrumented `Runtime` invocations (`F5`; `A1` `admit`/`encode` `mismatched-network-context` across all 3 policies, `A2` `2C` foreign-request path, `5B` router bypass/missing-route/swapped-`NetworkDefinition`/same-policy cross-network route swap across all 3 policies/policy-mismatch/missing-`@network`-binding/undeclared router `'entry'`/`unknown-entry`/`entry-cycle`, receiving prelude-in-steps & disallowed `4B`-in-`4A` rejections, direct-`public-address` shortcuts, `caller-key-text`, foreign selection/result/request, duplicate/unused steps), real `strict_types=0` weak-caller rejections, full 6-route × 3-index parity, rejected anti-optimization `C1` (`depth=254` request-time `PATH_BOUNDS` parity), prevalidated-node shortcut failure, and enforced strict `< 2 ms` / `< 128 KiB` budget assertions (`F6`). |

**Unified C4 setup budget (6 generic routes + `derive-public-address` + `derive-receiving-address`, 200 interleaved samples, `-d opcache.enable_cli=0`, strict `< 2 ms` / `< 128 KiB`):**

| Configuration | Expanded route nodes | PHP 8.3.36 median / p95 (µs) | PHP 8.4.27 median / p95 (µs) | Incremental peak / retained (B) | Threshold crossings |
|---|---:|---:|---:|---:|---|
| `c3-2a-routes-only` (C3 baseline) | `52` | `1,191.90` / `1,413.60` | `1,186.77` / `1,302.61` | `110,632` / `63,592` | None |
| `c4-2c-routes-only` (`2C` + `A1`) | `46` | `1,171.58` / `1,292.61` | `1,176.87` / `1,277.50` | `106,576` / `59,496` | None |
| **`c4-agreed-2c-4a-5b` (agreed C4)** | **`46`** | **`1,265.30` / `1,395.75`** | **`1,270.49` / `1,371.94`** | **`106,576` / `75,144`** | **None** (`~69–70%` of `2 ms`, `~23.9 KiB` below `128 KiB`) |
| `c4-alt-2c-4b-5b` (3-step receiving) | `46` | `1,267.28` / `1,405.73` | `1,265.76` / `1,388.92` | `106,576` / `73,368` | None |
| `c4-alt-2a-4a-5b` (separate `depth`) | `52` | `1,324.78` / `1,470.19` | `1,338.45` / `1,460.00` | `111,792` / `79,368` | None |

**C4 carry-forwards & limits:** Lab doubles verify orchestration, lineage, weak-caller guards, and failure propagation without claiming production cryptographic/provider qualification. **C5** settled catalogue declaration supply/versioning, auditor source recovery, validated `ImmutableNetworkDefinition` pairing, and `F3` replay below ([PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at `06282e1`); **C6** ensures `5B` entry descriptors remain the single source of truth for inspection and dispatch and settles `INTERNAL_FAILURE`; **M06/M07** verify internal admission order (Q03/Q12), pre-HMAC depth abort (Q04/Q05), single-parse `addScalar` (`B`), and real-adapter swaps.

---

<a id="c5-open-question--recovery-of-the-admitted-declaration"></a>

## C5 joint checkpoint — ownership & extension

Joint decisions reached on **2026-12-18** under [Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58), reconciled with approved [PIP00061](../../PIP00061/PIP00061.md) ([Issue #61](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/61), [`fb7b461`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fb7b46101c48f2a1b945ffad3e927fa8a9fb055e), merged via [PR #63](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/63) at [`e0e8b34`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e0e8b345d1ebf4964315708dd3582246114197df)), verified by independent dual cross-model review (`APPROVE` at `97c7c72`/`2e57483`, [Issue #58 final verdict](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58#issuecomment-7857294421)), and merged via [PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38). Lab modules: [c5-lab/ownership-recovery-models.php](c5-lab/ownership-recovery-models.php) and [c5-lab/provisioning-wiring-models.php](c5-lab/provisioning-wiring-models.php).

### Agreed C5 decisions (`1A / 2A / 3A / 4A-post-PIP00061 / 5A`)

1. **Closed shipped catalogue & qualification boundary (`1A` refined):** ship one closed reviewed revision per release via `ShippedAssembly::buildShipped()` (M07: `bitcoin-m07-v1`, 6 routes, `46` nodes, 6 contracts) and `ShippedAssembly::buildM06P2pkh()` (M06: `bitcoin-m06-p2pkh-v1`, 3 flows, 2 routes, 5 contracts) with zero public `fromVerified(array)` bypass or `$revisionId` selector (`CP-1`). Non-public `@internal QualificationAssembly` runs the same unified verifier for Signet, C1 independent-flow fitness, and two-tier doubles (Tier 1 `ProviderWiring` vs. Tier 2 `CapabilityDouble` on contracted capabilities only). Rejects `1B` (`MutablePublicRegistry`), `1C` (`HardcodedClosedAssembly`), and `1D` (`PublicConsumerCatalogueAssembly`).
2. **Atomic paired catalogue selection (`2A` refined):** `PairedCatalogueSelector::fromBindingRows()` admits an ordered PHP list of binding rows (never an associative map) against unified immutable `NetworkDefinitions`, rejecting duplicate routes and duplicate occurrence paths (`CP-2.1`/`CP-2.2`). Pre-materializes a 2D table (`$selectionsByNetwork[$networkId][$policy]`) with one runtime entry `select(mixed $network, mixed $policy)` returning `NetworkPairedSelection` in $O(1)$ with zero heap allocation (`O2`). Rejects `2B` (split symbolic selection), `2C` (prefix-inferred `xpub`/`ypub`/`zpub` routing), and `2D` (per-row embedded definitions permitting cross-policy divergence).
3. **Hardened auditor source recovery (`3A` hardened) & [Issue #53](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/53) boundary:** admitted plans retain compact deduplicated `PlanProvenance` (`revisionId`, `catalogueDigest`, `bindingSetId`, `root`, `targetsDigest`, and injective length-prefixed `occurrenceCompositionMap` `CP-3.4`, distinguishing `finish` vs. `finish-copy`). `SourceRecovery::recoverShipped()` independently loads shipped declarations, verifies `revisionId`/`catalogueDigest`/`bindingSetId`/`targets`, and replays full C2/C3/C4 admission (`CP-3.2`). Opt-in `AuditSourceCapture` records dynamic `(source, targets)` strictly post-admission (`CP-3.1`). Rejects `3B` (retained shared snapshot, `+36,944 B`) and `3C` (digest-only). **Non-overlapping boundary:** C5 `3A` covers in-memory C2 source recovery; Issue #53 separately owns software supply-chain provenance. *(M05 Freeze `3A+(b)` reconciliation in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md): `SourceRecovery`, `RecoveredCatalogue`, and `PlanProvenance` live in `@internal`; public `Inspection\` exposes pure `2A` DTOs only.)*
4. **Unified network provisioning (`4A` post-`PIP00061`):** one unified `NetworkDefinitions` registry exposes only closed `NetworkDefinitions::shipped()` publicly (admitting M02 `mainnet`/`testnet`; zero caller catalogue or `testMode` flag). Non-public `@internal QualificationNetworkDefinitions::fromEntries()` shares the exact same pair-list parser for Signet, equivalent reorderings, and negative controls. Per approved [PIP00061](../../PIP00061/PIP00061.md) (`fb7b461`, PR #63 at `e0e8b34`), `AccountPublicKeySource` and all receiving-only capabilities/descriptors are removed from Primitives and returned to Core.
5. **Explicit provider wiring (`5A` hardened) & complete 6-surface `F3` replay:** `ProviderWiring` binds one qualified provider per required contract via pair-lists parameterized by profile (`REQUIRED_M06_P2PKH_CONTRACTS` = 5 omitting `segwit-v0-keyhash-encoder`; `REQUIRED_M07_CONTRACTS` = 6), runs `LabEnvironmentCheck` (`ENVIRONMENT_FAILURE`), enforces raw `mixed` ingress on `fromEntries()`/`providerFor()` (`CP-5.1`), normalizes faults to `PROVIDER_FAILURE`, and aborts immediately (rejects `5B` fallback chains and `5C` embedded providers). Replays [`F3`](#independent-review-and-follow-up) (`strict_types=0`) across all 6 externally callable surfaces: `PairedCatalogueSelector`, `ImmutableNetworkDefinition::fromEntries()`, `NetworkDefinitions`/`QualificationNetworkDefinitions`, `ProviderWiring`, `QualificationCatalogue::fromInMemory()`, and `PlanProvenance::compositionAt()`. *(M05 Freeze reconciliation in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md): internal wiring is `Internal\Core\GenericProviderWiring` fed by `Internal\Shared\CoreProviderBridge`, while the public DI-friendly surface is `BitcoinProviders` + `DerivePublicAddress::withProviders(BitcoinProviders)`.)*

### Adopted optimizations (`O1–O5`), M06 notes (`N1–N2`) & rejected anti-optimizations (`AO1–AO5`)

| ID | Scope | Agreed rule & observed effect |
|---|---|---|
| **`O1`** | Setup pipeline | Release per-route `SemanticReport` inside the route loop (retaining only 3 scalars for `5B`, unset after `5B`), reuse `$sel->targets` directly, verify public `derive-public-address` `5B` entry only. |
| **`O2`** (`M1`/`M3`) | Runtime selection | Slim pre-materialized 2D `PairedCatalogueSelector` (removing `selectById()`/`selectWithSymbolicRow()`) + fast-path `===` check in `NetworkDefinitions::resolveEquivalent()` (`171.0–172.7 ns/op`, `0 B` heap). |
| **`O3`** | Recovery digest | Zero-allocation exact-order streaming SHA-256 (`exactCatalogueDigestFromIndexedFlows()`) over indexed C2 flows (zero temp arrays, zero `sort()`, rejects all reorderings). |
| **`O4`** | Provenance memory | Deduplicate immutable `PlanProvenance` across routes sharing `(set, root, targetsDigest)` (e.g., `mainnet/p2pkh === testnet/p2pkh`). |
| **`O5`** (`CP-5.2`) | M06 profile | Clean M06 P2PKH-only subset (`bitcoin-m06-p2pkh-v1`: 3 flows, 2 routes, 5 contracts omitting `segwit-v0-keyhash-encoder`) while retaining the full 6-version O02 admission map. |

- **M06 production notes (`N1`/`M2` and `N2`/`M4`, without modifying frozen C3 probes):** `N1`/`M2` precomputes a compact canonical value signature (`~45 B`) in production `ImmutableNetworkDefinition` so reconstructed-definition `semanticallyEquals()` drops `469 -> 216 ns/op`; `N2`/`M4` indexes `policyForVersion()` by tagged raw 4-byte key `'v:' . $raw4Bytes => $policy` (`178 -> 51 ns/op`, aligned with C4 `A4` raw binary and avoiding `bin2hex()`).
- **Rejected anti-optimizations (`AO1–AO5`):** (`AO1`) replacing `semanticallyEquals()` with identifier-only or `===`-only checks; (`AO2`) skipping C2/C3/C4 admission on shipped catalogues or using global mutable assembly singletons; (`AO3`) hashing via `json_encode()`/`serialize()` (`JsonSerializeDigestPitfallControl`) or dropping `occurrenceCompositionMap` (`3C`); (`AO4`) exposing Signet or custom catalogues via a public `testMode: true` flag; (`AO5`) retaining a shared AST snapshot on production assemblies (`3B`, `+36.9 KiB` retained).

### C5 laboratory evidence (PHP 8.3.36 & 8.4.27)

Both C5 probes (**`408/408` checks**, `0` `E_ALL` diagnostics) and the full **45-script C2+C3+C4+C5 regression + 8 extra modes** passed offline in Podman (`--network=none`, `:ro`) on PHP 8.3.36 and 8.4.27 (`-d opcache.enable_cli=0`). Digests: `bitcoin-m07-v1` (46 nodes) `77ca8084a5c806333f2b88e4a2d34d3b5215a165dd33bdbb1ea933c1d66b621d`; `bitcoin-m06-p2pkh-v1` (3 flows, 5 contracts) `4bedb05145a8fe28d067c81632409a76fac2a370a35275f7400b0430fbee6eeb`. *(Historical C5 lab digests; frozen Candidate A canonical `catalogueDigest` values are `b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4` for M06 and `f36cb33f615815ff61de1b37a58c92bce35e8cd7a24c3805e9543a0490837262` for M07 per [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md).)*

```sh
set -eu
for p in probe-c5-ownership-recovery.php probe-c5-provisioning-f3.php; do
  php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 "$p"
done
```

| Probe | Checks / runtime | Verified behavior & limits |
|---|---:|---|
| [probe-c5-ownership-recovery.php](probe-c5-ownership-recovery.php) | 193 / 193 | `area1: 79`, `area2: 56`, `area3: 54`, `benchmark: 4`. Verifies `1A` closed shipped M07 (`46` nodes) & clean M06 (`3` flows, `5` contracts, 6-version O02 map), zero public `fromVerified()` bypass, `@internal QualificationAssembly` (Signet, two-tier doubles with full state wiring & allowlisted `FailureReason` containment, setup-time delegated-capability coverage, validated/reference-detached policy & contract maps, unified synthetic `\DomainException` channel, C1 fitness), `1B/1C/1D` counterexamples; `2A` slim 2D `PairedCatalogueSelector` (unified `ProvisioningException` setup/route-key taxonomy, M02 O06 Stage-1 precedence, `policy === ''` as `UNSUPPORTED_INTENT`) & `2B/2C/2D` controls; `3A` exact-order streaming SHA-256 (`O3`), deduplicated `PlanProvenance` (`O4`), injective `compositionAt()` (`CP-3.4`), shipped & non-C4 recovery (`CP-3.2`), post-admission multi-set `AuditSourceCapture` (`CP-3.1`), `3B/3C/AO3` controls, and 200-sample setup budget. |
| [probe-c5-provisioning-f3.php](probe-c5-provisioning-f3.php) | 215 / 215 | `area4_1_network_defs: 43`, `area5_1_provider_wiring: 32`, `area5_f3_weak_callers: 136`, `benchmark: 4`. Verifies unified `NetworkDefinitions::shipped()` vs. `QualificationNetworkDefinitions::fromEntries()` and post-`PIP00061` cleanup; parameterized `ProviderWiring` (`forM06P2pkh()` 5 contracts vs. `forM07()` 6 contracts), validated `assertExactContracts()`, `providerFor()` `CP-5.1` guard, `LabEnvironmentCheck`, immediate abort (`5B/5C` controls); real `strict_types=0` `F3` replay across all 6 surfaces (including all secondary route-key, flag, and contract parameters); full end-to-end 200-sample setup budget and 10,000-op `O2` `select()` microbenchmark. |

**C5 200-sample setup budget (`-d opcache.enable_cli=0`, strict `< 2 ms` / `< 128 KiB`):**

| Configuration | PHP 8.3.36 median / p95 (µs) | PHP 8.4.27 median / p95 (µs) | Incremental peak / retained (B) | Notes / margin |
|---|---:|---:|---:|---|
| `c4-public-only-baseline` | `1,259.52` / `1,541.69` | `1,194.73` / `1,321.01` | `106,576` / `64,064` | C4 public-only baseline |
| `c5-3a-agreed` | `1,468.10` / `1,777.85` | `1,379.93` / `1,501.46` | `116,912` / `72,176` | `~13.8 KiB` below `128 KiB` |
| `c5-3b-shared-snapshot` | `1,491.42` / `1,793.55` | `1,404.51` / `1,519.99` | `116,912` / `109,120` | `+36,944 B` retained over `3A` |
| `c5-3c-digest-only` | `1,397.12` / `1,670.89` | `1,321.42` / `1,434.27` | `114,304` / `70,048` | No `finish`/`finish-copy` map |
| `c5-m06-p2pkh-clean` | `601.41` / `674.14` | `562.77` / `629.19` | `64,008` / `29,016` | M06 3-flow / 2-route clean subset |
| **`c5-full-m07-agreed`** | **`1,490.14` / `1,659.33`** | **`1,417.68` / `1,520.96`** | **`124,664` / `74,240`** | **6 routes + `5B` + `NetworkDefinitions` + `2A` + `3A` + 6-contract `ProviderWiring` (`~6.3 KiB` below `128 KiB`)** |
| **`c5-full-m06-p2pkh-agreed`** | **`617.08` / `667.84`** | **`597.52` / `648.49`** | **`67,936` / `30,904`** | **2 routes, 3 flows, 5-contract `ProviderWiring`** |

**Runtime `select()` microbenchmark (`runtime_select_10k_o2`, 10,000 ops):** fast-path `===` **`172.7 ns/op` (8.3) / `171.0 ns/op` (8.4)** (`0 B` heap delta); reconstructed `semanticallyEquals()` **`469.7 ns/op` (8.3) / `416.1 ns/op` (8.4)** (`0 B` heap delta).

**C5 carry-forwards:** **C6** settled bound plan dispatch, single-source-of-truth inspection, `F3` replay, assembly sizing/resource limits, and `INTERNAL_FAILURE` below ([Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66) / [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67)). **M06** implements `bitcoin-m06-p2pkh-v1` (3 flows, 2 routes, 5 contracts) with real adapters, M02 O02/O06 order checks, production `NetworkDefinitions::shipped()` / `ProviderWiring` wiring, and structural `@internal` enforcement (separate namespace/package or `autoload-dev` isolation so production autoloading does not expose qualification helpers such as `QualificationAssembly`, `QualificationNetworkDefinitions`, or `fromEntriesInternal()`).

---

## C6 joint checkpoint — setup & runtime

Joint decisions reached on **2026-12-19** under [Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66) ([joint decision record](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66#issuecomment-7870289942), [empirical counter-proofs](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66#issuecomment-7870097531)), approved by dual-model independent live-runtime blind review at `722fcf4` ([final verdict](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66#issuecomment-7877769854): Arm 1 `Gemini 4 Neon · High` + Arm 2 `opencode-go/deepseek-v4.1-flash#max`), and merged via [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3) (**2026-12-20**). Lab modules: [c6-lab/runtime-dispatch-models.php](c6-lab/runtime-dispatch-models.php), [c6-lab/sizing-zero-node-models.php](c6-lab/sizing-zero-node-models.php), and [c6-lab/weak-caller-f3.php](c6-lab/weak-caller-f3.php).

### Agreed C6 decisions (`1A / 2A / 3.1A / 3.2A / 3.3A / 4A / 4B`)

> **Visual first:** [Setup & ownership → sealed `BoundRoutePlan` → `1A` execution and optional `2A` read-only inspection](diagrams/composition-lifecycle.png) ([MMD](diagrams/composition-lifecycle.mmd)) · [C6 failure taxonomy and non-enum/removed boundaries](diagrams/c6-failure-taxonomy.png) ([MMD](diagrams/c6-failure-taxonomy.mmd)).

1. **Bound assembly & execution mechanism (`1A` + sealed `BoundRoutePlan` + mandatory single-read):** Adopt `1A` (`DirectNodeFrameExecutor`) walking verified `list<ProbeCapabilityNode>` directly over a private synchronous frame (zero `$state['script']` heuristics; connection-driven double `hash160` verified in `p2sh-p2wpkh`), bound inside `BoundRoutePlan` with private constructor and proof-enforcing static factories (zero public unverified forgery or `$zeroNodeOptIn` bypass) plus mandatory single-read indexing (`indexOnce = true`).
   - **Counter-proofs:** `CP-1` proved a 1-field lowering bug (`p2pkhVersion -> p2shVersion`) in `1B` causes silent `inspect()` vs. `derivePublic()` drift (`b58:05`), impossible in `1A`. Deduplicated `1B-Compact` saved only `0.66–1.83 µs/op` over M06 pre-keyed `1A` (`< 0.5%` of GMP `secp256k1`) at `+22.0 KiB` retained (`+468.7 KiB` at 1,024 nodes); `1B-Naive` (`151.9 KiB`), `1C` (`247.6 KiB`), and per-route (`2.43–2.44 ms` / `151.8 KiB`) crossed budgets.
2. **Single-source-of-truth inspection (`2A`):** Adopt detached readonly DTOs (`AssemblyInspectionView`, `RouteInspectionView`, `StepInspectionView`) via `inspect()` and `inspectRoute(mixed $routeKey)` *(frozen public API uses `inspectRoute(NetworkDefinition $network, mixed $policy): RouteInspectionView` per [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md))*, derived directly from the bound `5B` prelude, `PairedCatalogueSelector`, `BoundRoutePlan`, `PlanProvenance`, `ProviderWiring`, and Tier 2 `CapabilityDouble`s.
   - **Memory, immutability & parity (`2A` vs. `2B`):** Uses **`-16.5%` peak / `-18.2%` retained less memory** than detached arrays (`2B`: `116.2 KiB` peak / `113.9 KiB` retained vs. `139.2 KiB` full; `26.5 KiB` peak / `23.2 KiB` retained vs. `29.1 KiB` / `28.4 KiB` single route); enforces `readonly` writes (`\Error`), deep-detaches `&`-aliased arrays (`CP-2A`), uses `get_object_vars()` for provider labels, exposes zero live providers, and matches `AuditExecutionLog` on all 6 M07 and 2 M06 routes.
3. **Owned-code failures, infinity misuse & serialization (`3.1A / 3.2A / 3.3A`):**
   - **`3.1A` (`INTERNAL_FAILURE`):** Add `FailureReason::INTERNAL_FAILURE` (`internal_failure`, fixed safe message, code `0`, `previous = null`) for owned-code invariants (missing `5B` entry on non-C4 profile, unknown capability tag, uninitialized frame slot, `public-address-result` runtime context mismatch, unexpected owned `\Error`/`\Throwable`) instead of leaking raw `\Error` or blaming `PROVIDER_FAILURE` (`3.1B`).
   - **`3.2A` (`PointAdditionOutcome::compressedPublicKey()` on confirmed infinity):** Throw `INTERNAL_FAILURE` (`CP-2` proved `3.2B`'s `INVALID_CHILD` allows a buggy `ckd-public-path` omitting `$outcome->isInfinity()` to falsely pass an `INVALID_CHILD` test and couples lower-curve outcomes to BIP32 child semantics rather than remaining reusable for future Taproot tweaking). Well-behaved `ckd-public-path` enforces exact BIP32 M02 O01 `I_L >= n` before any ECC/hash call, checks `isInfinity()` before reading `compressedPublicKey()`, computes the final-hop parent fingerprint only after confirming a finite child point, and throws `INVALID_CHILD`. Apply `#[\SensitiveParameter]` to `PointAdditionOutcome::finite()` and all key/path-bearing execution frames (`CP-4`).
   - **`3.3A` (disabled `__serialize`/`__unserialize`):** Throw `\BadMethodCallException` on immutable Primitives values (`CP-3` proved `3.3B`'s `PrimitivesException(INTERNAL_FAILURE)` conflates caller `serialize($result)` calls with genuine internal library defects).
4. **Zero-node dispatch gate (`4A`) & explicit assembly resource limits (`4B`):**
   - **`4A`:** Keep `steps >= 1` enforced at C2/C3 (`INVALID_DEFINITION`) and fail closed at C6 dispatch (`INTERNAL_FAILURE`, `0` capability calls) when `$zeroNodeOptIn === false`. Future opt-in reopening requires sealed `BoundRoutePlan::fromVerifiedZeroNodeOptIn()` enforcing per-contract opt-in + C3 export-origin proof (blocking `raw-untrusted-text`, `foreign-network-context`, and `keyHash -> scriptHash` smuggling while delivering direct root inputs and single-level projections with `0` calls).
   - **`4B` (`AssemblyLimits`):** Enforce pre-allocation/during-expansion limits (`maxFlows: 32`, `maxStepsPerFlow: 64`, `maxExpandedNodesPerRoute: 128`, `maxTotalExpandedNodes: 512`, `maxOccurrenceDepth: 16`; `maxTotalExpandedNodes >= maxExpandedNodesPerRoute`, `F3`-safe) before `resolvePlan()`. Costs `~27.8–31.3 µs` per call (`~1.8%` of M07 setup p95, `1,408 B` single-call peak after strict target/identifier validation) while aborting a `depth = 25` (`33,554,432`-node) exponential blowup at the default depth guard in `~637–780 µs` at `132,296 B` (`129.2 KiB`) incremental peak — well inside the stress probe's `< 256 KiB` abort bound (separate from the `< 128 KiB` M07 setup budget) (`INVALID_DEFINITION: resource-limit-exceeded`).

### Adopted C6 optimizations (`O1–O3`), M06 note (`N1`) & rejected anti-optimizations (`AO1–AO4`)

| ID | Scope | Agreed rule & observed effect |
|---|---|---|
| **`O1`** | Bound execution | Default `1A` stores zero compiled/closure AST (`$compiledPlan = null`, `$closurePipeline = null`), keeping M07 at `126,176 B` peak / `66,088 B` retained (`0` threshold crossings). |
| **`O2`** | Setup indexing & bounds | Mandatory single-read indexing (`indexOnce = true`, saving `~819–861 µs` paired p95 and `28.6 KiB` peak vs. per-route) + pre-allocation `AssemblyLimits` (`27.8–31.3 µs`). |
| **`O3`** | Inspection DTOs | Pre-built `providerBindings` map + compact `readonly` class slots keep `2A` `inspect()` at `119,000 B` peak / `116,664 B` retained (`-16.5%` peak / `-18.2%` retained vs. `2B` `142,576 B`) with full `F3` raw-type validation and deep scalar-tree detachment. |

- **M06 production note (`N1`):** store precomputed `readonly string $occurrenceKey` directly on production M06 `CapabilityNode` / `OutputOrigin` at creation (zero secondary AST), narrowing `1A` runtime dispatch to within `0.66–1.83 µs/op` of integer-slot `1B-Compact`.
- **Rejected anti-optimizations (`AO1–AO4`):** (`AO1`) adding a lowered/compiled AST (`1B`/`1C`) for `~1–5 µs` runtime gain (opens `CP-1` drift and adds `+22.0–136.6 KiB` retained); (`AO2`) dropping `enforceExpansionLimits()` to save `~28–31 µs` (exposes PHP to OOM on exponential catalogues); (`AO3`) caching mutable inspection arrays or exposing live provider instances; (`AO4`) skipping `public-address-result` runtime context checks or `#[\SensitiveParameter]` on internal frames.

### C6 laboratory evidence (PHP 8.3.36 & 8.4.27)

Both C6 probes (**`1,511/1,511` checks** after residual hardening merged via [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226) under [Issue #74](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/74), up from `1,328/1,328` after [Issue #70](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/70) / [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b) and `668/668` at `13cc593`; `0` `E_ALL` diagnostics) and the full **39-script M05 `probe-*.php` regression** passed sequentially offline in Podman (`--network=none`, `:ro`, `-d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0`) on PHP 8.3.36 (`ac241017cf12`) and PHP 8.4.27 (`08e98c2f5080`):

```sh
set -eu
for p in probe-c6-dispatch-inspection.php probe-c6-limits-f3.php; do
  php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0 "$p"
done
```

| Probe | Checks / runtime | Verified behavior & limits |
|---|---:|---|
| [probe-c6-dispatch-inspection.php](probe-c6-dispatch-inspection.php) | 513 / 513 | `area1_dispatch: 31`, `area2_inspection: 126`, `area3_failures: 343`, `benchmark: 13`. Verifies `1A`/`1B`/`1C` parity on 6 M07 + 2 M06 routes, pure connection-driven double `hash160` in `p2sh-p2wpkh`, `CP-1` lowering-drift counter-proof, C2 `plan-view`/`node-consumption`/`assembled-plan` replay, Signet & C1 `pair` fitness, sealed `BoundRoutePlan` (no public `fromVerifiedComponents`) vs. `UncheckedRouteArrayPlan`; `2A`/`2B` single-source-of-truth parity (`0` live objects, `CP-2A` readonly/`&`-alias detachment + strict cross-mode `1A`/`1B`/`1C` port-to-origin validation & rebuild on `unoptedZeroNodeControl()` rejecting bare scalars, raw arrays, int/empty/NUL keys, empty origin fields, nested `ProbeFieldProjection`, objects, and resources while preserving `1B` unbound `ProbeOutputOrigin` `INTERNAL_FAILURE`, safe private/protected provider `$label` handling); `3.1A/3.1B` 5 owned-defect triggers, `3.2A/3.2B` (`CP-2`), exact BIP32 M02 O01 `I_L >= n` pre-ECC guard (`n`, `n+1`, `0xff*32`, multi-hop, `n-1` boundary), post-infinity parent-fingerprint precedence (`INVALID_CHILD` over `PROVIDER_FAILURE`), `3.3A/3.3B` (`CP-3`, incl. `CompiledBinding`/`CompiledStep`), `CP-5` M02 O02/O06 78B same- & cross-network precedence + strict non-78B rejection + `admit()` identity check + legacy `'' -> PROVIDER_FAILURE`, full-stage abort matrix across all 3 policies, `CP-4` `#[\SensitiveParameter]` negative control + `$rootParams`/`$parameters`/`$address`/all DTO constructor/`buildVerifiedAssemblyDataV6()`/transitive helper & weak-caller wrapper coverage + 11-char prefix + deep `(array)` recursive `getTrace()['args']` scan, 10k runtime & 1k inspection benchmarks. |
| [probe-c6-limits-f3.php](probe-c6-limits-f3.php) | 998 / 998 | `area4_zero_node: 24`, `area4_limits_stress: 451`, `area5_f3_weak_callers: 509`, `benchmark: 14`. Verifies `4A` zero-node gate (empty-step reject, unopted fail-closed `INTERNAL_FAILURE` with `0` calls, sealed opt-in C3-proven root-input & single-level projection, smuggling rejects, no public forgery factory); `4B` all 5 `AssemblyLimits` exact boundaries + `maxTotal >= maxPerRoute`, strict `$targets`/C2-`identifier()` validation, up-front `$c3Catalogue` structural pre-validation (`assertValidC3CatalogueShape()`, zero warnings/canary leaks) on both `fromVerifiedZeroNodeOptIn()` & `fromVerifiedCustomRoute()`, up-front flow `contract`/`inputs`/`parameters`/`outputs`/binding-entry, associative-`steps` (`walkExpansionLimits()` direct & nested), and malformed step validation (zero warnings/raw `TypeError`), duplicate-target fail-fast, non-negative atomic budget rollback & `PHP_INT_MAX` overflow guard, unconditional `maxOccurrenceDepth` (incl. zero-step leaves), C2+C3-verified 1,024-node repeated-child stress, `depth=25` (`33.5M`-node) exponential abort, `--exports`/`--wide`/`--root-inputs` controls, isolated 500-op `enforceExpansionLimits()` cost; real `declare(strict_types=0)` `F3` replay via `mixed`-parameter wrappers in [c6-lab/weak-caller-f3.php](c6-lab/weak-caller-f3.php) across all primary, secondary, gate, executor, and DTO surfaces + deep `&`-alias & object/resource detachment controls and transitive `#[\SensitiveParameter]` canary checks (zero `eval()`); and 200-sample setup budget benchmark. |

**C6 200-sample setup budget** (3 sequential runs on this hardened revision; medians of medians / medians of p95 shown, `-d opcache.enable_cli=0`, strict `< 2 ms` p95 / `< 128 KiB` peak):

| Configuration | PHP 8.3.36 median / p95 (µs) | PHP 8.4.27 median / p95 (µs) | Incremental peak / retained (B) | Threshold crossings |
|---|---:|---:|---:|---|
| **`c6-m07-1a-once` (agreed M07 `1A`)** | **`1,469.57` / `1,600.01`** | **`1,479.55` / `1,598.27`** | **`126,176` / `66,088`** | **None (`4,896 B` margin)** |
| `c6-m07-1b-compact` (3 deduped tuple plans) | `1,493.49` / `1,631.53` | `1,504.51` / `1,634.72` | `126,176` / `88,640` | None (`+22,552 B` retained vs. `1A`) |
| `c6-m07-1b-naive-once` (6 routes, object-heavy) | `1,605.62` / `1,745.71` | `1,618.38` / `1,732.15` | `155,536` / `100,248` | `peak` |
| `c6-m07-1c-once` (closure pipeline) | `1,564.06` / `1,693.55` | `1,563.80` / `1,702.77` | `253,560` / `205,960` | `peak` |
| `c6-m07-1a-per-route` (per-route read control) | `2,268.06` / `2,436.96` | `2,273.01` / `2,435.50` | `155,440` / `66,088` | `p95`, `peak` |
| **`c6-m06-1a-once` (agreed M06 `1A`)** | **`599.05` / `669.89`** | **`598.93` / `677.36`** | **`68,360` / `26,176`** | **None** |
| `c6-m06-1b-naive-once` (M06 control) | `642.20` / `723.36` | `638.86` / `709.29` | `73,664` / `36,784` | None |

**C6 runtime, inspection & stress benchmarks:**

- **Runtime & inspection:** 10k-op `1A` `derivePublic()` (lab stubs, pre-`N1`): `36.6 / 43.5 / 34.6 µs` (8.3) and `36.3 / 43.2 / 34.7 µs` (8.4) for `p2pkh` / `p2sh-p2wpkh` / `p2wpkh`. 1k-op `2A` `inspect()` / `inspectRoute()` (with full `F3` validation & deep scalar-tree detachment): `155.7 / 34.1 µs` (8.3) and `162.2 / 35.4 µs` (8.4) at `119,000 B` (`116.2 KiB`) / `27,136 B` (`26.5 KiB`) peak (`-16.5%` / `-9.1%` peak and `-18.2%` / `-18.5%` retained vs. `2B` `142,576 B` / `29,840 B`).
- **Limits & stress:** 500-op `enforceExpansionLimits()` (M07 6 routes / 46 nodes, with strict target/identifier & step validation): `~27.8–31.3 µs` per op across both runtimes, `1,408 B` single-call peak. C2+C3-verified 1,024-node `1A`: `~19.1–20.2 ms` setup / `2,431,488 B` peak / `1,045,624 B` retained / `~1.92–1.95 ms` runtime / stack depth `5`; `depth = 25` (`33.5M`-node) attack aborts in `~637–780 µs` at `132,296 B` (`129.2 KiB`) peak at the default depth guard (`~842–915 µs` at `148,944 B` (`145.5 KiB`) with raised depth limit `32` and node-count guard active), both below the `< 256 KiB` stress abort bound.

**C6 carry-forwards & limits:** Laboratory doubles verify setup, connection-driven dispatch, inspection, abort/sanitization, resource limits, and weak-caller boundaries; they do not qualify production adapters. C1–C6, provider/runtime selection, and the concrete public PHP API freeze ([PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md), [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) / [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at `2eaf2ca`) are all merged; M06 Entry is next.

---

## Issue #69 joint architectural decision — optimized Candidate A core

Joint maintainer–agent decision under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) and [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) (both closed `completed` on **2026-12-28**; merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69), head `51b6ef2`), supported by real-crypto benchmarks vs. BitWasp v1.1.0 & bare PHP, extended multi-chain resilience counter-proofs (Bitcoin M07, Taproot, BCH CashAddr, Monero XMR, EVM 4-chain + Tron, Solana + SLIP-0010), an independent cross-model blind double-check (`opencode-go/deepseek-v4.1-flash#max`, `e5e86d3`, 8 findings remediated), and a joint cold-memory optimization pass ([REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](fitness-lab/REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md)):

- **Selected architecture:** **Optimized Candidate A** (protocol-agnostic internal composition core + pluggable protocol packs) is selected to preserve engine reuse and avoid rewriting or duplicating composition internals when future EVM and multi-chain stablecoin definitions enter Primitives. **Candidate B** (`candidate-b-minimal-seams.php`) is retained as the historical lean-scope comparison baseline.
- **Unchanged PIP-0003 production scope:** PIP-0003 delivery remains strictly stateless generic public-only Bitcoin derivation (`p2pkh`, `p2sh-p2wpkh`, `p2wpkh` on `mainnet`/`testnet` per [PIP00061](../../PIP00061/PIP00061.md)). Taproot, CashAddr, Monero, EVM, Tron, and Solana packs remain fitness counter-proofs only and are never shipped in PIP-0003 `src/`.

### Mandatory M05 pre-freeze requirements (all 6 fault lines + Issue #48 invariants)

| Area | Mandatory pre-freeze contract carried into M06+ |
|---|---|
| **Fault Lines 1–2 (Core purity & contract-owned schemas)** | Composition core stays protocol-neutral (`0` protocol-specific symbols); flows/contracts/networks are declared per pack with standard-neutral shared capabilities and DTOs. |
| **Fault Line 3 (Structural `SecurityTier` / `CP-09`)** | Structural sensitivity/tier enforcement in the core (`security-tier-violation`, `sensitivity-leak` across both `inputs` and `parameters`); PIP-0003 `src/` pins `SecurityTier` to `PUBLIC_ONLY` only (Guardrail #2). |
| **Fault Line 4 (Decoupled public API & `FailureReason`)** | Public API and `FailureReason` taxonomy remain decoupled from internal composition mechanics behind typed PIP-owned facades (Guardrail #1). |
| **Fault Line 5 (PHP-FPM cold setup memory `< 128 KiB`, zero statics)** | Cold per-request setup passes `< 128 KiB` with `0` static variables via `detachIfAliased()`, in-place `VerifiedFlowCatalogue`, packed 4-tuple node IR + compact origin strings, and zero-copy callable validation (`50.15 KiB` on Bitcoin M07 6r, `0` crossings across all 11 modes on PHP 8.3.36/8.4.27/8.5.12). |
| **Fault Line 6 (Zero `@internal` backdoors)** | Sealed private constructors and validated factories replace `@internal` backdoor constructors across assembly/plan/definition boundaries. |
| **Issue #48 (Observability & boundary containment)** | Zero production telemetry/logs/metrics/tracing (C6 lab `?$log` excluded from production); closed, bounded, validated, non-serializable lazy `?SetupDiagnostic` strictly on `INVALID_DEFINITION` (`null` on all runtime errors); unified Policy P3 `ProviderBoundary` allowlisted fresh rethrow across all adapter boundaries + `DirectFrameExecutor` rejecting runtime `INVALID_DEFINITION`. |

### Agreed Canonical v1.8 structural guardrails

1. **Typed public facades hiding internal core (`CP-01`, `CP-12`, `§22`, `§37`):** Consumer autoload for PIP-0003 exposes only the typed Bitcoin facade (`DerivePublicAddress::derive(..., NetworkDefinition $network, mixed $policy): PublicAddressResult`, superseding the pre-freeze `derivePublic(...)` sketch per [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md)), never generic `ProtocolAssembly::execute(..., mixed): mixed` or public `ProtocolPack` assembly.
2. **Hard `PUBLIC_ONLY`-only `SecurityTier` in PIP-0003 `src/` (`CP-09`, `CP-12`, `§15`):** PIP-0003 production `src/` declares only `PUBLIC_ONLY` (omitting anticipatory `VIEW_ONLY`, `SECRET`, and `clearsSensitivity` until a future approved PIP expands the security surface).
3. **Standard-neutral shared capability & DTO layer (`CP-02`, `§17`, `§35.13`):** Shared capabilities/DTOs (`Bip32PackOps`, `HashPackOps`, `ExtendedPublicKeyRequest`, `ExtendedPublicNode`) live outside `Bitcoin*`-named classes (`0` `Bitcoin*` symbols in EVM/Tron verified mechanically).
4. **Zero-static-cache PHP-FPM cold budget (`PIP00061`):** Shared-nothing PHP-FPM resets userland `static` variables per request; all setup budgets are verified cold with zero static caching (`probe-fitness-candidates.php` `456/456`, `probe-fitness-multichain.php` `36/36`, `probe-fitness-breaks.php` `29/29`, `41/41` M05 probes, `0` stderr).

---

### Preliminary complete composition and intent bindings — C3/C4

Port-level expansion of C4-aligned flows (**not** frozen PHP APIs). Notation: `$name` = input, `@name` = parameter, `step.port` = earlier output, `derive.node.publicKey` = single-level field projection. Fixed owned invocation mappings pass projected values to capabilities; source data never names PHP classes/methods.

**`public-address` admitted body** (5 steps, agreed in C4 `1A/2C/3A` + `A1/A2`; input `request` of type `admitted-public-request`, parameter `network` of type `network-context`; reached via the `5B` inspectable `derive-public-address` entry descriptor after `raw-public-request-admission` and explicit `(network, policy)` intent routing):

| Step / target | Named inputs & parameters | Output & required meaning |
|---|---|---|
| `admit` / capability `extended-public-key-admission` | `request = $request`; `network = @network` | `node`: complete admitted imported node (strict order: decode/metadata → version → point → intent; shares `networkOrigin` with terminal `encode`). |
| `derive` / capability `ckd-public-path` | `parent = admit.node`, `path = $request.relativePath` | `node`: complete final node for exact parent + path after mandatory pre-HMAC remaining-depth check (`count(path) <= 255 - parent.depth`, no nullable/partial node). |
| `keyhash` / composition `hash160` | `bytes = derive.node.publicKey` | `digest`: HASH160 of derived compressed public key. |
| `encode` / intent `key-hash-address` | `keyHash = keyhash.digest`; `network = @network` | `address`: selected policy's complete address under same network binding. |
| `result` / capability `public-address-result` | `request = $request`, `address = encode.address` | `result`: immutable public result; composition export `result.result`. |

**Three `key-hash-address` terminals** (input `keyHash`, parameter `network`, output `address`; catalogue distinguishes `p2pkh-version`, `p2sh-version`, and `segwit-hrp` by role and origin, not string shape; C3 agreed on whole `ImmutableNetworkDefinition` + C3 field-role enforcement + single-scalar leaf projection):

| Declaration | Ordered steps, connections & export |
|---|---|
| `p2pkh-address` | `payload`: owned `p2pkh-payload(keyHash = $keyHash; version = @network.p2pkhVersion)` (21 B) → `encode`: delegated `base58check-encode(payload = payload.payload)` → export `encode.address`. |
| `nested-witness-address` | `script`: owned `witness-v0-keyhash-script(keyHash = $keyHash)` (22 B `0014` + hash) → `scripthash`: `hash160(bytes = script.script)` → `payload`: owned `p2sh-payload(scriptHash = scripthash.digest; version = @network.p2shVersion)` (21 B) → `encode`: `base58check-encode(payload = payload.payload)` → export `encode.address`. |
| `native-witness-address` | `encode`: delegated `segwit-v0-keyhash-encode(program = $keyHash; hrp = @network.segwitHrp)` → export `encode.address` (direct `keyHash → program` valid only for P2WPKH + derived-key HASH160 lineage; no pass-through step). |

**Proposed six-row intent table** (M07 complete surface; M06 advertises only its first implemented policy on both networks and rejects others explicitly; Signet uses a separate test-only registry without expanding the shipped catalogue):

| Network | Policy | Root composition | `encode` binding | Terminal parameter role |
|---|---|---|---|---|
| `mainnet` / `testnet` | `p2pkh` | `public-address` | `p2pkh-address` | `network.p2pkhVersion` |
| `mainnet` / `testnet` | `p2sh-p2wpkh` | `public-address` | `nested-witness-address` | `network.p2shVersion` |
| `mainnet` / `testnet` | `p2wpkh` | `public-address` | `native-witness-address` | `network.segwitHrp` |

At request admission, supplied `NetworkDefinition` must be semantically equivalent to the binding's definition (identifier equality alone never admits mismatched parameters).

**Receiving workflow superseded by `PIP00061`:** approved [PIP00061](../../PIP00061/PIP00061.md) (`fb7b461`, PR #63 at `e0e8b34`) removed the fixed 4-step receiving workflow (`account-key-selection`, `receiving-public-request`, `receiving-address-result`) and `derive-receiving-address` descriptor from Primitives, leaving only the 5-step `public-address` admitted body and `derive-public-address` `5B` entry descriptor as active scope. Historical C2 evidence remains unmodified in [probe-receiving-operation.php](probe-receiving-operation.php) (passed on PHP 8.3.36/8.4.27).

---

### Preliminary semantic admission and execution — C3/C6

#### Projection lineage and field roles — verified in C3

Verified in [probe-semantic-lineage.php](probe-semantic-lineage.php) (61/61 controls on PHP 8.3.36/8.4.27): `BoundedLineageChecker` rejects `derive.node -> admit.node`, equal-byte `p2pkhVersion -> p2shVersion`, and nested false-subcomposition mutations at setup before invocation while admitting unmodified bindings.

#### Network context stability — verified in C3

Verified in [probe-network-stability.php](probe-network-stability.php) (43/43 controls on PHP 8.3.36/8.4.27): `ImmutableNetworkDefinition` resists supplier-reference, reader, array, property, and `unserialize()` mutations and avoids PHP int-key coercion on all-decimal hex versions. Unified `NetworkDefinitions` and atomic paired selection were settled in [C5](#c5-joint-checkpoint--ownership--extension) ([PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at `06282e1`).

<a id="assembled-plan-dispatch-checks--c6"></a>

#### Assembled plan dispatch checks — verified in C6

Verified in [probe-c6-dispatch-inspection.php](probe-c6-dispatch-inspection.php) (`513/513`) and [probe-c6-limits-f3.php](probe-c6-limits-f3.php) (`998/998`) on PHP 8.3.36/8.4.27 (see [C6 joint checkpoint](#c6-joint-checkpoint--setup--runtime)): eager all-route validation with mandatory single-read indexing, final `F3` weak-caller replay via [c6-lab/weak-caller-f3.php](c6-lab/weak-caller-f3.php), full C2 `plan-view`/`node-consumption`/`assembled-plan` replay, and sealed `BoundRoutePlan` vs. `UncheckedRouteArrayPlan`.

<a id="assembly-sizing-follow-up--c6"></a>

#### Assembly sizing follow-up — verified in C6

Verified in [probe-c6-limits-f3.php](probe-c6-limits-f3.php) on PHP 8.3.36/8.4.27 (see [C6 joint checkpoint](#c6-joint-checkpoint--setup--runtime)): single-read vs. per-route M07/M06 200-sample setup budgets, 1,024-node repeated-child stress, `depth = 25` exponential-blowup abort, `--exports`/`--wide`/`--root-inputs` controls, and explicit pre-allocation `AssemblyLimits` (`4B`). Re-verify with real production providers during M06/M07 qualification.

#### Proposed admission passes and invocation

| Pass | Required checks / execution | Output or failure gate |
|---|---|---|
| 1. Source shape & references | Validate records, duplicates, catalogue refs, intent bindings, cycles, ports, and forward refs across every shipped intent binding (no crypto/codec work). | No partial parse accepted; feeds pass 2. |
| 2. Operation semantics | Verify prelude, full-node/depth lineage, terminal protocol meaning, parameter roles, and result context. | Reject unused steps, extra branches, and label-only claims. |
| 3. Explicit assembly | Bind one provider per lower contract + check runtime environment. | Return immutable usable operation only if all gates pass. |
| 4. Synchronous invocation | Preserve raw args → run prelude → select resolved binding → run steps in a fresh private frame publishing outputs only after boundary checks. | Return immutable result or unwind immediately on throw (never replacing owned reasons or falling back). |

**Bounded semantic lineage rules** (owned catalogue metadata, not caller-writable labels or a general theorem prover) — visual chain and verified mutation defenses:

![Verified C3/C4 lineage chain and six verified mutation counter-proofs](diagrams/c3-lineage-counterproofs.png)

*([`.mmd`](diagrams/c3-lineage-counterproofs.mmd) · [links](#visual-counter-proofs-for-joint-review)) — in the top row, solid arrows trace verified lineage/data flow from `$request` and `@network` to `encode.address`; in each `Rule` row, arrows trace one independent `[rule → mutation → defense]` case (rows do not flow into each other). The lineage and challenge tables below remain the full authoritative record ([Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)).*

| Produced value | Required consuming relation |
|---|---|
| `admit.node` | Admitted from `$request` under bound `@network` (`A1` shares `networkOrigin` with terminal `encode`). |
| `$request.relativePath` | Projected from same `$request` (`admitted-relative-path`); checked against `admit.node.depth` pre-HMAC inside `ckd-public-path` (`2C` + `A2`). |
| `derive.node.publicKey` | Projected from `ckd-public-path(admit.node, $request.relativePath)`, never imported key or arbitrary 33 bytes. |
| `keyhash.digest` | Exactly SHA-256 → RIPEMD-160 (binary) of that derived compressed key. |
| `scripthash.digest` | Exactly HASH160 of `0014` + that `keyhash.digest` (never key hash relabeled). |
| Terminal params & result | Selected definition's exact roles + same-request context (equal byte values never substitute). |

**Agreed C6 failure refinement (`3.1A / 3.2A / 3.3A`):** add `FailureReason::INTERNAL_FAILURE` (`internal_failure`, fixed message, code `0`, `previous = null`) for unexpected owned-code defects (including `PointAdditionOutcome::compressedPublicKey()` on confirmed infinity) so internal bugs never misreport as caller/provider errors or leak vendor text; disabled `__serialize`/`__unserialize` throws `\BadMethodCallException`. See [C6 failure taxonomy](diagrams/c6-failure-taxonomy.png) below and in [Failure contract](#failure-contract-and-validation-order).

### Preliminary challenge cases and limits

Proposed downstream tests (**not yet executed in production**). The 9-row table below is the authoritative list of all mutation/fault cases; the `c3-lineage-counterproofs` diagram above illustrates representative lineage and defense traces (while independent synthetic-root fitness, stage-fault abort propagation across admission/depth/CKDpub/hash/encoder, and provider plausible-wrong-output vector limits remain specified in the table — [Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)):

| Mutation or fault | Required outcome & gate |
|---|---|
| Bind P2SH `scriptHash` directly to `keyhash.digest` | Setup semantic rejection despite matching 20-byte width. |
| Hash `admit.node.publicKey` instead of `derive.node.publicKey` | Setup lineage rejection. |
| Bind `p2pkhVersion` to P2SH terminal (even with equal bytes) | Setup role rejection. |
| Bind P2WPKH program to unrelated 20-byte digest / wrong HRP, or add pass-through `program` step | Setup semantic/role or extra-step rejection. |
| Duplicate intent row, incompatible terminal, recursive subcomposition, unused extra-policy step, or reordered key admission | Setup rejection before provider work (plus mixed-invalid runtime tests for internal adapter order). |
| Independent synthetic policy root reusing compatible resources | Validates and runs without key-hash root, fake hash, or impersonation; incompatible root/input fails setup (no public P2TR admission). |
| Fault at key admission, depth, any CKDpub edge, hash, or encoder | Exact owned reason; zero later stages, unselected policies, alternate providers/keys, or result construction. |
| Plausible wrong digest/address from provider | Caught by independently anchored qualification vectors (static schema/shape checks cannot catch it). |
| Reordered equivalent definitions + post-admission caller array mutation | Equivalent results; retained caller references cannot mutate admitted plan. |

---

### Exploratory reuse fitness challenges — outside PIP-0003 delivery

Symbolic fitness evidence supporting C1 (**adds no admitted policy, network, algorithm, or provider**):

| Probe | Observed symbolic result & exact limit |
|---|---|
| [probe-terminal-junction.php](probe-terminal-junction.php) | Named-slot vs. direct local `encode` binding: both admit 6 intents and reject 11 invalid fixtures with exact abort traces. Direct binding agreed for C1 (eliminates redundant slot ID; see [Issue #41 interim](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41#issuecomment-6390789895) & [pre-consolidation detail](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/0c3f533af4a02a3336047f7bba82d8d4e660c9e4/docs/pips/PIP-0003/M05/PHP-CONTRACTS.md#synthetic-terminal-junction-comparison--c1-decision-evidence)). |
| [probe-bitcoin-policy-divergence.php](probe-bitcoin-policy-divergence.php) | Preserves 6 flat plans under nested reorganization; 8-intent extension + 48 prefix aborts + 15 invalid setups; renamed steps, nested sibling isolation, 5 neutral recurrence plans (20 aborts, 2 incompatible-reuse rejects), and 8 independent complete-flow roots (48 aborts, 2 incompatible root/input rejects) after deleting the old mandatory shared Bitcoin root. Earlier history: [`03c6a2b`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/03c6a2b/docs/pips/PIP-0003/M05/probe-bitcoin-policy-divergence.php) and [superseded shared-root proposal at `0c3f533`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/0c3f533af4a02a3336047f7bba82d8d4e660c9e4/docs/pips/PIP-0003/M05/PHP-CONTRACTS.md#earlier-shared-root-decomposition--superseded). |

Reproduce on PHP 8.3+: `php docs/pips/PIP-0003/M05/probe-terminal-junction.php && php docs/pips/PIP-0003/M05/probe-bitcoin-policy-divergence.php`.

**Architectural fitness counter-proofs ([Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) closed, Optimized Candidate A selected via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69)):** laboratory guide and 5 visual models in [fitness-lab/README.md](fitness-lab/README.md); real-crypto benchmark, multi-chain resilience & cold-memory optimization evidence in [REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](fitness-lab/REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md); live doubles-only checks in [probe-fitness-breaks.php](probe-fitness-breaks.php) (`29/29`), [probe-fitness-candidates.php](probe-fitness-candidates.php) (`456/456`), and [probe-fitness-multichain.php](fitness-lab/probe-fitness-multichain.php) (`36/36`).

**Protocol divergence anchors:**
- **Taproot:** consumes constructed output key + witness-v1/32 Bech32m ([BIP341](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0341.mediawiki), [BIP350](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0350.mediawiki)); [BIP86 vectors](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0086.mediawiki#test-vectors) use `xpub`, which current [O02](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility) admits only for P2PKH (requires a future admission contract).
- **Bitcoin Cash:** independent flow with its own admission context and [CashAddr](https://github.com/bitcoincashorg/bitcoincash.org/blob/3e2e6da8c38dab7ba12149d327bc4b259aaad684/spec/cashaddr.md) encoding (unqualified); compatible key-hash resources may be referenced without transferring execution between candidates.
- **Test-only Signet:** reuses testnet encoding params and unchanged composition under a distinct admitted context identifier without inferring chain identity or adding public Signet support.

![Independent Bitcoin and Bitcoin Cash declarations reference compatible resources, without transferring execution between candidates](diagrams/independent-candidate-resource-reuse.png)

<details>
<summary>Additional fitness diagrams (Taproot O02 gate, Signet parameter reuse, neutral resource recurrence)</summary>

![Current O02 rejects a future P2TR request; future compatibility needs its own reviewed contract](diagrams/taproot-admission-counterexample.png)

![Testnet and test-only Signet reuse one composition with equal encoding inputs and distinct admitted context](diagrams/parameter-variation-fitness.png)

![Neutral independent roots reuse common resources before and after their own middle work](diagrams/resources-after-divergence.png)

*(Dashed arrows denote independent resource references, not execution transfer or shared mutable state; Delta's distinct root shape is exercised in the probe.)*

</details>

### Extended-public-key-to-address fitness — contract cross-check

Cross-check (2026-10-28, pre-C2) applying existing M02 O01–O06 to an external extended-key-to-address diagram:

| Diagram element | Required Primitives interpretation | Basis |
|---|---|---|
| Invalid CKDpub child → advance index | Abort at exact requested index (HMAC left $\ge n$ or infinity); zero tweak stays valid with updated child metadata. | [M02 O01](../M02/M02-PROTOCOL.md#o01--public-derivation-and-invalid-children) |
| Generic "xpub" label | Use "serialized extended public key": O02 binds `zpub`/`vpub` to P2WPKH ([BIP84](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0084.mediawiki#extended-key-version)); P2TR ([BIP86](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0086.mediawiki#test-vectors)) and BCH stay separate. | [M02 O02](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility) |
| Choose branch/index after decode | Generic takes explicit nonempty relative path (change branch `[1, index]` is expressible generically, not via receiving); receiving fixes `[0, index]`; raw request checks precede decode and depth checks precede HMAC. | [M02 O03–O06](../M02/M02-PROTOCOL.md#o03o06--minimal-operation-boundary) |
| Derived child as point $K$ only | Preserve complete node (key, chain code, version/context, depth, immediate-parent fingerprint, child number). | [M02 O01](../M02/M02-PROTOCOL.md#o01--public-derivation-and-invalid-children) |
| Single decode/admission block for BTC & BCH | Shared codecs/curve != shared admission semantics; each flow applies its own definition and ordered failures. | [M02 O02](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility), C1 |

**Internal reuse nuance:** BIP32 parent fingerprints use HASH160 of the immediate parent's compressed key ([BIP32 key identifiers](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0032.mediawiki#key-identifiers)) even on a future Taproot derivation — distinct from the final address key-hash input modeled by `hash-fixture`. Likewise, Taproot tagged hashes and HASH160 may share qualified SHA-256, and shared curve math does not merge CKDpub with Taproot output-key construction; granularity remains governed by C4.

### Visual counter-proofs for joint review

Textual decision status takes precedence over diagram color; boxes do not mandate PHP classes.

Updated 2026-12-27 ([Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)): `composition-lifecycle`, `bitcoin-current-policy-flow`, and `admission-and-exact-derivation` re-synced to post-`PIP00061` C4/C6; `c3-lineage-counterproofs` and `c6-failure-taxonomy` added. The other 5 diagrams remain 2026-10-28 exploratory fitness sets (not re-rendered).

| View | MMD | SVG | PNG |
|---|---|---|---|
| Lineage counter-proofs (new) | [MMD](diagrams/c3-lineage-counterproofs.mmd) | [SVG](diagrams/c3-lineage-counterproofs.svg) | [PNG](diagrams/c3-lineage-counterproofs.png) |
| C6 failure taxonomy (new) | [MMD](diagrams/c6-failure-taxonomy.mmd) | [SVG](diagrams/c6-failure-taxonomy.svg) | [PNG](diagrams/c6-failure-taxonomy.png) |
| Assembly and invocation (2026-12-27 sync) | [MMD](diagrams/composition-lifecycle.mmd) | [SVG](diagrams/composition-lifecycle.svg) | [PNG](diagrams/composition-lifecycle.png) |
| Admission and exact derivation (2026-12-27 sync) | [MMD](diagrams/admission-and-exact-derivation.mmd) | [SVG](diagrams/admission-and-exact-derivation.svg) | [PNG](diagrams/admission-and-exact-derivation.png) |
| Three current Bitcoin policies (2026-12-27 sync) | [MMD](diagrams/bitcoin-current-policy-flow.mmd) | [SVG](diagrams/bitcoin-current-policy-flow.svg) | [PNG](diagrams/bitcoin-current-policy-flow.png) |
| Independent policy flows (2026-10-28 fitness) | [MMD](diagrams/taproot-policy-divergence.mmd) | [SVG](diagrams/taproot-policy-divergence.svg) | [PNG](diagrams/taproot-policy-divergence.png) |
| Future P2TR admission gap (2026-10-28 fitness) | [MMD](diagrams/taproot-admission-counterexample.mmd) | [SVG](diagrams/taproot-admission-counterexample.svg) | [PNG](diagrams/taproot-admission-counterexample.png) |
| Bitcoin Cash independent reuse (2026-10-28 fitness) | [MMD](diagrams/independent-candidate-resource-reuse.mmd) | [SVG](diagrams/independent-candidate-resource-reuse.svg) | [PNG](diagrams/independent-candidate-resource-reuse.png) |
| Signet parameter variation (2026-10-28 fitness) | [MMD](diagrams/parameter-variation-fitness.mmd) | [SVG](diagrams/parameter-variation-fitness.svg) | [PNG](diagrams/parameter-variation-fitness.png) |
| Reuse after divergence (2026-10-28 fitness) | [MMD](diagrams/resources-after-divergence.mmd) | [SVG](diagrams/resources-after-divergence.svg) | [PNG](diagrams/resources-after-divergence.png) |

<details>
<summary>Diagram rendering provenance and regeneration command</summary>

Shared renderer for both generations: local `mermaid` MCP (`generate_mermaid_diagram`, `theme: default`, `backgroundColor: white`, `outputType: svg`, pinned image `sha256:8f1217b11502db25c34b05633bf9e338764f99724536ef5e3e49541a73e853c1`, package `0.2.1`, Mermaid `11.12.0`, HTML labels disabled), exported by [export_artifacts.py](../../../../tools/skills/diagram-artifacts/scripts/export_artifacts.py) (`pngquant 3.0.3` quality 90–100, speed 1, no dithering, stripped metadata).

**Generation 1 — 2026-10-27 / 2026-10-28 exploratory fitness sets (5 stems unchanged, original measurements retained):**

Original Oct 2026 export used `rsvg-convert 2.63.2` @ 1280px wide and was visually inspected; 3 lifecycle/admission sets from that wave were superseded by Generation 2 below.

| Diagram basename | PNG dimensions | Raw → optimized PNG |
|---|---|---|
| `taproot-policy-divergence` | 1280 × 1399 | 216.8 → 63.8 KiB |
| `taproot-admission-counterexample` | 1280 × 1414 | 247.4 → 74.9 KiB |
| `independent-candidate-resource-reuse` | 1280 × 696 | 126.2 → 39.2 KiB |
| `parameter-variation-fitness` | 1280 × 1800 | 277.7 → 85.8 KiB |
| `resources-after-divergence` | 1280 × 1133 | 150.2 → 46.1 KiB |

**Generation 2 — 2026-12-27 consolidated post-`PIP00061` / C1–C6 sets (5 stems rendered via local `mermaid` MCP and visually inspected):**

Rendered 2026-12-27 ([Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)) with the shared `mermaid` MCP settings above, using `rsvg-convert 2.63.4` (replacing `2.63.2`) and `pngquant 3.0.3` with the shared flags above.

- **Source config and widths:** each `.mmd` uses `htmlLabels: false` and `flowchart.htmlLabels: false`, `flowchart.wrappingWidth: 330`, and short single-line subgraph titles. Export width is `--width 1280` for all Generation 2 sets except `composition-lifecycle`, which uses `--width 1600` so its two side-by-side branches (`1A` runtime and `2A` audit view) stay fully legible.
- **Verification per PNG:** visually inspected (labels, spacing, contrast, arrows, crossings, contract correspondence); mechanical check for zero `foreignObject`, zero entity text, and zero auto-wrapping beyond `<br/>`; byte-identical reproduction verified via `export_artifacts.py` from committed `.svg`. Table values give raw PNG (from `rsvg-convert`) to optimized PNG (`pngquant`) in KiB and final `.svg` size on disk.
- **Arrow key:** solid arrows = pass execution/setup flow; dashed `reject` arrows = failure branch; dashed non-`reject` arrows = optional read-only path from the sealed plan (no derivation execution); `~~~` invisible links = layout spacing only.

| Diagram basename | PNG dimensions | Raw PNG (rsvg-convert) → optimized PNG | Final `.svg` size |
|---|---|---|---|
| `bitcoin-current-policy-flow` | 1280 × 1198 | 285.7 → 79.8 KiB | 53.0 KiB |
| `c3-lineage-counterproofs` | 1280 × 1319 | 278.6 → 81.4 KiB | 63.5 KiB |
| `c6-failure-taxonomy` | 1280 × 1427 | 311.2 → 87.4 KiB | 43.4 KiB |
| `composition-lifecycle` | 1600 × 852 (`--width 1600`) | 255.2 → 73.6 KiB | 52.7 KiB |
| `admission-and-exact-derivation` | 1280 × 3132 | 596.6 → 181.8 KiB | 67.7 KiB |

Regeneration from each committed `.mmd` (render through the pinned `mermaid` MCP to a raw `.svg`, then run the exporter — its `--output-dir` updates both `.svg` and `.png` from the same input; pass `--width 1600` for `composition-lifecycle` and `--width 1280` for the other four):

```sh
python3 tools/skills/diagram-artifacts/scripts/export_artifacts.py \
  /tmp/diagram-raw.svg --output-dir docs/pips/PIP-0003/M05/diagrams \
  --stem diagram-basename --width 1280
```

Note: `rsvg-convert` and `pngquant` are documentation-only tools (`diagram-artifacts` skill), never Composer or runtime dependencies. Never strip labels to pass native-SVG checks.

</details>

---

## Entry points and results

Historical PHP sketches (namespace proposals; `Bitcoin\Address` was an initial sketch). Concrete signatures and namespaces are frozen in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md) ([PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at `2eaf2ca`):

```php
final class DerivePublicAddress
{
    public function derive(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
    ): PublicAddressResult;
}
```

- **Return/failure rule:** returns a complete immutable result or throws `Failure\PrimitivesException` (never error objects, `false`, `null`, or partial outputs). All args required; PHP call-syntax errors occur before method entry.
- **Why `mixed` at raw ingress:** preserves original caller types so weak callers cannot coerce numeric strings, booleans, or floats before admission; rejects `Stringable`, iterators, path strings, auto-case, or defaults.

| Argument | Accepted domain & rules |
|---|---|
| `extendedPublicKey` | Exact PHP string, 1–160 bytes (pre-decode resource bound; decoded envelope still exact 78 bytes + valid checksum). No trimming or inference. |
| `relativePath` | PHP list of 1–255 actual `int`s, each `0..2147483647` (copied into owned list; `count <= 255 - importedDepth` checked post-admission). |
| `network` | Immutable `NetworkDefinition` from validated loader (`mainnet`, `testnet` initially; data only). |
| `policy` | Exact string `p2pkh`, `p2sh-p2wpkh`, or `p2wpkh` (wrong type = malformed input; other string = unsupported intent). |

- **`PublicAddressResult`:** final immutable readonly `string $address`, `string $network` (context ID, not chain-provenance claim), `string $policy`, `array $relativePath` (`non-empty-list<int>`). Retains no keys, chain codes, providers, diagnostics, allocator state, or implicit string/JSON serialization contract.
- **Receiving entry superseded (`PIP00061`):** approved [PIP00061](../../PIP00061/PIP00061.md) removed `DeriveReceivingAddress`, `ReceivingAddressResult`, and receiving `(account, index)` parameters from Primitives, returning account cataloging and `[0, index]` receiving policy to Core.

---

## Definitions and immutable provisioning

In-memory pair-list provisioning proposal (keeps duplicate fields visible before normalization; performs no file/network/DB/container I/O):

```php
// Internal pair-list format used by NetworkDefinitions::shipped() (closed M02 mainnet/testnet)
// and non-public QualificationNetworkDefinitions::fromEntries(mixed $entries) — mainnet row sketch
[
    ['identifier', 'mainnet'],
    ['p2pkhVersion', '00'],
    ['p2shVersion', '05'],
    ['segwitHrp', 'bc'],
    ['publicVersions', [
        ['0488b21e', 'p2pkh'],
        ['049d7cb2', 'p2sh-p2wpkh'],
        ['04b24746', 'p2wpkh'],
    ]],
]
```

- **Network definitions (agreed C5 `4A`):** exact lowercase hex widths (2/8 chars → 1/4 binary bytes); all 5 fields required once; reject unknown/duplicate/mismatched fields; reordered equivalent fields remain equivalent. Public `NetworkDefinitions::shipped()` admits only M02's mainnet/testnet catalogue (no caller-supplied catalogue or `testMode` flag); non-public `QualificationNetworkDefinitions::fromEntries()` shares the exact pair-list parser for Signet and negative controls. `NetworkDefinitions::get(mixed $identifier)` and `resolveEquivalent(mixed $network)` enforce raw-type checks and semantic equivalence.
- **Account key source superseded (`PIP00061`):** approved [PIP00061](../../PIP00061/PIP00061.md) removed `AccountPublicKeySource` and eager account-key provisioning from Primitives; Core owns merchant account cataloging and supplies account-scoped extended public keys to Primitives' stateless operation.
- **Immutability:** rebuild nested scalar arrays to detach caller references (`readonly` alone does not detach array aliases); forbid public bypass constructors and unserialize reconstruction; forbid callbacks/providers/mutable refs. Hostile reflection/runtime modification is outside API integrity guarantees.

---

## Failure contract and validation order

Proposed single final `Failure\PrimitivesException extends \RuntimeException` with `public readonly FailureReason $reason` (`FailureReason: string` backed enum; fixed safe message, code `0`, no previous `Throwable`) plus the two boundary invariants agreed and merged under [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) ([PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69)):

- **Closed lazy `?SetupDiagnostic` (`INVALID_DEFINITION` only):** `PrimitivesException` may carry a closed, bounded, validated, non-serializable, lazy `?SetupDiagnostic` DTO strictly when `$reason === FailureReason::INVALID_DEFINITION` (forced `null` on every runtime failure; rejects unbounded strings, control characters, and raw input/key echo; zero production logs/metrics/tracing and no lab `?$log` parameter in production).
- **Policy P3 — Boundary-Allowlisted Fresh Rethrow (`ProviderBoundary`):** every adapter/provider boundary classifies input-admitting vs. internal-stage failures and throws a fresh owned `PrimitivesException` (no `previous` chain, no raw `throw $e;` frame/argument re-exposure even under `zend.exception_ignore_args=0`), while `DirectFrameExecutor` rejects forged runtime `INVALID_DEFINITION` as `INTERNAL_FAILURE`.

| `FailureReason` | Meaning |
|---|---|
| `MALFORMED_INPUT` / `malformed_input` | Wrong raw PHP type or malformed serialized key envelope, metadata, or recognized-version point (excludes path bounds). |
| `UNSUPPORTED_INTENT` / `unsupported_intent` | Well-typed network/profile or policy outside admitted set. |
| `UNSUPPORTED_VERSION` / `unsupported_version` | Valid 78-byte envelope + metadata carrying unknown, private, or multisig version (before point check). |
| `INCOMPATIBLE_INTENT` / `incompatible_intent` | Admitted public key conflicts with explicit validated `(network, policy)`. |
| `PATH_BOUNDS` / `path_bounds` | Empty/non-list path, non-int or out-of-range path element, 255-entry guard, or insufficient remaining BIP32 depth. |
| `INVALID_CHILD` / `invalid_child` | Exact-edge HMAC left $\ge n$ or delegated tweak confirms infinity. |
| `INVALID_DEFINITION` / `invalid_definition` | Parameter/composition/binding schema, duplicates, catalogue, semantic invariant failure, or conflicting definition at lookup. |
| `ENVIRONMENT_FAILURE` / `environment_failure` | Missing PHP facility, algorithm, 64-bit width, or selected provider dependency. |
| `PROVIDER_FAILURE` / `provider_failure` | Unexpected vendor throw, wrong output type/width/shape, or broken contract. |
| `INTERNAL_FAILURE` / `internal_failure` | Unexpected owned-code invariant defect (agreed in C6 `3.1A/3.2A`: missing `5B` entry, unknown capability, uninitialized frame slot, `public-address-result` runtime mismatch, `PointAdditionOutcome::compressedPublicKey()` on infinity, or unexpected owned `\Error`/`\Throwable`). |

*(Approved [PIP00061](../../PIP00061/PIP00061.md) removed `INVALID_ACCOUNT_SOURCE` / `invalid_account_source` and `MISSING_ACCOUNT_MAPPING` / `missing_account_mapping` from the active failure taxonomy; research strings `malformed_key`, `unsupported_policy`, `invalid_witness` are not public ABIs.)*

**Failure boundaries by origin layer** (`C6FailureReason` cases + non-enum `3.3A` + `PIP00061` removals):

![C6 failure taxonomy by origin layer, including BadMethodCallException boundary and PIP00061-removed reasons](diagrams/c6-failure-taxonomy.png)

*([MMD](diagrams/c6-failure-taxonomy.mmd) · [SVG](diagrams/c6-failure-taxonomy.svg) · [PNG](diagrams/c6-failure-taxonomy.png)) — cards are grouped by origin layer; spacing (`~~~` layout separation) is not execution flow. `BadMethodCallException` is a non-`FailureReason` exception boundary (`3.3A`), and the gray box records `PIP00061` removals ([Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)).*

**Ordered runtime validation (first failing stage wins; receiving lookup removed per `PIP00061`):**

1. Validate `network`/definition → `relativePath` → `policy` type/allowlist → key text type/160-byte bound (no codec/ECC; 255-entry guard precedes element iteration).
2. Checked Base58Check decode → exact 78 bytes & common metadata (root requires zero fingerprint and zero child number).
3. Public-version eligibility (unknown version + bad point → `UNSUPPORTED_VERSION`).
4. Recognized-version point shape + finite curve validity (bad point + incompatible intent → `MALFORMED_INPUT`), then explicit intent compatibility (precedes depth).
5. Remaining depth check → exact-path CKDpub preserving complete node.
6. Terminal composition & delegated encoder → return immutable result.

<details>
<summary>View detailed ordered admission and exact-path derivation</summary>

![Stage-by-stage admission and CKDpub pipeline with first-failure reason at each pass](diagrams/admission-and-exact-derivation.png)

*([MMD](diagrams/admission-and-exact-derivation.mmd) · [SVG](diagrams/admission-and-exact-derivation.svg) · [PNG](diagrams/admission-and-exact-derivation.png)) — solid vertical arrows connect ordered passes; dashed `reject` arrows branch to the exact failing reason code. Covers raw 78-byte BIP32 mode of `admitExtendedPublicKey()` and `2C` pre-HMAC `ckd-public-path` guard (`0` HMAC calls on depth failure); deterministic `"decoded:"` lab-double fixture strings are a harness test seam, not protocol behavior (synchronized 2026-12-27, [Issue #77](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/77)).*

</details>

**Containment & `SensitiveParameter`:** adapters normalize vendor exceptions without blindly remapping arbitrary faults to `MALFORMED_INPUT` (M03/M04 observationally identical-signal and plausible-wrong-output trust limits remain). Apply `#[\SensitiveParameter]` to input-bearing calls and test with `zend.exception_ignore_args=0`; public messages/chains never expose keys, chain codes, paths, or vendor text (noting PHP's [`SensitiveParameterValue`](https://www.php.net/manual/en/class.sensitiveparametervalue.php) redacts traces without erasing introspectable memory).

---

## Reusable lower capabilities

Proposed M06 semantic boundaries (raw external ingress keeps `mixed`; internal calls after admission may use strict types; provider shape violations throw `PROVIDER_FAILURE`):

| Boundary | Contract & failure semantics |
|---|---|
| `PublicPointOperations::admit(mixed $compressed): string` *(frozen as `Secp256k1PointOperations::admit` in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md))* | Returns identical 33-byte compressed key after finite curve validation (`0 < x < FIELD_PRIME` and canonical round-trip check per Issue #50); bad input / exact `Exception('Invalid point')` → `MALFORMED_INPUT`, post-parse `validate()['result'] !== true` or unexpected fault → `PROVIDER_FAILURE`. No point/GMP escapes. |
| `PublicPointOperations::addScalar(mixed $compressed, mixed $tweak): PointAdditionOutcome` *(frozen candidate as `Secp256k1PointOperations::addScalar`)* | Single-parse finite-curve validation (`B`) before zero-tweak identity return (`tweakAdd = 0`) + 32-byte BE scalar in `0..n-1` (no mod reduction; `0` = identity). Returns immutable `PointAdditionOutcome` (`::finite(string)` enforcing 33-byte `0x02`/`0x03` shape or `::infinity()`; agreed in C3, never maps vendor `false` blindly). |
| `ExtendedPublicKeyAdmission::admit(mixed $text, mixed $network, mixed $policy): ExtendedPublicNode` | Runs ordered decode/structure/version/point/intent stages (`1A`); returns immutable raw-binary complete node (`A4`: `4B` version, `int` depth, `4B` fp, `int` historical child allowing hardened ancestry, `32B` chain code, `33B` point). |
| `CkdPublicDerivation::derive(ExtendedPublicNode $parent, mixed $relativePath): ExtendedPublicNode` | Mandatory pre-HMAC remaining-depth check (`2C`) + exact-path bounded iteration over internal `deriveChild()` (`3A`, raw-binary `A4`: message layout, HMAC split, zero-tweak metadata updates, immediate-parent HASH160 fingerprint); invalid edge throws `INVALID_CHILD` immediately; no advancing variant. |
| PHP hashes/HMAC & `Hash160` | Exact binary `32B` SHA-256, `20B` RIPEMD-160, `64B` HMAC-SHA512 (`Hash160` = SHA-256 → RIPEMD-160); missing facility → `ENVIRONMENT_FAILURE`, bad output → `PROVIDER_FAILURE`. |
| `Base58Check::decode(mixed $text): string` / `encode(mixed $payload): string` | Decode: `1–160B` text → nonempty checksum-free bytes (all version bytes kept). Encode: `1–78B` binary → checked text. Empty input → `MALFORMED_INPUT`. |
| `SegwitV0KeyHashEncoder::encode(mixed $hrp, mixed $program): string` | Admitted lowercase HRP + exact `20B` binary program → lowercase v0 Bech32 text. No decoder call in generation; no public SegWit decode contract. |

---

## Contract review and downstream acceptance

[php-boundary-probe.php](php-boundary-probe.php), [php-boundary-callee.php](php-boundary-callee.php), and [php-boundary-results.json](php-boundary-results.json) verify weak-caller coercion, readonly-array aliasing, scalar-leaf detachment, and `SensitiveParameter` rendering vs. introspection across PHP 8.2–8.5 (images from [M05/README.md](README.md#executed-evidence-and-limits), repo `:ro` at `/repo`, no network):

```sh
php -d error_reporting=E_ALL -d display_errors=stderr \
  -d zend.exception_ignore_args=0 \
  /repo/docs/pips/PIP-0003/M05/php-boundary-probe.php
```

**Downstream M06/M07 acceptance checklist (frozen in [PUBLIC-API-FREEZE.md](PUBLIC-API-FREEZE.md), [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at `2eaf2ca`; M08/M09 challenge all applicable CPs):**

- **Raw ingress (strict + weak callers):** numeric strings, booleans, floats, sparse paths, 255-entry guard, int extrema, owned copies, and mixed-invalid within-shape precedence.
- **Definitions & provisioning:** duplicate fields/entries before normalization, reordered equivalent inputs, aliased caller arrays, unknown fields, mismatched profiles, constructor/unserialize bypasses, and exact-contract `ProviderWiring`.
- **Public failure containment:** exception class/reason/message/no-previous-chain through the public entry point, definition/wiring setup, and runtime faults, plus `zend.exception_ignore_args=0` traces.
- **Composition setup (M06):** reject cycles, unknown capabilities, duplicate bindings, missing ports, same-width semantic swaps, reordered admission, wrong parameter roles, and failure-path overrides; confirm mainnet/testnet reuse parameterized declarations.
- **Failure abort (M06/M07):** inject fault at every stage and verify zero subsequent calls, unselected policies, alternate providers, or partial results; confirm infinity aborts while zero tweak succeeds.
- **Anchors & adapter swaps:** preserve normative complete-node/address vectors across all 6 `(network, policy)` pairs, two real adapter swaps, and independent verification against plausible wrong outputs *(receiving parity items removed per `PIP00061`)*.
