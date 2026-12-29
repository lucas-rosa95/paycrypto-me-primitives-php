# M05 — Provider, runtime and concrete contract selection

> **Status & Authority (reconciled 2026-12-28):** Merged stages — C1 ([PR #44](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/44) at [`ee542e9`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/ee542e905b1b83f662356091bb2b4e59254186f5), [Issue #41](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41)); C2 (`cf8d9ad`, zero findings, [PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46) at [`fe02905`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fe029050e746069e8f3f27a2899a294f8a5ae080), [Issue #45](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45)); C3 ([Issue #52](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/52), `e769858` + `61/61` after `4f9fc71`/`1f0879c`, [PR #54](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/54) at [`8c78af7`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8c78af71bed9e1098cdd8aa1b0e98c466319df9e)); and C4 ([Issue #55](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/55), agreed 2026-12-14, `970ee39`, [PR #56](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/56) at [`d771d9d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/d771d9d0abf2aeefdfe232ff173ded14d903e80e), reconciled 2026-12-17).
>
> **Scope & Active Stage:** Approved [**PIP00061**](../../PIP00061/PIP00061.md) ([Issue #61](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/61), [`fb7b461`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/fb7b46101c48f2a1b945ffad3e927fa8a9fb055e), merged via [PR #63](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/63) at [`e0e8b34`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e0e8b345d1ebf4964315708dd3582246114197df), 2026-12-18) formally supersedes [PIP00010](../../PIP00010/PIP00010.md). **C5** ([Issue #58](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/58), [PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at [`06282e1`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/06282e1aadb8b513e4d921b618031082a1a59b38), 2026-12-19) and **C6** ([Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66), [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3), dual-model `APPROVE` at `722fcf4`, 2026-12-20; hardened via [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) / [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75)) are merged. Under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) and [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) (both closed `completed`; merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69), head `51b6ef2`, 2026-12-28), **Optimized Candidate A** (`< 128 KiB` cold zero-static setup) and boundary invariants (`?SetupDiagnostic` + Policy P3 `ProviderBoundary`) are agreed and merged. Under [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) (empirical refresh & Frontier A/B/C deepening, 2026-12-28; [issue-50-refresh/README.md](issue-50-refresh/README.md)), **production providers and the rolling PHP runtime policy are jointly selected** (`simplito/elliptic-php 1.0.13`, `tuupola/base58 2.2.0` `PhpEncoder`, `bitwasp/bech32 0.0.1`, rolling `php: ^8.3`, matrix `8.3/8.4/8.5`; `cjpgdk/bech32 0.1.2` deferred). Remaining open M05 gate before freeze and M06 handoff: **concrete public PHP API freeze** (production `composer.json` and CI matrix synchronization occur at M05 freeze / M06 entry).
>
> **Ownership:** This record owns candidate/runtime comparison and reproduction (initial Oct 2026 baseline assessed 2026-10-22, reconciled 2026-10-28; superseded in selection by the **2026-12-28** empirical refresh & joint decision in [issue-50-refresh/README.md](issue-50-refresh/README.md)). [PHP-CONTRACTS.md](PHP-CONTRACTS.md) owns composition agreements and PHP contract proposals; [EXECUTION-PLAN.md](../EXECUTION-PLAN.md) owns milestone status and the [M00–M04 baseline](../EXECUTION-PLAN.md#m05-resumption-checkpoint). Concrete public PHP API freeze and M06 handoff remain **open** — root `composer.json` and historical `graphs/` locks remain untouched until M05 freeze / M06 entry.

## Proposed direction and open gate

**Jointly selected production providers & rolling runtime policy (2026-12-28, [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50), full empirical record in [issue-50-refresh/README.md](issue-50-refresh/README.md)):**

- **Selected production providers:**
  - **ECC (`D04–D05`):** **`simplito/elliptic-php 1.0.13`** (chosen over `paragonie/ecc 2.6.1` after fair 3-way Frontier A benchmarking against `paragonie` `JacobianPoint::multiplyUnsafe()` proved `-88%` cold PHP-FPM autoload RAM `97.8–102.9 KiB` vs. `832.9–834.9 KiB` retained / `0.0` vs. `947.6–951.0 KiB` peak, `~284–299 KiB` lower total cold peak `942.1–955.4` vs. `1,239.4–1,241.6 KiB`, `~1.15–1.51×` faster cold 1-req `11.69–23.40 ms` vs. `17.68–26.85 ms`, `~1.6–1.8×` faster warm 2-hop `3.57–3.85 ms` vs. `5.68–6.68 ms`, zero `sodium_compat`/`genkgo ~8.X.0` baggage, `0` advisories, and 100% native `libsecp256k1` parity).
  - **Base58Check (`D06–D07`):** **`tuupola/base58 2.2.0`** using **`PhpEncoder`** (chosen over `GmpEncoder` after Frontier B proved a checksum-bypass bug in `GmpEncoder.php:108-110` on all-`'1'` inputs).
  - **SegWit v0 (`D08–D09`):** **`bitwasp/bech32 0.0.1`** (`0` diagnostics across all 3 strict modes on PHP `8.3/8.4/8.5`, zero extra extensions; **`cjpgdk/bech32 0.1.2` formally deferred** after crashing strict PHP 8.4/8.5 hosts in both `composer_startup` and `class_loading`).
  - **Runtime facilities (`D01–D03`, `D10–D11`):** PHP `hash`, `hash_hmac`, `pack`/`unpack`, `php-64bit`, `ext-gmp`, and `ext-ctype` (zero `ext-sodium` / `ext-bcmath`).
- **Replacement qualification candidates (M08/M09 adapter swap):** **`paragonie/ecc 2.6.1`** (superseding historical `2.6.0` locks which now fail `composer audit` due to `sodium_compat v2.5.2` `GHSA-w8p5-4444-rwh5`) and **`cardano-php/bech32 1.1.0`** (with `brooksyang/bech32m 1.0.1` also empirically verified). Ship one selected provider per boundary with explicit wiring and **no runtime fallback or backend autodetection**.
- **Rolling PHP minimum & qualification matrix:** retain **`php: ^8.3`** as a **rolling ~1-year security-horizon floor** (PHP 8.2 ends `2026-12-31`; next scheduled advance H2 2027 to `>= 8.4`, or immediately if critical language security updates cease), with downstream consumer PHP distribution explicitly recorded as unknown and governed by this security policy. Target qualification matrix: **PHP `8.3 / 8.4 / 8.5`** (dev-tools/CI qualification on 8.5 required at M06 entry; configured matrix remains 8.3/8.4 until synchronized).
- **Historical Oct 2026 executor recommendation (superseded 2026-12-28):** the initial 2026-10-22 assessment provisionally favored `paragonie/ecc 2.6.0`, `tuupola/base58 2.2.0`, and `bitwasp/bech32 0.0.1` prior to the `simplito 1.0.13` release (`2026-12-03`), the `sodium_compat 2.5.2` advisory (`2026-11-20`), and the Frontier A/B/C cold-memory and strict-startup empirical refresh.

**Before M05 freeze:** complete concrete public PHP API freeze and assign downstream M06/M07 obligations.

**Navigation into [PHP-CONTRACTS.md](PHP-CONTRACTS.md):**

- C1–C6 agreements and review records: [reading status](PHP-CONTRACTS.md#reading-and-decision-status), [C2 review cases](PHP-CONTRACTS.md#remaining-joint-work), [C2 review record](PHP-CONTRACTS.md#independent-review-and-follow-up), [C3 checkpoint](PHP-CONTRACTS.md#c3-joint-checkpoint--semantic-compatibility), [C4 checkpoint](PHP-CONTRACTS.md#c4-joint-checkpoint--composition-granularity), [C5 checkpoint](PHP-CONTRACTS.md#c5-joint-checkpoint--ownership--extension), [C6 checkpoint](PHP-CONTRACTS.md#c6-joint-checkpoint--setup--runtime), and [choice table](PHP-CONTRACTS.md#preliminary-choices-for-joint-discussion).
- Fitness & visuals (bounded symbolic evidence; not Taproot/CashAddr/multi-chain production qualification or O02 change): [fitness evidence](PHP-CONTRACTS.md#exploratory-reuse-fitness-challenges--outside-pip-0003-delivery), [extended-key cross-check](PHP-CONTRACTS.md#extended-public-key-to-address-fitness--contract-cross-check), and [visual index](PHP-CONTRACTS.md#visual-counter-proofs-for-joint-review). Architectural fitness decision (**Optimized Candidate A selected**, [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) closed via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69)): [Issue #69 joint decision](PHP-CONTRACTS.md#issue-69-joint-architectural-decision--optimized-candidate-a-core), [fitness-lab visual guide](fitness-lab/README.md), and [real-crypto benchmark & multi-chain resilience evidence](fitness-lab/REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md).

- **Refresh & selection evidence (2026-12-28, [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50)):** [issue-50-refresh/README.md](issue-50-refresh/README.md) (full empirical justification, 117-command refresh + Frontier A/B/C deepening on PHP 8.3.36/8.4.27/8.5.12, [composer-audit-2026-12-28.json](issue-50-refresh/composer-audit-2026-12-28.json), [results-issue-50-summary.json](issue-50-refresh/results-issue-50-summary.json), and [results-deepening-summary.json](issue-50-refresh/results-deepening-summary.json)).

## Current package suitability

*(Historical 2026-10-21 baseline below preserved for traceability; refreshed 2026-12-28 advisory/version findings and final joint selections live in [issue-50-refresh/README.md](issue-50-refresh/README.md).)*

[Provider metadata](provider-metadata.json) captures Packagist/GitHub queries on **2026-10-21** (exact source refs, constraints, licenses, releases, default-branch commits, open issues). No inspected repo was archived or marked abandoned (observations, not maintenance or security guarantees).

| Required boundary | Proposed lead & bounded evidence | Alternatives & disposition |
|---|---|---|
| Point admission & public tweak | **Paragonie ECC 2.6.0** (MIT, 2026-08-20). Explicit `GmpMath` and `SecgCurve::generator256k1(null, false)`. Zero, scalar-range, infinity, complete-node, and parser-fault controls pass. | **Simplito elliptic-php 1.0.12** (MIT, 2024-01-09): real replacement with matching results; pulls `bn-php` + `bigint-wrapper-php` + explicit GMP. Paragonie provisionally preferred on fresher maintenance evidence, not a Simplito failure. |
| Base58Check admission & encoding | **Tuupola Base58 2.2.0** (MIT, 2025-12-29). Explicit `PhpEncoder`, Bitcoin alphabet, checked mode (no optional GMP/BCMath selection); composes one-byte checked API with raw decode while preserving all four version bytes. | **Muvon 0.1** (MIT, 2021-04-27): deprioritized (undeclared BCMath, empty-string invalid decode, extra failure-classification obligations). Excluded from new minimal graphs. |
| SegWit v0/20-byte generation | **BitWasp Bech32 0.0.1** (`composer.json` declares Unlicense, 2018-02-05). Published vectors and injected encoder faults pass cleanly on PHP 8.2–8.5; generation never calls its decoder. | **cjpgdk Bech32 0.1.2** (MIT, 2022-03-23): passes outputs, emits 3 implicit-nullability deprecations on 8.4/8.5. **Cardano PHP Bech32 1.1.0** (Apache-2.0, 2025-01-07): passes generation cleanly, adds `ext-sodium`, broader API, and separate 8→5-bit call. Neither is rejected for a decoder-only finding. |
| SHA-256, RIPEMD-160, HMAC-SHA512, conversions | PHP facilities: require 64-bit PHP + `ext-hash`, verify algorithms/functions and output widths. Backed by M03 normative hashes and disabled-function/fault controls. | No fake duplicate runtime wrappers (same-runtime agreement is not independent algorithm math). |

**Notable candidate constraints:**

- **BitWasp license & age:** installed distribution lacks a `LICENSE` file (discussed in [upstream issue #7](https://github.com/Bit-Wasp/bech32/issues/7#issuecomment-481061186)); latest default-branch commit is from 2019 — requires downstream regression coverage if chosen.
- **Bech32 shared lineage:** Cardano explicitly credits BitWasp, and all three Bech32 packages share BIP173 lineage. Cross-codec agreement tests adapter replaceability, not independent checksum math; published BIP vectors are the independent oracle. Cardano's `ext-sodium` requirement and Apache-2.0 attribution remain mandatory even on paths that do not call sodium.
- **Other candidates (historical dispositions, not re-executed here):** `uma/secp256k1-php 0.1.2` remains M03's independent native ECC reference (deployment cost + M03 `false`/same-library limits); `stephenhill/base58` lacks Base58Check; `furqansiddiqui/base58check 0.1.5` requires `php-64bit: ^7.2`; `mattallty/base58` is an integer codec incompatible with PHP 8.

### Security and complete dependency graphs

[Advisories snapshot](advisories.json) and [Composer audit](composer-audit.json) (2026-10-21) show **zero advisories and zero abandoned packages** across all three pinned locks (older historical advisories for Paragonie ECC, Simplito, and `sodium_compat` are outside these tested ranges). Absence of advisories is not a security audit — re-audit the chosen lock at handoff.

| Isolated graph | Pinned production packages in trial lock | Trial platform requirements |
|---|---|---|
| [paragonie-bitwasp](graphs/paragonie-bitwasp/composer.lock) | `paragonie/ecc 2.6.0`, `genkgo/php-asn1 2.9.0`, `paragonie/sodium_compat 2.5.2`, `tuupola/base58 2.2.0`, `bitwasp/bech32 0.0.1` | Resolves with PHP 8.1; explicit 64-bit PHP, `gmp`, `hash`, `ctype`. |
| [simplito-cjpgdk](graphs/simplito-cjpgdk/composer.lock) | `simplito/elliptic-php 1.0.12`, `simplito/bn-php 1.1.4`, `simplito/bigint-wrapper-php 1.0.0`, `tuupola/base58 2.2.0`, `cjpgdk/bech32 0.1.2` | Resolves with PHP 8.1; explicit 64-bit PHP, `gmp`, `hash`, `ctype`. |
| [paragonie-cardano](graphs/paragonie-cardano/composer.lock) | `paragonie/ecc 2.6.0`, `genkgo/php-asn1 2.9.0`, `paragonie/sodium_compat 2.5.2`, `tuupola/base58 2.2.0`, `cardano-php/bech32 1.1.0` | Resolves with PHP 8.2; explicit 64-bit PHP, `gmp`, `hash`, `ctype`, `sodium`. |

- These are three representative graphs, not a full Cartesian product. `config.platform.php` tests resolution floors only; PHP 8.1 was not rerun (research readonly classes require PHP 8.2; production code has not yet set its own floor).
- Loaded-file SHA-256 inventories show `genkgo/php-asn1` is installed but unexecuted on the public-point path, while `sodium_compat` autoload files execute. ECC research adapters call `ctype_xdigit()`, making `ext-ctype` an adapter-owned requirement if retained. Research/dev packages and Muvon's BCMath do not become production requirements.

## Runtime assessment

- **Official PHP security support** ([supported versions](https://www.php.net/supported-versions.php), [EOL](https://www.php.net/eol.php), observed 2026-10-21): 8.1 EOL; 8.2 ends 2026-12-31; 8.3 ends 2027-12-31; 8.4 ends 2028-12-31; 8.5 ends 2029-12-31.
- **Security patches:** the [2026-10-21 PHP security release](https://www.php.net/archive/2026.php#2026-10-21-5) fixed CVE-2026-109618 and CVE-2026-109619 in **8.2.35, 8.3.36, 8.4.27, and 8.5.12**. All M05 runs use these patched images; repo setup/CI/release pins updated to 8.3.36 and 8.4.27 and passed root `composer ci` (PHPUnit 10.5.66, PHPStan 2.3.1, 1 setup test / 2 assertions — not an address-capability check). Consumer policy must require patched releases beyond Composer's minor-version floor.

| Candidate minimum | Observed feasibility | Adoption & maintenance trade-off |
|---|---|---|
| 8.2 | All 21 commands (7 × 3 graphs) pass. | Admits unknown 8.2 consumers, but short remaining security window (ends 2026-12-31). |
| **8.3 (proposed)** | All 21 commands pass; matches configured floor & M03/M04. | Longer security window than 8.2; no required operation needs >8.3. Migration impact unknown. |
| 8.4 | All 21 commands pass; `cjpgdk` emits deprecations. | Excludes 8.3 consumers without evidenced capability benefit. |
| 8.5 | All 21 commands pass; `cjpgdk` emits same 3 diagnostic categories. | Valuable verification target (longest support horizon); dev tools/CI not yet qualified on 8.5. |

Proposed production matrix **8.3/8.4/8.5** remains pending joint selection, dev-tool/CI qualification, and synchronized Composer/image/doc updates. Any later provider, transitive, or runtime change requires affected-boundary requalification.

## Executed evidence and limits

**84 offline commands passed** on Linux/amd64 64-bit PHP (21 per runtime: platform check, graph probe, M03 parser/hash/common-mode fault probes, and disabled `hash`/`hash_hmac` controls across all 3 graphs). All ordinary semantic outputs agree across runtimes, and all three graphs agree on all nine SegWit outputs.

| Runtime | Local image ID | Saved results |
|---|---|---|
| PHP 8.2.35 | `cef53200c65c4df763df679dfe01418807c60db9b18f28c1d831df8f9bea2020` | [PHP 8.2](results-php82.json) |
| PHP 8.3.36 | `ac241017cf12d530cd7ffe845dbd681168bffcd81a597467260b4864d0c9f700` | [PHP 8.3](results-php83.json) |
| PHP 8.4.27 | `08e98c2f508055b222a30114548b271f27af2c030d93839d9d1dd10bf0fc319b` | [PHP 8.4](results-php84.json) |
| PHP 8.5.12 | `72c1cdc1ac79c39dffd2237f1605f32e4a78d9b7169da3cadaa9e2425dceb252` | [PHP 8.5](results-php85.json) |

- **Probe scope ([provider-graph-probe.php](provider-graph-probe.php)):** reuses corrected M03 CKDpub consumer and M04 adapters unchanged, plus BIP32 xpub round trip, all 6 public version envelopes, BIP49 nested address, 3 BIP173/BIP84 outputs, and 6 generated differential programs (non-normative). Pinned sources live in [M00 BIP32](../M00/reviews/bitwasp-public-derivation/README.md), [BIP173 snapshot](../M00/research/provider-refresh-2026-10-02/bip-0173.mediawiki), and [M04](../M04/README.md) ([probe](../M04/codec-composition-probe.php)).
- **Cardano adapter:** delegates to `hexToByteArray()` and `encode()`; owns HRP/program/witness-v0/output checks and rejects injected conversion exceptions, wrong types/counts, non-lists, and non-int/out-of-range words.
- **Fault containment & trust limits:** all codecs reject invalid widths/HRPs and contain empty, wrong-type, uppercase, and thrown encoder faults; Tuupola also rejects bad input checksums and contains decoder faults. **Trust limits remain:** plausible wrong encoder output passes coarse runtime checks (caught only by independent qualification vectors); M03/M04 same-library classifier and mimicked invalid-point limits remain.
- **Diagnostics:** `cjpgdk` emits 3 deprecations on 8.4/8.5 plus a warning on ECC-only fault runs ([8.4](cjpgdk-php84-diagnostics.txt), [8.5](cjpgdk-php85-diagnostics.txt) — kept separate because PHP reports two different declaration lines for identical source hashes). Other graphs emit zero PHP diagnostics.
- **Scope limits:** does not rerun every M04 decoder/admission vector on every runtime or qualify production APIs, public exception containment, receiving-source semantics, or assembled CP-07/CP-10/CP-11. Research `category()` strings and legacy adapter chains are not public contracts.

## Concrete contract proposal and remaining qualification

The [retained decision map](../EXECUTION-PLAN.md#m05-resumption-checkpoint) anchors accepted semantics; [PHP-CONTRACTS.md](PHP-CONTRACTS.md) drafts concrete surfaces requiring review and downstream assignment before M06:

| Surface | Review & qualification obligation |
|---|---|
| Public request/result | Freeze immutable generic (`extendedPublicKey`, nonempty int path, validated network, explicit policy) signature and result (`PIP00010` receiving entry and account source superseded by `PIP00061` and returned to Core). |
| Integer ingress | Reject booleans, numeric strings, and integral floats **before coercion** in both strict and weak callers (callee `strict_types` alone does not prevent coercion — reproduced on PHP 8.2–8.5: weak caller passed `"7"`, `true`, `7.0` to strict `int` callee and got `7`, `1`, `7` per [PHP caller-controlled strict typing](https://www.php.net/manual/en/language.types.declarations.php#language.types.declarations.strict)). |
| Definitions | Immutable, duplicate-safe, bypass-free schema with order-independent equivalence; Signet stays test-only; `testnet` denotes encoding parameters, not authenticated chain identity. |
| Composition & execution | C1–C6 merged ([PR #59](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/59) at `06282e1`, `408/408`; C6 `1A/2A/3.1A/3.2A/3.3A/4A/4B` via [Issue #66](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/66) / [PR #67](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/67) at [`13cc593`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/13cc59393041e9806dc5a1bd6d84f74f0e7187e3), dual-model `APPROVE` at `722fcf4`, `668/668` at merge; hardened & merged via [PR #72](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/72) at [`5e134f4`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/5e134f459408571b1de39902c1492755ac91151b) to `1,328/1,328` ([Issue #70](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/70)); residual hardening merged via [PR #75](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/75) at [`add19b3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/add19b37dd7a9efcdf3bae45f2f458a1b2534226) to `1,511/1,511` ([Issue #74](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/74))); **Optimized Candidate A** internal core + 4 Canonical v1.8 guardrails agreed & merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69) ([Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) closed). Synchronized visual flows: [M05 diagram index](PHP-CONTRACTS.md#visual-counter-proofs-for-joint-review). |
| Lower capabilities | Keep only protocol-justified boundaries with replacement evidence; preserve zero-tweak identity, infinity vs. provider malfunction distinction, and explicit return meanings; no vendor leakage. |
| Failures & precedence | Freeze owned exception class/reasons, safe messages, corrected M02 stage order, and exact-index failure without partial success; [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48) / [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) (`e5b2838`) already agreed zero production telemetry, closed lazy `?SetupDiagnostic` (`INVALID_DEFINITION` only), and unified Policy P3 `ProviderBoundary` fresh rethrow (no raw vendor chains/frames). |

Four additional [language controls](PHP-CONTRACTS.md#contract-review-and-downstream-acceptance) (separate from the 84 graph commands) verify weak-caller coercion, readonly-array aliasing, scalar-leaf detachment, and `SensitiveParameter` redaction vs. erasure on PHP 8.2–8.5.

## Reproduction

Dependencies stay outside the repo. Copy each `graphs/<name>/composer.{json,lock}` to an isolated scratch dir and run `composer install --no-dev --no-plugins --no-scripts` (never `update`). Refresh advisories separately with network access via `composer audit --locked --no-dev --format=json`.

- **Images:** 8.3/8.4 extend patched [Dockerfile](../../../../Dockerfile) / [scripts/php-images.sh](../../../../scripts/php-images.sh) with [M03/Containerfile.gmp](../M03/Containerfile.gmp) (`localhost/primitives-php83-m05-gmp:latest`, `localhost/primitives-php84-m05-gmp:latest`). 8.2/8.5 build from the pinned bases below (`ext-sodium` is present in all four images; Debian packages are not snapshot-pinned, so fresh builds report their own image IDs):
  - 8.2 base: `docker.io/library/php@sha256:053cebfd4dcfabd4ce9a8b04dc03fdd9579e3ab495055316509b642eff6f74f2`
  - 8.5 base: `docker.io/library/php@sha256:390c25b2a1c451c21fcc861d6003fe9662dc2e5903d82074fb009311dd463526`

```dockerfile
ARG BASE
FROM ${BASE}
COPY --from=localhost/primitives-php83-m04-codecs:latest /usr/local/bin/composer /usr/local/bin/composer
RUN apt-get update && apt-get install -y --no-install-recommends libgmp-dev git unzip && docker-php-ext-install gmp && rm -rf /var/lib/apt/lists/*
WORKDIR /trial
```

Run once per runtime image from repo root (mounts repo/installs `:ro`, disables network, symlinks `/research` → `/trial`, checks lock bytes/source refs, asserts M03/cross-graph parity):

```sh
python3 docs/pips/PIP-0003/M05/run-graph-probes.py \
  --image localhost/primitives-php83-m05-gmp:latest \
  --installs /absolute/scratch/graphs \
  --output /absolute/scratch/results-php83
```

When comparing across runtimes, ignore only `php` and `loaded_vendor_files_sha256` per `graph_result` (`sodium_compat` loads one extra file on 8.2/8.3); compare shared-file hashes and preserve stderr diagnostics.
