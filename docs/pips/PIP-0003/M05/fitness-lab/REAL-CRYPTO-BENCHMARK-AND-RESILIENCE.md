# M05 Fitness — Real-Crypto Benchmark & Multi-Chain Resilience Evidence

> **Status — Joint Architectural Decision: Optimized Candidate A Selected ([Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) & [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48) closed; [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) merged at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69), head `51b6ef2`).**
> Recorded under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) and [Issue #48](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) to make the empirical real-crypto comparison, extended multi-chain resilience counter-proofs, independent blind double-check remediation, and zero-static-cache PHP-FPM cold-memory optimization permanently reproducible in the repository.
>
> **Scope boundary:** Does not select a production crypto/codec provider, freeze concrete public PHP class/namespace signatures, or expand PIP-0003 production delivery *(production providers and the rolling PHP runtime policy were subsequently selected separately under [Issue #50](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/50) / [PR #85](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/85) at [`68de53c`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/68de53c1804329440c22d5d8478897fc83bacf66); production remains Bitcoin `p2pkh`, `p2sh-p2wpkh`, `p2wpkh` on `mainnet`/`testnet` per [PIP00061](../../../PIP00061/PIP00061.md))*.

## 1. Real-Crypto Head-to-Head Benchmark (BitWasp vs. Candidate A vs. Candidate B vs. Bare PHP)

Executed offline in isolated read-only Podman containers (`--network=none`, `:ro`, `-d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0`, strictly sequential) on **PHP 8.3.36** (`ac241017cf12`) and **PHP 8.4.27** (`08e98c2f5080`) using [bench-real-crypto-stacks.php](bench-real-crypto-stacks.php) against the integrated optimized Candidate A and Policy P3-hardened Candidate B.

- **Pinned real provider installations (outside repo, isolated in `/tmp/m05-bench-graphs`):**
  - `bitwasp/bitcoin v1.1.0` reference checkout (`paycrypto-me-for-woocommerce`, read-only mount; matches [M00 BitWasp reference](../../M00/reviews/bitwasp-public-derivation/README.md)): **`33,292 KiB`** (`32.5 MiB`) vendor on disk.
  - [paragonie-bitwasp](../graphs/paragonie-bitwasp/composer.lock) (`paragonie/ecc 2.6.0`, `tuupola/base58 2.2.0`, `bitwasp/bech32 0.0.1`): **`5,780 KiB`** (`5.6 MiB`).
  - [paragonie-cardano](../graphs/paragonie-cardano/composer.lock) (`paragonie/ecc 2.6.0`, `tuupola/base58 2.2.0`, `cardano-php/bech32 1.1.0`): **`5,812 KiB`** (`5.7 MiB`).
  - [simplito-cjpgdk](../graphs/simplito-cjpgdk/composer.lock) (`simplito/elliptic-php 1.0.12`, `tuupola/base58 2.2.0`, `cjpgdk/bech32 0.1.2`): **`3,152 KiB`** (`3.1 MiB`).
- **Exact byte-for-byte address parity across all 6 stacks × 2 PHP versions (`BENCH_UNIQUE_ADDRESS_SETS=1`, 2-hop `[0, 0]`):**
  - `p2pkh`: `12CL4K2eVqj7hQTix7dM7CVHCkpP17Pry3` (from official BIP32 Vector 1 `xpub`)
  - `p2sh-p2wpkh`: `3GtVZYzsKF6Feikdjd4bDyPdAiyeHANY9b` (from BIP84 key material with mainnet `ypub` version bytes)
  - `p2wpkh`: `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu` (from official BIP84 `zpub`, matches published vector)

| Stack (15 iterations of 2-hop `[0, i]` derivation) | Vendor disk | Loaded PHP files (8.3 / 8.4) | Diagnostics (8.3 / 8.4) | Cold process peak (8.3 / 8.4) | Cold boot + 3 deriv. (8.3 / 8.4) | Warm setup (`µs` / `KiB`) | 2-hop `p2wpkh` median (8.3 / 8.4) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bitwasp-monolith` (`bitwasp/bitcoin v1.1.0`) | `32.5 MiB` | `128 / 127` | `12 / 62` | `5,993.7 / 6,056.9 KiB` | `239.31 / 245.61 ms` | n/a | `70.055 / 72.867 ms` |
| `bare-paragonie-bw` (zero composition engine) | `5.6 MiB` | `43 / 42` | `0 / 0` | `1,892.7 / 1,903.7 KiB` | `238.45 / 240.34 ms` | `0 / 0` | `76.665 / 73.429 ms` |
| `cand-a-paragonie-bw` (Candidate A, optimized) | `5.6 MiB` | `45 / 44` | `0 / 0` | `3,324.7 / 3,348.9 KiB` | `242.70 / 248.94 ms` | `808.90–822.44 µs` / **`36.2 KiB`** | `72.817 / 75.392 ms` |
| `cand-b-paragonie-bw` (Candidate B) | `5.6 MiB` | `46 / 45` | `0 / 0` | `3,457.4 / 3,549.0 KiB` | `237.21 / 239.20 ms` | `460.25–475.29 µs` / `72.7–72.8 KiB` | `71.892 / 72.678 ms` |
| `cand-a-paragonie-crd` (Candidate A + Cardano) | `5.7 MiB` | `45 / 44` | `0 / 0` | `3,286.7 / 3,373.2 KiB` | `250.75 / 242.25 ms` | `795.14–823.65 µs` / **`36.2 KiB`** | `72.857 / 72.748 ms` |
| `cand-a-simplito-cj` (Candidate A + Simplito) | `3.1 MiB` | `31 / 31` | `0 / 3` | `3,121.6 / 3,219.2 KiB` | `35.64 / 33.67 ms` | `723.67–735.08 µs` / **`36.2 KiB`** | `4.937 / 4.879 ms` |

**Key quantitative & methodological observations:**

- **Engine dispatch overhead under real crypto:** Candidate A lab-double 2-hop dispatch (`~31 µs`) represents **`0.04%`** of real Paragonie ECC derivation time (`~72–75 ms`) and **`0.6%`** of real Simplito Elliptic-PHP derivation time (`~4.9 ms`). Candidate A vs. Candidate B runtime delta (`~17 µs`) is **`0.02%–0.35%`** of real derivation time.
- **Process footprint vs. BitWasp monolith:** Candidate A + M05 graphs use **`-44%` to `-48%` less process peak RAM** (`3.1–3.3 MiB` vs. `6.0–6.1 MiB`), **`5.8x–10.6x` smaller vendor disk footprint**, **`2.8x–4.1x` fewer loaded PHP files**, and **`0` PHP diagnostics** on Paragonie graphs (vs. `12` / `62` diagnostics in BitWasp v1.1.0).
- **Warm setup memory after optimization:** Optimized Candidate A warm setup drops from `90.6 KiB` to **`36.2 KiB`** — **half** of Candidate B's `72.7–72.8 KiB` — while keeping identical runtime parity across all 6 stacks.
- **Methodological transparency (independent double-check Finding 3):** `RealBase58Tuupola::decode()` performs both checked and raw decode to preserve all 4 extended-key version bytes (`~1.1 ms` / `~1.5%` on Paragonie stacks, slightly favoring BitWasp); Tuupola encoder caching (`< 0.5%`) and BitWasp serializer re-instantiation (`~0.2 ms` / `~0.3%`) are noise-level. In the lab, `candidate-b-minimal-seams.php` imports `protocol-core-candidate-a.php` and `protocol-packs-fitness.php` for shared value types (`46` loaded files vs. `45`), explaining why its total process peak slightly exceeds `cand-a-paragonie-bw`.

## 2. Multi-Chain Resilience Matrix on Unmodified Optimized Candidate A Core (`0` Core Edits)

Executed offline in sequential Podman across **PHP 8.3.36**, **PHP 8.4.27**, and **PHP 8.5.12** (`72c1cdc1ac79`) with **`0` bytes of stderr**, **`0` budget crossings across ALL 6 families (both warm AND cold without static pack caching)**, and identical byte peaks across all three runtimes via [probe-fitness-multichain.php](probe-fitness-multichain.php) (`36/36`) and [probe-fitness-candidates.php](../probe-fitness-candidates.php) (`456/456`). Single-shot PHP 8.3.36 timings and exact byte peaks from `probe-fitness-multichain.php`:

| Protocol family (exploratory counter-proof) | Routes | Security tier | Core edits | Warm setup (`µs` / `KiB`) | Cold setup (`µs` / `KiB`, zero statics) | Verified resilience property |
|---|---:|---|---:|---:|---:|---|
| Bitcoin M07 (`p2pkh`/`p2sh-p2wpkh`/`p2wpkh`) | 6 | `PUBLIC_ONLY` | `0` | `693.86 µs` / `36.24 KiB` (`37,112 B`) | `907.51 µs` / `48.63 KiB` (`49,800 B`) | Byte-identical to BitWasp v1.1.0 & BIP84 on real crypto |
| Bitcoin + Taproot (BIP86) | 8 | `PUBLIC_ONLY` | `0` | `799.02 µs` / `37.13 KiB` (`38,024 B`) | `1,420.40 µs` / `50.34 KiB` (`51,544 B`) | Zero `hash160` on `p2tr`; Bech32m v1 terminal |
| Bitcoin Cash (CashAddr) | 2 | `PUBLIC_ONLY` | `0` | `280.32 µs` / `23.42 KiB` (`23,984 B`) | `418.10 µs` / `30.53 KiB` (`31,264 B`) | Reuses standard-neutral BIP32 + `hash160`; forks only at terminal |
| Monero XMR (`standard`/`integrated`/`subaddress`) | 6 | `VIEW_ONLY` | `0` | `474.84 µs` / `31.98 KiB` (`32,752 B`) | `649.74 µs` / `43.01 KiB` (`44,040 B`) | Diamond fan-out/fan-in DAG, multi-output, `CP-09` leak blocked |
| EVM 4-chain (`ethereum`/`polygon`/`arbitrum`/`base`) + Tron (`0x41`) | 5 | `PUBLIC_ONLY` | `0` | `327.92 µs` / `26.46 KiB` (`27,096 B`) | `454.16 µs` / `37.96 KiB` (`38,872 B`) | 4 EVM chains share 1 verified template with distinct `chainId`; Tron reuses standard-neutral BIP32 + Keccak256 + Base58Check (`0` `Bitcoin*` symbols) |
| Solana (`solana-mainnet`/`solana-devnet`, Ed25519 + raw Base58) | 2 | `PUBLIC_ONLY` | `0` | `64.47 µs` / `10.31 KiB` (`10,560 B`) | `129.05 µs` / `15.59 KiB` (`15,960 B`) | Zero BIP32, secp256k1, or `hash160` |
| Solana SLIP-0010 hardened (`CP-09` gate control) | 1 | `SECRET` | `0` | — | — | `SECRET` in `PUBLIC_ONLY` pack rejected (`security-tier-violation`); raw `seed` to Base58 rejected (`sensitivity-leak`); explicit `SECRET` pack behind `clearsSensitivity: true` succeeds with `0` seed echo |

## 3. Independent Blind Double-Check & PHP-FPM Cold-Memory Optimization (`-73.6%`, Zero Static Vars)

An independent blind cross-model double-check (`opencode-go/deepseek-v4.1-flash#max`) audited `e5e86d3` and reported **8 findings** (2 Blocking, 5 Non-blocking, 1 Insight) — most critically pointing to [PIP00061.md](../../../PIP00061/PIP00061.md) (shared-nothing PHP-FPM / WooCommerce resets userland `static` variables on every HTTP request, making cross-request static pack caching invalid for per-request cold memory budgets).

Following joint maintainer agreement to keep Candidate A and solve cold setup genuinely without shortcuts, a joint cross-model optimization pass eliminated **`-73.6%`** of cold setup peak memory on Bitcoin M07 6 routes (**`194,568 B -> 51,352 B` = `50.15 KiB`**, **zero static variables**, beating Candidate B's `75,360 B` cold peak by `24.0 KiB`) across 200-sample interleaved runs in [probe-fitness-candidates.php](../probe-fitness-candidates.php):

| Optimization in [protocol-core-candidate-a.php](protocol-core-candidate-a.php) | Mechanism | Verified effect & invariant preserved |
|---|---|---|
| **O1 — Reference-aware `detachIfAliased()`** | Uses `ReflectionReference::fromArrayElement()` + `&$copied` flag + `ReflectionReference::getId()` cycle/depth guard (`depth <= 256`) on `ProtocolPack` flows and `EnvironmentCheck::__construct()`. | Cuts constant-array flow detachment from `32,104 B` to **`0 B`** while still deep-copying any `&`-aliased subtree and rejecting cyclic/excessively deep arrays (`INVALID_DEFINITION`). |
| **O2 — In-place `VerifiedFlowCatalogue`** | Validates flows and streams exact `F-2` SHA-256 catalogue digest directly in place over `ProtocolPack` definitions without duplicating normalized intermediate flow-AST arrays. | Preserves exact `F-2` order-sensitive digest collision resistance and every C2/C3/C5 validation check while eliminating transient AST copies. |
| **O3 — Packed 4-tuple node IR & compact origin strings** | Replaces per-node wrapper objects + shadow inspection AST with packed 4-element node tuples `[$nodeKey, $capId, $inList, $paramList]` and compact encoded origin strings (`i<port>`, `p<port>`, `o<nodeKey>\0<outPort>`, `f<base>\0<field>`) shared directly by `DirectFrameExecutor` and `inspect()`/`inspectRoute()`. | Cuts both peak and retained setup memory (`66,424 B -> 30,232 B` cold retained on M07 6r) while preserving single-source-of-truth `2A` inspection and `F-4` template-cache limit enforcement. |
| **O4 — Zero-copy callable & canonical type-map validation** | Validates `[Class, 'method']` callables without allocating `Closure::fromCallable()` wrappers (`validateCallable()`) and deduplicates allowed type maps (`canonicalAllowedTypeMap()`). | Retains `0` closures in `RuntimeCapability`, preserves strict callable validation, and avoids redundant per-port array allocations. |

**All 8 independent double-check findings resolved and regression-tested in [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) (`51b6ef2` / merged [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69)):**

1. **PHP-FPM static reset (Blocking):** Cold setup now passes `< 128 KiB` with `0` static variables across all 6 families (`15.59–51.93 KiB` cold peak; `crossings: []` on all 11 modes in `probe-fitness-candidates.php`).
2. **Table drift (Blocking):** Every table in this document and [fitness-lab/README.md](README.md) is reconciled 1:1 from freshly executed PHP 8.3.36 / 8.4.27 / 8.5.12 probe outputs.
3. **Real-crypto benchmark methodology (Non-blocking):** Documented explicitly in Section 1 above.
4. **Duplicate `detachIfAliased()` & cycle/depth DoS (Non-blocking):** Single canonical cycle/depth-guarded implementation in `protocol-core-candidate-a.php`; duplicate removed from `probe-fitness-multichain.php`; cyclic array regression test passes.
5. **EVM/Tron pack coupling to `Bitcoin*` types (Non-blocking):** Extracted standard-neutral `ExtendedPublicKeyRequest`, `ExtendedPublicNode`, `Bip32PackOps`, `HashPackOps`, `standardSharedCapabilities()`, and `standardSharedProjections()` in [protocol-packs-fitness.php](protocol-packs-fitness.php); mechanical check verifies `0` `Bitcoin*` symbols in EVM/Tron pack code.
6. **Candidate B raw `throw $e;` frame leak & `MALFORMED_INPUT` swallowing (Non-blocking):** Unified Policy P3 `ProviderBoundary::call()` applied across both Candidate A packs and [candidate-b-minimal-seams.php](candidate-b-minimal-seams.php); `DirectFrameExecutor` rejects runtime `INVALID_DEFINITION`; verified under `-d zend.exception_ignore_args=0`.
7. **`EnvironmentCheck` array reference aliasing (Non-blocking):** Detached via `detachDataDeep()` inside `EnvironmentCheck::__construct()`; mutation regression test passes.
8. **`SecurityTier` scope alignment (Insight):** Recorded as Guardrail #2 below (PIP-0003 `src/` declares only `PUBLIC_ONLY`).

## 4. Agreed Canonical v1.8 Guardrails & Issue #48 Boundary Invariants

Jointly adopted for Candidate A production carry-forward into M05 freeze and M06+ ([PHP-CONTRACTS.md](../PHP-CONTRACTS.md#issue-69-joint-architectural-decision--optimized-candidate-a-core)):

1. **Internal engine behind typed public facades (`CP-01`, `CP-12`, `§22`, `§37`):** Candidate A's composition core stays package-internal behind strongly typed PIP-owned public facades (for PIP-0003: Bitcoin `derivePublic(...): PublicAddressResult` only — never exposing an untyped `execute(..., mixed $request): mixed` all-blockchain framework, and never shipping EVM/Tron/Solana/Monero/Taproot/CashAddr packs in PIP-0003 `src/`).
2. **`CP-09` hard `PUBLIC_ONLY`-only `SecurityTier` in PIP-0003 `src/` (`§15`, `CP-09`, `CP-12`):** PIP-0003 production `src/` declares only `PUBLIC_ONLY` (omitting anticipatory `VIEW_ONLY`, `SECRET`, and `clearsSensitivity` until a future approved PIP widens the security surface).
3. **Standard-neutral naming for shared capabilities & DTOs (`CP-02`, `§17`, `§35.13`):** Shared capabilities and DTOs (`Bip32PackOps`, `HashPackOps`, `ExtendedPublicKeyRequest`, `ExtendedPublicNode`) live outside `Bitcoin*`-named classes so future EVM/Tron packs reuse them without Bitcoin coupling; only Bitcoin-specific policies and SLIP-132 tables live in the Bitcoin layer.
4. **PHP-FPM cold per-request budget (`< 128 KiB`, zero static caching) & Issue #48 boundary invariants:** Cold setup stays `< 128 KiB` with zero static caching; production ships zero telemetry/logs/metrics/tracing (excluding C6 lab `?$log`); `CoreException::$setupDiagnostic` carries a closed, bounded, validated, non-serializable, lazy `?SetupDiagnostic` strictly on `INVALID_DEFINITION` (`null` on all runtime errors); unified Policy P3 `ProviderBoundary` enforces allowlisted fresh rethrow across all adapter boundaries without leaking inner vendor stack frames or arguments.

## 5. Reproduction Commands

```sh
# 1. Multi-chain resilience, CP-09, Policy P3, SetupDiagnostic & cold/warm 6-family check (no external vendor installs needed)
for v in 83 84 85; do
  podman run --rm --network=none -v "$PWD:/repo:ro" "localhost/primitives-php${v}-m05-gmp:latest" \
    php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0 \
    /repo/docs/pips/PIP-0003/M05/fitness-lab/probe-fitness-multichain.php
done

# 2. Comparative candidate suite (456/456 checks, 0 crossings across all 11 cold & warm modes) + breaks (29/29)
for v in 83 84 85; do
  podman run --rm --network=none -v "$PWD:/repo:ro" "localhost/primitives-php${v}-m05-gmp:latest" \
    php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0 \
    /repo/docs/pips/PIP-0003/M05/probe-fitness-candidates.php
  podman run --rm --network=none -v "$PWD:/repo:ro" "localhost/primitives-php${v}-m05-gmp:latest" \
    php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0 \
    /repo/docs/pips/PIP-0003/M05/probe-fitness-breaks.php
done

# 3. Real-crypto head-to-head benchmark (install pinned M05 graphs into /tmp/m05-bench-graphs first, never modify repo composer.lock)
podman run --rm --network=none \
  -v "$PWD:/repo:ro" \
  -v "/tmp/m05-bench-graphs/paragonie-bitwasp/vendor:/vendor_host:ro" \
  localhost/primitives-php83-m05-gmp:latest \
  php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 \
  /repo/docs/pips/PIP-0003/M05/fitness-lab/bench-real-crypto-stacks.php cand-a-paragonie-bw /vendor_host/autoload.php 15
```
