# M05 Fitness — Real-Crypto Benchmark & Multi-Chain Resilience Evidence

> **Status — Pre-Decision Evidence (Pending Independent Blind Double-Check & Joint Freeze).**
> Recorded under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) on top of `main@00443af` to make empirical real-crypto comparisons and extended multi-chain resilience counter-proofs permanently reproducible in the repository. **Does not freeze Candidate A, select a production provider, or expand PIP-0003 production delivery** (production remains Bitcoin `p2pkh`, `p2sh-p2wpkh`, `p2wpkh` on `mainnet`/`testnet` per [PIP00061](../../../PIP00061/PIP00061.md)).

## 1. Real-Crypto Head-to-Head Benchmark (BitWasp vs. Candidate A vs. Candidate B vs. Bare PHP)

Executed offline in isolated read-only Podman containers (`--network=none`, `:ro`, `-d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0`, strictly sequential) on **PHP 8.3.36** (`ac241017cf12`) and **PHP 8.4.27** (`08e98c2f5080`) using [bench-real-crypto-stacks.php](bench-real-crypto-stacks.php).

- **Pinned real provider installations (outside repo, isolated in `/tmp`):**
  - `bitwasp/bitcoin v1.1.0` reference checkout (`paycrypto-me-for-woocommerce`, read-only mount; matches [M00 BitWasp reference](../../M00/reviews/bitwasp-public-derivation/README.md)): **`33,292 KiB`** (`32.5 MiB`) vendor on disk.
  - [paragonie-bitwasp](../graphs/paragonie-bitwasp/composer.lock) (`paragonie/ecc 2.6.0`, `tuupola/base58 2.2.0`, `bitwasp/bech32 0.0.1`): **`5,780 KiB`** (`5.6 MiB`).
  - [paragonie-cardano](../graphs/paragonie-cardano/composer.lock) (`paragonie/ecc 2.6.0`, `tuupola/base58 2.2.0`, `cardano-php/bech32 1.1.0`): **`5,812 KiB`** (`5.7 MiB`).
  - [simplito-cjpgdk](../graphs/simplito-cjpgdk/composer.lock) (`simplito/elliptic-php 1.0.12`, `tuupola/base58 2.2.0`, `cjpgdk/bech32 0.1.2`): **`3,152 KiB`** (`3.1 MiB`).
- **Exact byte-for-byte address parity across all 6 stacks × 2 PHP versions (`UNIQUE_ADDRESS_SETS=1`, 2-hop `[0, 0]`):**
  - `p2pkh`: `12CL4K2eVqj7hQTix7dM7CVHCkpP17Pry3` (from official BIP32 Vector 1 `xpub`)
  - `p2sh-p2wpkh`: `3GtVZYzsKF6Feikdjd4bDyPdAiyeHANY9b` (from BIP84 key material with mainnet `ypub` version bytes)
  - `p2wpkh`: `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu` (from official BIP84 `zpub`, matches published vector)

| Stack (15 iterations of 2-hop `[0, i]` derivation) | Vendor disk | Loaded PHP files (8.3 / 8.4) | Diagnostics (8.3 / 8.4) | Cold process peak (8.3 / 8.4) | Cold boot + 3 deriv. (8.3 / 8.4) | Warm setup (`µs` / `KiB`) | 2-hop `p2wpkh` median (8.3 / 8.4) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bitwasp-monolith` (`bitwasp/bitcoin v1.1.0`) | `32.5 MiB` | `128 / 127` | `12 / 62` | `5,987.5 / 6,054.4 KiB` | `240.9 / 240.9 ms` | n/a | `71.24 / 71.55 ms` |
| `bare-paragonie-bw` (zero composition engine) | `5.6 MiB` | `43 / 42` | `0 / 0` | `1,886.6 / 1,901.1 KiB` | `228.2 / 249.5 ms` | `0 / 0` | `71.09 / 73.74 ms` |
| `cand-a-paragonie-bw` (Candidate A) | `5.6 MiB` | `45 / 44` | `0 / 0` | `3,154.1 / 3,214.1 KiB` | `237.1 / 236.4 ms` | `738–800 µs` / `90.6 KiB` | `69.71 / 72.66 ms` |
| `cand-b-paragonie-bw` (Candidate B) | `5.6 MiB` | `46 / 45` | `0 / 0` | `3,331.9 / 3,372.6 KiB` | `232.2 / 240.6 ms` | `359–376 µs` / `76.5 KiB` | `68.47 / 75.86 ms` |
| `cand-a-paragonie-crd` (Candidate A + Cardano) | `5.7 MiB` | `45 / 44` | `0 / 0` | `3,273.8 / 3,293.9 KiB` | `234.5 / 257.7 ms` | `734–777 µs` / `90.6 KiB` | `71.09 / 72.29 ms` |
| `cand-a-simplito-cj` (Candidate A + Simplito) | `3.1 MiB` | `31 / 31` | `0 / 3` | `3,109.2 / 3,141.5 KiB` | `41.9 / 34.8 ms` | `652–721 µs` / `90.6 KiB` | `4.83 / 5.06 ms` |

**Key quantitative observations:**

- **Engine dispatch overhead under real crypto:** Candidate A lab-double 2-hop dispatch (`~31 µs`) represents **`0.04%`** of real Paragonie ECC derivation time (`~70 ms`) and **`0.6%`** of real Simplito Elliptic-PHP derivation time (`~4.8–5.1 ms`). Candidate A vs. Candidate B runtime delta (`~17 µs`) is **`0.02%–0.35%`** of real derivation time.
- **Process footprint vs. BitWasp monolith:** Candidate A + M05 graphs use **`-47%` less process peak RAM** (`3.1–3.2 MiB` vs. `5.9–6.0 MiB`), **`5.8x–10.6x` smaller vendor disk footprint**, **`2.8x–4.1x` fewer loaded PHP files**, and **`0` PHP diagnostics** (on Paragonie graphs, vs. `12` / `62` diagnostics in BitWasp v1.1.0).
- **Methodological note on `cand-b-paragonie-bw` cold process peak:** In the research lab, `candidate-b-minimal-seams.php` imports `protocol-core-candidate-a.php` and `protocol-packs-fitness.php` for shared value types (`46` loaded files vs. `45`), explaining why its total cold process peak (`3,332 KiB`) slightly exceeded `cand-a-paragonie-bw` (`3,154 KiB`). Isolated warm setup delta (`90.6 KiB` vs. `76.5 KiB` = `+14.1 KiB`) is `< 0.5%` of a single PHP process's real-crypto baseline.

## 2. Multi-Chain Resilience Matrix on Unmodified Candidate A Core (`0` Core Edits)

Executed offline in sequential Podman across **PHP 8.3.36**, **PHP 8.4.27**, and **PHP 8.5.12** (`72c1cdc1ac79`) with **`0` bytes of stderr** and identical structural output across all three runtimes via [probe-fitness-multichain.php](probe-fitness-multichain.php) and [probe-fitness-candidates.php](../probe-fitness-candidates.php):

| Protocol family (exploratory counter-proof) | Routes | Security tier | Core edits | Warm setup (`µs` / `KiB`) | Cold setup (`µs` / `KiB`) | Verified resilience property |
|---|---:|---|---:|---:|---:|---|
| Bitcoin M07 (`p2pkh`/`p2sh-p2wpkh`/`p2wpkh`) | 6 | `PUBLIC_ONLY` | `0` | `693 µs` / `90.6 KiB` | `871 µs` / `187.5 KiB` | Byte-identical to BitWasp v1.1.0 & BIP84 on real crypto |
| Bitcoin + Taproot (BIP86) | 8 | `PUBLIC_ONLY` | `0` | `838 µs` / `106.5 KiB` | `1,080 µs` / `226.0 KiB` | Zero `hash160` on `p2tr`; Bech32m v1 terminal |
| Bitcoin Cash (CashAddr) | 2 | `PUBLIC_ONLY` | `0` | `286 µs` / `52.4 KiB` | `460 µs` / `119.6 KiB` | Reuses BIP32 + `hash160`; forks only at terminal |
| Monero XMR (`standard`/`integrated`/`subaddress`) | 6 | `VIEW_ONLY` | `0` | `488 µs` / `83.8 KiB` | `697 µs` / `174.9 KiB` | Diamond fan-out/fan-in DAG, multi-output, `CP-09` leak blocked |
| EVM 4-chain (`ethereum`/`polygon`/`arbitrum`/`base`) + Tron (`0x41`) | 5 | `PUBLIC_ONLY` | `0` | `359 µs` / `57.1 KiB` | `677 µs` / `123.9 KiB` | 4 EVM chains share 1 verified template with distinct `chainId`; Tron reuses BIP32 + Keccak256 + Base58Check |
| Solana (`solana-mainnet`/`solana-devnet`, Ed25519 + raw Base58) | 2 | `PUBLIC_ONLY` | `0` | `89 µs` / `16.5 KiB` | `146 µs` / `35.2 KiB` | Zero BIP32, secp256k1, or `hash160` |
| Solana SLIP-0010 hardened (`CP-09` gate control) | 1 | `SECRET` | `0` | — | — | `SECRET` in `PUBLIC_ONLY` pack rejected (`security-tier-violation`); raw `seed` to Base58 rejected (`sensitivity-leak`); explicit `SECRET` pack behind `clearsSensitivity: true` succeeds with `0` seed echo |

## 3. Cold Setup Memory Decomposition & `detachIfAliased()` Finding

Stage profiling of `buildBitcoinM07Pack()` + `ProtocolAssembly::fromPack()` explains why Candidate A's cold build (`192,024 B` / `187.5 KiB`) exceeds `128 KiB` while warm `fromPack()` stays at `92,744 B` (`90.6 KiB`):

- `bitcoinM07Flows()` is an interned PHP constant array literal (`216 B`).
- `detachDataDeep($flows)` in `ProtocolPack::__construct()` currently de-interns that constant literal into **`37,272 B` (`36.4 KiB`)** of heap copies. Replacing unconditional deep-cloning with reference-aware `detachIfAliased()` (using `ReflectionReference::fromArrayElement()` + `&$copied` flag, verified in [probe-fitness-multichain.php](probe-fitness-multichain.php)) cuts constant-flow allocation to **`32 B`** (`-36.4 KiB`) while still copying and blocking mutation on deeply nested `&`-aliased arrays.
- The remaining **`~62 KiB`** of `buildBitcoinM07Pack()` (`99,280 B` total) is the `ProtocolPack` descriptor object graph (`10` `CapabilityDescriptor`, `3` `ContractSpec`, `2` `ProtocolNetworkDefinition`, `6` `RouteSpec`), so cold `buildPack()` + `fromPack()` stays **`~151 KiB > 128 KiB`** even with `detachIfAliased()`. Therefore, **static-caching shipped immutable `ProtocolPack`s once per process** is an explicit operational property of Candidate A (`fromPack()` warm peak `90.6 KiB < 128 KiB`).

## 4. Canonical v1.8 Audit (`CP-01`–`CP-12`) & Proposed Guardrails for Joint Decision

Cross-checking Candidate A against [Primitives Canonical v1.8](../../../../canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md) and [Issue #48 empirical findings](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/48#issuecomment-8158148675) identified four required guardrails if Candidate A is selected:

1. **Internal engine behind typed public facades (`CP-01`, `CP-12`, `§22`, `§37`):** Candidate A's composition core stays package-internal behind strongly typed PIP-owned public facades (for PIP-0003: Bitcoin `derivePublic(...): PublicAddressResult` only — never exposing an untyped `execute(..., mixed $request): mixed` all-blockchain framework, and never shipping EVM/Tron/Solana/Monero/Taproot/CashAddr packs in PIP-0003 `src/`).
2. **`CP-09` hard `PUBLIC_ONLY` ceiling in PIP-0003 (`§15`, `CP-09`):** `SecurityTier` acts strictly as a structural lock pinned to `PUBLIC_ONLY` in PIP-0003 `src/` (zero `VIEW_ONLY`/`SECRET` capabilities admitted without a future approved PIP).
3. **Standard-based naming for shared capabilities (`CP-02`, `§17`, `§35.13`):** Shared capabilities (`Bip32`, `Secp256k1`, `Hash160`, `Base58Check`, `Bech32`) must be named by protocol standard/responsibility rather than `Bitcoin*` so future EVM/Tron packs do not import Bitcoin-named classes; only Bitcoin-specific policies and SLIP-132 tables live in the Bitcoin layer.
4. **Transparent budget & Issue #48 boundary invariants:** Document static-cached shipped `ProtocolPack`s (`warm < 128 KiB`), apply `detachIfAliased()`, and enforce the two Issue #48 agreed invariants (`?SetupDiagnostic` lazy/validated/bounded strictly on `INVALID_DEFINITION` only, and Policy P3 *Boundary-Allowlisted Fresh Rethrow* at all adapter boundaries).

## 5. Reproduction Commands

```sh
# 1. Multi-chain resilience & CP-09 counter-proof (no external vendor installs needed)
for v in 83 84 85; do
  podman run --rm --network=none -v "$PWD:/repo:ro" "localhost/primitives-php${v}-m05-gmp:latest" \
    php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0 \
    /repo/docs/pips/PIP-0003/M05/fitness-lab/probe-fitness-multichain.php
done

# 2. Real-crypto head-to-head benchmark (install pinned M05 graphs into /tmp/m05-bench-graphs first, never modify repo composer.lock)
podman run --rm --network=none \
  -v "$PWD:/repo:ro" \
  -v "/tmp/m05-bench-graphs/paragonie-bitwasp/vendor:/vendor_host:ro" \
  localhost/primitives-php83-m05-gmp:latest \
  php -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 \
  /repo/docs/pips/PIP-0003/M05/fitness-lab/bench-real-crypto-stacks.php cand-a-paragonie-bw /vendor_host/autoload.php 15
```
