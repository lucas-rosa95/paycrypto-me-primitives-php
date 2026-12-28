# M05 Architectural Fitness Laboratory — Visual Models and Guide

> **Joint Architectural Decision — Optimized Candidate A Selected ([Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) closed, [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) merged at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69)).**
> Candidates A and B were evaluated under [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69) (initial guide via [PR #71](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/71) at [`6e049c3`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/6e049c305ee45185f0c6f69fe6c3728b763df96e); real-crypto benchmark, multi-chain resilience, independent blind double-check remediation, and zero-static-cache cold-memory optimization merged via [PR #83](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/83) at [`e5b2838`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/e5b283819746048eca28dc7607b8e4ec7c73da69), head `51b6ef2`, recorded in [REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md) and [PHP-CONTRACTS.md](../PHP-CONTRACTS.md#issue-69-joint-architectural-decision--optimized-candidate-a-core)). **Optimized Candidate A is jointly selected** as the internal composition core behind typed public facades; Candidate B is retained as the historical lean-scope comparison baseline. Production PIP-0003 scope remains unchanged: stateless generic public-only derivation of `p2pkh`, `p2sh-p2wpkh`, and `p2wpkh` on `mainnet`/`testnet` per [PIP00061](../../../PIP00061/PIP00061.md) — Taproot, CashAddr, Monero, EVM, Tron, Solana, and `VIEW_ONLY`/`SECRET` tier experiments below are **fitness counter-proofs only**, not admitted PIP-0003 production policies.
>
> **Laboratory doubles only:** provider contracts are deterministic test doubles; this lab implements **zero** cryptographic algorithms and **zero** standardized codecs (`diagram-artifacts` / implementation boundary rules apply).

## How to read the visual models

- **Editable authority:** each diagram's `.mmd` file is the authoritative source; `.svg` (native text, no `foreignObject`) and `.png` are generated exports via the `mermaid` MCP and `export_artifacts.py`.
- **Arrow key:** solid arrows inside a DAG or pipeline show data/execution flow from producer to consumer (or step order in a setup pipeline). In comparison and component bands, boxes inside a row are parallel members/candidates; band links between subgraphs connect containers, and `~~~` invisible layout links only stack bands (no drawn arrow).
- **Status precedence:** textual status banners and governing contracts win over colors. Amber boxes mark open candidates, view-tier inputs, or open limits; blue boxes mark core contracts/checks; green boxes mark verified outputs or sensitivity-cleared outputs; red boxes mark observed breaks, rejected mutations, or failure gates.
- **Reading path** (repo root: `/`):

| File / record | Role in this lab | Question it answers |
|---|---|---|
| [protocol-core-candidate-a.php](protocol-core-candidate-a.php) | Candidate A protocol-agnostic core (`SecurityTier`, `AssemblyLimits`, `LineageFact`, `ProtocolPack`, `VerifiedFlowCatalogue`, `BoundRoute`, `ProtocolAssembly`, `DirectFrameExecutor`) | How can one protocol-neutral engine enforce types, origins, tiers, limits, and budgets? |
| [protocol-packs-fitness.php](protocol-packs-fitness.php) | `7` pack builders (`4` primary `ProtocolPack` builders in table below + `3` negative/multi-output control builders listed in Section 3), provider interfaces/doubles, `MoneroPackOps` | How do Bitcoin M07, Taproot, BCH CashAddr, and Monero XMR run on one core without duplicating engines? |
| [candidate-b-minimal-seams.php](candidate-b-minimal-seams.php) | Candidate B `BitcoinPublicAddressAssembly` and Bitcoin-scoped immutable definitions | How does a lean Bitcoin-only engine fix memory and `@internal` seams without a generic pack core? |
| [weak-caller-fitness.php](weak-caller-fitness.php) | Real `declare(strict_types=0)` weak-caller wrappers (`F3` replay, zero `eval()`) | Do coercion and trace redaction hold from weak PHP callers? |
| [probe-fitness-breaks.php](../probe-fitness-breaks.php) | Destructive counter-proofs against **unmodified** C1–C6 (`29/29` breaks) | Where does the current C1–C6 lab architecture break under extensibility, tier, memory, and `@internal` pressure? |
| [probe-fitness-candidates.php](../probe-fitness-candidates.php) | Comparative candidate verification (`456/456` checks) and benchmarks | What passes, what budgets hold, and which limits remain open? |
| [probe-fitness-multichain.php](probe-fitness-multichain.php) · [bench-real-crypto-stacks.php](bench-real-crypto-stacks.php) · [REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md) | Extended multi-chain resilience counter-proofs (EVM 4-chain + Tron, Solana + SLIP-0010 `CP-09`) and real-crypto benchmark vs. BitWasp v1.1.0 & bare PHP | Does Candidate A hold against real crypto costs and radically different protocol families without core edits? |
| [PHP-CONTRACTS.md](../PHP-CONTRACTS.md) · [M05 README](../README.md) | Owning composition and M05 assessment records | What is agreed and merged on C1–C6 vs. exploratory fitness? |

---

## 1. Why fitness was run — 7 fault lines against unmodified C1–C6 (`29/29` breaks)

Live counter-proof summary (`counts_by_group`): `B-F1: 6`, `B-F2: 3`, `B-F3: 2`, `B-F4: 8`, `B-F5: 3`, `B-F6: 1` (+ stage profile), `B-F7: 6` — total **`29/29`** on PHP 8.3.36 and 8.4.27 with `0` stderr. Full empirical write-up: [Issue #69 evidence comment](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69#issuecomment-7878569021).

![Seven fault lines B-F1 through B-F7 breaking unmodified C1–C6](diagrams/fitness-c1-c6-fault-lines.png)

*Sources: [MMD](diagrams/fitness-c1-c6-fault-lines.mmd) · [SVG](diagrams/fitness-c1-c6-fault-lines.svg) · [PNG](diagrams/fitness-c1-c6-fault-lines.png). Rows are independent fault lines (`seam → observed symptom → reproduced check count`), not sequential stages. `B-F6` carries `1` pass/fail check plus the stage memory profile (`8`-route peak `149,880 B` crossing `128 KiB` by `+22,808 B`).*

## 2. Candidate A — protocol-agnostic core plus pluggable `ProtocolPack`s

![Candidate A architecture: 4 Protocol Packs on one protocol-agnostic core](diagrams/fitness-candidate-a-packs.png)

*Sources: [MMD](diagrams/fitness-candidate-a-packs.mmd) · [SVG](diagrams/fitness-candidate-a-packs.svg) · [PNG](diagrams/fitness-candidate-a-packs.png). Solid band-to-band links show dependency direction (packs declare contracts/flows for the shared core; core executes and inspects them). Boxes inside a band are parallel components, not sequential steps.*

| Pack builder in [protocol-packs-fitness.php](protocol-packs-fitness.php) | Routes and networks | Pack `maxSecurityTier` | What the pack adds on the shared core |
|---|---|---|---|
| `buildBitcoinM07Pack()` | `6` routes (`mainnet`/`testnet` × `p2pkh`/`p2sh-p2wpkh`/`p2wpkh`) | `PUBLIC_ONLY` | Exact byte-for-byte result parity with C6 (verified in `candidate_a_bitcoin_m07` / `candidate_b_parity`). |
| `buildBitcoinM07TaprootPack()` | `8` routes (M07 6 + Taproot `mainnet`/`testnet`) | `PUBLIC_ONLY` | `taproot-output-key` owned construction + `bech32m-v1-encode`; zero `hash160` on `p2tr`. |
| `buildBchCashAddrPack()` | `2` routes | `PUBLIC_ONLY` | Reuses Bitcoin admission/CKD/`hash160` directly; adds CashAddr terminal boundary. |
| `buildMoneroXmrPack()` | `6` heterogeneous routes (`xmr-mainnet`/`xmr-stagenet` × `standard`/`integrated`/`subaddress`) | `VIEW_ONLY` | 3 heterogeneous contracts, multi-input/multi-output semantics, `keccak256` + `monero-base58-encode` composition. |

Core invariants verified by `probe-fitness-candidates.php`:

- `core_purity` (`2` checks): Candidate A core file contains **`0` forbidden protocol symbols** (packs hold protocol semantics).
- Static method callables in packs: pack capability handlers/validators use `[Class, 'method']` array callables rather than closures; the structural check `ProtocolAssembly-retains-only-lean-RuntimeCapability-zero-closures` verifies **zero closures retained** in `RuntimeCapability` `handler`/`outputValidator` properties (`$rc->handler instanceof \Closure` false for all retained capabilities).
- `ProtocolPack` spec immutability (`F-6`, `1ce2e0d`): `$flows` deep-detached and `$routeSpecs`/`$networks` validated as typed lists; `validateIdentifier()` aligned with [project identifier convention](../../../../../README.md#project-identifier-convention) (exact `IDENTIFIER_PATTERN`: leading letter `A–Z`/`a–z` or `U+00C0–U+00D6`, `U+00D8–U+00F6`, `U+00F8–U+017F`; continuation adds digits, `_`, `-`; `.` rejected — `F-5`).

## 3. Monero `subaddress` DAG and `SecurityTier` / `CP-09` gates

![Monero subaddress diamond DAG and SecurityTier / CP-09 gate pipeline](diagrams/fitness-monero-dag-and-cp09.png)

*Sources: [MMD](diagrams/fitness-monero-dag-and-cp09.mmd) · [SVG](diagrams/fitness-monero-dag-and-cp09.svg) · [PNG](diagrams/fitness-monero-dag-and-cp09.png). Top band (`1600px` export for label legibility) shows real `monero-subaddress` step topology: `derive-spend` fans out to `derive-view` and `payload`, while `privateViewKey` fans out to `scalar` and `derive-view`; `payload` fans in from `derive-spend` (`spendKey`) and `derive-view` (`viewKey`). Port names are listed inside consumer boxes. Middle and bottom bands are independent gate/control groupings (no causal edge between bands).*

Exact `verifyRouteLineage()` sensitivity rules in [protocol-core-candidate-a.php](protocol-core-candidate-a.php). Note on Gate 4: `declaredOutTier` is a **minimum floor** (a non-clearing output may carry a higher sensitivity than declared `outputTiers` if still within pack `maxSecurityTier` — verified live by rebuilding a pack with `VIEW_ONLY` input and `outputTiers['scalar'] = PUBLIC_ONLY`, which setup accepts on both PHP 8.3.36 and PHP 8.4.27, `0` warnings):

| Gate | Exact rule in code | Owned failure (`CoreException` reason + `setupDetail`) |
|---|---|---|
| Root contract inputs | Contract input tier (`$contract->inputTiers[$port]`, default `PUBLIC_ONLY`) must not exceed pack `maxSecurityTier`. | `INVALID_DEFINITION` (`invalid_definition`) / `security-tier-violation` |
| Step `inputs` ports | Bound fact `sensitivity` must not exceed capability `inputTiers[$port]` **and** must not exceed `$desc->securityTier`. | `INVALID_DEFINITION` / `sensitivity-leak` |
| Step `parameters` ports (`F-1` fix, `1ce2e0d`) | Bound fact `sensitivity` must not exceed `PUBLIC_ONLY` **and** must not exceed `$desc->securityTier` — applies regardless of `clearsSensitivity`. | `INVALID_DEFINITION` / `sensitivity-leak` |
| Network context merge | Merged `networkOrigins` count must be `0` or `1` (`mergeNetworkOrigins`). | `INVALID_DEFINITION` / `mismatched-network-context` |
| Input-vs-capability ceiling | `maxFactSensitivity` of inputs+parameters must not exceed `$desc->securityTier`. | `INVALID_DEFINITION` / `sensitivity-leak` |
| Output sensitivity — **`declaredOutTier` is a floor, not a ceiling** | Default computation uses `declaredOutTier` when `clearsSensitivity === true`, else `SecurityTier::max($maxInTier, $declaredOutTier)` (custom `lineageTransfer` still enforces floors below). Enforced invariants: `declaredOutTier->exceeds($fact->sensitivity)` throws (so **`fact >= declaredOutTier`** — floor, never a ceiling); non-clearing outputs also require **`fact >= $maxInTier`** (input tier never downgraded). Real ceilings are pack **`$fact->sensitivity <= $maxSecurityTier`** and input-side **`maxInTier <= $desc->securityTier`** (Gate 2/3). | Floor breach: `INVALID_DEFINITION` / `sensitivity-leak`; pack ceiling breach: `INVALID_DEFINITION` / `security-tier-violation` |

Additional `fitness-lab` negative/control pack builders in [protocol-packs-fitness.php](protocol-packs-fitness.php): `buildMoneroPublicOnlyViolatingPack()` (mounts `VIEW_ONLY` subaddress under `PUBLIC_ONLY` pack ceiling), `buildMoneroSensitivityLeakPack()` (wires raw `privateViewKey` directly into `payload.viewKey` instead of `derive-view` output — rejected with `INVALID_DEFINITION` / `sensitivity-leak`, verified by `cp09-raw-privateViewKey-wired-to-payload-rejected`), and `buildMoneroMultiOutputPack()` (adds the 2-output `monero-subaddress-keypair` capability with outputs `['spendPubKey', 'viewPubKey']` and `clearsSensitivity: true`, producing the identical subaddress as the `monero-subaddress` diamond DAG with `stepCount` `5` in `inspectRoute` — both checks verified in `candidate_a_multi_output`).

### `F-1`–`F-6` double-check hardening incorporated (`1ce2e0d`, additive `+90` checks)

Independent double-check on `b87afa2` reported `F-1`–`F-6` ([findings](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69#issuecomment-8125816191)); remediation landed additively in `1ce2e0d` ([resolution](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69#issuecomment-8126295928)) with zero existing checks removed:

| Finding | Mechanism fixed | Regression coverage |
|---|---|---|
| `F-1` (`CP-09` via `parameters`) | `parameters` tier check added (`sensitivity-leak`) + capability `securityTier` ceilings | Covered in `hardening` area |
| `F-2` (Catalogue digest collision) | Both Candidate A and Candidate B stream-hash full exact-order flow/step/binding/output structure (matches C5 `O3`) | Covered in `hardening` area |
| `F-3` (CP-4 / F3 trace & weak parity) | `#[\SensitiveParameter]` on node DTO fields (`BitcoinExtendedPublicNode`, `MoneroAddressResult`), `LineageFact`, `ProtocolPack`, DTOs, wrappers; weak-coercion/list guards hardened | Covered in `hardening` and `weak-caller-fitness.php` |
| `F-4` (Template cache limits) | Cache stores `maxDepth` and `maxSteps`; cache hits enforce `maxExpandedNodesPerRoute`, `maxOccurrenceDepth`, `maxStepsPerFlow`, `maxTotalExpandedNodes` before budget commit | Covered in `hardening` area |
| `F-5` / `F-6` (Identifiers / pack detachment) | `validateIdentifier()` Unicode convention; `ProtocolPack` deep detachment and typed list checks | Covered in `hardening` area |

## 4. Candidate B — lean Bitcoin-scoped engine and Fault Line 5 memory cleanup

![Candidate B architecture and Fault Line 5 setup pipeline](diagrams/fitness-candidate-b-seams.png)

*Sources: [MMD](diagrams/fitness-candidate-b-seams.mmd) · [SVG](diagrams/fitness-candidate-b-seams.svg) · [PNG](diagrams/fitness-candidate-b-seams.png). Top row contrasts Candidate B's Bitcoin scope with its explicit non-goal; middle row shows the 4 ordered setup stages; bottom row lists parallel runtime/inspection outputs.*

Candidate B runs **full declarative C2 flow parsing + `AssemblyLimits` + flow expansion + reached-subcomposition verification + C3 semantic lineage verification + `5B` prelude/entry verification** over real declarative Bitcoin flows (`bitcoinM07Flows()`), applying the 6 Fault Line 5 cleanups shown in the diagram: static-cached Bitcoin semantic catalogue, shared `$verifiedSubCache`, deduplicated per-policy verified route templates across networks, direct inline `5B` verification (no `$routePlansFor5B` / `$publicDesc` copies), early `unset` of transient setup structures before sealing, and sealed private constructors with zero `@internal` backdoors (`CP-08` protocol-scoped naming, direct static opcode dispatch).

## 5. Candidate A vs. Candidate B — Comparison and Final Decision Budgets

![Side-by-side comparison of Candidate A and Candidate B across 4 dimensions](diagrams/fitness-candidate-a-vs-b.png)

*Sources: [MMD](diagrams/fitness-candidate-a-vs-b.mmd) · [SVG](diagrams/fitness-candidate-a-vs-b.svg) · [PNG](diagrams/fitness-candidate-a-vs-b.png). Historical PR #71 (`3bc8e6a`) pre-optimization comparison diagram; live post-optimization budgets and the joint selection of Optimized Candidate A are recorded in the table below and [REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md).*

### Measured setup budgets after zero-static-cache cold optimization (PHP 8.3.36 / 8.4.27 / 8.5.12)

Measured offline in sequential Podman (`--network=none`, `:ro`, `-d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0 -d zend.exception_ignore_args=0`) — 200-sample interleaved runs across **PHP 8.3.36** (`ac241017cf12`), **PHP 8.4.27** (`08e98c2f5080`), and **PHP 8.5.12** (`72c1cdc1ac79`). Format: **`p95 µs` / `peak B`**. Byte peaks are identical across all three runtimes on Candidate A (`0` static variables).

| Configuration | PHP 8.3.36 p95 / peak | PHP 8.4.27 p95 / peak | PHP 8.5.12 p95 / peak | Retained (B) | `< 2 ms` p95 & `< 128 KiB` peak |
|---|---|---|---|---:|---|
| C6 baseline — M07 6 routes | `1,675.22` / `127,072` | `1,737.10` / `127,072` | `1,736.96` / `127,072` | `66,984` | PASS (`0` crossings) |
| Candidate A warm pack — Bitcoin M07 6r | `775.73` / `38,664` | `762.95` / `38,664` | `802.69` / `38,664` | `28,408` | PASS (`0` crossings) |
| **Candidate A cold build — Bitcoin M07 6r (zero statics)** | **`988.94` / `51,352`** | **`983.57` / `51,352`** | **`1,016.18` / `51,352`** | **`30,232`** | **PASS (`0` crossings; `-73.6%` vs. `194,568 B`)** |
| Candidate A warm pack — Bitcoin + Taproot 8r | `884.61` / `39,656` | `866.38` / `39,656` | `891.91` / `39,656` | `34,216` | PASS (`0` crossings) |
| **Candidate A cold build — Bitcoin + Taproot 8r (zero statics)** | **`1,159.11` / `53,176`** | **`1,152.31` / `53,176`** | **`1,160.69` / `53,176`** | **`36,040`** | **PASS (`0` crossings; `-77.3%` vs. `234,216 B`)** |
| Candidate A warm pack — BCH CashAddr 2r | `303.02` / `25,536` | `311.02` / `25,536` | `311.56` / `25,536` | `13,688` | PASS (`0` crossings) |
| Candidate A cold build — BCH CashAddr 2r (zero statics) | `509.65` / `32,816` | `518.30` / `32,816` | `519.21` / `32,816` | `15,384` | PASS (`0` crossings) |
| Candidate A warm pack — Monero XMR 6r | `502.67` / `33,856` | `499.92` / `33,856` | `513.16` / `33,856` | `23,032` | PASS (`0` crossings) |
| **Candidate A cold build — Monero XMR 6r (zero statics)** | **`729.46` / `45,144`** | **`739.37` / `45,144`** | **`735.44` / `45,144`** | **`24,280`** | **PASS (`0` crossings; `-75.0%` vs. `180,680 B`)** |
| Candidate B — Bitcoin M07 6r | `396.47` / `75,360` | `394.16` / `75,376` | `402.05` / `75,376` | `15,720` | PASS (`0` crossings) |
| Candidate B — Bitcoin + Taproot 8r | `454.47` / `87,312` | `462.49` / `87,328` | `464.30` / `87,328` | `19,776` | PASS (`0` crossings) |

- **All 11 modes (every warm AND every cold zero-static-cache Candidate A mode, plus Candidate B) pass `< 2 ms` p95 and `< 128 KiB` peak with `crossings: []`** across PHP 8.3.36, 8.4.27, and 8.5.12.
- Optimized Candidate A cold Bitcoin M07 6r (**`51,352 B` = `50.15 KiB`**) beats Candidate B's cold peak (`75,360 B` = `73.60 KiB`) by `24.0 KiB` without relying on cross-request static pack caching (resolving the PHP-FPM per-request reset constraint noted in [PIP00061](../../../PIP00061/PIP00061.md)). Extended EVM 4-chain + Tron (`37.96 KiB` cold) and Solana (`15.59 KiB` cold) budgets are recorded in [REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md](REAL-CRYPTO-BENCHMARK-AND-RESILIENCE.md).

### Verification totals on `51b6ef2` / merged `e5b2838` (PR #83; PHP 8.3.36, 8.4.27, and 8.5.12, sequential)

- `probe-fitness-candidates.php`: **`456/456`** checks (`111` baseline + `255` symmetric hardening + `90` `F-1`–`F-6` remediation), `0` crossings across all 11 modes, `0` stderr diagnostics on PHP 8.3.36, 8.4.27, and 8.5.12.
- `probe-fitness-multichain.php`: **`36/36`** checks (EVM 4-chain + Tron, Solana + SLIP-0010 `CP-09`, `detachIfAliased()` cycle/depth & `EnvironmentCheck` alias controls, `0` `Bitcoin*` leakage in EVM/Tron, Policy P3 `ProviderBoundary` + `DirectFrameExecutor`, and lazy/validated `?SetupDiagnostic`), `0` stderr on PHP 8.3.36, 8.4.27, and 8.5.12.
- `probe-fitness-breaks.php`: **`29/29`** breaks against unmodified C1–C6, `0` stderr on PHP 8.3.36, 8.4.27, and 8.5.12.
- Full M05 `probe-*.php` suite: **`41/41`** scripts pass sequentially with `0` stderr on PHP 8.3.36 and 8.4.27 (includes merged C6 probes `513/513` and `998/998` = `1,511/1,511` from `main` PR #75).

| `checks_by_area` key in `probe-fitness-candidates.php` | Checks passed |
|---|---:|
| `core_purity` | 2 |
| `candidate_a_bitcoin_m07` | 19 |
| `candidate_a_taproot` | 5 |
| `candidate_a_bch` | 3 |
| `candidate_a_monero` | 15 |
| `candidate_a_multi_output` | 2 |
| `candidate_b_parity` | 8 |
| `inspection_2a` | 13 |
| `f3_weak_caller` | 12 |
| `hardening` | 345 |
| `structural_sealing` | 20 |
| `benchmarks` | 12 |
| **Total** | **456** |

<details>
<summary>Diagram rendering provenance and regeneration</summary>

All 5 sets rendered on 2026-12-27 on the PR #71 branch (`3bc8e6a` base plus this README/diagram slice, [Issue #69](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/69)) via local `mermaid` MCP (`generate_mermaid_diagram`, `theme: default`, `backgroundColor: white`, `outputType: svg`, pinned image `docker.io/susuperli/mcp-mermaid@sha256:8f1217b11502db25c34b05633bf9e338764f99724536ef5e3e49541a73e853c1`, package `0.2.1`, Mermaid `11.12.0`), exported by [export_artifacts.py](../../../../../tools/skills/diagram-artifacts/scripts/export_artifacts.py) (`rsvg-convert 2.63.4`, `pngquant 3.0.3` quality 90–100, speed 1, no dithering, stripped metadata).

- **Source config (in each `.mmd`):** `htmlLabels: false` and `flowchart.htmlLabels: false`, `flowchart.wrappingWidth: 330`, short single-line subgraph titles; no `&`, `<`, or `>` raw characters inside labels.
- **Export widths:** `1280px` for all stems except `fitness-monero-dag-and-cp09` which uses `--width 1600` to keep DAG text legible.
- **Verification:** every final PNG visually inspected; mechanical check for zero `foreignObject`, zero entity residue, and zero auto-wrap beyond explicit `<br/>`.
- **Column definitions below:** `raw PNG (rsvg-convert) → optimized PNG (pngquant)` in KiB from `export_artifacts.py` stdout vs. final PNG file size on disk; SVG size is the finalized `.svg` file size.

| Diagram basename | PNG dimensions (target width) | Raw PNG → optimized PNG | Final SVG size |
|---|---|---|---|
| `fitness-c1-c6-fault-lines` | 1280 × 2618 (1280px target) | 483.6 → 135.6 KiB | 65.7 KiB |
| `fitness-candidate-a-packs` | 1280 × 907 (1280px target) | 221.6 → 60.1 KiB | 41.3 KiB |
| `fitness-monero-dag-and-cp09` | 1600 × 581 (1600px target) | 135.3 → 37.0 KiB | 47.6 KiB |
| `fitness-candidate-b-seams` | 1280 × 751 (1280px target) | 162.4 → 45.3 KiB | 37.1 KiB |
| `fitness-candidate-a-vs-b` | 1280 × 1743 (1280px target) | 365.7 → 108.7 KiB | 41.9 KiB |

Regeneration from `.mmd` (render via pinned `mermaid` MCP to raw SVG, then run with matching `--width`, e.g. `1600` for `fitness-monero-dag-and-cp09` or `1280` otherwise):

```sh
python3 tools/skills/diagram-artifacts/scripts/export_artifacts.py \
  /tmp/diagram-raw.svg --output-dir docs/pips/PIP-0003/M05/fitness-lab/diagrams \
  --stem diagram-basename --width 1280
```

</details>
