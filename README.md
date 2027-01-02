# PayCrypto.Me Primitives PHP

**Open, auditable cryptocurrency protocol primitives for PHP.**

PayCrypto.Me Primitives is a focused library for building and verifying **public-key, non-custodial cryptocurrency operations** through small, explicit, composable capabilities. It serves as both practical software and a **reference architecture** you can run, inspect, test, challenge, and independently verify.

> **We own the composition, not the cryptography.**

Rather than hiding protocol behavior behind a large coin-specific abstraction, Primitives keeps key boundaries visible: protocol semantics, definitions, composition, cryptographic capabilities, and delegated implementations.

---

## Quickstart

**Requirements:** 64-bit PHP `^8.3` with `ext-gmp`, `ext-hash`, and `ext-ctype`.

```bash
composer require paycrypto-me/primitives
```

Derive a deterministic Bitcoin public address and handle domain failures explicitly:

```php
use PayCryptoMe\Primitives\Bitcoin\Address\{AddressPolicy, BitcoinNetwork, DerivePublicAddress};
use PayCryptoMe\Primitives\Failure\{FailureReason, PrimitivesException};

$xpub = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';

try {
    $result = DerivePublicAddress::default()->derive($xpub, [0, 0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
    echo $result->address; // e.g. 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA
} catch (PrimitivesException $e) {
    $action = match ($e->reason) {
        FailureReason::MALFORMED_INPUT, FailureReason::UNSUPPORTED_VERSION, FailureReason::INCOMPATIBLE_INTENT => 'reject_key',
        FailureReason::PATH_BOUNDS, FailureReason::INVALID_CHILD => 'reject_path',
        default => 'system_or_policy_error',
    };
}
```

Swap any delegated provider explicitly without altering protocol composition:

```php
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Provider\{Base58Check, BitcoinProviders};

/** @var Base58Check $custom Your Base58Check implementation. */
$service = DerivePublicAddress::withProviders(BitcoinProviders::default()->withBase58Check($custom));
```

Run the standalone repository example with `php examples/derive-p2pkh.php`.

---

## Why this project exists

Cryptocurrency payment infrastructure often forces an uncomfortable trade-off: depend on a monolithic library far broader than needed, duplicate protocol layers per coin, or trust opaque wallet logic. Primitives takes a different path:

```text
concrete requirement
        ↓
minimal capability
        ↓
explicit protocol composition
        ↓
replaceable low-level implementation
        ↓
independently verifiable result
```

The goal is not another all-in-one crypto SDK, but a small set of cryptocurrency protocol behaviors **understandable enough to audit, explicit enough to verify, and modular enough to replace without redefining the architecture**.

---

## What makes Primitives different?

### Capability-driven

The library grows from concrete protocol requirements rather than a catalog of coins or algorithms. **Identity is not divergence:** shared behavior stays in shared capabilities, and specialization begins only where protocol semantics actually diverge.

### Composition-first

Primitives builds protocol flows from small capabilities:

```text
HMAC-SHA512 ───────┐
                    ├── BIP32 public derivation
secp256k1 tweak ───┘

SHA-256 ──────┐
               ├── HASH160
RIPEMD-160 ───┘

HASH160 + address semantics + encoding
                    |
              public address
```

This avoids both coin-specific duplication and a universal configurable crypto manager.

### Implementation-independent

External libraries supply implementation machinery without defining the architecture. Vendor points, big integers, buffers, and backend objects stay behind capability boundaries so implementations remain replaceable and independently testable.

### Public-key-first

The initial scope covers public material and read-only wallet behavior: extended public-key admission, non-hardened public derivation, public-key transformations, public address construction, hashing/encoding composition, and validated definitions. Private keys, seeds, mnemonics, signing, and transaction signing are outside the initial security surface.

### Data where behavior does not change

Network constants are validated data definitions, not subclasses. A new capability is justified only when behavior itself diverges.

### Clear results and failures

Every operation defines explicit return and failure semantics. Booleans, nullable values, objects, and explicit internal outcomes are valid when documented; errors never masquerade as undocumented `false`, `null`, empty values, or partial success. Public capability failures use Primitives-owned PHP exceptions, normalizing vendor behavior at the boundary.

---

## Auditable by design

Primitives structures important protocol behavior for independent verification across multiple anchors:

```text
official/reference vectors
          +
project regression vectors
          +
known-good implementation outputs
          +
boundary and invalid-input tests
          +
independent differential verification
```

Disagreement is investigated rather than resolved by majority vote.

> **You should be able to inspect what the library does, understand why the composition exists, reproduce deterministic behavior, and verify the result without trusting a black box.**

Architecture, tests, definitions, dependency boundaries, and documentation are all part of the audit surface.

---

## Project identifier convention

Apply this profile wherever Primitives owns a textual domain identifier (declarations and references):

- **First character:** ASCII letter, or a letter in `U+00C0–U+00D6`, `U+00D8–U+00F6`, or `U+00F8–U+017F`.
- **Subsequent characters:** the same letters plus ASCII digits, `-`, or `_`.
- **Validation:** validate the full UTF-8 string, compare bytes case-sensitively, use precomposed accents, and reject invalid bytes, out-of-range characters, and combining marks at admission (valid examples: `revisão`, `krokŠ`, `Left-2`).
- Fixed protocol values, externally specified identifiers, and language-level names follow their own contracts.

## Current architectural direction

The first concrete capability grounding the architecture is:

```text
XPUB → public child derivation → public key → address construction → public address
```

Bitcoin provides the initial evidence base (BIP32 public derivation and common address constructions) without making the architecture Bitcoin-shaped. Shared behavior lives in reusable capabilities; protocol-specific behavior forks only where semantics diverge, keeping future protocol support proportional to what is genuinely new.

---

## OWN / COMPOSE / DELEGATE

- **We own** capability contracts, protocol composition, invariants, validated definitions, semantic value objects, and protocol-specific orchestration.
- **We compose** larger protocol behavior from smaller capabilities (e.g., BIP32 CKDpub composes HMAC-SHA512 and a secp256k1 public-key tweak).
- **We delegate** cryptographic algorithms, elliptic-curve mathematics, and standardized encoders/decoders to researched, qualified libraries or runtime facilities. Missing suitable providers require further research or explicit scope reconsideration, never a local algorithm or codec implementation.

> **Primitives does not eliminate dependencies. It prevents dependencies from defining the architecture.**

---

## PayCrypto.Me Public Architecture

Start architectural work with [PayCrypto.Me Public Architecture](docs/canonicals/public-architecture/paycrypto-public-architecture-canonical-v1.1.md) (shared entry point and cross-domain authority map), then read the [Primitives canonical architecture v1.8](./docs/canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md) (authority for Primitives internals). Load other canonicals only when work crosses their boundaries.

For the active public-address capability, start with the [PIP-0003 Execution Plan](./docs/pips/PIP-0003/EXECUTION-PLAN.md) for current milestone status, next action, and roadmap. The [approved proposal revision](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/72c4fa1f0a2c9449a93071b55bf20f85b0008621/docs/pips/PIP-0003/PIP-0003.md) defines scope, and [Issue #3](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/3) records approval and coordination. See [docs/README.md](docs/README.md) for the complete documentation map.

---

## Canonical execution and verification

- **PIP — PayCrypto.Me Improvement Proposal:** project-wide identity for a material change, governed by the [PayCrypto.Me PIP Specification v1.0](./docs/specifications/paycrypto-pip-specification-v1.0.md).
- **CP — Counter-Proof:** a Primitives canonical architectural challenge (`CP-NN`) testing whether a material result preserves required properties. Reporting follows the [Counter-Proof Report Protocol v1.5](./docs/protocols/primitives/COUNTER-PROOF-REPORT-v1.5.md); the Primitives canonical owns the meaning and applicability of each CP.

```text
Originating Issue (identity + lifecycle + history)
        ↓
PIP (WHAT + WHY + BOUNDARIES)  ── APPROVED → proposal freezes
        ↓
Plan (when justified: HOW + ORDER + EXECUTION)
        ↓
PR(s) / implementation artifacts → codebase
```

Counter-Proof self-challenge and independent review provide verification provenance along this path without creating a second architecture.

---

## Architecture is part of the project

The code shows what exists; the canonical architecture explains **why it exists, what is intentional, open, or rejected, and how it may evolve**. Before introducing a new protocol path or capability:

```text
What existing capabilities can be reused?
        ↓
Is the difference only data?
        ├── yes → definition
        └── no
             ↓
Where does behavior actually diverge?
             ↓
Can composition express it?
        ├── yes → compose
        └── no  → justify a new capability
```

---

## Reference implementation, not a crypto catalog

Primitives serves four audiences without becoming an exhaustive coin catalog: payment-infrastructure builders (reusable protocol capabilities), learners (inspectable wallet/address flows), auditors (explicit, testable boundaries), and protocol contributors (evidence-driven extension rules).

> **The architecture grows from evidence, not speculation.**

---

## Project status

The architecture is being established deliberately before production release. **PIP-0003 M06 is complete & merged** ([Issue #90](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/90) closed; [PR #91](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/91) merged at [`8d4d74d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8d4d74df79e6d8643a7421e18e0d4b7f927e04ce): `p2pkh` on `mainnet`/`testnet` in `src/`, mechanical quality gates, `Q01–Q12` qualification suite, and `examples/derive-p2pkh.php`), and **Wave 2 (Public API DX hardening) is complete & merged** ([Issue #94](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/94) closed `completed` / [PR #95](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/95) merged at [`a116ae8`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/a116ae88ef84f886803a699d01f958012d8b1f99) on `2027-01-02`). **Wave 3 (Candidate A core hardening & unified quality gates)** is implemented with review pending under [Issue #96](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/96); see the [Execution Plan](./docs/pips/PIP-0003/EXECUTION-PLAN.md#current-state) for the sole living milestone status and roadmap.

- **Authoritative internals:** [canonical architecture v1.8](./docs/canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md).
- **PIP locations:** active PIPs live under `docs/pips/`; closed PIP workspaces are archived locally under the ignored project-root `archives/pips/` (with Git history as durable shared recovery) per [PIP Specification v1.0](./docs/specifications/paycrypto-pip-specification-v1.0.md#91-archival-eligibility-and-timing).

---

## Development

Vanilla PHP library with a minimal PHP CLI + Composer container (`network_mode: bridge`, matching release containers; no web server, database, or WordPress).

- **Supported consumer baseline:** PHP 8.3 (Composer `config.platform.php: 8.3`, governed by the agreed rolling ~1-year security-horizon floor with target matrix `8.3 / 8.4 / 8.5`).
- **Configured runtime/image pins:** PHP `8.3.36`, `8.4.27`, and `8.5.12` (with `ext-gmp`) in `scripts/php-images.sh`. Composer's platform target is a dependency-resolution floor, not proof of security patches.
- **Setup & CI:** run `bash scripts/setup.sh` (or `bash scripts/setup.sh 8.4` / `8.5`, then rerun without arguments to restore `8.3`), or execute CI directly:

```bash
docker compose run --rm app composer ci
```

CI (local and GitHub Actions) tests real PHP `8.3`, `8.4`, and `8.5` runtimes across the full mechanical gate suite: Composer metadata/platform checks, PHP lint, PHP-CS-Fixer (`@PER-CS2.0`, including `tests/WeakCaller/`), PHPStan (`max` + `strict-rules`, including `scripts/`), Deptrac, ShipMonk dependency analysis, unified quality & architecture gates (`scripts/check-quality-gates.php`), PHPUnit (`10.5` strict), example smoke, and cold-setup memory budget. Run the standalone local example with `php examples/derive-p2pkh.php`.

- **Releases:** follow [docs/GUIDE-RELEASE.md](docs/GUIDE-RELEASE.md). Preview after committing on `main` with `bash scripts/release.sh -v 0.1.0 --git --dry-run`.
- **Provisional naming:** Composer package `paycrypto-me/primitives` and PSR-4 namespace `PayCryptoMe\Primitives\` are established in `composer.json` (originating from the historical [M05 Public API Freeze](docs/pips/PIP-0003/M05/PUBLIC-API-FREEZE.md) checkpoint and governed live by `public-api-manifest.json` under [Issue #94](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/94)), while package-name registration remains provisional until Packagist registration is confirmed.

---

## Contributing

Preserve the capability-driven model. Before proposing a new abstraction, path, or protocol-specific class, state: (1) concrete requirement, (2) reusable capabilities, (3) required definitions, (4) exact behavioral divergence, (5) why composition cannot express it, and (6) verification evidence. A coin name alone is not architectural evidence. Update canonical documentation alongside architectural changes.

---

## Security

Public-key-only scope, tests, and architectural controls do not guarantee a defect-free release. Before relying on this library in value-bearing workflows, review supported behavior, test vectors, dependency versions, known limitations, and release status. Report security vulnerabilities via the repository's designated private security-reporting channel rather than a public issue.

---

## License

Released under the [MIT License](./LICENSE).

---

## The guiding idea

> **The goal is not to predict every blockchain the project will support. The goal is to make the next legitimate requirement expensive only in proportion to what is genuinely new about it.**

PayCrypto.Me Primitives exists as an **open, auditable, and independently useful construction in its own right**.

**Inspect it. Test it. Challenge it. Build on it.**
