# PIP-0003 M05 — Concrete Public PHP API Freeze & M06 Handoff

> **Status:** **HISTORICAL M05 CHECKPOINT** (originally frozen & merged via [PR #88](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/88) at [`2eaf2ca`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/2eaf2caa020b03062c50571ddb9be95713c65c19) on 2026-12-29; dual cross-model blind `APPROVE` at `5823a18` / `579701a`; [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) closed `completed`; **Freeze Base:** `main@fa6b77c441b80e91b767978f0edca164af5aff7e`). **The live public API contract is superseded by Wave 2 ([Issue #94](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/94)) and enforced bidirectionally by `public-api-manifest.json`** (`G-02`). The specification body below is preserved intact as the historical M05 checkpoint.
>
> **M06 Amendment ([Issue #90](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/90)):** Declarative `$provider` parameter naming on `BitcoinProviders::with*` (§3.4) and `#[\SensitiveParameter]` on `PublicAddressResult::__construct(..., array $relativePath)` (§3.2) were reconciled with the M06 implementation ([PR #91](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/91) at [`8d4d74d`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/8d4d74df79e6d8643a7421e18e0d4b7f927e04ce)) while preserving the frozen [`2eaf2ca`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/2eaf2caa020b03062c50571ddb9be95713c65c19) revision. In Gate 5 Check 4 (`G-04b=A`), `@internal CoreException extends \RuntimeException` (matching Candidate A) is permitted alongside `PrimitivesException`.
>
> **Governance:** [Issue #87](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/87) (M05 Stage) · [Issue #94](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/94) (Wave 2 Supersession) · [Issue #3](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/3) (Parent) · [PIP-0003](https://github.com/paycrypto-me/paycrypto-me-primitives-php/blob/72c4fa1f0a2c9449a93071b55bf20f85b0008621/docs/pips/PIP-0003/PIP-0003.md) · [PIP00061](../../PIP00061/PIP00061.md) · [Canonical v1.8](../../../canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md) · [Execution Plan](../EXECUTION-PLAN.md#current-state)

This specification freezes the concrete public PHP API, internal porting rules, engineering standards, 7 mechanical quality gates, and M06–M09 handoff obligations for `paycrypto-me/primitives`. No production `src/` files are created during M05 Freeze; M06 Entry implements these frozen contracts verbatim.

---

## 1. Frozen Decisions (`D1–D9`) & Gap Closures (`G1–G19`)

| ID | Frozen Decision | Normative Scope & Authority |
|---|---|---|
| **D1** | Package `paycrypto-me/primitives`, PSR-4 `PayCryptoMe\Primitives\` (`src/`), 4 public namespaces (`Bitcoin\Address\`, `Failure\`, `Inspection\`, `Provider\`) + `Internal\` + `tests/Support/`. | Preserves SRP per capability and strict boundary isolation. |
| **D2 (`1A`)** | `DerivePublicAddress::derive(#[\SensitiveParameter] mixed $extendedPublicKey, #[\SensitiveParameter] mixed $relativePath, NetworkDefinition $network, mixed $policy): PublicAddressResult` and `inspectRoute(NetworkDefinition $network, mixed $policy): RouteInspectionView`. | Class type-hint on `$network` never coerces; `\TypeError` on arg #3 preserves `#[\SensitiveParameter]` redaction on args #1–#2 (`0` leaks on PHP `8.3–8.5` with `zend.exception_ignore_args=0`). Reconciled in [M02 O06](../M02/M02-PROTOCOL.md#o06-reconciliation--network-parameter-type-check). |
| **D3 (`4A`)** | `NetworkDefinitions::shipped()` closed (no `mainnet()`/`testnet()` per M02 O05); `AddressPolicy` `string` constants; `'testnet'` label kept with explicit scope; `NetworkDefinition::fromEntries(mixed $entries): self` public. | Avoids `Reflection` and fake `@internal` backdoors while preserving C5 `F3` pair-list admission. |
| **D4** | `FailureReason` 10-case enum (M02 O06); `PrimitivesException` drops `$detailCode`, fixes message to `$reason->value`, `code=0`, `previous=null`, forces `?SetupDiagnostic` to `null` outside `INVALID_DEFINITION`, and blocks all serialization entry points via `\BadMethodCallException`; `SetupDiagnostic::create()` uses `mixed` parameters. | Prevents weak-caller coercion (`123`/`"2"`) and internal exception leaks. |
| **D5 (`3A+(b)`)** | `Inspection\` exposes only pure `2A` DTOs derived from `ProtocolAssembly` (`AssemblyInspectionView`, `RouteInspectionView`, `StepInspectionView`) + pinned Candidate A `catalogueDigest`. `SourceRecovery`, `RecoveredCatalogue`, and `PlanProvenance` (`bindingSetId`/`targetsDigest`/`occurrenceCompositionMap`) live in `@internal`. | Protects the `4,896 B` margin under `< 128 KiB`, hides AST `$flows` (Guardrail #1), and removes `rootFlow` duplication. |
| **D6 (`2A`)** | 6 `Provider\` interfaces (`mixed` + `#[\SensitiveParameter]`); `BitcoinProviders::explicit(5 args)` immutable forever + `withSegwitV0KeyHashEncoder(SegwitV0KeyHashEncoder): self` + `segwitV0KeyHashEncoder(): ?SegwitV0KeyHashEncoder` from M05/M06; `DerivePublicAddress::withProviders(BitcoinProviders $providers): self` typed for DI autowiring. | Eliminates M06→M07 breaking changes while `assertExactContracts` rejects non-null SegWit encoder in M06 (`INVALID_DEFINITION`). |
| **D7 (`5A`)** | 7 literal mechanical gates in `composer ci` (retaining `@composer validate --strict` and `@composer check-platform-reqs`): `PHPStan max + strict-rules` (`src/` + `tests/`, excluding `tests/WeakCaller/`), `Deptrac`, `ShipMonk` (declaring `simplito/bn-php: ~1.1.0` in `require`), `PHP-CS-Fixer @PER-CS2.0`, `check-architecture-invariants.php`, `PHPUnit 10.5`, and `check-release.sh` + `check-doc-links.py`. | Eliminates `BN\BN` shadow dependency (`0` extra `--no-dev` packages) and closes Deptrac/PHPUnit/style gaps. |
| **D8** | Clean Code, DRY, and SOLID bounded by Canonical v1.8 (`CP-01..CP-12`, `§35–§37`): `final` on all `src/` classes, composition over inheritance (only `PrimitivesException extends \RuntimeException`), LSP via `Provider\` failure tables, no artificial line cap on atomic Candidate A pipelines (`admitKey`, `fromVerifiedCatalogue`). | Prevents speculative coin hierarchies and prevents splitting `admitKey` into the rejected `1B-Staged` anti-pattern. |
| **D9** | Normative spec in `PUBLIC-API-FREEZE.md` + validation probe `probe-public-api-freeze.php` (`PayCryptoMe\Primitives\FreezeLab\` wrapping real Candidate A, mandatory `--real-vendor`, `41/41` M05 regression); clean cut between M05 Freeze (`src/` empty) and M06 Entry (`src/` + contract-parity test); dual blind review. | Keeps `src/` clean in M05 while preventing spec-to-`src/` drift in M06. |

### Closure Summary of Gaps `G1–G19`

All 19 implementation gaps identified against `main@fa6b77c` are closed by normative rules in this document:

- **Prelude & Failure Taxonomy (`G1–G4`, `G8`):** Strict M02 O06 prelude runs before `ProtocolAssembly::execute()`; `CoreFailureReason` maps `(UNSUPPORTED_INTENT, 'unsupported-version') → UNSUPPORTED_VERSION`, `BOUNDS_EXCEEDED → PATH_BOUNDS`, `DERIVATION_REJECTED → INVALID_CHILD`; all instantiable public classes implement `\Serializable` and block `serialize()`, `O:`, and `C:` serialization via `\BadMethodCallException`; `Inspection\` has one unified `2A` DTO tree; `PointAdditionOutcome` throws `PrimitivesException` (`PROVIDER_FAILURE` / `INTERNAL_FAILURE`).
- **Types, Visibility & Providers (`G5–G7`, `G11`, `G16`):** No `@param` narrower than `mixed` on `mixed` inputs; `NetworkDefinition` drops `FieldProjectable`; `ExtendedPublicNode` validates uint32 `childNumber` (`0..4294967295`) and `ExtendedPublicKeyRequest` throws `BOUNDS_EXCEEDED`; `Internal\Shared\CoreProviderBridge` translates `PrimitivesException` → `CoreException` inside `ProviderBoundary::call` closures (`G11`).
- **Candidate A Porting & Guardrails (`G12–G15`, `G17`):** Candidate A is the sole canonical catalogue grammar (`M06: b1f62f4f...`, `M07: f36cb33f...`); `Internal\Bitcoin\` drops `class_alias` and out-of-scope chains, renames `addScalarOutcome → addScalar`, strips `'decoded:'`/`'fixture-key'`/`'malformed-key:'`, adds `ProtocolAssembly::boundNetwork()`, and restricts `SecurityTier` in `src/` to `PUBLIC_ONLY = 0`.
- **QA, Infra & Budget (`G9–G10`, `G18–G19`):** 7 mechanical gates in `composer ci`; `Dockerfile` installs `ext-gmp` before `USER app`; `scripts/php-images.sh` pins PHP `8.3.36 / 8.4.27 / 8.5.12`; `< 128 KiB` cold setup gate (`withProviders($doubles)`) is formally separated from real-vendor `new \Elliptic\EC` first-use cost (~`865 KiB` retained / ~`965 KiB` peak).

---

## 2. Layer Architecture (`Deptrac` Whitelist)

```mermaid
flowchart TB
    subgraph PublicSurface["Public Stable Surface (PayCryptoMe\Primitives\)"]
        BOOT["PublicBootstrap\n(DerivePublicAddress, BitcoinProviders)"]
        BTC["PublicBitcoin\n(PublicAddressResult, NetworkDefinition,\nNetworkDefinitions, AddressPolicy)"]
        INSP["PublicInspection\n(AssemblyInspectionView, RouteInspectionView,\nStepInspectionView)"]
        PROV["PublicProvider\n(6 Interfaces + PointAdditionOutcome)"]
        FAIL["PublicFailure\n(PrimitivesException, FailureReason,\nSetupDiagnostic)"]
    end

    subgraph InternalLayer["Internal Layer (@internal — Forbidden in Public Signatures)"]
        IBTC["InternalBitcoin\n(BitcoinPackBuilder, BitcoinPackOps,\nBitcoinCatalogue, SourceRecovery)"]
        ISHR["InternalShared\n(Bip32PackOps, ExtendedPublicKeyRequest,\nExtendedPublicNode, CoreProviderBridge)"]
        ICORE["InternalCore\n(Optimized Candidate A:\nProtocolAssembly, BoundRoute, ProviderBoundary)"]
        ADAPT["InternalAdapter*\n(Simplito, Tuupola, BitWasp [M07], Runtime)"]
    end

    subgraph Vendors["Vendor Layers (Strict Isolation)"]
        VS["VendorSimplito (Elliptic\, BN\)"]
        VT["VendorTuupola (Tuupola\Base58*)"]
        VB["VendorBitWasp [M07] (BitWasp\Bech32*)"]
    end

    BOOT --> BTC
    BOOT --> INSP
    BOOT --> PROV
    BOOT --> FAIL
    BOOT --> IBTC
    BOOT --> ISHR
    BOOT --> ICORE
    BOOT --> ADAPT

    BTC --> FAIL
    INSP --> FAIL
    PROV --> FAIL

    IBTC --> BTC
    IBTC --> INSP
    IBTC --> PROV
    IBTC --> FAIL
    IBTC --> ISHR
    IBTC --> ICORE

    ISHR --> PROV
    ISHR --> FAIL
    ISHR --> ICORE

    ADAPT --> PROV
    ADAPT --> FAIL
    ADAPT -.-> VS
    ADAPT -.-> VT
    ADAPT -.-> VB
```

---

## 3. Literal Frozen Public PHP Signatures

Every instantiable public VO/DTO/service class is `final` (and `readonly` where stateless/value-based), uses explicit validation in its constructor or factory, deep-detaches arrays (`detachIfAliased`), and implements `\Serializable` plus `__serialize()` / `__unserialize()`. All four serialization entry points throw `\BadMethodCallException`, blocking `serialize()`, `O:`, and `C:` payloads without PHP 8.3–8.5 deprecations.

### 3.1 `PayCryptoMe\Primitives\Failure\`

```php
<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Failure;

enum FailureReason: string
{
    case MALFORMED_INPUT = 'malformed_input';
    case UNSUPPORTED_INTENT = 'unsupported_intent';
    case UNSUPPORTED_VERSION = 'unsupported_version';
    case INCOMPATIBLE_INTENT = 'incompatible_intent';
    case PATH_BOUNDS = 'path_bounds';
    case INVALID_CHILD = 'invalid_child';
    case INVALID_DEFINITION = 'invalid_definition';
    case ENVIRONMENT_FAILURE = 'environment_failure';
    case PROVIDER_FAILURE = 'provider_failure';
    case INTERNAL_FAILURE = 'internal_failure';
}

final readonly class SetupDiagnostic implements \Serializable
{
    public const int MAX_ID_BYTES = 64;
    public const int MAX_OCCURRENCE_SEGMENTS = 16;
    public const int MAX_ORDINAL = 65535;

    /** @var list<string> */
    public const array ALLOWED_FIELDS = [
        'id', 'contract', 'inputs', 'parameters', 'outputs', 'steps', 'target',
        'set', 'at', 'composition', 'root', 'targets', 'limits',
        'protocolId', 'revisionId', 'maxSecurityTier', 'networkSchema', 'networks',
        'capabilities', 'contracts', 'projections', 'flows', 'routeSpecs',
        'requiredProviderContracts', 'preludeLabel', 'assemblyLimits',
        'providerBindings', 'entries',
    ];

    /** @param ?list<string> $occurrencePath */
    private function __construct(
        public string $code,
        public ?string $compositionId,
        public ?string $field,
        public ?int $entryIndex,
        public ?int $duplicateEntryIndex,
        public ?int $stepOrdinal,
        public ?array $occurrencePath,
        public ?string $bindingSetId,
        public ?string $rootCompositionId,
    ) {}

    /**
     * All parameters are native `mixed` to prevent weak-caller coercion (e.g. 123 -> '123', "2" -> 2).
     * Invalid/non-string $code falls back to 'invalid-definition'; invalid optional fields sanitize to null.
     */
    public static function create(
        #[\SensitiveParameter] mixed $code = 'invalid-definition',
        #[\SensitiveParameter] mixed $compositionId = null,
        #[\SensitiveParameter] mixed $field = null,
        #[\SensitiveParameter] mixed $entryIndex = null,
        #[\SensitiveParameter] mixed $duplicateEntryIndex = null,
        #[\SensitiveParameter] mixed $stepOrdinal = null,
        #[\SensitiveParameter] mixed $occurrencePath = null,
        #[\SensitiveParameter] mixed $bindingSetId = null,
        #[\SensitiveParameter] mixed $rootCompositionId = null,
    ): self;

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be unserialized.');
    }
}

final class PrimitivesException extends \RuntimeException implements \Serializable
{
    public readonly FailureReason $reason;
    public readonly ?SetupDiagnostic $setupDiagnostic;

    public function __construct(
        FailureReason $reason,
        ?SetupDiagnostic $setupDiagnostic = null,
    ) {
        $this->reason = $reason;
        $this->setupDiagnostic = $reason === FailureReason::INVALID_DEFINITION ? $setupDiagnostic : null;
        parent::__construct($reason->value, 0, null);
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('PrimitivesException cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('PrimitivesException cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('PrimitivesException cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('PrimitivesException cannot be unserialized.');
    }
}
```

#### Internal-to-Public Failure Translation Table

| Internal Origin | Condition | Public `FailureReason` | `?SetupDiagnostic` |
|---|---|---|---|
| `CoreException` | `MALFORMED_INPUT` | `MALFORMED_INPUT` | `null` |
| `CoreException` | `UNSUPPORTED_INTENT` + `$detailCode === 'unsupported-version'` | `UNSUPPORTED_VERSION` | `null` |
| `CoreException` | `UNSUPPORTED_INTENT` (any other `$detailCode`) | `UNSUPPORTED_INTENT` | `null` |
| `CoreException` | `INCOMPATIBLE_INTENT` | `INCOMPATIBLE_INTENT` | `null` |
| `CoreException` | `BOUNDS_EXCEEDED` | `PATH_BOUNDS` | `null` |
| `CoreException` | `DERIVATION_REJECTED` | `INVALID_CHILD` | `null` |
| `CoreException` | `INVALID_DEFINITION` | `INVALID_DEFINITION` | Converted `Failure\SetupDiagnostic` |
| `CoreException` | `ENVIRONMENT_FAILURE` | `ENVIRONMENT_FAILURE` | `null` |
| `CoreException` | `PROVIDER_FAILURE` | `PROVIDER_FAILURE` | `null` |
| `CoreException` | `INTERNAL_FAILURE` | `INTERNAL_FAILURE` | `null` |
| Pair-list parser (`NetworkDefinition::fromEntries`) | Missing, duplicate, extra, or invalid-type entries | `INVALID_DEFINITION` | `SetupDiagnostic` (`field`/`entryIndex`) |
| Any unexpected internal `\Throwable` | Owned invariant violation | `INTERNAL_FAILURE` | `null` |

### 3.2 `PayCryptoMe\Primitives\Bitcoin\Address\`

```php
<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;

final class AddressPolicy
{
    public const string P2PKH = 'p2pkh';
    public const string P2SH_P2WPKH = 'p2sh-p2wpkh';
    public const string P2WPKH = 'p2wpkh';

    /** @var list<string> */
    public const array ALL = [self::P2PKH, self::P2SH_P2WPKH, self::P2WPKH];

    private function __construct() {}
}

final readonly class NetworkDefinition implements \Serializable
{
    /** @var list<array{0: string, 1: string}> Sorted lexicographically by versionHex (strcmp lowercase) */
    private array $publicVersionsHex;
    /** @var array<string, string> policy => 4-byte raw version */
    private array $policyToVersionBytes;
    /** @var array<string, string> 4-byte raw version => policy */
    private array $versionBytesToPolicy;

    /**
     * @param list<array{0: string, 1: string}> $publicVersionsHex
     * @param array<string, string> $policyToVersionBytes
     * @param array<string, string> $versionBytesToPolicy
     */
    private function __construct(
        public string $identifier,
        public string $p2pkhVersionHex,
        public string $p2shVersionHex,
        public string $segwitHrp,
        array $publicVersionsHex,
        array $policyToVersionBytes,
        array $versionBytesToPolicy,
    ) {
        $this->publicVersionsHex = $publicVersionsHex;
        $this->policyToVersionBytes = $policyToVersionBytes;
        $this->versionBytesToPolicy = $versionBytesToPolicy;
    }

    /**
     * Data-only pair-list admission (C5 F3). Validates identifier, 1B hex versions, lowercase HRP,
     * and the complete 3-policy O02 public version map (4B hex).
     * DerivePublicAddress only admits networks semantically equivalent to NetworkDefinitions::shipped().
     *
     * @throws PrimitivesException INVALID_DEFINITION on malformed/missing/duplicate/invalid entries.
     */
    public static function fromEntries(mixed $entries): self;

    public function p2pkhVersionBytes(): string;
    public function p2shVersionBytes(): string;

    /**
     * Returns 4 raw bytes for a mapped policy string, or null for a well-typed unmapped policy string.
     *
     * @throws PrimitivesException MALFORMED_INPUT when $policy is not a string or is empty.
     */
    public function publicVersionBytesForPolicy(mixed $policy): ?string;

    /**
     * Returns policy string for a mapped 4-byte raw version, or null for a well-typed 4-byte unmapped version.
     *
     * @throws PrimitivesException MALFORMED_INPUT when $versionBytes is not a 4-byte string.
     */
    public function policyForPublicVersionBytes(mixed $versionBytes): ?string;

    /**
     * Detached copy sorted by versionHex (strcmp lowercase): list<array{0: string, 1: string}> ([versionHex, policy]).
     * Always contains the full 3-policy O02 map; active operation routes live in inspect()->supportedRoutes.
     *
     * @return list<array{0: string, 1: string}>
     */
    public function publicVersionsHex(): array;

    public function semanticallyEquals(self $other): bool;

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be unserialized.');
    }
}

final readonly class NetworkDefinitions implements \Serializable
{
    /** @var array<string, NetworkDefinition> */
    private array $byId;

    /** @param array<string, NetworkDefinition> $byId */
    private function __construct(array $byId)
    {
        $this->byId = $byId;
    }

    /** Returns the closed shipped Bitcoin catalog ('mainnet', 'testnet'). No per-network methods (M02 O05). */
    public static function shipped(): self;

    /**
     * @throws PrimitivesException MALFORMED_INPUT (non-string or empty) | UNSUPPORTED_INTENT (unknown identifier).
     */
    public function get(mixed $identifier): NetworkDefinition;

    /**
     * @throws PrimitivesException MALFORMED_INPUT (not NetworkDefinition) | UNSUPPORTED_INTENT (unknown id) | INVALID_DEFINITION (conflicting parameters).
     */
    public function resolveEquivalent(mixed $network): NetworkDefinition;

    /** @return list<string> ['mainnet', 'testnet'] */
    public function identifiers(): array;

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('NetworkDefinitions cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('NetworkDefinitions cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('NetworkDefinitions cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('NetworkDefinitions cannot be unserialized.');
    }
}

final readonly class PublicAddressResult implements \Serializable
{
    /**
     * @param list<int> $relativePath Non-empty list of 1..255 non-hardened child indices (0..2147483647), deep-detached.
     * @throws PrimitivesException INTERNAL_FAILURE if invariants fail (empty address, unknown policy, invalid networkId, invalid relativePath).
     */
    public function __construct(
        public string $address,
        public string $networkId,
        public string $policy,
        #[\SensitiveParameter] public array $relativePath,
    ) {}

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be unserialized.');
    }
}

final readonly class DerivePublicAddress implements \Serializable
{
    private function __construct(/* Internal\Core\ProtocolAssembly + NetworkDefinitions */) {}

    /**
     * Builds the shipped release profile ('bitcoin-m06-p2pkh-v1' in M06, 'bitcoin-m07-v1' in M07) with default providers.
     *
     * @throws PrimitivesException ENVIRONMENT_FAILURE | INVALID_DEFINITION | INTERNAL_FAILURE
     */
    public static function default(): self;

    /**
     * Typed DI-friendly factory. Non-BitcoinProviders throws native \TypeError.
     * M06 ('bitcoin-m06-p2pkh-v1') rejects non-null SegwitV0KeyHashEncoder with INVALID_DEFINITION.
     * M07 ('bitcoin-m07-v1') requires non-null SegwitV0KeyHashEncoder (null throws INVALID_DEFINITION).
     *
     * @throws PrimitivesException ENVIRONMENT_FAILURE | INVALID_DEFINITION | INTERNAL_FAILURE
     */
    public static function withProviders(BitcoinProviders $providers): self;

    /**
     * Strict M02 O06 validation prelude & execution order (1 -> 4b -> 11).
     *
     * @throws PrimitivesException
     * @throws \TypeError if $network is not a NetworkDefinition
     */
    public function derive(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        NetworkDefinition $network,
        mixed $policy,
    ): PublicAddressResult;

    public function inspect(): AssemblyInspectionView;

    /**
     * Applies stages 1, 3, and 4b identically to derive().
     *
     * @throws PrimitivesException MALFORMED_INPUT | UNSUPPORTED_INTENT | INVALID_DEFINITION
     * @throws \TypeError if $network is not a NetworkDefinition
     */
    public function inspectRoute(NetworkDefinition $network, mixed $policy): RouteInspectionView;

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('DerivePublicAddress cannot be unserialized.');
    }
}
```

#### Strict M02 O06 Execution Order in `DerivePublicAddress::derive()`

1. `$network` type check (native `\TypeError` if non-`NetworkDefinition`; `#[\SensitiveParameter]` redacts args #1/#2) + shipped equivalence (`UNSUPPORTED_INTENT` / `INVALID_DEFINITION`).
2. `$relativePath`: non-array → `MALFORMED_INPUT`; empty array `[]`, non-list associative/sparse array, length `> 255`, or any element not an `int` or outside `0..2147483647` → `PATH_BOUNDS`.
3. `$policy` type & global allowlist `AddressPolicy::ALL` (`MALFORMED_INPUT` / `UNSUPPORTED_INTENT`).
4. `$extendedPublicKey` shape: non-empty printable non-whitespace ASCII string (`\x21-\x7e`, `1..160` bytes) (`MALFORMED_INPUT`).
5. **(4b)** Active route check for `($network->identifier, $policy)` in the release profile (`UNSUPPORTED_INTENT` before Base58 decode).
6. **(5)** Base58Check decode → exact 78-byte BIP32 payload + root metadata (`depth=0 => fp=0x00000000, child=0`) (`MALFORMED_INPUT`).
7. **(6)** 4-byte version allowlist lookup against shipped network map (`UNSUPPORTED_VERSION` before point validation).
8. **(7)** Secp256k1 point admission (`MALFORMED_INPUT` / `PROVIDER_FAILURE`).
9. **(8)** Network and policy compatibility: `$network->policyForPublicVersionBytes($versionBytes) === $policy` (throwing `INCOMPATIBLE_INTENT` if `null` — e.g. testnet `tpub` on `mainnet` — or mismatched).
10. **(9)** Depth overflow check: `node.depth + count($relativePath) <= 255` (`PATH_BOUNDS`).
11. **(10)** Iterative CKDpub derivation via single-parse `addScalar` (`INVALID_CHILD` on `tweak >= n` or infinity / `PROVIDER_FAILURE`).
12. **(11)** Address encoding & `PublicAddressResult` construction (`PROVIDER_FAILURE` / `INTERNAL_FAILURE`).

### 3.3 `PayCryptoMe\Primitives\Inspection\` (`3A+(b)` — Pure `2A` DTOs)

All `Inspection\` DTOs (`StepInspectionView`, `RouteInspectionView`, and `AssemblyInspectionView`) are `final readonly` and implement `\Serializable`. They have validated `public __construct(...)` methods rejecting invalid shapes with `PrimitivesException(INTERNAL_FAILURE)`, deep-detach nested arrays, and throw `\BadMethodCallException` from `serialize()`, `unserialize()`, `__serialize()`, and `__unserialize()`. No `clearsSensitivity`, `tier2DoubleLabel`, `capabilityDoubles`, or `PlanProvenance` fields appear in public DTOs.

- **`StepInspectionView`**: `final readonly class implements \Serializable`; properties: `int $index` (0-based), `list<string> $occurrencePath`, `string $capability`, `string $ownership` (`'owned'|'delegated'`), `string $securityTier` (`'PUBLIC_ONLY'`), `list<string> $providerContracts`, `array<string, string> $providerLabels`, `array<string, array<string, mixed>> $inputs`, `array<string, array<string, mixed>> $parameters`, `list<string> $outputs`.
- **`RouteInspectionView`**: `final readonly class implements \Serializable`; properties: `string $routeKey` (`"{networkId}/{policy}"`), `string $networkId`, `string $policy`, `string $bodyContract`, `string $rootFlow`, `int $stepCount`, `list<StepInspectionView> $steps`, `array<string, array<string, mixed>> $outputs`.
- **`AssemblyInspectionView`**: `final readonly class implements \Serializable`; properties: `string $protocolId` (`'bitcoin'`), `string $revisionId` (`'bitcoin-m06-p2pkh-v1'` / `'bitcoin-m07-v1'`), `string $maxSecurityTier` (`'PUBLIC_ONLY'`), `string $catalogueDigest` (64 lowercase hex), `string $preludeCapability` (`'raw-public-request-admission'`), `list<string> $supportedRoutes`, `array<string, string> $providerBindings`, `array<string, RouteInspectionView> $routes`.

All three inspection classes implement `serialize(): ?string` and `unserialize(string $data): void`; both throw `\BadMethodCallException`, as do `__serialize()` and `__unserialize()`.

```php
final readonly class StepInspectionView implements \Serializable
{
    public function serialize(): ?string { throw new \BadMethodCallException('StepInspectionView cannot be serialized.'); }
    public function unserialize(string $data): void { throw new \BadMethodCallException('StepInspectionView cannot be unserialized.'); }
    public function __serialize(): array { throw new \BadMethodCallException('StepInspectionView cannot be serialized.'); }
    public function __unserialize(array $data): void { throw new \BadMethodCallException('StepInspectionView cannot be unserialized.'); }
}

final readonly class RouteInspectionView implements \Serializable
{
    public function serialize(): ?string { throw new \BadMethodCallException('RouteInspectionView cannot be serialized.'); }
    public function unserialize(string $data): void { throw new \BadMethodCallException('RouteInspectionView cannot be unserialized.'); }
    public function __serialize(): array { throw new \BadMethodCallException('RouteInspectionView cannot be serialized.'); }
    public function __unserialize(array $data): void { throw new \BadMethodCallException('RouteInspectionView cannot be unserialized.'); }
}

final readonly class AssemblyInspectionView implements \Serializable
{
    public function serialize(): ?string { throw new \BadMethodCallException('AssemblyInspectionView cannot be serialized.'); }
    public function unserialize(string $data): void { throw new \BadMethodCallException('AssemblyInspectionView cannot be unserialized.'); }
    public function __serialize(): array { throw new \BadMethodCallException('AssemblyInspectionView cannot be serialized.'); }
    public function __unserialize(array $data): void { throw new \BadMethodCallException('AssemblyInspectionView cannot be unserialized.'); }
}
```

#### Pinned Candidate A `catalogueDigest` Values

| Release Profile | Flows / Routes / Contracts | Pinned Candidate A `catalogueDigest` |
|---|---|---|
| M06 (`bitcoin-m06-p2pkh-v1`) | 3 flows, 2 routes, 5 contracts | `b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4` |
| M07 (`bitcoin-m07-v1`) | 5 flows, 6 routes, 6 contracts | `f36cb33f615815ff61de1b37a58c92bce35e8cd7a24c3805e9543a0490837262` |

`SourceRecovery`, `RecoveredCatalogue`, and `PlanProvenance` (`bindingSetId`, `targetsDigest`, `occurrenceCompositionMap`) live strictly in `@internal` (`PayCryptoMe\Primitives\Internal\Bitcoin\`).

### 3.4 `PayCryptoMe\Primitives\Provider\` (`2A`)

All 6 provider interfaces keep native `mixed` parameters (PHP forbids narrowing `mixed` to `string` in `implements`) and throw only `PrimitivesException`.

| Interface & Method | Valid Input | Return | Literal Failure Table (`PrimitivesException`) |
|---|---|---|---|
| `Sha256::hash(#[\SensitiveParameter] mixed $bytes): string` | `string` (any length) | 32B raw | non-string → `MALFORMED_INPUT`; runtime fault or len != 32B → `PROVIDER_FAILURE` |
| `Ripemd160::hash(#[\SensitiveParameter] mixed $bytes): string` | `string` (any length) | 20B raw | non-string → `MALFORMED_INPUT`; missing algo → `ENVIRONMENT_FAILURE`; runtime fault or len != 20B → `PROVIDER_FAILURE` |
| `HmacSha512::mac(#[\SensitiveParameter] mixed $key, #[\SensitiveParameter] mixed $data): string` | 2× `string` | 64B raw | non-string → `MALFORMED_INPUT`; runtime fault or len != 64B → `PROVIDER_FAILURE` |
| `Secp256k1PointOperations::admit(#[\SensitiveParameter] mixed $compressedPublicKey): string` | 33B raw, `0x02`/`0x03`, `0 < x < FIELD_PRIME`, on curve | Canonical 33B raw | non-string / len != 33B / bad prefix / `x === 0` or `x >= FIELD_PRIME` / exact `Exception('Invalid point')` → `MALFORMED_INPUT`; post-parse `validate()['result'] !== true` or non-canonical round-trip or other `\Throwable` → `PROVIDER_FAILURE` (Issue #50) |
| `Secp256k1PointOperations::addScalar(#[\SensitiveParameter] mixed $compressedPublicKey, #[\SensitiveParameter] mixed $tweak): PointAdditionOutcome` | Valid 33B key; 32B BE `$tweak` in `0 <= tweak < n` (no mod reduction; `0` valid) | `PointAdditionOutcome::finite(33B)` or `::infinity()` | invalid type/width or `tweak >= n` or invalid parent point → `MALFORMED_INPUT`; library/post-parse/output fault → `PROVIDER_FAILURE` |
| `Base58Check::decode(#[\SensitiveParameter] mixed $text): string` | ASCII `1..160` bytes, valid checksum, raw >= 5B | Payload without 4B checksum (`>= 1B`) | non-string / empty / `> 160B` / `InvalidArgumentException` on raw decode / raw `< 5B` → `MALFORMED_INPUT`; `\RuntimeException` on checked decode applies **M04 differential re-encode rule**: re-encode with same `PhpEncoder` — if equal to `$text` → `PROVIDER_FAILURE`, else `MALFORMED_INPUT`; other `\Throwable` → `PROVIDER_FAILURE` |
| `Base58Check::encode(#[\SensitiveParameter] mixed $payload): string` | `string` `1..78` bytes | Base58Check text | non-string / empty / `> 78B` → `MALFORMED_INPUT`; output must match Base58 alphabet `/\A[1-9A-HJ-NP-Za-km-z]+\z/` with length in `[$n, (int) ceil($n * log(256) / log(58))]` where `$n = strlen($payload) + 4` (`5..7` for 1B, `25..35` for 21B Bitcoin address payloads, `82..112` for 78B `xpub` payloads; 21B P2PKH/P2SH address encoding enforces `{25,35}`); malformed/impossible output (`'0OIl'`, `'x'`, `160×'A'`, NUL, or whitespace) → `PROVIDER_FAILURE` at the encode boundary, never `SUCCESS` or `INTERNAL_FAILURE` |
| `SegwitV0KeyHashEncoder::encode(mixed $hrp, #[\SensitiveParameter] mixed $program): string` | Lowercase ASCII `$hrp` (`'bc'`/`'tb'`), exact 20B `$program` | Bech32 v0 address | non-string / invalid `$hrp` / `strlen($program) !== 20` → `MALFORMED_INPUT`; output must be lowercase ASCII, start with `$hrp . '1q'`, have exact length `strlen($hrp) + 40`, and use only Bech32 charset `[qpzry9x8gf2tvdw0s3jn54khce6mua7l]` for data+checksum; malformed/uppercase/impossible output → `PROVIDER_FAILURE` at the encode boundary |

- **`PointAdditionOutcome`**: `final readonly class implements \Serializable`, `private __construct`, factories `finite(#[\SensitiveParameter] mixed $compressedPublicKey): self` (rejects non-33B or prefix != `0x02`/`0x03` with `PROVIDER_FAILURE`) and `infinity(): self`; methods `isInfinity(): bool`, `compressedPublicKey(): string` (throws `INTERNAL_FAILURE` on infinity — `3.2A`), and all four serialization methods throw `\BadMethodCallException`.

  ```php
  public function serialize(): ?string { throw new \BadMethodCallException('PointAdditionOutcome cannot be serialized.'); }
  public function unserialize(string $data): void { throw new \BadMethodCallException('PointAdditionOutcome cannot be unserialized.'); }
  public function __serialize(): array { throw new \BadMethodCallException('PointAdditionOutcome cannot be serialized.'); }
  public function __unserialize(array $data): void { throw new \BadMethodCallException('PointAdditionOutcome cannot be unserialized.'); }
  ```

- **`BitcoinProviders`** (mapped in `PublicBootstrap` in Deptrac):
  - `final readonly class BitcoinProviders implements \Serializable`; `private __construct`; `serialize()`, `unserialize()`, `__serialize()`, and `__unserialize()` throw `\BadMethodCallException`.
  - `default(): self` — instantiates `PhpRuntimeSha256`, `PhpRuntimeRipemd160`, `PhpRuntimeHmacSha512`, `SimplitoSecp256k1Adapter`, `TuupolaBase58CheckAdapter` (plus `BitWaspSegwitV0EncoderAdapter` in M07) after `PhpRuntimeEnvironmentCheck` (no public `?$envCheck`).
  - `explicit(Sha256 $sha256, Ripemd160 $ripemd160, HmacSha512 $hmacSha512, Secp256k1PointOperations $secp256k1, Base58Check $base58Check): self` — **immutable 5-argument signature forever**.
  - Literal getters and immutable withers:

    ```php
    public function sha256(): Sha256;
    public function ripemd160(): Ripemd160;
    public function hmacSha512(): HmacSha512;
    public function secp256k1(): Secp256k1PointOperations;
    public function base58Check(): Base58Check;
    public function segwitV0KeyHashEncoder(): ?SegwitV0KeyHashEncoder;

    public function withSha256(Sha256 $provider): self;
    public function withRipemd160(Ripemd160 $provider): self;
    public function withHmacSha512(HmacSha512 $provider): self;
    public function withSecp256k1(Secp256k1PointOperations $provider): self;
    public function withBase58Check(Base58Check $provider): self;
    public function withSegwitV0KeyHashEncoder(SegwitV0KeyHashEncoder $provider): self;
    ```

    ```php
    public function serialize(): ?string { throw new \BadMethodCallException('BitcoinProviders cannot be serialized.'); }
    public function unserialize(string $data): void { throw new \BadMethodCallException('BitcoinProviders cannot be unserialized.'); }
    public function __serialize(): array { throw new \BadMethodCallException('BitcoinProviders cannot be serialized.'); }
    public function __unserialize(array $data): void { throw new \BadMethodCallException('BitcoinProviders cannot be unserialized.'); }
    ```

---

## 4. Candidate A Porting & M06 Pack Recipe (`src/Internal/`)

1. **`Internal\Core\` (Optimized Candidate A):**
   - `SecurityTier` has **1 case only**: `enum SecurityTier: int { case PUBLIC_ONLY = 0; }`.
   - `ProtocolAssembly` exposes `@internal public function boundNetwork(string $identifier): ProtocolNetworkDefinition`, requires `ProtocolNetworkDefinition` in `execute(ProtocolNetworkDefinition $network, string $policy, #[\SensitiveParameter] mixed $request)`, and retains `GenericProviderWiring`.
   - `Internal\Core` contains `0` protocol symbols (`Bitcoin`, `Bip32`, `P2pkh`, `Segwit`, `PublicAddress`).
   - Replace cross-layer free functions with `public static` methods on `final` utility classes (`CoreGuards`, `CoreDetacher`, `CoreIdentifiers`).
2. **`Internal\Shared\CoreProviderBridge` (`G11`):**
   - Wraps the 6 `Provider\*` interfaces, translating `Failure\PrimitivesException` → `Internal\Core\CoreException` of the same category **inside** `ProviderBoundary::call` closures.
   - Projects exact contracts when building `GenericProviderWiring::fromMap(...)`: 5 contracts in M06 (`'sha256'`, `'ripemd160'`, `'hmac-sha512'`, `'secp256k1-point-ops'`, `'base58check'`) or 6 in M07 (`+ 'segwit-v0-keyhash-encoder'`), so `assertExactContracts` fails with `INVALID_DEFINITION` on mismatch.
3. **`Internal\Shared\` (`Bip32PackOps`, `ExtendedPublicKeyRequest`, `ExtendedPublicNode`):**
   - `0` `Bitcoin*` symbols in `Internal\Shared`.
   - Clean-port strip list: remove `'decoded:'`, `'fixture-key'`, and `'malformed-key:'` branches from `admitKey`; rename `$ecc->addScalarOutcome(...)` → `$ecc->addScalar(...)`; target `Provider\PointAdditionOutcome`.
    - `ExtendedPublicKeyRequest`: non-array `$relativePath` → `CoreException(MALFORMED_INPUT)`; empty array, non-list associative/sparse array, length `> 255`, or any non-int/out-of-range element (`0..2147483647`) → `CoreException(BOUNDS_EXCEEDED)` → public `PATH_BOUNDS`.
   - `ExtendedPublicNode` validates: `version` 4B, `depth` `0..255`, `parentFingerprint` 4B, `childNumber` `0..4294967295` (full uint32, `G16`), `chainCode` 32B, `publicKey` 33B (`0x02`/`0x03`); root rule (`depth === 0 => fp == 4×\0 && child == 0`) stays in `admitKey` envelope admission.
4. **`Internal\Bitcoin\` (`BitcoinPackBuilder`, `BitcoinPackOps`, `BitcoinCatalogue`, `SourceRecovery`):**
   - Strip `class_alias`, replace `extends Bip32PackOps` with composition, and remove all out-of-scope code (`Taproot`, `BCH`, `Monero`, `XOnly`).
    - `publicAddressResult` reads `request` (`ExtendedPublicKeyRequest`) and `address`, then constructs `Bitcoin\Address\PublicAddressResult($address, $network->identifier, $policy, $relativePath)`; no derived key is exposed. `resultAdapter` validates `: PublicAddressResult`. Preserve the exact 5-step Candidate A `public-address` flow and both pinned `catalogueDigest` values above.
   - **Literal `buildBitcoinM06P2pkhPack()`:** `protocolId: 'bitcoin'`, `revisionId: 'bitcoin-m06-p2pkh-v1'`, `maxSecurityTier: SecurityTier::PUBLIC_ONLY`, `networkSchema` with 3 global policies + full 6-version O02 map, `flows: ['hash160', 'public-address', 'p2pkh-address']`, `routeSpecs`: 2 routes (`mainnet/p2pkh`, `testnet/p2pkh`, `rootFlow: 'public-address'`, `expectedBodyContract: 'public-address'`, `targets: [['at' => ['encode'], 'composition' => 'p2pkh-address']]`), `requiredProviderContracts`: 5 contracts using `'secp256k1-point-ops'`.

---

## 5. M06 Entry Engineering Standards & 7 Mechanical Quality Gates

### Engineering Constitution (Bounded by Canonical v1.8)

- **SOLID / Clean Code / DRY:** Every concrete class in `src/` is `final`; prefer composition over inheritance (`0` `extends` between project classes; only `PrimitivesException extends \RuntimeException`); LSP is enforced by `Provider\` failure tables; no speculative coin hierarchies or manager classes.
- **Atomic Pipelines:** Do **not** impose an artificial line-count cap that splits Candidate A atomic pipelines (`admitKey`, `fromVerifiedCatalogue`) into staged fragments.

### Gate 1 — `composer.json`

```json
{
  "name": "paycrypto-me/primitives",
  "require": {
    "php": "^8.3",
    "php-64bit": "*",
    "ext-ctype": "*",
    "ext-gmp": "*",
    "ext-hash": "*",
    "simplito/bn-php": "~1.1.0",
    "simplito/elliptic-php": "^1.0.13",
    "tuupola/base58": "^2.2.0"
  },
  "require-dev": {
    "deptrac/deptrac": "^4.7.3",
    "friendsofphp/php-cs-fixer": "^3.95",
    "phpstan/phpstan": "^2.4.1",
    "phpstan/phpstan-strict-rules": "^2.1.3",
    "phpunit/phpunit": "^10.5.67",
    "shipmonk/composer-dependency-analyser": "^1.8.4"
  },
  "scripts": {
    "lint": "php -r 'foreach ([\"src\", \"tests\"] as $dir) { $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir)); foreach ($it as $f) { if ($f->getExtension() === \"php\") { passthru(\"php -l \" . escapeshellarg($f->getPathname()), $c); if ($c !== 0) exit($c); } } }'",
    "cs": "vendor/bin/php-cs-fixer fix --dry-run --diff --using-cache=no",
    "test": "php -d error_reporting=E_ALL -d display_errors=stderr -d zend.exception_ignore_args=0 vendor/bin/phpunit",
    "analyse": "vendor/bin/phpstan analyse --no-progress",
    "deptrac": "vendor/bin/deptrac analyse --config-file=deptrac.yaml --no-cache --no-progress",
    "deps": "vendor/bin/composer-dependency-analyser --config=composer-dependency-analyser.php",
    "invariants": "php scripts/check-architecture-invariants.php",
    "ci": [
      "@composer validate --strict",
      "@composer check-platform-reqs",
      "@lint",
      "@cs",
      "@analyse",
      "@deptrac",
      "@deps",
      "@invariants",
      "@test"
    ]
  },
  "config": {
    "platform": { "php": "8.3" },
    "sort-packages": true
  }
}
```

### Gate 2 — `phpstan.neon.dist`

```neon
includes:
    - vendor/phpstan/phpstan-strict-rules/rules.neon

parameters:
    level: max
    paths:
        - src
        - tests
    excludePaths:
        - tests/WeakCaller
    treatPhpDocTypesAsCertain: true
    reportUnmatchedIgnoredErrors: true
    tmpDir: .phpstan.cache
```

`@phpstan-ignore` without a specific identifier and inline technical justification is forbidden. Post-admission internal code uses typed private helpers (`#[\SensitiveParameter]`) rather than propagating untyped `mixed`.

### Gate 3 — `deptrac.yaml`

```yaml
deptrac:
  paths:
    - ./src
  layers:
    - name: PublicFailure
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Failure\\' }]
    - name: PublicInspection
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Inspection\\' }]
    - name: PublicProvider
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Provider\\(?!BitcoinProviders$)' }]
    - name: PublicBitcoin
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Bitcoin\\Address\\(?!DerivePublicAddress$)' }]
    - name: PublicBootstrap
      collectors:
        - type: classLike
          value: '^PayCryptoMe\\Primitives\\(Bitcoin\\Address\\DerivePublicAddress|Provider\\BitcoinProviders)$'
    - name: InternalCore
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Internal\\Core\\' }]
    - name: InternalShared
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Internal\\Shared\\' }]
    - name: InternalBitcoin
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Internal\\Bitcoin\\' }]
    - name: InternalAdapterSimplito
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Internal\\Adapter\\Simplito\\' }]
    - name: InternalAdapterTuupola
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Internal\\Adapter\\Tuupola\\' }]
    - name: InternalAdapterRuntime
      collectors: [{ type: classLike, value: '^PayCryptoMe\\Primitives\\Internal\\Adapter\\Runtime\\' }]
    - name: VendorSimplito
      collectors: [{ type: classLike, value: '^(Elliptic|BN)\\' }]
    - name: VendorTuupola
      collectors: [{ type: classLike, value: '^Tuupola\\Base58' }]
  ruleset:
    PublicFailure: []
    PublicInspection: [PublicFailure]
    PublicProvider: [PublicFailure]
    PublicBitcoin: [PublicFailure]
    PublicBootstrap: [PublicBitcoin, PublicInspection, PublicProvider, PublicFailure, InternalCore, InternalShared, InternalBitcoin, InternalAdapterSimplito, InternalAdapterTuupola, InternalAdapterRuntime]
    InternalCore: []
    InternalShared: [InternalCore, PublicProvider, PublicFailure]
    InternalBitcoin: [InternalCore, InternalShared, PublicBitcoin, PublicInspection, PublicProvider, PublicFailure]
    InternalAdapterSimplito: [PublicProvider, PublicFailure, VendorSimplito]
    InternalAdapterTuupola: [PublicProvider, PublicFailure, VendorTuupola]
    InternalAdapterRuntime: [PublicProvider, PublicFailure]
```

*(M07 adds `InternalAdapterBitWasp` + `VendorBitWasp` matching `^BitWasp\\Bech32`.)*

### Gate 4 — `composer-dependency-analyser.php` & `.php-cs-fixer.dist.php`

- **`composer-dependency-analyser.php`:** Scans `src/` (prod) and `tests/` (dev). `simplito/bn-php` is declared in `require` (no shadow-dependency ignore). If `src/` has no direct `gmp_*` call, ignore `UNUSED_DEPENDENCY` on `ext-gmp` with an explicit comment citing Issue #50.
- **`.php-cs-fixer.dist.php`:** `setRiskyAllowed(true)` with `['@PER-CS2.0' => true, 'declare_strict_types' => true, 'strict_comparison' => true, 'no_unused_imports' => true, 'ordered_imports' => ['sort_algorithm' => 'alpha']]` over `src/` and `tests/`, always invoked with `--using-cache=no`.

### Gate 5 — `scripts/check-architecture-invariants.php`

1. **100% Deptrac coverage:** Every class/interface/enum/trait in `src/` matches **exactly 1** layer in `deptrac.yaml`.
2. **No cross-layer free functions:** Zero free function declarations in `src/` namespaces.
3. **Zero mutable `static` state (Guardrail #4):** Token check (`token_get_all`) forbids class `static` properties and local `static $var` (allowing `static fn`, `static function`, and static methods).
4. **Composition over inheritance:** Every concrete class in `src/` is `final`; only `Failure\PrimitivesException extends \RuntimeException`.
5. **No layer leakage / Guardrails #1–#3:** Forbids `Internal\*` in public signatures/properties/PHPDocs; strips comments and forbids `VIEW_ONLY`, `SECRET`, `clearsSensitivity`, `class_alias`, `eval`, `'decoded:'`, `'fixture-key'`, `'malformed-key:'`, `Taproot`, `XOnly`, `Monero`, `BitcoinCash`; forbids `Bitcoin*` in `src/Internal/Shared/` and protocol symbols in `src/Internal/Core/`.
6. **Reflection `#[\SensitiveParameter]`:** Asserts attribute presence on `DerivePublicAddress::derive` (`$extendedPublicKey`, `$relativePath`), `SetupDiagnostic::create` (all 9 params), all 6 `Provider\` interfaces, `PointAdditionOutcome::finite`, `ProtocolAssembly::execute` (`$request`), `ProviderBoundary::call` (`$call`), `admitKey`, and `ckdPath`.
7. **Behavioral `3.3A` serialization check:** On all 11 instantiable public classes across `Failure\`, `Bitcoin\Address\`, `Inspection\`, and `Provider\`, assert `\BadMethodCallException` from `serialize()`, `unserialize()`, `__serialize()`, and `__unserialize()`; exercise `C:` and `O:` payloads with `0` deprecations on PHP 8.3–8.5 and `0` PHPStan `max` errors.

### Gates 6 & 7 — `phpunit.xml.dist`, `Dockerfile`, `php-images.sh` & Release Hygiene

- **`phpunit.xml.dist`:** Enables `failOnDeprecation="true"`, `failOnWarning="true"`, `failOnNotice="true"`, `failOnRisky="true"`. Covers M06 `Q01–Q12` (`Q09` full mainnet/testnet, `Q01` P2PKH + `UNSUPPORTED_INTENT` on 4 non-P2PKH routes with 0 SegWit calls, `Q10/Q11` rejected in M06, `Q12` with `0` `ext-sodium` and injectable internal `PhpRuntimeEnvironmentCheck`), `tests/WeakCaller/` (`strict_types=0`), recursive `getTrace()` `#[\SensitiveParameter]` canaries (`zend.exception_ignore_args=0`), contract-parity against M05 freeze, and `< 128 KiB` setup budget.
- **`Dockerfile`:** Installs `libgmp-dev` and `docker-php-ext-install gmp` as `root` **before** `USER app`.
- **`scripts/php-images.sh`:** Matrix `PHP_VERSIONS=(8.3 8.4 8.5)` with pinned base digests:
  - `php:8.3.36-cli-bookworm@sha256:cdb77e306d6bb99db40e513fbe036ecc6c53b575cbcb7e581387845fef26d755`
  - `php:8.4.27-cli-bookworm@sha256:496b5e02fe9fe44fcfb715023b931048111dc4e0bc719789d83c906be9f04b05`
  - `php:8.5.12-cli-bookworm@sha256:390c25b2a1c451c21fcc861d6003fe9662dc2e5903d82074fb009311dd463526`
- **`.gitattributes`, `.gitignore`, `scripts/check-release.sh`:** Add `deptrac.yaml`, `.deptrac.cache`, `.php-cs-fixer.dist.php`, `.php-cs-fixer.cache`, `composer-dependency-analyser.php` to `export-ignore` and tarball checks; ignore `.deptrac.cache` and `.php-cs-fixer.cache` in `.gitignore`.

---

## 6. Cold Budget Measurement Contract (`G18`)

- **Hard Composition Setup Gate (`< 128 KiB` / `131,072 B`):** Measure `ProtocolAssembly::fromPack` / `DerivePublicAddress::withProviders($preBuiltDoubles)` using `memory_reset_peak_usage()`, `-d opcache.enable_cli=0`, 200 samples, `0` crossings allowed.
- **Separate Real-Vendor First-Use Report:** `new \Elliptic\EC('secp256k1')` (Simplito) retains ~`865 KiB` (`~965 KiB` peak) in `Curves::$curves` on first instantiation per PHP-FPM request. Report this separately as an informative vendor metric; never mix it into the `< 128 KiB` composition setup gate.

---

## 7. M05 Verification Reference & M06–M09 Handoff Checklist

- **M05 Freeze Validation:** [probe-public-api-freeze.php](probe-public-api-freeze.php) validates `PUBLIC_ONLY`-only DTO outputs and `0` `VIEW_ONLY`/`SECRET` tokens across the freeze model namespaces. Stripping `VIEW_ONLY`/`SECRET` from `Internal\Core\SecurityTier` is enforced mechanically by Gate 5 on M06 `src/`. [freeze-lab/weak-caller-freeze.php](freeze-lab/weak-caller-freeze.php) covers weak callers; the probes also validate signatures, `CoreProviderBridge`, O06 precedence (1–4b–11), pinned digests, `3.3A` serialization, `< 128 KiB` setup budget, and mandatory `--real-vendor` (`Simplito` + `Tuupola PhpEncoder`) across PHP `8.3.36 / 8.4.27 / 8.5.12`, alongside `41/41` M05 regression probes.
- **M06 Entry Obligations:**
  1. Land the 7 mechanical gates, `Dockerfile`, `scripts/php-images.sh`, `.gitattributes`, `.gitignore`, and `scripts/check-release.sh`.
  2. Implement `src/` (`bitcoin-m06-p2pkh-v1`) and `tests/` (`Q01–Q12` M06 subset, `tests/WeakCaller/`, `tests/Support/`).
  3. Add a **contract-parity test** executing the M05 freeze contract directly against real `src/` classes via Composer autoload.
  4. Reconcile `README.md` (8.3/8.4/8.5 matrix + gates), [docs/GUIDE-RELEASE.md](../../../GUIDE-RELEASE.md), and [M05/README.md](README.md) (Phase C Documentation Maintenance Gate).
- **M07–M09 Obligations:** M07 adds `BitWaspSegwitV0EncoderAdapter`, `InternalAdapterBitWasp`, and all 6 routes (`bitcoin-m07-v1`); M08 verifies assembled `CP-01..CP-12`; M09 conducts independent challenge on new revisions without modifying issued reports.
