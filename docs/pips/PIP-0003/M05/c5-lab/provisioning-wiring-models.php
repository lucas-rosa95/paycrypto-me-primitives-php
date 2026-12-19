<?php
declare(strict_types=1);

namespace M05C5Lab;

// Offline M05/C5 laboratory models (Post-PIP00061 hardened Area 5 provider wiring).
// Pure lower-layer provider boundary with zero dependency on ownership/catalogue declarations:
//   - Unified ProvisioningException aligned with PHP-CONTRACTS.md failure taxonomy
//   - Explicit closed 1-to-1 ProviderWiring (5A vs 5B fallback chain vs 5C embedded provider)
//   - Parameterized required contract sets: REQUIRED_M06_P2PKH_CONTRACTS (5) vs REQUIRED_M07_CONTRACTS (6)
//   - Raw mixed ingress guards on fromEntries() and providerFor() for F3 weak-caller replay

final class ProvisioningException extends \RuntimeException
{
    public function __construct(
        public readonly string $reason,
        public readonly ?string $detail = null,
        ?string $message = null,
    ) {
        parent::__construct($message ?? ($detail !== null ? "$reason:$detail" : $reason));
    }
}

// =========================================================================
// Delegated Lower Provider Contracts (Area 5 — 5A vs 5B vs 5C)
// =========================================================================

interface Sha256Provider
{
    public function hash(string $bytes): string;
}

interface Ripemd160Provider
{
    public function hash(string $bytes): string;
}

interface HmacSha512Provider
{
    public function mac(string $key, string $data): string;
}

interface PublicPointOperationsProvider
{
    public function admit(string $compressed): string;
    public function addScalar(string $compressed, string $tweak): string;
}

interface Base58CheckProvider
{
    public function decode(string $text): string;
    public function encode(string $payload): string;
}

interface SegwitV0KeyHashEncoderProvider
{
    public function encode(string $hrp, string $program): string;
}

/**
 * M06 P2PKH-only required provider contracts (5 contracts; omits segwit-v0-keyhash-encoder per CP-5.2 / O5).
 */
const REQUIRED_M06_P2PKH_CONTRACTS = [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'public-point-operations' => PublicPointOperationsProvider::class,
    'base58check' => Base58CheckProvider::class,
];

/**
 * M07 full initial Bitcoin required provider contracts (6 contracts; includes segwit-v0-keyhash-encoder).
 */
const REQUIRED_M07_CONTRACTS = [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'public-point-operations' => PublicPointOperationsProvider::class,
    'base58check' => Base58CheckProvider::class,
    'segwit-v0-keyhash-encoder' => SegwitV0KeyHashEncoderProvider::class,
];

const REQUIRED_PROVIDER_CONTRACTS = REQUIRED_M07_CONTRACTS;

/**
 * Injectable runtime environment capability check for ProviderWiring (no host-extension assumptions).
 */
final readonly class LabEnvironmentCheck
{
    /** @param array<string, bool> $facilities */
    public function __construct(
        private array $facilities = [
            'php-64bit' => true,
            'hash-sha256' => true,
            'hash-ripemd160' => true,
            'hash-hmac-sha512' => true,
            'ecc-backend' => true,
        ],
    ) {}

    public function verify(): void
    {
        foreach ($this->facilities as $name => $available) {
            if ($available !== true) {
                throw new ProvisioningException('ENVIRONMENT_FAILURE', 'missing-facility:' . $name);
            }
        }
    }
}

// Deterministic laboratory provider doubles (zero cryptographic algorithms or standardized codecs implemented).

final readonly class LabSha256Provider implements Sha256Provider
{
    public function __construct(
        public string $label = 'lab-sha256',
        public bool $faultOnHash = false,
        public ?string $badReturn = null,
    ) {}

    public function hash(string $bytes): string
    {
        if ($this->faultOnHash) {
            throw new \RuntimeException('vendor-sha256-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return hash('sha256', $this->label . "\0" . $bytes, true);
    }
}

final readonly class LabRipemd160Provider implements Ripemd160Provider
{
    public function __construct(
        public string $label = 'lab-ripemd160',
        public bool $faultOnHash = false,
        public ?string $badReturn = null,
    ) {}

    public function hash(string $bytes): string
    {
        if ($this->faultOnHash) {
            throw new \RuntimeException('vendor-ripemd160-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return substr(hash('sha256', $this->label . "\0" . $bytes, true), 0, 20);
    }
}

final readonly class LabHmacSha512Provider implements HmacSha512Provider
{
    public function __construct(public string $label = 'lab-hmac512') {}

    public function mac(string $key, string $data): string
    {
        return hash('sha512', $this->label . "\0" . $key . "\0" . $data, true);
    }
}

final readonly class LabPublicPointOperationsProvider implements PublicPointOperationsProvider
{
    public function __construct(
        public string $label = 'lab-ecc',
        public bool $faultOnAdmit = false,
        public ?string $badReturn = null,
    ) {}

    public function admit(string $compressed): string
    {
        if ($this->faultOnAdmit) {
            throw new \RuntimeException('vendor-ecc-internal-crash');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return $compressed;
    }

    public function addScalar(string $compressed, string $tweak): string
    {
        return $compressed;
    }
}

final readonly class LabBase58CheckProvider implements Base58CheckProvider
{
    public function __construct(
        public string $label = 'lab-b58',
        public bool $faultOnEncode = false,
        public ?string $overridePrefix = null,
        public ?string $badReturn = null,
    ) {}

    public function decode(string $text): string
    {
        return "decoded:$text";
    }

    public function encode(string $payload): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-base58-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return ($this->overridePrefix ?? 'b58:') . bin2hex($payload);
    }
}

final readonly class LabSegwitV0EncoderProvider implements SegwitV0KeyHashEncoderProvider
{
    public function __construct(
        public string $label = 'lab-segwit',
        public bool $faultOnEncode = false,
        public ?string $overridePrefix = null,
        public ?string $badReturn = null,
    ) {}

    public function encode(string $hrp, string $program): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-segwit-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        $prefix = $this->overridePrefix ?? ($hrp . '1q');
        return $prefix . bin2hex($program);
    }
}

/**
 * Helper building a complete valid pair-list of required lower provider contracts.
 * Defaults to REQUIRED_M07_CONTRACTS (6 contracts); pass REQUIRED_M06_P2PKH_CONTRACTS for M06 (5 contracts).
 *
 * @param array<string, object> $overrides
 * @param ?array<string, class-string> $requiredContracts
 * @return list<array{0: string, 1: object}>
 */
function defaultProviderEntries(array $overrides = [], ?array $requiredContracts = null): array
{
    $contractMap = $requiredContracts ?? REQUIRED_M07_CONTRACTS;
    $defaults = [
        'sha256' => new LabSha256Provider(),
        'ripemd160' => new LabRipemd160Provider(),
        'hmac-sha512' => new LabHmacSha512Provider(),
        'public-point-operations' => new LabPublicPointOperationsProvider(),
        'base58check' => new LabBase58CheckProvider(),
        'segwit-v0-keyhash-encoder' => new LabSegwitV0EncoderProvider(),
    ];
    $entries = [];
    foreach ($contractMap as $contract => $_interface) {
        $provider = $overrides[$contract] ?? $defaults[$contract]
            ?? throw new ProvisioningException('INVALID_DEFINITION', 'missing-default-provider', "No default lab provider for '$contract'");
        $entries[] = [$contract, $provider];
    }
    return $entries;
}

/**
 * Helper building the exact 5-contract pair-list for M06 P2PKH-only (omits segwit-v0-keyhash-encoder).
 *
 * @param array<string, object> $overrides
 * @return list<array{0: string, 1: object}>
 */
function defaultM06ProviderEntries(array $overrides = []): array
{
    return defaultProviderEntries($overrides, REQUIRED_M06_P2PKH_CONTRACTS);
}

/**
 * Candidate 5A (agreed): Explicit closed 1-to-1 ProviderWiring separate from definitions
 * and composition declarations.
 *   - Parameterized by required contract set (REQUIRED_M06_P2PKH_CONTRACTS = 5,
 *     REQUIRED_M07_CONTRACTS = 6, or custom qualification contract map — CP-5.2 / O5).
 *   - Pair-list provisioning preserves duplicate contract entries before normalization.
 *   - Rejects missing, unknown/extra, duplicate contracts, non-string contract names, and
 *     non-object/null/closure/wrong-interface providers with INVALID_DEFINITION.
 *   - providerFor(mixed $contract) rejects non-string/Stringable/empty inputs with MALFORMED_INPUT (CP-5.1).
 *   - Runs explicit environment capability check (ENVIRONMENT_FAILURE on missing facility).
 *   - Zero runtime fallback or autodetection; normalizes provider throw / invalid shape to
 *     PROVIDER_FAILURE and aborts immediately.
 */
final readonly class ProviderWiring
{
    /**
     * @param array<string, object> $providers
     * @param array<string, class-string> $requiredContracts
     */
    private function __construct(
        private array $providers,
        private array $requiredContracts,
    ) {}

    /**
     * @param mixed $entries Pair-list of [contractName, providerObject]
     * @param ?LabEnvironmentCheck $envCheck
     * @param ?array<string, class-string> $requiredContracts Defaults to REQUIRED_M07_CONTRACTS
     */
    public static function fromEntries(
        mixed $entries,
        ?LabEnvironmentCheck $envCheck = null,
        ?array $requiredContracts = null,
    ): self {
        $rawContracts = $requiredContracts ?? REQUIRED_M07_CONTRACTS;
        if ($rawContracts === []) {
            throw new ProvisioningException('INVALID_DEFINITION', 'empty-required-contracts');
        }
        $contractMap = [];
        foreach ($rawContracts as $contractName => $interfaceName) {
            if (!is_string($contractName) || $contractName === '' || !is_string($interfaceName) || $interfaceName === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-required-contracts');
            }
            $contractMap['' . $contractName] = '' . $interfaceName;
        }

        if (!is_array($entries) || !array_is_list($entries)) {
            throw new ProvisioningException('INVALID_DEFINITION', 'entries-not-list');
        }
        $bound = [];
        foreach ($entries as $pair) {
            if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2) {
                throw new ProvisioningException('INVALID_DEFINITION', 'malformed-pair');
            }
            [$contract, $provider] = $pair;
            if (!is_string($contract) || $contract === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-contract-name');
            }
            if (!isset($contractMap[$contract])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Unknown contract '$contract'");
            }
            if (isset($bound[$contract])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'duplicate-contract', "Duplicate contract '$contract'");
            }
            $expectedInterface = $contractMap[$contract];
            if (!is_object($provider) || $provider instanceof \Closure || !$provider instanceof $expectedInterface) {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-provider', "Provider for '$contract' must implement $expectedInterface");
            }
            $bound['' . $contract] = $provider;
        }
        if (count($bound) !== count($contractMap)) {
            throw new ProvisioningException('INVALID_DEFINITION', 'missing-contract');
        }
        ($envCheck ?? new LabEnvironmentCheck())->verify();
        return new self($bound, $contractMap);
    }

    public static function forM06P2pkh(mixed $entries, ?LabEnvironmentCheck $envCheck = null): self
    {
        return self::fromEntries($entries, $envCheck, REQUIRED_M06_P2PKH_CONTRACTS);
    }

    public static function forM07(mixed $entries, ?LabEnvironmentCheck $envCheck = null): self
    {
        return self::fromEntries($entries, $envCheck, REQUIRED_M07_CONTRACTS);
    }

    /**
     * Externally callable contract lookup accepting mixed raw input (CP-5.1 / F3 safe).
     * Rejects non-string/empty/Stringable/bool/int/float/null with MALFORMED_INPUT before any lookup.
     */
    public function providerFor(mixed $contract): object
    {
        if (!is_string($contract) || $contract === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-contract-name', 'Contract name must be a non-empty string');
        }
        return $this->providers[$contract]
            ?? throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Unknown contract '$contract'");
    }

    /**
     * Verifies this ProviderWiring matches an assembly's exact required contract set 1-to-1.
     * Validates every key and interface/class name before instanceof so PHP engine \Error can never escape (N3).
     *
     * @param array<string, class-string> $expectedContracts
     */
    public function assertExactContracts(array $expectedContracts): void
    {
        if ($expectedContracts === []) {
            throw new ProvisioningException('INVALID_DEFINITION', 'invalid-required-contract', 'Required contracts map must not be empty');
        }
        foreach ($expectedContracts as $contract => $expectedInterface) {
            if (!is_string($contract)
                || $contract === ''
                || !is_string($expectedInterface)
                || $expectedInterface === ''
                || (!interface_exists($expectedInterface) && !class_exists($expectedInterface))
            ) {
                throw new ProvisioningException(
                    'INVALID_DEFINITION',
                    'invalid-required-contract',
                    'Required contracts must map non-empty string names to existing interface/class names'
                );
            }
            if (!isset($this->providers[$contract])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'missing-contract', "Missing required contract '$contract'");
            }
            if (!$this->providers[$contract] instanceof $expectedInterface) {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-provider', "Provider for '$contract' must implement $expectedInterface");
            }
        }
        if (count($this->providers) !== count($expectedContracts)) {
            throw new ProvisioningException('INVALID_DEFINITION', 'unexpected-contract', 'ProviderWiring carries extra contracts not required by this assembly');
        }
    }

    /** @return list<string> Detached list of bound contract names */
    public function contractNames(): array
    {
        $names = [];
        foreach (array_keys($this->providers) as $name) {
            $names[] = '' . $name;
        }
        return $names;
    }

    /** Boundary-normalized invocation for sha256 (immediate abort, zero fallback). */
    public function hashSha256(string $bytes): string
    {
        if (!isset($this->providers['sha256'])) {
            throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Contract 'sha256' is not bound");
        }
        /** @var Sha256Provider $provider */
        $provider = $this->providers['sha256'];
        try {
            $digest = $provider->hash($bytes);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'sha256-provider-threw');
        }
        if (strlen($digest) !== 32) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'sha256-invalid-width');
        }
        return $digest;
    }

    /** Boundary-normalized invocation for ripemd160 (immediate abort, zero fallback). */
    public function hashRipemd160(string $bytes): string
    {
        if (!isset($this->providers['ripemd160'])) {
            throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Contract 'ripemd160' is not bound");
        }
        /** @var Ripemd160Provider $provider */
        $provider = $this->providers['ripemd160'];
        try {
            $digest = $provider->hash($bytes);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'ripemd160-provider-threw');
        }
        if (strlen($digest) !== 20) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'ripemd160-invalid-width');
        }
        return $digest;
    }

    /** Boundary-normalized invocation for base58check-encode (immediate abort, zero fallback). */
    public function encodeBase58Check(string $payload): string
    {
        if (!isset($this->providers['base58check'])) {
            throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Contract 'base58check' is not bound");
        }
        /** @var Base58CheckProvider $provider */
        $provider = $this->providers['base58check'];
        try {
            $encoded = $provider->encode($payload);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'base58check-provider-threw');
        }
        if ($encoded === '') {
            throw new ProvisioningException('PROVIDER_FAILURE', 'base58check-empty-output');
        }
        return $encoded;
    }

    /** Boundary-normalized invocation for segwit-v0-keyhash-encoder (immediate abort, zero fallback). */
    public function encodeSegwitV0KeyHash(string $hrp, string $program): string
    {
        if (!isset($this->providers['segwit-v0-keyhash-encoder'])) {
            throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Contract 'segwit-v0-keyhash-encoder' is not bound");
        }
        /** @var SegwitV0KeyHashEncoderProvider $provider */
        $provider = $this->providers['segwit-v0-keyhash-encoder'];
        try {
            $encoded = $provider->encode($hrp, $program);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'segwit-provider-threw');
        }
        if ($encoded === '') {
            throw new ProvisioningException('PROVIDER_FAILURE', 'segwit-empty-output');
        }
        return $encoded;
    }

    /** Boundary-normalized invocation for public-point-operations::admit (immediate abort, zero fallback). */
    public function admitPublicPoint(string $compressed): string
    {
        if (!isset($this->providers['public-point-operations'])) {
            throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Contract 'public-point-operations' is not bound");
        }
        /** @var PublicPointOperationsProvider $provider */
        $provider = $this->providers['public-point-operations'];
        try {
            $admitted = $provider->admit($compressed);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'point-provider-threw');
        }
        if (strlen($admitted) !== 33) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'point-invalid-width');
        }
        return $admitted;
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

/**
 * Candidate 5B (negative control): Fallback chain / autodetection ([primary, secondary]).
 * Demonstrates violation of immediate-abort and no-runtime-fallback invariants when primary faults.
 */
final readonly class FallbackChainProviderWiring
{
    /** @param list<Base58CheckProvider> $base58Chain */
    public function __construct(private array $base58Chain) {}

    /** @return array{address: string, usedIndex: int} */
    public function encodeWithSilentFallback(string $payload): array
    {
        foreach ($this->base58Chain as $idx => $provider) {
            try {
                return ['address' => $provider->encode($payload), 'usedIndex' => $idx];
            } catch (\Throwable) {
                // Defect: silently swallows primary failure and falls back to secondary!
                continue;
            }
        }
        throw new ProvisioningException('PROVIDER_FAILURE', 'all-providers-failed');
    }
}

/**
 * Candidate 5C (negative control): Provider references embedded inside NetworkDefinition or
 * composition declaration data. Demonstrates violation of Separate Data Responsibilities:
 * breaks pure-data admission, data-only semantic equivalence, and unchanged-declaration reuse.
 */
final readonly class EmbeddedProviderDefinition
{
    public function __construct(
        public string $identifier,
        public string $p2pkhVersion,
        public Base58CheckProvider $encoder,
    ) {}

    public function equalsIncludingEmbeddedProvider(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->p2pkhVersion === $other->p2pkhVersion
            && $this->encoder === $other->encoder;
    }
}
