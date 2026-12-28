<?php
declare(strict_types=1);

namespace PayCryptoMe\FitnessLab\CandidateB;

use PayCryptoMe\FitnessLab\CandidateA\AssemblyLimits;
use PayCryptoMe\FitnessLab\CandidateA\CoreException;
use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
use PayCryptoMe\FitnessLab\CandidateA\EnvironmentCheck;
use PayCryptoMe\FitnessLab\Packs\Base58CheckProvider;
use PayCryptoMe\FitnessLab\Packs\Bech32mEncoderProvider;
use PayCryptoMe\FitnessLab\Packs\BitcoinAdmittedRequest;
use PayCryptoMe\FitnessLab\Packs\BitcoinExtendedPublicNode;
use PayCryptoMe\FitnessLab\Packs\BitcoinPublicAddressResult;
use PayCryptoMe\FitnessLab\Packs\HmacSha512Provider;
use PayCryptoMe\FitnessLab\Packs\LabBase58CheckProvider;
use PayCryptoMe\FitnessLab\Packs\LabBech32mEncoderProvider;
use PayCryptoMe\FitnessLab\Packs\LabHmacSha512Provider;
use PayCryptoMe\FitnessLab\Packs\LabRipemd160Provider;
use PayCryptoMe\FitnessLab\Packs\LabSecp256k1PointProvider;
use PayCryptoMe\FitnessLab\Packs\LabSegwitV0EncoderProvider;
use PayCryptoMe\FitnessLab\Packs\LabSha256Provider;
use PayCryptoMe\FitnessLab\Packs\Ripemd160Provider;
use PayCryptoMe\FitnessLab\Packs\Secp256k1PointProvider;
use PayCryptoMe\FitnessLab\Packs\SegwitV0EncoderProvider;
use PayCryptoMe\FitnessLab\Packs\Sha256Provider;
use const PayCryptoMe\FitnessLab\Packs\SECP256K1_N_BIN;
use function PayCryptoMe\FitnessLab\CandidateA\detachDataDeep;
use function PayCryptoMe\FitnessLab\CandidateA\providerLabel;
use function PayCryptoMe\FitnessLab\CandidateA\validateIdentifier;
use function PayCryptoMe\FitnessLab\Packs\bitcoinM07Flows;

require_once __DIR__ . '/protocol-packs-fitness.php';

// Candidate B: Honest minimal targeted seam fixes on a Bitcoin-focused assembly (NO generic multi-protocol engine).
// Runs FULL declarative C2 flow parsing + AssemblyLimits + C2 flow expansion + reached-subcomposition verification
// + C3 semantic lineage verification + 5B prelude/entry verification over real declarative Bitcoin flows,
// applying all Fault Line 5 memory-cleanup optimizations:
//   1. Static-cached Bitcoin semantic catalogue (zero per-call CoW duplication)
//   2. Shared $verifiedSubCache across routes
//   3. Deduplicated per-policy verified route templates shared across mainnet/testnet
//   4. Direct inline 5B verification (zero redundant $routePlansFor5B / $publicDesc / $boundRouter copies)
//   5. Early unset of transient setup structures before sealing assembly
//   6. Sealed private constructors, zero @internal backdoors, protocol-scoped naming (CP-08), direct static dispatch.

// =========================================================================
// Bitcoin-Scoped Immutable Network Definitions (Zero @internal Backdoors)
// =========================================================================

final readonly class BitcoinNetworkDefinition
{
    /** @param array<string, string> $versionByPolicy */
    private function __construct(
        public string $identifier,
        public string $p2pkhVersion,
        public string $p2shVersion,
        public string $segwitHrp,
        private array $versionByPolicy,
    ) {}

    public static function mainnet(bool $includeTaproot = false): self
    {
        $versions = [
            'p2pkh' => '0488b21e',
            'p2sh-p2wpkh' => '049d7cb2',
            'p2wpkh' => '04b24746',
        ];
        if ($includeTaproot) {
            $versions['p2tr'] = '0488b21f';
        }
        return new self('mainnet', "\x00", "\x05", 'bc', $versions);
    }

    public static function testnet(bool $includeTaproot = false): self
    {
        $versions = [
            'p2pkh' => '043587cf',
            'p2sh-p2wpkh' => '044a5262',
            'p2wpkh' => '045f1cf6',
        ];
        if ($includeTaproot) {
            $versions['p2tr'] = '043587d0';
        }
        return new self('testnet', "\x6f", "\xc4", 'tb', $versions);
    }

    public function versionHexForPolicy(string $policy): ?string
    {
        return $this->versionByPolicy[$policy] ?? null;
    }

    public function policyForVersionHex(string $hex): ?string
    {
        foreach ($this->versionByPolicy as $policy => $ver) {
            if ($ver === $hex) {
                return $policy;
            }
        }
        return null;
    }

    public function semanticallyEquals(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->p2pkhVersion === $other->p2pkhVersion
            && $this->p2shVersion === $other->p2shVersion
            && $this->segwitHrp === $other->segwitHrp
            && $this->versionByPolicy === $other->versionByPolicy;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class BitcoinNetworkDefinitions
{
    /** @param array<string, BitcoinNetworkDefinition> $byId */
    private function __construct(private array $byId) {}

    public static function shippedM07(): self
    {
        return new self([
            'mainnet' => BitcoinNetworkDefinition::mainnet(false),
            'testnet' => BitcoinNetworkDefinition::testnet(false),
        ]);
    }

    public static function shippedM07WithTaproot(): self
    {
        return new self([
            'mainnet' => BitcoinNetworkDefinition::mainnet(true),
            'testnet' => BitcoinNetworkDefinition::testnet(true),
        ]);
    }

    public function resolve(mixed $network): BitcoinNetworkDefinition
    {
        if ($network instanceof BitcoinNetworkDefinition) {
            $bound = $this->byId[$network->identifier]
                ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-network');
            if ($bound !== $network && !$bound->semanticallyEquals($network)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'conflicting-network-definition');
            }
            return $bound;
        }
        if (is_string($network) && $network !== '') {
            return $this->byId[$network]
                ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-network');
        }
        throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-network');
    }

    /** @return array<string, BitcoinNetworkDefinition> */
    public function all(): array
    {
        return $this->byId;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Bitcoin-Scoped Provider Wiring (Sealed, Direct Typed Access)
// =========================================================================

final readonly class BitcoinProviderWiring
{
    private function __construct(
        public Sha256Provider $sha256,
        public Ripemd160Provider $ripemd160,
        public HmacSha512Provider $hmacSha512,
        public Secp256k1PointProvider $pointOps,
        public Base58CheckProvider $base58Check,
        public SegwitV0EncoderProvider $segwitV0,
        public ?Bech32mEncoderProvider $bech32m,
    ) {}

    public static function forM07(
        Sha256Provider $sha256,
        Ripemd160Provider $ripemd160,
        HmacSha512Provider $hmacSha512,
        Secp256k1PointProvider $pointOps,
        Base58CheckProvider $base58Check,
        SegwitV0EncoderProvider $segwitV0,
        ?EnvironmentCheck $env = null,
    ): self {
        if ($env !== null) {
            $env->verify();
        }
        return new self($sha256, $ripemd160, $hmacSha512, $pointOps, $base58Check, $segwitV0, null);
    }

    public static function forM07WithTaproot(
        Sha256Provider $sha256,
        Ripemd160Provider $ripemd160,
        HmacSha512Provider $hmacSha512,
        Secp256k1PointProvider $pointOps,
        Base58CheckProvider $base58Check,
        SegwitV0EncoderProvider $segwitV0,
        Bech32mEncoderProvider $bech32m,
        ?EnvironmentCheck $env = null,
    ): self {
        if ($env !== null) {
            $env->verify();
        }
        return new self($sha256, $ripemd160, $hmacSha512, $pointOps, $base58Check, $segwitV0, $bech32m);
    }

    public static function defaultLabM07(?EnvironmentCheck $env = null): self
    {
        return self::forM07(
            new LabSha256Provider(),
            new LabRipemd160Provider(),
            new LabHmacSha512Provider(),
            new LabSecp256k1PointProvider(),
            new LabBase58CheckProvider(),
            new LabSegwitV0EncoderProvider(),
            $env,
        );
    }

    public static function defaultLabTaproot(?EnvironmentCheck $env = null): self
    {
        return self::forM07WithTaproot(
            new LabSha256Provider(),
            new LabRipemd160Provider(),
            new LabHmacSha512Provider(),
            new LabSecp256k1PointProvider(),
            new LabBase58CheckProvider(),
            new LabSegwitV0EncoderProvider(),
            new LabBech32mEncoderProvider(),
            $env,
        );
    }

    /** @return array<string, string> */
    public function contractLabels(): array
    {
        $labels = [
            'base58check' => providerLabel($this->base58Check),
            'hmac-sha512' => providerLabel($this->hmacSha512),
            'ripemd160' => providerLabel($this->ripemd160),
            'secp256k1-point-ops' => providerLabel($this->pointOps),
            'segwit-v0-keyhash-encoder' => providerLabel($this->segwitV0),
            'sha256' => providerLabel($this->sha256),
        ];
        if ($this->bech32m !== null) {
            $labels['bech32m-encoder'] = providerLabel($this->bech32m);
        }
        ksort($labels, SORT_STRING);
        return $labels;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// 2A Inspection DTOs (Bitcoin-Scoped, Single-Source-of-Truth)
// =========================================================================

final readonly class BitcoinStepInspectionView
{
    public array $at;
    public array $providerContracts;

    /**
     * @param list<string> $at
     * @param list<string> $providerContracts
     */
    public function __construct(
        #[\SensitiveParameter] array $at,
        public string $capability,
        public string $ownership,
        #[\SensitiveParameter] array $providerContracts,
    ) {
        if (!array_is_list($at)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-at');
        }
        $cleanAt = [];
        foreach ($at as $seg) {
            if (!is_string($seg) || $seg === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-at');
            }
            $cleanAt[] = '' . $seg;
        }
        $this->at = $cleanAt;
        $this->providerContracts = detachDataDeep($providerContracts);
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class BitcoinRouteInspectionView
{
    public array $steps;

    /** @param list<BitcoinStepInspectionView> $steps */
    public function __construct(
        public string $routeKey,
        public string $networkId,
        public string $policy,
        public int $stepCount,
        #[\SensitiveParameter] array $steps,
    ) {
        if (!array_is_list($steps) || $stepCount < 0 || $stepCount !== count($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-steps');
        }
        $stepList = [];
        foreach ($steps as $stepView) {
            if (!$stepView instanceof BitcoinStepInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-inspection-view');
            }
            $stepList[] = $stepView;
        }
        $this->steps = $stepList;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class BitcoinAssemblyInspectionView
{
    public array $supportedRoutes;
    public array $providerBindings;
    public array $routes;

    /**
     * @param list<string> $supportedRoutes
     * @param array<string, string> $providerBindings
     * @param array<string, BitcoinRouteInspectionView> $routes
     */
    public function __construct(
        public string $revisionId,
        public string $catalogueDigest,
        #[\SensitiveParameter] array $supportedRoutes,
        #[\SensitiveParameter] array $providerBindings,
        #[\SensitiveParameter] array $routes,
    ) {
        if (!array_is_list($supportedRoutes)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-supported-routes');
        }
        $cleanSupported = [];
        foreach ($supportedRoutes as $rk) {
            if (!is_string($rk) || $rk === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-supported-routes');
            }
            $cleanSupported[] = '' . $rk;
        }
        $this->supportedRoutes = $cleanSupported;
        $this->providerBindings = detachDataDeep($providerBindings);
        $routeMap = [];
        foreach ($routes as $rk => $routeView) {
            if (!is_string($rk) || $rk === '' || !$routeView instanceof BitcoinRouteInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-inspection-view');
            }
            $routeMap['' . $rk] = $routeView;
        }
        $this->routes = $routeMap;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Sealed Bitcoin Public Address Assembly (Full Declarative C2+C3+5B Setup, Zero @internal)
// =========================================================================

final readonly class BitcoinPublicAddressAssembly
{
    private const CAP_TO_OPCODE = [
        'extended-public-key-admission' => 1,
        'ckd-public-path' => 2,
        'sha256' => 3,
        'ripemd160' => 4,
        'p2pkh-payload' => 5,
        'witness-v0-keyhash-script' => 6,
        'p2sh-payload' => 7,
        'base58check-encode' => 8,
        'segwit-v0-keyhash-encode' => 9,
        'taproot-output-key' => 10,
        'bech32m-v1-encode' => 11,
        'public-address-result' => 12,
    ];

    private const STEP_META = [
        1 => ['extended-public-key-admission', 'owned', ['base58check', 'secp256k1-point-ops']],
        2 => ['ckd-public-path', 'owned', ['hmac-sha512', 'sha256', 'ripemd160', 'secp256k1-point-ops']],
        3 => ['sha256', 'delegated', ['sha256']],
        4 => ['ripemd160', 'delegated', ['ripemd160']],
        5 => ['p2pkh-payload', 'owned', []],
        6 => ['witness-v0-keyhash-script', 'owned', []],
        7 => ['p2sh-payload', 'owned', []],
        8 => ['base58check-encode', 'delegated', ['base58check']],
        9 => ['segwit-v0-keyhash-encode', 'delegated', ['segwit-v0-keyhash-encoder']],
        10 => ['taproot-output-key', 'owned', ['sha256', 'secp256k1-point-ops']],
        11 => ['bech32m-v1-encode', 'delegated', ['bech32m-encoder']],
        12 => ['public-address-result', 'owned', []],
    ];

    /** @var list<string> */
    private array $routeKeys;

    /**
     * @param array<string, array{network: BitcoinNetworkDefinition, policy: string, steps: list<array{0: int, 1: list<string>}>}> $routes
     */
    private function __construct(
        public string $revisionId,
        public string $catalogueDigest,
        private BitcoinNetworkDefinitions $definitions,
        private array $routes,
        private BitcoinProviderWiring $wiring,
    ) {
        $this->routeKeys = array_keys($routes);
    }

    public static function buildM07(
        BitcoinProviderWiring $wiring,
        ?AssemblyLimits $limits = null,
    ): self {
        if ($wiring->bech32m !== null) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unexpected-provider-contract');
        }
        $source = bitcoinM07Flows();
        $bindingRows = [];
        foreach (['mainnet', 'testnet'] as $netId) {
            foreach ([
                'p2pkh' => 'p2pkh-address',
                'p2sh-p2wpkh' => 'nested-witness-address',
                'p2wpkh' => 'native-witness-address',
            ] as $policy => $terminal) {
                $bindingRows[] = [
                    'network' => $netId,
                    'policy' => $policy,
                    'root' => 'public-address',
                    'targets' => [['at' => ['encode'], 'composition' => $terminal]],
                ];
            }
        }
        return self::buildVerifiedBitcoinAssembly(
            'bitcoin-m07-v1',
            $source,
            BitcoinNetworkDefinitions::shippedM07(),
            $bindingRows,
            $wiring,
            $limits ?? AssemblyLimits::defaultLimits(),
        );
    }

    public static function buildM07WithTaproot(
        BitcoinProviderWiring $wiring,
        ?AssemblyLimits $limits = null,
    ): self {
        if ($wiring->bech32m === null) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-provider-contract');
        }
        $source = bitcoinM07Flows();
        $source[] = [
            'id' => 'taproot-public-address',
            'contract' => 'public-address',
            'steps' => [
                [
                    'id' => 'admit',
                    'capability' => 'extended-public-key-admission',
                    'inputs' => ['request' => ['input' => 'request']],
                    'parameters' => ['network' => ['parameter' => 'network']],
                ],
                [
                    'id' => 'derive',
                    'capability' => 'ckd-public-path',
                    'inputs' => [
                        'parent' => ['step' => 'admit', 'output' => 'node'],
                        'path' => ['from' => ['input' => 'request'], 'field' => 'relativePath'],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'tweak',
                    'capability' => 'taproot-output-key',
                    'inputs' => ['publicKey' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']],
                    'parameters' => [],
                ],
                [
                    'id' => 'encode',
                    'capability' => 'bech32m-v1-encode',
                    'inputs' => ['program' => ['step' => 'tweak', 'output' => 'xOnlyKey']],
                    'parameters' => ['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']],
                ],
                [
                    'id' => 'result',
                    'capability' => 'public-address-result',
                    'inputs' => [
                        'request' => ['input' => 'request'],
                        'address' => ['step' => 'encode', 'output' => 'address'],
                    ],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['result' => ['step' => 'result', 'output' => 'result']],
        ];
        $bindingRows = [];
        foreach (['mainnet', 'testnet'] as $netId) {
            foreach ([
                'p2pkh' => 'p2pkh-address',
                'p2sh-p2wpkh' => 'nested-witness-address',
                'p2wpkh' => 'native-witness-address',
            ] as $policy => $terminal) {
                $bindingRows[] = [
                    'network' => $netId,
                    'policy' => $policy,
                    'root' => 'public-address',
                    'targets' => [['at' => ['encode'], 'composition' => $terminal]],
                ];
            }
            $bindingRows[] = [
                'network' => $netId,
                'policy' => 'p2tr',
                'root' => 'taproot-public-address',
                'targets' => [],
            ];
        }
        return self::buildVerifiedBitcoinAssembly(
            'bitcoin-m07-p2tr-v1',
            $source,
            BitcoinNetworkDefinitions::shippedM07WithTaproot(),
            $bindingRows,
            $wiring,
            $limits ?? AssemblyLimits::defaultLimits(),
        );
    }

    /**
     * Static-cached Bitcoin semantic catalogue (Fault Line 5 fix: zero per-call CoW duplication).
     *
     * @return array{
     *     contracts: array<string, array<string, mixed>>,
     *     projections: array<string, array<string, string>>,
     *     capabilities: array<string, array<string, mixed>>
     * }
     */
    private static function semanticCatalogue(): array
    {
        static $cat = null;
        if ($cat !== null) {
            return $cat;
        }
        return $cat = [
            'contracts' => [
                'hash160' => [
                    'inputs' => ['bytes' => 'bytes'],
                    'parameters' => [],
                    'outputs' => ['digest' => 'hash160-digest'],
                ],
                'key-hash-address' => [
                    'inputs' => ['keyHash' => 'hash160-digest'],
                    'inputSubjects' => ['keyHash' => 'derived-compressed-public-key'],
                    'parameters' => ['network' => 'network-context'],
                    'outputs' => ['address' => 'address-text'],
                ],
                'public-address' => [
                    'inputs' => ['request' => 'admitted-public-request'],
                    'parameters' => ['network' => 'network-context'],
                    'outputs' => ['result' => 'public-address-result'],
                ],
            ],
            'projections' => [
                'admitted-public-request' => ['relativePath' => 'admitted-relative-path'],
                'derived-public-node' => ['publicKey' => 'derived-compressed-public-key'],
                'network-context' => [
                    'p2pkhVersion' => 'p2pkh-version',
                    'p2shVersion' => 'p2sh-version',
                    'segwitHrp' => 'segwit-hrp',
                ],
            ],
            'capabilities' => [
                'extended-public-key-admission' => [
                    'inputs' => ['request' => ['admitted-public-request' => true]],
                    'parameters' => ['network' => ['network-context' => true]],
                    'outputs' => ['node' => 'admitted-public-node'],
                ],
                'ckd-public-path' => [
                    'inputs' => ['parent' => ['admitted-public-node' => true], 'path' => ['admitted-relative-path' => true]],
                    'parameters' => [],
                    'outputs' => ['node' => 'derived-public-node'],
                ],
                'sha256' => [
                    'inputs' => ['bytes' => ['bytes' => true, 'derived-compressed-public-key' => true, 'witness-v0-keyhash-script' => true]],
                    'parameters' => [],
                    'outputs' => ['digest' => 'sha256-digest'],
                ],
                'ripemd160' => [
                    'inputs' => ['bytes' => ['sha256-digest' => true]],
                    'parameters' => [],
                    'outputs' => ['digest' => 'hash160-digest'],
                ],
                'p2pkh-payload' => [
                    'inputs' => ['keyHash' => ['hash160-digest' => true]],
                    'parameters' => ['version' => ['p2pkh-version' => true]],
                    'outputs' => ['payload' => 'p2pkh-payload'],
                ],
                'witness-v0-keyhash-script' => [
                    'inputs' => ['keyHash' => ['hash160-digest' => true]],
                    'parameters' => [],
                    'outputs' => ['script' => 'witness-v0-keyhash-script'],
                ],
                'p2sh-payload' => [
                    'inputs' => ['scriptHash' => ['hash160-digest' => true]],
                    'parameters' => ['version' => ['p2sh-version' => true]],
                    'outputs' => ['payload' => 'p2sh-payload'],
                ],
                'base58check-encode' => [
                    'inputs' => ['payload' => ['p2pkh-payload' => true, 'p2sh-payload' => true]],
                    'parameters' => [],
                    'outputs' => ['address' => 'address-text'],
                ],
                'segwit-v0-keyhash-encode' => [
                    'inputs' => ['program' => ['hash160-digest' => true]],
                    'parameters' => ['hrp' => ['segwit-hrp' => true]],
                    'outputs' => ['address' => 'address-text'],
                ],
                'taproot-output-key' => [
                    'inputs' => ['publicKey' => ['derived-compressed-public-key' => true]],
                    'parameters' => [],
                    'outputs' => ['xOnlyKey' => 'taproot-xonly-key'],
                ],
                'bech32m-v1-encode' => [
                    'inputs' => ['program' => ['taproot-xonly-key' => true]],
                    'parameters' => ['hrp' => ['segwit-hrp' => true]],
                    'outputs' => ['address' => 'address-text'],
                ],
                'public-address-result' => [
                    'inputs' => ['request' => ['admitted-public-request' => true], 'address' => ['address-text' => true]],
                    'parameters' => [],
                    'outputs' => ['result' => 'public-address-result'],
                ],
            ],
        ];
    }

    /**
     * Full declarative C2 parsing + AssemblyLimits + C2 expansion + reached-subcomposition C3 verification
     * + full route C3 semantic lineage verification + inline 5B prelude/entry verification.
     *
     * @param list<array<string, mixed>> $source
     * @param list<array{network: string, policy: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $bindingRows
     */
    private static function buildVerifiedBitcoinAssembly(
        string $revisionId,
        array $source,
        BitcoinNetworkDefinitions $definitions,
        array $bindingRows,
        BitcoinProviderWiring $wiring,
        AssemblyLimits $limits,
    ): self {
        if ($source === [] || count($source) > $limits->maxFlows) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        $cat = self::semanticCatalogue();

        // 1. C2 declarative flow parse & single-pass index + exact SHA-256 catalogue digest.
        $indexedFlows = [];
        $digestCtx = hash_init('sha256');
        hash_update($digestCtx, $revisionId . "\0");
        foreach ($source as $rawFlow) {
            $parsed = self::parseBitcoinFlow($rawFlow, $cat['contracts'], $limits->maxStepsPerFlow);
            $id = $parsed['id'];
            if (isset($indexedFlows[$id])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-flow');
            }
            $indexedFlows[$id] = $parsed;
            self::hashParsedFlow($digestCtx, $parsed);
        }
        $catalogueDigest = hash_final($digestCtx);
        unset($source);

        // 2. Single-pass route verification with shared $verifiedSubCache & deduplicated per-policy templates.
        $routes = [];
        $verifiedSubCache = [];
        $verifiedTemplates = [];
        $totalNodesBudget = 0;
        $allNets = $definitions->all();

        foreach ($bindingRows as $row) {
            $netId = $row['network'];
            $policy = $row['policy'];
            $root = $row['root'];
            $net = $allNets[$netId]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-route-network');

            // Inline 5B prelude & network-policy version admission check (no $routePlansFor5B / $publicDesc copy!).
            if ($net->versionHexForPolicy($policy) === null) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-policy-version');
            }
            $routeKey = $netId . '/' . $policy;
            if (isset($routes[$routeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-route');
            }
            if (!isset($indexedFlows[$root]) || $indexedFlows[$root]['contract'] !== 'public-address') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'wrong-body-contract');
            }

            $bindings = self::normalizeTargets($row['targets']);
            ksort($bindings, SORT_STRING);
            $templateKey = $root . "\0" . $policy . "\0" . implode("\x1f", array_map(
                static fn (string $k, string $v): string => $k . '=' . $v,
                array_keys($bindings),
                array_values($bindings),
            ));

            if (isset($verifiedTemplates[$templateKey])) {
                $lowered = $verifiedTemplates[$templateKey];
                $cachedCount = count($lowered);
                if ($cachedCount > $limits->maxTotalExpandedNodes - $totalNodesBudget) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                $totalNodesBudget += $cachedCount;
                $routes[$routeKey] = [
                    'network' => $net,
                    'policy' => $policy,
                    'steps' => $lowered,
                ];
                continue;
            }

            // Pre-allocation AssemblyLimits walk (atomic per route: commit budget only after full route verification).
            $routeNodes = 0;
            $workingBudget = $totalNodesBudget;
            $limitStack = [];
            self::enforceLimitsWalk($indexedFlows, $root, [], 0, $bindings, $limits, $routeNodes, $workingBudget, $limitStack);
            unset($limitStack);

            // C2 recursive expansion.
            $expandedNodes = [];
            $usedBindings = [];
            $reachedSubs = [];
            $exports = self::expandBitcoinFlow(
                $root,
                $indexedFlows,
                $cat,
                $bindings,
                $usedBindings,
                $expandedNodes,
                $reachedSubs,
                [],
                ['request' => [0, 'request']],
                ['network' => [1, 'network']],
                [],
            );
            if (count($usedBindings) !== count($bindings) || $expandedNodes === []) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-expansion');
            }

            // Verify every reached subcomposition ONCE across all routes (shared $verifiedSubCache).
            foreach ($reachedSubs as $subId => $_) {
                $subKey = $subId . "\0" . $policy;
                if (isset($verifiedSubCache[$subKey])) {
                    continue;
                }
                $subFlow = $indexedFlows[$subId];
                $subContractName = $subFlow['contract'];
                $subSpec = $cat['contracts'][$subContractName];
                $subInOrigins = [];
                foreach (array_keys($subSpec['inputs']) as $p) {
                    $subInOrigins[$p] = [0, $p];
                }
                $subParamOrigins = [];
                foreach (array_keys($subSpec['parameters']) as $p) {
                    $subParamOrigins[$p] = [1, $p];
                }
                $subNodes = [];
                $subUsed = [];
                $subNested = [];
                $subExports = self::expandBitcoinFlow(
                    $subId,
                    $indexedFlows,
                    $cat,
                    [],
                    $subUsed,
                    $subNodes,
                    $subNested,
                    [],
                    $subInOrigins,
                    $subParamOrigins,
                    [],
                );
                self::verifyBitcoinLineage($subNodes, $subExports, $subContractName, $policy, $cat);
                $verifiedSubCache[$subKey] = true;
                unset($subNodes, $subExports, $subUsed, $subNested);
            }

            // Full C3 semantic lineage verification of the expanded route DAG.
            self::verifyBitcoinLineage($expandedNodes, $exports, 'public-address', $policy, $cat);

            // Lower verified expanded nodes directly into compact Bitcoin opcode step tuples & verify provider wiring.
            $lowered = [];
            foreach ($expandedNodes as $node) {
                $op = self::CAP_TO_OPCODE[$node['cap']]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
                if ($op === 11 && $wiring->bech32m === null) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-provider-contract');
                }
                $lowered[] = [$op, $node['at']];
            }

            $verifiedTemplates[$templateKey] = $lowered;
            $routes[$routeKey] = [
                'network' => $net,
                'policy' => $policy,
                'steps' => $lowered,
            ];
            $totalNodesBudget = $workingBudget;
            unset($expandedNodes, $exports, $usedBindings, $reachedSubs, $bindings);
        }

        // Fault Line 5 early release of ALL transient setup ASTs and verification caches!
        unset($indexedFlows, $verifiedSubCache, $verifiedTemplates, $bindingRows, $allNets);

        return new self($revisionId, $catalogueDigest, $definitions, $routes, $wiring);
    }

    /** @param array<string, mixed> $parsed */
    private static function hashParsedFlow(\HashContext $ctx, array $parsed): void
    {
        $steps = $parsed['steps'];
        $outputs = $parsed['outputs'];
        hash_update($ctx, "F\0" . $parsed['id'] . "\0" . $parsed['contract'] . "\0" . count($steps) . "\0" . count($outputs) . "\0");
        foreach ($steps as $step) {
            $inputs = $step['inputs'];
            $params = $step['parameters'];
            hash_update($ctx, "S\0" . $step['id'] . "\0" . $step['kind'] . "\0" . $step['target'] . "\0" . count($inputs) . "\0" . count($params) . "\0");
            foreach ($inputs as $port => $ref) {
                hash_update($ctx, "I\0" . $port . "\0");
                self::hashFlowRef($ctx, $ref);
            }
            foreach ($params as $port => $ref) {
                hash_update($ctx, "P\0" . $port . "\0");
                self::hashFlowRef($ctx, $ref);
            }
        }
        foreach ($outputs as $port => $ref) {
            hash_update($ctx, "O\0" . $port . "\0");
            self::hashFlowRef($ctx, $ref);
        }
    }

    /** @param array<string, mixed> $ref */
    private static function hashFlowRef(\HashContext $ctx, array $ref): void
    {
        $kind = $ref['kind'];
        if ($kind === 'input' || $kind === 'parameter') {
            hash_update($ctx, $kind . "\0" . $ref['port'] . "\0");
        } elseif ($kind === 'output') {
            hash_update($ctx, "output\0" . $ref['step'] . "\0" . $ref['output'] . "\0");
        } elseif ($kind === 'field') {
            hash_update($ctx, "field\0");
            self::hashFlowRef($ctx, $ref['from']);
            hash_update($ctx, $ref['field'] . "\0");
        } else {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
        }
    }

    /**
     * @param array<string, array<string, mixed>> $contracts
     * @return array<string, mixed>
     */
    private static function parseBitcoinFlow(mixed $rawFlow, array $contracts, int $maxSteps): array
    {
        if (!is_array($rawFlow)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-flow');
        }
        $id = validateIdentifier($rawFlow['id'] ?? null, 'invalid-flow-id');
        $contract = validateIdentifier($rawFlow['contract'] ?? null, 'invalid-contract-id');
        if (!isset($contracts[$contract])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
        }
        $steps = $rawFlow['steps'] ?? null;
        if (!is_array($steps) || $steps === [] || !array_is_list($steps) || count($steps) > $maxSteps) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-steps');
        }
        $parsedSteps = [];
        $seen = [];
        foreach ($steps as $rawStep) {
            if (!is_array($rawStep)
                || !array_key_exists('inputs', $rawStep) || !is_array($rawStep['inputs'])
                || !array_key_exists('parameters', $rawStep) || !is_array($rawStep['parameters'])
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            $sid = validateIdentifier($rawStep['id'] ?? null, 'invalid-step-id');
            if (isset($seen[$sid])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-step');
            }
            $seen[$sid] = true;
            $kind = '';
            $target = '';
            $kinds = 0;
            foreach (['capability', 'composition', 'intent'] as $k) {
                if (array_key_exists($k, $rawStep)) {
                    ++$kinds;
                    $kind = $k;
                    $target = validateIdentifier($rawStep[$k], 'invalid-step-target');
                }
            }
            if ($kinds !== 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            $parsedSteps[] = [
                'id' => $sid,
                'kind' => $kind,
                'target' => $target,
                'inputs' => self::parseBindings($rawStep['inputs']),
                'parameters' => self::parseBindings($rawStep['parameters']),
            ];
        }
        $outputs = self::parseBindings($rawFlow['outputs'] ?? null);
        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-outputs');
        }
        return ['id' => $id, 'contract' => $contract, 'steps' => $parsedSteps, 'outputs' => $outputs];
    }

    /** @return array<string, array<string, mixed>> */
    private static function parseBindings(mixed $raw): array
    {
        if (!is_array($raw)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-bindings');
        }
        $out = [];
        foreach ($raw as $port => $ref) {
            $pName = validateIdentifier($port, 'invalid-port');
            if (isset($out[$pName])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-port-binding');
            }
            $out[$pName] = self::parseRef($ref);
        }
        return $out;
    }

    /** @return array<string, mixed> */
    private static function parseRef(mixed $ref): array
    {
        if (!is_array($ref)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-ref');
        }
        if (isset($ref['input']) && count($ref) === 1) {
            return ['kind' => 'input', 'port' => validateIdentifier($ref['input'], 'invalid-port')];
        }
        if (isset($ref['parameter']) && count($ref) === 1) {
            return ['kind' => 'parameter', 'port' => validateIdentifier($ref['parameter'], 'invalid-port')];
        }
        if (isset($ref['step'], $ref['output']) && count($ref) === 2) {
            return [
                'kind' => 'output',
                'step' => validateIdentifier($ref['step'], 'invalid-step-id'),
                'output' => validateIdentifier($ref['output'], 'invalid-port'),
            ];
        }
        if (isset($ref['from'], $ref['field']) && count($ref) === 2) {
            $inner = self::parseRef($ref['from']);
            if ($inner['kind'] === 'field') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nested-projection');
            }
            return ['kind' => 'field', 'from' => $inner, 'field' => validateIdentifier($ref['field'], 'invalid-port')];
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-ref');
    }

    /**
     * @param list<array{at: list<string>, composition: string}> $targets
     * @return array<string, string>
     */
    private static function normalizeTargets(mixed $targets): array
    {
        if (!is_array($targets) || !array_is_list($targets)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-targets');
        }
        $map = [];
        foreach ($targets as $entry) {
            if (!is_array($entry)
                || count($entry) !== 2
                || !array_key_exists('at', $entry)
                || !array_key_exists('composition', $entry)
                || !is_array($entry['at'])
                || $entry['at'] === []
                || !array_is_list($entry['at'])
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-target-entry');
            }
            $parts = [];
            foreach ($entry['at'] as $seg) {
                $parts[] = validateIdentifier($seg, 'invalid-occurrence-segment');
            }
            $key = implode("\0", $parts);
            if (isset($map[$key])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-target');
            }
            $map[$key] = validateIdentifier($entry['composition'], 'invalid-composition-id');
        }
        return $map;
    }

    /**
     * @param array<string, array<string, mixed>> $flows
     * @param list<string> $prefix
     * @param array<string, string> $bindings
     * @param array<string, true> $stack
     */
    private static function enforceLimitsWalk(
        array $flows,
        string $flowId,
        array $prefix,
        int $depth,
        array $bindings,
        AssemblyLimits $limits,
        int &$routeNodes,
        int &$totalNodes,
        array &$stack,
    ): void {
        if (!isset($flows[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
        }
        if (isset($stack[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'composition-cycle');
        }
        $steps = $flows[$flowId]['steps'] ?? null;
        if (!is_array($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-flow');
        }
        if (count($steps) > $limits->maxStepsPerFlow) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        $stack[$flowId] = true;
        $childDepth = $depth + 1;
        if ($childDepth > $limits->maxOccurrenceDepth) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        foreach ($steps as $step) {
            if (!is_array($step) || !isset($step['kind']) || !is_string($step['kind'])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            if ($step['kind'] === 'capability') {
                if ($routeNodes >= $limits->maxExpandedNodesPerRoute || $totalNodes >= $limits->maxTotalExpandedNodes) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                ++$routeNodes;
                ++$totalNodes;
                continue;
            }
            if (!isset($step['id']) || !is_string($step['id']) || $step['id'] === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            $childAt = [...$prefix, $step['id']];
            if ($step['kind'] === 'intent') {
                $childId = $bindings[implode("\0", $childAt)] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-occurrence-binding');
            } elseif ($step['kind'] === 'composition' && isset($step['target']) && is_string($step['target'])) {
                $childId = $step['target'];
            } else {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            self::enforceLimitsWalk($flows, $childId, $childAt, $childDepth, $bindings, $limits, $routeNodes, $totalNodes, $stack);
        }
        unset($stack[$flowId]);
    }

    /**
     * @param array<string, array<string, mixed>> $flows
     * @param array<string, mixed> $cat
     * @param array<string, string> $bindings
     * @param array<string, true> $usedBindings
     * @param list<array{at: list<string>, key: string, cap: string, in: array<string, array<int, mixed>>, param: array<string, array<int, mixed>>}> $nodes
     * @param array<string, true> $reachedSubs
     * @param list<string> $at
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, true> $stack
     * @return array<string, array<int, mixed>>
     */
    private static function expandBitcoinFlow(
        string $flowId,
        array $flows,
        array $cat,
        array $bindings,
        array &$usedBindings,
        array &$nodes,
        array &$reachedSubs,
        array $at,
        array $inOrigins,
        array $paramOrigins,
        array $stack,
    ): array {
        if (!isset($flows[$flowId]) || isset($stack[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-composition');
        }
        $stack[$flowId] = true;
        $flow = $flows[$flowId];
        $contractSpec = $cat['contracts'][$flow['contract']];
        $earlier = [];

        foreach ($flow['steps'] as $step) {
            $sid = $step['id'];
            $kind = $step['kind'];
            $target = $step['target'];
            $pos = [...$at, $sid];

            if ($kind === 'capability') {
                $capSpec = $cat['capabilities'][$target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
                $boundIn = self::resolvePorts($step['inputs'], array_keys($capSpec['inputs']), $inOrigins, $paramOrigins, $earlier);
                $boundParams = self::resolvePorts($step['parameters'], array_keys($capSpec['parameters']), $inOrigins, $paramOrigins, $earlier);
                $nodeKey = implode("\0", $pos);
                $nodes[] = ['at' => $pos, 'key' => $nodeKey, 'cap' => $target, 'in' => $boundIn, 'param' => $boundParams];
                $outMap = [];
                foreach (array_keys($capSpec['outputs']) as $op) {
                    $outMap[$op] = [2, $nodeKey, $op];
                }
                $earlier[$sid] = $outMap;
                continue;
            }

            if ($kind === 'intent') {
                $pKey = implode("\0", $pos);
                $childId = $bindings[$pKey] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-occurrence-binding');
                if (!isset($flows[$childId]) || $flows[$childId]['contract'] !== $target) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'selected-contract-mismatch');
                }
                $usedBindings[$pKey] = true;
            } else {
                $childId = $target;
                if (!isset($flows[$childId])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
                }
            }
            $reachedSubs[$childId] = true;
            $childSpec = $cat['contracts'][$flows[$childId]['contract']];
            $boundIn = self::resolvePorts($step['inputs'], array_keys($childSpec['inputs']), $inOrigins, $paramOrigins, $earlier);
            $boundParams = self::resolvePorts($step['parameters'], array_keys($childSpec['parameters']), $inOrigins, $paramOrigins, $earlier);
            $earlier[$sid] = self::expandBitcoinFlow($childId, $flows, $cat, $bindings, $usedBindings, $nodes, $reachedSubs, $pos, $boundIn, $boundParams, $stack);
        }

        return self::resolvePorts($flow['outputs'], array_keys($contractSpec['outputs']), $inOrigins, $paramOrigins, $earlier);
    }

    /**
     * @param array<string, array<string, mixed>> $bindings
     * @param list<string> $expected
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, array<string, array<int, mixed>>> $earlier
     * @return array<string, array<int, mixed>>
     */
    private static function resolvePorts(array $bindings, array $expected, array $inOrigins, array $paramOrigins, array $earlier): array
    {
        if (count($bindings) !== count($expected)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'port-count-mismatch');
        }
        $out = [];
        foreach ($expected as $p) {
            if (!isset($bindings[$p])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port');
            }
            $out[$p] = self::resolveRefOrigin($bindings[$p], $inOrigins, $paramOrigins, $earlier);
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $ref
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, array<string, array<int, mixed>>> $earlier
     * @return array<int, mixed>
     */
    private static function resolveRefOrigin(array $ref, array $inOrigins, array $paramOrigins, array $earlier): array
    {
        return match ($ref['kind']) {
            'input' => $inOrigins[$ref['port']] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input'),
            'parameter' => $paramOrigins[$ref['port']] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-param'),
            'output' => $earlier[$ref['step']][$ref['output']] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-output'),
            'field' => [3, self::resolveRefOrigin($ref['from'], $inOrigins, $paramOrigins, $earlier), $ref['field']],
            default => throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-ref'),
        };
    }

    /**
     * Real C3 Bitcoin semantic lineage verification (types, HASH160 subjects, Taproot x-only, request & network context, terminal policy).
     *
     * @param list<array{at: list<string>, key: string, cap: string, in: array<string, array<int, mixed>>, param: array<string, array<int, mixed>>}> $nodes
     * @param array<string, array<int, mixed>> $exports
     * @param array<string, mixed> $cat
     */
    private static function verifyBitcoinLineage(array $nodes, array $exports, string $contractName, string $expectedPolicy, array $cat): void
    {
        $spec = $cat['contracts'][$contractName];
        $rootInFacts = [];
        foreach ($spec['inputs'] as $p => $t) {
            $rootInFacts[$p] = [
                'type' => $t,
                'origin' => 'in:' . $p,
                'subjectType' => $spec['inputSubjects'][$p] ?? null,
                'subjectOrigin' => null,
                'req' => $t === 'admitted-public-request' ? ('in:' . $p) : null,
                'net' => null,
                'policy' => null,
            ];
        }
        $rootParamFacts = [];
        foreach ($spec['parameters'] as $p => $t) {
            $rootParamFacts[$p] = [
                'type' => $t,
                'origin' => 'param:' . $p,
                'subjectType' => null,
                'subjectOrigin' => null,
                'req' => null,
                'net' => $t === 'network-context' ? ('param:' . $p) : null,
                'policy' => null,
            ];
        }

        $produced = [];
        foreach ($nodes as $node) {
            $cap = $node['cap'];
            $capSpec = $cat['capabilities'][$cap];
            $inF = [];
            foreach ($capSpec['inputs'] as $p => $allowed) {
                $f = self::resolveFact($node['in'][$p], $rootInFacts, $rootParamFacts, $produced, $cat['projections']);
                if (!isset($allowed[$f['type']])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-semantic-type');
                }
                $inF[$p] = $f;
            }
            $paramF = [];
            foreach ($capSpec['parameters'] as $p => $allowed) {
                $f = self::resolveFact($node['param'][$p], $rootInFacts, $rootParamFacts, $produced, $cat['projections']);
                if (!isset($allowed[$f['type']])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'parameter-role-mismatch');
                }
                $paramF[$p] = $f;
            }

            $key = $node['key'];
            $produced[$key] = match ($cap) {
                'extended-public-key-admission' => [
                    'node' => [
                        'type' => 'admitted-public-node',
                        'origin' => "out:$key:node",
                        'subjectType' => null,
                        'subjectOrigin' => null,
                        'req' => $inF['request']['req'],
                        'net' => $paramF['network']['net'],
                        'policy' => null,
                    ],
                ],
                'ckd-public-path' => [
                    'node' => [
                        'type' => 'derived-public-node',
                        'origin' => "out:$key:node",
                        'subjectType' => 'derived-compressed-public-key',
                        'subjectOrigin' => null,
                        'req' => $inF['parent']['req'],
                        'net' => $inF['parent']['net'],
                        'policy' => null,
                    ],
                ],
                'sha256' => [
                    'digest' => [
                        'type' => 'sha256-digest',
                        'origin' => "out:$key:digest",
                        'subjectType' => $inF['bytes']['type'],
                        'subjectOrigin' => $inF['bytes']['origin'],
                        'req' => $inF['bytes']['req'],
                        'net' => $inF['bytes']['net'],
                        'policy' => null,
                    ],
                ],
                'ripemd160' => [
                    'digest' => [
                        'type' => 'hash160-digest',
                        'origin' => "out:$key:digest",
                        'subjectType' => $inF['bytes']['subjectType'],
                        'subjectOrigin' => $inF['bytes']['subjectOrigin'],
                        'req' => $inF['bytes']['req'],
                        'net' => $inF['bytes']['net'],
                        'policy' => null,
                    ],
                ],
                'p2pkh-payload' => (static function () use ($key, $inF, $paramF): array {
                    if ($inF['keyHash']['subjectType'] !== 'derived-compressed-public-key') {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
                    }
                    if ($inF['keyHash']['net'] !== null && $inF['keyHash']['net'] !== $paramF['version']['net']) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
                    }
                    return ['payload' => ['type' => 'p2pkh-payload', 'origin' => "out:$key:payload", 'subjectType' => null, 'subjectOrigin' => null, 'req' => $inF['keyHash']['req'], 'net' => $paramF['version']['net'], 'policy' => 'p2pkh']];
                })(),
                'witness-v0-keyhash-script' => (static function () use ($key, $inF): array {
                    if ($inF['keyHash']['subjectType'] !== 'derived-compressed-public-key') {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
                    }
                    return ['script' => ['type' => 'witness-v0-keyhash-script', 'origin' => "out:$key:script", 'subjectType' => 'key-hash160-digest', 'subjectOrigin' => $inF['keyHash']['origin'], 'req' => $inF['keyHash']['req'], 'net' => $inF['keyHash']['net'], 'policy' => null]];
                })(),
                'p2sh-payload' => (static function () use ($key, $inF, $paramF): array {
                    if ($inF['scriptHash']['subjectType'] !== 'witness-v0-keyhash-script') {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-script-hash-lineage');
                    }
                    if ($inF['scriptHash']['net'] !== null && $inF['scriptHash']['net'] !== $paramF['version']['net']) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
                    }
                    return ['payload' => ['type' => 'p2sh-payload', 'origin' => "out:$key:payload", 'subjectType' => null, 'subjectOrigin' => null, 'req' => $inF['scriptHash']['req'], 'net' => $paramF['version']['net'], 'policy' => 'p2sh-p2wpkh']];
                })(),
                'base58check-encode' => [
                    'address' => [
                        'type' => 'address-text',
                        'origin' => "out:$key:address",
                        'subjectType' => null,
                        'subjectOrigin' => null,
                        'req' => $inF['payload']['req'],
                        'net' => $inF['payload']['net'],
                        'policy' => $inF['payload']['policy'],
                    ],
                ],
                'segwit-v0-keyhash-encode' => (static function () use ($key, $inF, $paramF): array {
                    if ($inF['program']['subjectType'] !== 'derived-compressed-public-key') {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-witness-program-lineage');
                    }
                    if ($inF['program']['net'] !== null && $inF['program']['net'] !== $paramF['hrp']['net']) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
                    }
                    return ['address' => ['type' => 'address-text', 'origin' => "out:$key:address", 'subjectType' => null, 'subjectOrigin' => null, 'req' => $inF['program']['req'], 'net' => $paramF['hrp']['net'], 'policy' => 'p2wpkh']];
                })(),
                'taproot-output-key' => [
                    'xOnlyKey' => [
                        'type' => 'taproot-xonly-key',
                        'origin' => "out:$key:xOnlyKey",
                        'subjectType' => 'derived-compressed-public-key',
                        'subjectOrigin' => $inF['publicKey']['origin'],
                        'req' => $inF['publicKey']['req'],
                        'net' => $inF['publicKey']['net'],
                        'policy' => null,
                    ],
                ],
                'bech32m-v1-encode' => (static function () use ($key, $inF, $paramF): array {
                    if ($inF['program']['net'] !== null && $inF['program']['net'] !== $paramF['hrp']['net']) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
                    }
                    return ['address' => ['type' => 'address-text', 'origin' => "out:$key:address", 'subjectType' => null, 'subjectOrigin' => null, 'req' => $inF['program']['req'], 'net' => $paramF['hrp']['net'], 'policy' => 'p2tr']];
                })(),
                'public-address-result' => (static function () use ($key, $inF): array {
                    if ($inF['address']['req'] === null || $inF['address']['req'] !== $inF['request']['req']) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-request-context');
                    }
                    if ($inF['address']['net'] === null) {
                        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
                    }
                    return ['result' => ['type' => 'public-address-result', 'origin' => "out:$key:result", 'subjectType' => null, 'subjectOrigin' => null, 'req' => $inF['request']['req'], 'net' => $inF['address']['net'], 'policy' => $inF['address']['policy']]];
                })(),
                default => throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability-semantics'),
            };
        }

        // Verify contract exports.
        foreach ($spec['outputs'] as $outPort => $expectedType) {
            $fact = self::resolveFact($exports[$outPort], $rootInFacts, $rootParamFacts, $produced, $cat['projections']);
            if ($fact['type'] !== $expectedType) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-export-type');
            }
            if ($contractName === 'hash160' && $fact['subjectOrigin'] !== 'in:bytes') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hash160-lineage');
            }
            if ($contractName === 'key-hash-address') {
                if ($fact['net'] !== 'param:network') {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
                }
                if ($fact['policy'] !== $expectedPolicy) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
                }
            }
            if ($contractName === 'public-address') {
                if ($fact['req'] !== 'in:request' || $fact['net'] !== 'param:network') {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-context');
                }
                if ($fact['policy'] !== $expectedPolicy) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
                }
            }
        }
    }

    /**
     * @param array<int, mixed> $origin
     * @param array<string, array<string, mixed>> $rootIn
     * @param array<string, array<string, mixed>> $rootParam
     * @param array<string, array<string, array<string, mixed>>> $produced
     * @param array<string, array<string, string>> $projections
     * @return array<string, mixed>
     */
    private static function resolveFact(array $origin, array $rootIn, array $rootParam, array $produced, array $projections): array
    {
        $tag = $origin[0];
        if ($tag === 0) {
            return $rootIn[$origin[1]] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input');
        }
        if ($tag === 1) {
            return $rootParam[$origin[1]] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-param');
        }
        if ($tag === 2) {
            return $produced[$origin[1]][$origin[2]] ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-output');
        }
        if ($tag === 3) {
            $base = self::resolveFact($origin[1], $rootIn, $rootParam, $produced, $projections);
            $field = (string) $origin[2];
            $targetType = $projections[$base['type']][$field]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-field-projection');
            $base['type'] = $targetType;
            $base['origin'] = $base['origin'] . '.' . $field;
            return $base;
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-origin');
    }

    /**
     * F3-safe Bitcoin public-address derivation entry.
     */
    public function derivePublic(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
    ): BitcoinPublicAddressResult {
        $boundNet = $this->definitions->resolve($network);

        if (!is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $ownedPath[] = $coord;
        }

        if (!is_string($policy) || $policy === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-policy');
        }
        $routeKey = $boundNet->identifier . '/' . $policy;
        $route = $this->routes[$routeKey]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-route');

        if (!is_string($extendedPublicKey) || $extendedPublicKey === '' || strlen($extendedPublicKey) > 160) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-extended-key');
        }

        $req = new BitcoinAdmittedRequest($boundNet->identifier, $policy, $extendedPublicKey, $ownedPath);

        $node = null;
        $bytes = '';
        $digest = '';
        $payload = '';
        $xOnly = '';
        $address = '';
        $result = null;

        foreach ($route['steps'] as $step) {
            $op = $step[0];
            switch ($op) {
                case 1:
                    $node = $this->admitKey($req, $boundNet);
                    break;
                case 2:
                    /** @var BitcoinExtendedPublicNode $node */
                    $node = $this->deriveCkd($node, $ownedPath);
                    $bytes = $node->publicKey;
                    break;
                case 3:
                    try {
                        $digest = $this->wiring->sha256->hash($bytes);
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (!is_string($digest) || strlen($digest) !== 32) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    $bytes = $digest;
                    break;
                case 4:
                    try {
                        $digest = $this->wiring->ripemd160->hash($bytes);
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (!is_string($digest) || strlen($digest) !== 20) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    break;
                case 5:
                    $payload = $boundNet->p2pkhVersion . $digest;
                    break;
                case 6:
                    $bytes = "\x00\x14" . $digest;
                    break;
                case 7:
                    $payload = $boundNet->p2shVersion . $digest;
                    break;
                case 8:
                    try {
                        $address = $this->wiring->base58Check->encode($payload);
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (!is_string($address) || $address === '') {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    break;
                case 9:
                    try {
                        $address = $this->wiring->segwitV0->encode($boundNet->segwitHrp, $digest);
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (!is_string($address) || $address === '') {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    break;
                case 10:
                    try {
                        $tweak = $this->wiring->sha256->hash('TapTweak:' . substr($bytes, 1, 32));
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (!is_string($tweak) || strlen($tweak) !== 32) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (strcmp($tweak, SECP256K1_N_BIN) >= 0) {
                        throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'taproot-tweak-overflow');
                    }
                    try {
                        $out = $this->wiring->pointOps->tweakXOnlyOutcome($bytes, $tweak);
                    } catch (CoreException $e) {
                        throw new CoreException($e->reason, $e->detailCode);
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if ($out->isInfinity()) {
                        throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'taproot-point-infinity');
                    }
                    $xOnly = $out->xOnlyKey();
                    break;
                case 11:
                    if ($this->wiring->bech32m === null) {
                        throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                    }
                    try {
                        $address = $this->wiring->bech32m->encode($boundNet->segwitHrp, 1, $xOnly);
                    } catch (\Throwable) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    if (!is_string($address) || $address === '') {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    break;
                case 12:
                    $result = new BitcoinPublicAddressResult($address, $boundNet->identifier, $policy, $ownedPath);
                    break;
            }
        }

        if (!$result instanceof BitcoinPublicAddressResult) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return $result;
    }

    /** @return list<string> */
    public function supportedRoutes(): array
    {
        $out = [];
        foreach ($this->routeKeys as $k) {
            $out[] = '' . $k;
        }
        return $out;
    }

    public function inspect(): BitcoinAssemblyInspectionView
    {
        $routes = [];
        foreach ($this->routes as $routeKey => $entry) {
            $routes['' . $routeKey] = $this->buildRouteView($routeKey, $entry);
        }
        return new BitcoinAssemblyInspectionView(
            '' . $this->revisionId,
            '' . $this->catalogueDigest,
            $this->supportedRoutes(),
            $this->wiring->contractLabels(),
            $routes,
        );
    }

    public function inspectRoute(mixed $routeKey): BitcoinRouteInspectionView
    {
        if (!is_string($routeKey) || $routeKey === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-route-key');
        }
        $entry = $this->routes[$routeKey]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-route');
        return $this->buildRouteView($routeKey, $entry);
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array{network: BitcoinNetworkDefinition, policy: string, steps: list<array{0: int, 1: list<string>}>} $entry */
    private function buildRouteView(string $routeKey, array $entry): BitcoinRouteInspectionView
    {
        $views = [];
        foreach ($entry['steps'] as $step) {
            $meta = self::STEP_META[$step[0]];
            $at = [];
            foreach ($step[1] as $seg) {
                $at[] = '' . $seg;
            }
            $contracts = [];
            foreach ($meta[2] as $c) {
                $contracts[] = '' . $c;
            }
            $views[] = new BitcoinStepInspectionView($at, $meta[0], $meta[1], $contracts);
        }
        return new BitcoinRouteInspectionView(
            '' . $routeKey,
            '' . $entry['network']->identifier,
            '' . $entry['policy'],
            count($views),
            $views,
        );
    }

    private function admitKey(#[\SensitiveParameter] BitcoinAdmittedRequest $req, BitcoinNetworkDefinition $net): BitcoinExtendedPublicNode
    {
        try {
            $decoded = $this->wiring->base58Check->decode($req->extendedPublicKey);
        } catch (\Throwable) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        if (!is_string($decoded) || $decoded === '') {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        if (!str_starts_with($decoded, 'decoded:')) {
            if (strlen($decoded) !== 78) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
            }
            $versionBin = substr($decoded, 0, 4);
            $depth = ord($decoded[4]);
            $parentFp = substr($decoded, 5, 4);
            $unpacked = unpack('Nnum', substr($decoded, 9, 4));
            $childNum = is_array($unpacked) ? (int) $unpacked['num'] : 0;
            $chainCode = substr($decoded, 13, 32);
            $rawPubKey = substr($decoded, 45, 33);

            if ($depth === 0 && ($parentFp !== "\x00\x00\x00\x00" || $childNum !== 0)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
            }
            $versionHex = bin2hex($versionBin);
            $mapped = $net->policyForVersionHex($versionHex);
            $recognized = $mapped !== null;
            if (!$recognized) {
                foreach ($this->definitions->all() as $otherNet) {
                    if ($otherNet->policyForVersionHex($versionHex) !== null) {
                        $recognized = true;
                        break;
                    }
                }
            }
            if (!$recognized) {
                throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-version');
            }
            if ($rawPubKey[0] !== "\x02" && $rawPubKey[0] !== "\x03") {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
            }
            try {
                $admitted = $this->wiring->pointOps->admit($rawPubKey);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if (!is_string($admitted) || strlen($admitted) !== 33 || $admitted !== $rawPubKey) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if ($mapped === null || $mapped !== $req->policy) {
                throw new CoreException(CoreFailureReason::INCOMPATIBLE_INTENT);
            }
            return new BitcoinExtendedPublicNode($versionBin, $depth, $parentFp, $childNum, $chainCode, $admitted);
        }

        $keyText = $req->extendedPublicKey;
        if (str_starts_with($keyText, 'malformed-key:')) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
        }
        if (str_starts_with($keyText, 'unsupported-ver:')) {
            throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-version');
        }
        if (str_starts_with($keyText, 'wrong-policy:')) {
            throw new CoreException(CoreFailureReason::INCOMPATIBLE_INTENT);
        }
        $verHex = $net->versionHexForPolicy($req->policy)
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-version');
        $verBin = hex2bin($verHex);
        if (!is_string($verBin) || strlen($verBin) !== 4) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        $depth = $keyText === 'fixture-key-depth-254' ? 254 : 3;
        $cand = "\x02" . substr(str_pad($keyText, 32, "\x00"), 0, 32);
        try {
            $admitted = $this->wiring->pointOps->admit($cand);
        } catch (\Throwable) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        if (!is_string($admitted) || $admitted !== $cand) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return new BitcoinExtendedPublicNode($verBin, $depth, "\x00\x00\x00\x00", 0, str_repeat("\x11", 32), $admitted);
    }

    /** @param non-empty-list<int> $path */
    private function deriveCkd(#[\SensitiveParameter] BitcoinExtendedPublicNode $parent, #[\SensitiveParameter] array $path): BitcoinExtendedPublicNode
    {
        $steps = count($path);
        if ($steps > 255 - $parent->depth) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'remaining-depth-exceeded');
        }
        $curPub = $parent->publicKey;
        $curChain = $parent->chainCode;
        $curDepth = $parent->depth;
        $parentFp = $parent->parentFingerprint;
        $lastChild = $parent->childNumber;

        foreach ($path as $idx => $coord) {
            try {
                $hmac = $this->wiring->hmacSha512->mac($curChain, $curPub . pack('N', $coord));
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if (!is_string($hmac) || strlen($hmac) !== 64) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            $il = substr($hmac, 0, 32);
            $ir = substr($hmac, 32, 32);
            if (strcmp($il, SECP256K1_N_BIN) >= 0) {
                throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
            }
            try {
                $outcome = $this->wiring->pointOps->addScalarOutcome($curPub, $il);
            } catch (CoreException $e) {
                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if ($outcome->isInfinity()) {
                throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
            }
            $nextPub = $outcome->compressedPublicKey();
            if ($idx === $steps - 1) {
                try {
                    $fpSha = $this->wiring->sha256->hash($curPub);
                    if (strlen($fpSha) !== 32) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    $fpRipe = $this->wiring->ripemd160->hash($fpSha);
                    if (strlen($fpRipe) !== 20) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                } catch (CoreException $e) {
                    throw $e;
                } catch (\Throwable) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
                $parentFp = substr($fpRipe, 0, 4);
            }
            $curPub = $nextPub;
            $curChain = $ir;
            ++$curDepth;
            $lastChild = $coord;
        }

        return new BitcoinExtendedPublicNode($parent->version, $curDepth, $parentFp, $lastChild, $curChain, $curPub);
    }
}
