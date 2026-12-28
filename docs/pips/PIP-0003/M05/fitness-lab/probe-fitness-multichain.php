<?php
declare(strict_types=1);

// Offline multi-chain resilience & CP-09 counter-proof probe on UNMODIFIED Candidate A Core.
// Provider doubles ONLY — zero cryptographic algorithms or standardized codecs implemented here.
// Verifies (0 edits to protocol-core-candidate-a.php):
//   1. EVM 4-chain (ethereum/polygon/arbitrum/base) + Tron TRC-20 (0x41 + Keccak256 + Base58Check)
//      reusing BIP32 admission/CKDpub & Base58Check/Keccak256 capabilities directly (warm + cold setup)
//   2. Solana PUBLIC_ONLY (solana-mainnet/solana-devnet, Ed25519 + raw Base58, zero BIP32/secp256k1/HASH160)
//   3. Solana SLIP-0010 hardened-seed CP-09 structural counter-proofs:
//        - SECRET capability in PUBLIC_ONLY pack -> rejected (security-tier-violation)
//        - Raw SECRET seed wired to PUBLIC_ONLY Base58 -> rejected (sensitivity-leak)
//        - Opted-in SECRET pack behind clearsSensitivity: true boundary -> accepted, 0 seed leak
//   4. Reference-aware detachIfAliased() proof (blocks nested &-alias mutation, cuts const-flow copy to ~0 B)

namespace PayCryptoMe\FitnessLab\MultiChainProbe;

use PayCryptoMe\FitnessLab\CandidateA\CapabilityDescriptor;
use PayCryptoMe\FitnessLab\CandidateA\ContractSpec;
use PayCryptoMe\FitnessLab\CandidateA\CoreException;
use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
use PayCryptoMe\FitnessLab\CandidateA\EnvironmentCheck;
use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
use PayCryptoMe\FitnessLab\CandidateA\NetworkSchema;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundary;
use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundaryKind;
use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
use PayCryptoMe\FitnessLab\CandidateA\SecurityTier;
use PayCryptoMe\FitnessLab\CandidateA\SetupDiagnostic;
use PayCryptoMe\FitnessLab\Packs\Base58CheckProvider;
use PayCryptoMe\FitnessLab\Packs\Bip32PackOps;
use PayCryptoMe\FitnessLab\Packs\Ed25519PointProvider;
use PayCryptoMe\FitnessLab\Packs\HmacSha512Provider;
use PayCryptoMe\FitnessLab\Packs\Keccak256Provider;
use PayCryptoMe\FitnessLab\Packs\LabBase58CheckProvider;
use PayCryptoMe\FitnessLab\Packs\LabEd25519PointProvider;
use PayCryptoMe\FitnessLab\Packs\LabHmacSha512Provider;
use PayCryptoMe\FitnessLab\Packs\LabKeccak256Provider;
use PayCryptoMe\FitnessLab\Packs\LabRipemd160Provider;
use PayCryptoMe\FitnessLab\Packs\LabSecp256k1PointProvider;
use PayCryptoMe\FitnessLab\Packs\LabSha256Provider;
use PayCryptoMe\FitnessLab\Packs\Ripemd160Provider;
use PayCryptoMe\FitnessLab\Packs\Secp256k1PointProvider;
use PayCryptoMe\FitnessLab\Packs\Sha256Provider;
use function PayCryptoMe\FitnessLab\CandidateA\detachDataDeep;
use function PayCryptoMe\FitnessLab\CandidateA\detachIfAliased;
use function PayCryptoMe\FitnessLab\Packs\bitcoinM07Flows;
use function PayCryptoMe\FitnessLab\Packs\buildBchCashAddrPack;
use function PayCryptoMe\FitnessLab\Packs\buildBitcoinM07Pack;
use function PayCryptoMe\FitnessLab\Packs\buildBitcoinM07TaprootPack;
use function PayCryptoMe\FitnessLab\Packs\buildMoneroXmrPack;
use function PayCryptoMe\FitnessLab\Packs\defaultBchWiring;
use function PayCryptoMe\FitnessLab\Packs\defaultBitcoinM07Wiring;
use function PayCryptoMe\FitnessLab\Packs\defaultBitcoinTaprootWiring;
use function PayCryptoMe\FitnessLab\Packs\defaultMoneroWiring;
use function PayCryptoMe\FitnessLab\Packs\standardSharedCapabilities;
use function PayCryptoMe\FitnessLab\Packs\standardSharedProjections;

require_once __DIR__ . '/protocol-core-candidate-a.php';
require_once __DIR__ . '/protocol-packs-fitness.php';

// =========================================================================
// Lab-Only Provider Doubles (EVM Uncompressed 64B, Solana Raw Base58 & SLIP-0010)
// =========================================================================

interface EvmUncompressedPointProvider
{
    public function decompress64(#[\SensitiveParameter] string $compressed33): string;
}

final readonly class LabEvmUncompressedPointProvider implements EvmUncompressedPointProvider
{
    public string $label;
    public function __construct() { $this->label = 'lab:evm-decompress-64b'; }
    public function decompress64(#[\SensitiveParameter] string $compressed33): string
    {
        return hash('sha512', 'uncomp64:' . $compressed33, true);
    }
}

interface RawBase58EncoderProvider
{
    public function encodeRaw(string $bytes): string;
}

final readonly class LabRawBase58EncoderProvider implements RawBase58EncoderProvider
{
    public string $label;
    public function __construct() { $this->label = 'lab:raw-base58-no-checksum'; }
    public function encodeRaw(string $bytes): string
    {
        return 'sol58:' . bin2hex($bytes);
    }
}

interface Slip0010HardenedEd25519Provider
{
    public function deriveHardenedPublicKey(#[\SensitiveParameter] string $seed, #[\SensitiveParameter] array $hardenedPath): string;
}

final readonly class LabSlip0010Provider implements Slip0010HardenedEd25519Provider
{
    public string $label;
    public function __construct() { $this->label = 'lab:slip0010-ed25519-hardened'; }
    public function deriveHardenedPublicKey(#[\SensitiveParameter] string $seed, #[\SensitiveParameter] array $hardenedPath): string
    {
        return hash('sha256', 'slip0010:' . $seed . ':' . implode('/', $hardenedPath), true);
    }
}

final readonly class EvmTronAddressResult
{
    /** @param list<int> $relativePath */
    public function __construct(
        public string $network,
        public int $chainId,
        public string $policy,
        #[\SensitiveParameter] public string $address,
        #[\SensitiveParameter] public array $relativePath,
    ) {}
}

final readonly class SolanaAddressResult
{
    public function __construct(
        public string $network,
        public string $cluster,
        public string $policy,
        #[\SensitiveParameter] public string $address,
    ) {}
}

// =========================================================================
// EVM + Tron Multi-Chain Pack Operations
// =========================================================================

final class EvmTronPackOps
{
    public static function validateChainId(mixed $v): int
    {
        if (!is_int($v) || $v < 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-chain-id');
        }
        return $v;
    }

    public static function validateHexPrefix1(mixed $v): string
    {
        if (!is_string($v) || strlen($v) !== 2 || !ctype_xdigit($v)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hex-prefix');
        }
        return strtolower($v);
    }

    public static function validatePolicyMeta(string $policy, mixed $raw): array
    {
        if (!is_array($raw) || !is_string($raw['publicVersion'] ?? null) || strlen($raw['publicVersion']) !== 8) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-policy-meta');
        }
        return ['publicVersion' => strtolower($raw['publicVersion'])];
    }

    public static function decompress(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var EvmUncompressedPointProvider $dec */
        $dec = $wiring->get('secp256k1-decompress-64b');
        $compressed = (string) $in['compressedPublicKey'];
        $raw = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $dec->decompress64($compressed),
        );
        if (!is_string($raw) || strlen($raw) !== 64) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return ['uncompressed64' => $raw];
    }

    public static function keccak256(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var Keccak256Provider $k */
        $k = $wiring->get('keccak256');
        $bytes = (string) $in['bytes'];
        $d = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $k->hash($bytes),
        );
        if (!is_string($d) || strlen($d) !== 32) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return ['digest' => $d];
    }

    public static function evmAddressEncode(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        // Lab deterministic 0x-hex double (NOT a production EIP-55 implementation).
        return ['address' => '0x' . bin2hex(substr((string) $in['keccakDigest'], 12, 20))];
    }

    public static function tronPayload(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        $prefix = hex2bin((string) $params['addressPrefix']);
        return ['payload' => $prefix . substr((string) $in['keccakDigest'], 12, 20)];
    }

    public static function tronBase58Encode(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var Base58CheckProvider $b58 */
        $b58 = $wiring->get('base58check');
        $payload = (string) $in['payload'];
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $b58->encode($payload),
        )];
    }

    public static function validateBytes64(string $port, #[\SensitiveParameter] mixed $v): string
    {
        if (!is_string($v) || strlen($v) !== 64) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return $v;
    }

    public static function validateBytes32(string $port, #[\SensitiveParameter] mixed $v): string
    {
        if (!is_string($v) || strlen($v) !== 32) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return $v;
    }

    public static function validateBytes21(string $port, #[\SensitiveParameter] mixed $v): string
    {
        if (!is_string($v) || strlen($v) !== 21) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return $v;
    }

    public static function validateNonEmptyStr(string $port, #[\SensitiveParameter] mixed $v): string
    {
        if (!is_string($v) || $v === '') {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return $v;
    }

    public static function resultAdapter(
        #[\SensitiveParameter] array $exports,
        ProtocolNetworkDefinition $network,
        string $policy,
        #[\SensitiveParameter] array $contextMeta,
    ): EvmTronAddressResult {
        $addr = $exports['address'] ?? null;
        if (!is_string($addr) || $addr === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return new EvmTronAddressResult(
            $network->identifier,
            (int) $network->projectField('chainId'),
            $policy,
            $addr,
            is_array($contextMeta['relativePath'] ?? null) ? $contextMeta['relativePath'] : [],
        );
    }
}

// =========================================================================
// Solana Pack Operations (PUBLIC_ONLY & SLIP-0010 CP-09 Counter-Proofs)
// =========================================================================

final class SolanaPackOps
{
    public static function validateCluster(mixed $v): string
    {
        if (!is_string($v) || !in_array($v, ['mainnet-beta', 'devnet', 'testnet'], true)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-solana-cluster');
        }
        return $v;
    }

    public static function entryPublicOnly(
        ProtocolNetworkDefinition $network,
        string $policy,
        #[\SensitiveParameter] mixed $request,
        array $allNetworks,
    ): array {
        if (!is_array($request) || !is_string($request['ed25519PublicKey'] ?? null) || strlen($request['ed25519PublicKey']) !== 32) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
        }
        return [
            'rootInputs' => ['ed25519PublicKey' => $request['ed25519PublicKey']],
            'contextMeta' => [],
        ];
    }

    public static function entrySecretSeed(
        ProtocolNetworkDefinition $network,
        string $policy,
        #[\SensitiveParameter] mixed $request,
        array $allNetworks,
    ): array {
        if (!is_array($request) || !is_string($request['seed'] ?? null) || strlen($request['seed']) < 16
            || !is_array($request['hardenedPath'] ?? null) || $request['hardenedPath'] === []
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
        }
        return [
            'rootInputs' => [
                'seed' => $request['seed'],
                'hardenedPath' => $request['hardenedPath'],
            ],
            'contextMeta' => [],
        ];
    }

    public static function admitEd25519(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var Ed25519PointProvider $ed */
        $ed = $wiring->get('ed25519-point-ops');
        $pt = (string) $in['publicKey'];
        $domainRejected = false;
        $ok = ProviderBoundary::call(
            ProviderBoundaryKind::INPUT_ADMITTING,
            static function () use ($ed, $pt, &$domainRejected): string {
                try {
                    return $ed->admitPoint($pt);
                } catch (\DomainException) {
                    $domainRejected = true;
                    return '';
                }
            },
        );
        if ($domainRejected) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
        }
        return ['admittedKey' => $ok];
    }

    public static function slip0010Derive(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var Slip0010HardenedEd25519Provider $slip */
        $slip = $wiring->get('slip0010-ed25519');
        $seed = (string) $in['seed'];
        $path = (array) $in['hardenedPath'];
        return ['publicKey' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $slip->deriveHardenedPublicKey($seed, $path),
        )];
    }

    public static function rawBase58Encode(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var RawBase58EncoderProvider $b58 */
        $b58 = $wiring->get('raw-base58-encoder');
        $pk = (string) $in['publicKey'];
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $b58->encodeRaw($pk),
        )];
    }

    public static function resultAdapter(
        #[\SensitiveParameter] array $exports,
        ProtocolNetworkDefinition $network,
        string $policy,
        #[\SensitiveParameter] array $contextMeta,
    ): SolanaAddressResult {
        return new SolanaAddressResult(
            $network->identifier,
            (string) $network->projectField('cluster'),
            $policy,
            (string) $exports['address'],
        );
    }
}

function buildMultiChainStablecoinPack(): ProtocolPack
{
    $schema = new NetworkSchema(
        requiredParameters: [
            'chainId' => [EvmTronPackOps::class, 'validateChainId'],
            'addressPrefix' => [EvmTronPackOps::class, 'validateHexPrefix1'],
        ],
        allowedPolicies: ['evm-eoa' => true, 'tron-base58' => true],
        projectedParameterTypes: [
            'chainId' => 'int',
            'addressPrefix' => 'hex-prefix-1',
        ],
        policyMetadataValidator: [EvmTronPackOps::class, 'validatePolicyMeta'],
    );
    $networks = [
        ProtocolNetworkDefinition::fromSchema($schema, 'ethereum', ['chainId' => 1, 'addressPrefix' => '00'], ['evm-eoa' => ['publicVersion' => '0488b21e']]),
        ProtocolNetworkDefinition::fromSchema($schema, 'polygon', ['chainId' => 137, 'addressPrefix' => '00'], ['evm-eoa' => ['publicVersion' => '0488b21e']]),
        ProtocolNetworkDefinition::fromSchema($schema, 'arbitrum', ['chainId' => 42161, 'addressPrefix' => '00'], ['evm-eoa' => ['publicVersion' => '0488b21e']]),
        ProtocolNetworkDefinition::fromSchema($schema, 'base', ['chainId' => 8453, 'addressPrefix' => '00'], ['evm-eoa' => ['publicVersion' => '0488b21e']]),
        ProtocolNetworkDefinition::fromSchema($schema, 'tron-mainnet', ['chainId' => 728126428, 'addressPrefix' => '41'], ['tron-base58' => ['publicVersion' => '0488b21e']]),
    ];

    $neutralCaps = standardSharedCapabilities();
    $caps = [
        $neutralCaps['extended-public-key-admission'],
        $neutralCaps['ckd-public-path'],
        new CapabilityDescriptor(
            id: 'secp256k1-decompress-64b',
            ownership: 'delegated',
            providerContracts: ['secp256k1-decompress-64b'],
            inputs: ['compressedPublicKey' => ['derived-compressed-public-key' => true]],
            parameters: [],
            outputs: ['uncompressed64' => 'uncompressed-secp256k1-64b'],
            handler: [EvmTronPackOps::class, 'decompress'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes64'],
        ),
        new CapabilityDescriptor(
            id: 'keccak256',
            ownership: 'delegated',
            providerContracts: ['keccak256'],
            inputs: ['bytes' => ['uncompressed-secp256k1-64b' => true]],
            parameters: [],
            outputs: ['digest' => 'keccak256-digest'],
            handler: [EvmTronPackOps::class, 'keccak256'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes32'],
        ),
        new CapabilityDescriptor(
            id: 'evm-address-encode',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keccakDigest' => ['keccak256-digest' => true]],
            parameters: [],
            outputs: ['address' => 'string-address'],
            handler: [EvmTronPackOps::class, 'evmAddressEncode'],
            outputValidator: [EvmTronPackOps::class, 'validateNonEmptyStr'],
        ),
        new CapabilityDescriptor(
            id: 'tron-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keccakDigest' => ['keccak256-digest' => true]],
            parameters: ['addressPrefix' => ['hex-prefix-1' => true]],
            outputs: ['payload' => 'tron-payload-21b'],
            handler: [EvmTronPackOps::class, 'tronPayload'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes21'],
        ),
        new CapabilityDescriptor(
            id: 'tron-base58-encode',
            ownership: 'delegated',
            providerContracts: ['base58check'],
            inputs: ['payload' => ['tron-payload-21b' => true]],
            parameters: [],
            outputs: ['address' => 'string-address'],
            handler: [EvmTronPackOps::class, 'tronBase58Encode'],
            outputValidator: [EvmTronPackOps::class, 'validateNonEmptyStr'],
        ),
    ];

    $contracts = [
        new ContractSpec('evm-tron-address', ['request' => 'admitted-public-request'], ['network' => 'network-context'], ['address' => 'string-address']),
        new ContractSpec('evm-tron-terminal', ['keccakDigest' => 'keccak256-digest'], ['network' => 'network-context'], ['address' => 'string-address']),
    ];

    $flows = [
        [
            'id' => 'evm-tron-public-address',
            'contract' => 'evm-tron-address',
            'steps' => [
                ['id' => 'admit', 'capability' => 'extended-public-key-admission', 'inputs' => ['request' => ['input' => 'request']], 'parameters' => ['network' => ['parameter' => 'network']]],
                ['id' => 'derive', 'capability' => 'ckd-public-path', 'inputs' => ['parent' => ['step' => 'admit', 'output' => 'node'], 'path' => ['from' => ['input' => 'request'], 'field' => 'relativePath']], 'parameters' => []],
                ['id' => 'decomp', 'capability' => 'secp256k1-decompress-64b', 'inputs' => ['compressedPublicKey' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']], 'parameters' => []],
                ['id' => 'keccak', 'capability' => 'keccak256', 'inputs' => ['bytes' => ['step' => 'decomp', 'output' => 'uncompressed64']], 'parameters' => []],
                ['id' => 'encode', 'intent' => 'evm-tron-terminal', 'inputs' => ['keccakDigest' => ['step' => 'keccak', 'output' => 'digest']], 'parameters' => ['network' => ['parameter' => 'network']]],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
        [
            'id' => 'evm-eoa-terminal',
            'contract' => 'evm-tron-terminal',
            'steps' => [
                ['id' => 'fmt', 'capability' => 'evm-address-encode', 'inputs' => ['keccakDigest' => ['input' => 'keccakDigest']], 'parameters' => []],
            ],
            'outputs' => ['address' => ['step' => 'fmt', 'output' => 'address']],
        ],
        [
            'id' => 'tron-base58-terminal',
            'contract' => 'evm-tron-terminal',
            'steps' => [
                ['id' => 'pay', 'capability' => 'tron-payload', 'inputs' => ['keccakDigest' => ['input' => 'keccakDigest']], 'parameters' => ['addressPrefix' => ['from' => ['parameter' => 'network'], 'field' => 'addressPrefix']]],
                ['id' => 'b58', 'capability' => 'tron-base58-encode', 'inputs' => ['payload' => ['step' => 'pay', 'output' => 'payload']], 'parameters' => []],
            ],
            'outputs' => ['address' => ['step' => 'b58', 'output' => 'address']],
        ],
    ];

    $entry = [Bip32PackOps::class, 'entryAdapter'];
    $result = [EvmTronPackOps::class, 'resultAdapter'];
    $routes = [];
    foreach (['ethereum', 'polygon', 'arbitrum', 'base'] as $evmNet) {
        $routes[] = new RouteSpec($evmNet, 'evm-eoa', 'evm-tron-public-address', 'evm-tron-address', [['at' => ['encode'], 'composition' => 'evm-eoa-terminal']], $entry, $result);
    }
    $routes[] = new RouteSpec('tron-mainnet', 'tron-base58', 'evm-tron-public-address', 'evm-tron-address', [['at' => ['encode'], 'composition' => 'tron-base58-terminal']], $entry, $result);

    return new ProtocolPack(
        protocolId: 'evm-tron-stablecoins',
        revisionId: 'evm-tron-v1',
        maxSecurityTier: SecurityTier::PUBLIC_ONLY,
        networkSchema: $schema,
        networks: $networks,
        capabilities: $caps,
        contracts: $contracts,
        projections: standardSharedProjections(),
        flows: $flows,
        routeSpecs: $routes,
        requiredProviderContracts: [
            'sha256' => Sha256Provider::class,
            'ripemd160' => Ripemd160Provider::class,
            'hmac-sha512' => HmacSha512Provider::class,
            'secp256k1-point-ops' => Secp256k1PointProvider::class,
            'secp256k1-decompress-64b' => EvmUncompressedPointProvider::class,
            'keccak256' => Keccak256Provider::class,
            'base58check' => Base58CheckProvider::class,
        ],
        preludeLabel: 'raw-public-request-admission',
    );
}

function buildSolanaPublicOnlyPack(): ProtocolPack
{
    $schema = new NetworkSchema(
        requiredParameters: ['cluster' => [SolanaPackOps::class, 'validateCluster']],
        allowedPolicies: ['solana-ed25519-public' => true],
        projectedParameterTypes: ['cluster' => 'solana-cluster'],
    );
    $networks = [
        ProtocolNetworkDefinition::fromSchema($schema, 'solana-mainnet', ['cluster' => 'mainnet-beta'], ['solana-ed25519-public' => []]),
        ProtocolNetworkDefinition::fromSchema($schema, 'solana-devnet', ['cluster' => 'devnet'], ['solana-ed25519-public' => []]),
    ];
    $caps = [
        new CapabilityDescriptor('ed25519-point-admit', 'delegated', ['ed25519-point-ops'], ['publicKey' => ['ed25519-public-key' => true]], [], ['admittedKey' => 'admitted-ed25519-key'], [SolanaPackOps::class, 'admitEd25519'], [EvmTronPackOps::class, 'validateBytes32']),
        new CapabilityDescriptor('raw-base58-encode', 'delegated', ['raw-base58-encoder'], ['publicKey' => ['admitted-ed25519-key' => true]], [], ['address' => 'solana-address'], [SolanaPackOps::class, 'rawBase58Encode'], [EvmTronPackOps::class, 'validateNonEmptyStr']),
    ];
    $contracts = [
        new ContractSpec('solana-public-address', ['ed25519PublicKey' => 'ed25519-public-key'], ['network' => 'network-context'], ['address' => 'solana-address']),
    ];
    $flows = [
        [
            'id' => 'solana-address-from-pubkey',
            'contract' => 'solana-public-address',
            'steps' => [
                ['id' => 'admit', 'capability' => 'ed25519-point-admit', 'inputs' => ['publicKey' => ['input' => 'ed25519PublicKey']], 'parameters' => []],
                ['id' => 'encode', 'capability' => 'raw-base58-encode', 'inputs' => ['publicKey' => ['step' => 'admit', 'output' => 'admittedKey']], 'parameters' => []],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ];
    $routes = [
        new RouteSpec('solana-mainnet', 'solana-ed25519-public', 'solana-address-from-pubkey', 'solana-public-address', [], [SolanaPackOps::class, 'entryPublicOnly'], [SolanaPackOps::class, 'resultAdapter']),
        new RouteSpec('solana-devnet', 'solana-ed25519-public', 'solana-address-from-pubkey', 'solana-public-address', [], [SolanaPackOps::class, 'entryPublicOnly'], [SolanaPackOps::class, 'resultAdapter']),
    ];
    return new ProtocolPack(
        protocolId: 'solana',
        revisionId: 'solana-public-v1',
        maxSecurityTier: SecurityTier::PUBLIC_ONLY,
        networkSchema: $schema,
        networks: $networks,
        capabilities: $caps,
        contracts: $contracts,
        projections: [],
        flows: $flows,
        routeSpecs: $routes,
        requiredProviderContracts: [
            'ed25519-point-ops' => Ed25519PointProvider::class,
            'raw-base58-encoder' => RawBase58EncoderProvider::class,
        ],
    );
}

function buildSolanaSlip0010Pack(SecurityTier $packCeiling, bool $wireRawSeedToBase58 = false): ProtocolPack
{
    $schema = new NetworkSchema(
        requiredParameters: ['cluster' => [SolanaPackOps::class, 'validateCluster']],
        allowedPolicies: ['solana-slip0010-hardened' => true],
        projectedParameterTypes: ['cluster' => 'solana-cluster'],
    );
    $networks = [
        ProtocolNetworkDefinition::fromSchema($schema, 'solana-mainnet', ['cluster' => 'mainnet-beta'], ['solana-slip0010-hardened' => []]),
    ];
    $caps = [
        new CapabilityDescriptor(
            id: 'slip0010-hardened-derive',
            ownership: 'delegated',
            providerContracts: ['slip0010-ed25519'],
            inputs: ['seed' => ['master-seed' => true], 'hardenedPath' => ['hardened-path' => true]],
            parameters: [],
            outputs: ['publicKey' => 'admitted-ed25519-key'],
            handler: [SolanaPackOps::class, 'slip0010Derive'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes32'],
            securityTier: SecurityTier::SECRET,
            inputTiers: ['seed' => SecurityTier::SECRET, 'hardenedPath' => SecurityTier::PUBLIC_ONLY],
            outputTiers: ['publicKey' => SecurityTier::PUBLIC_ONLY],
            clearsSensitivity: true,
        ),
        new CapabilityDescriptor(
            id: 'raw-base58-encode',
            ownership: 'delegated',
            providerContracts: ['raw-base58-encoder'],
            inputs: ['publicKey' => ['admitted-ed25519-key' => true, 'master-seed' => true]],
            parameters: [],
            outputs: ['address' => 'solana-address'],
            handler: [SolanaPackOps::class, 'rawBase58Encode'],
            outputValidator: [EvmTronPackOps::class, 'validateNonEmptyStr'],
            securityTier: SecurityTier::PUBLIC_ONLY,
            inputTiers: ['publicKey' => SecurityTier::PUBLIC_ONLY],
            outputTiers: ['address' => SecurityTier::PUBLIC_ONLY],
        ),
    ];
    $contracts = [
        new ContractSpec(
            id: 'solana-slip0010-address',
            inputs: ['seed' => 'master-seed', 'hardenedPath' => 'hardened-path'],
            parameters: ['network' => 'network-context'],
            outputs: ['address' => 'solana-address'],
            inputTiers: ['seed' => SecurityTier::SECRET, 'hardenedPath' => SecurityTier::PUBLIC_ONLY],
            outputTiers: ['address' => SecurityTier::PUBLIC_ONLY],
        ),
    ];
    $encodeInput = $wireRawSeedToBase58
        ? ['publicKey' => ['input' => 'seed']]
        : ['publicKey' => ['step' => 'derive', 'output' => 'publicKey']];
    $flows = [
        [
            'id' => 'solana-slip0010-flow',
            'contract' => 'solana-slip0010-address',
            'steps' => [
                ['id' => 'derive', 'capability' => 'slip0010-hardened-derive', 'inputs' => ['seed' => ['input' => 'seed'], 'hardenedPath' => ['input' => 'hardenedPath']], 'parameters' => []],
                ['id' => 'encode', 'capability' => 'raw-base58-encode', 'inputs' => $encodeInput, 'parameters' => []],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ];
    $routes = [
        new RouteSpec('solana-mainnet', 'solana-slip0010-hardened', 'solana-slip0010-flow', 'solana-slip0010-address', [], [SolanaPackOps::class, 'entrySecretSeed'], [SolanaPackOps::class, 'resultAdapter']),
    ];
    return new ProtocolPack(
        protocolId: 'solana-slip0010',
        revisionId: 'solana-slip0010-v1',
        maxSecurityTier: $packCeiling,
        networkSchema: $schema,
        networks: $networks,
        capabilities: $caps,
        contracts: $contracts,
        projections: [],
        flows: $flows,
        routeSpecs: $routes,
        requiredProviderContracts: [
            'slip0010-ed25519' => Slip0010HardenedEd25519Provider::class,
            'raw-base58-encoder' => RawBase58EncoderProvider::class,
        ],
    );
}

// =========================================================================
// Execute All Multi-Chain, Guardrail, Policy P3, Cycle & SetupDiagnostic Checks
// =========================================================================
$checks = 0;
$assert = static function (string $label, bool $ok) use (&$checks): void {
    if (!$ok) {
        throw new \LogicException("Multi-chain fitness check failed: $label");
    }
    ++$checks;
};

// 1. EVM 4-chain + Tron
$evmWiring = GenericProviderWiring::fromMap([
    'sha256' => new LabSha256Provider(),
    'ripemd160' => new LabRipemd160Provider(),
    'hmac-sha512' => new LabHmacSha512Provider(),
    'secp256k1-point-ops' => new LabSecp256k1PointProvider(),
    'secp256k1-decompress-64b' => new LabEvmUncompressedPointProvider(),
    'keccak256' => new LabKeccak256Provider(),
    'base58check' => new LabBase58CheckProvider(),
], [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'secp256k1-point-ops' => Secp256k1PointProvider::class,
    'secp256k1-decompress-64b' => EvmUncompressedPointProvider::class,
    'keccak256' => Keccak256Provider::class,
    'base58check' => Base58CheckProvider::class,
]);

$evmPackWarm = buildMultiChainStablecoinPack();
$tmp = ProtocolAssembly::fromPack($evmPackWarm, $evmWiring);
unset($tmp);
gc_collect_cycles();

$m0 = memory_get_usage(); memory_reset_peak_usage(); $p0 = memory_get_peak_usage(); $t0 = hrtime(true);
$evmWarmAsm = ProtocolAssembly::fromPack($evmPackWarm, $evmWiring);
$evmWarmUs = round((hrtime(true) - $t0) / 1000.0, 2);
$evmWarmPeak = memory_get_peak_usage() - $p0;
$evmWarmRet = memory_get_usage() - $m0;

gc_collect_cycles();
$m0 = memory_get_usage(); memory_reset_peak_usage(); $p0 = memory_get_peak_usage(); $t0 = hrtime(true);
$evmColdAsm = ProtocolAssembly::fromPack(buildMultiChainStablecoinPack(), $evmWiring);
$evmColdUs = round((hrtime(true) - $t0) / 1000.0, 2);
$evmColdPeak = memory_get_peak_usage() - $p0;
$evmColdRet = memory_get_usage() - $m0;

$eth = $evmWarmAsm->execute('ethereum', 'evm-eoa', ['extendedPublicKey' => 'xpub-stablecoin-test', 'relativePath' => [0, 0]]);
$poly = $evmWarmAsm->execute('polygon', 'evm-eoa', ['extendedPublicKey' => 'xpub-stablecoin-test', 'relativePath' => [0, 0]]);
$arb = $evmWarmAsm->execute('arbitrum', 'evm-eoa', ['extendedPublicKey' => 'xpub-stablecoin-test', 'relativePath' => [0, 0]]);
$base = $evmWarmAsm->execute('base', 'evm-eoa', ['extendedPublicKey' => 'xpub-stablecoin-test', 'relativePath' => [0, 0]]);
$tron = $evmWarmAsm->execute('tron-mainnet', 'tron-base58', ['extendedPublicKey' => 'xpub-stablecoin-test', 'relativePath' => [0, 0]]);

$assert('evm-5-routes', count($evmWarmAsm->supportedRoutes()) === 5);
$assert('evm-identical-0x', $eth->address === $poly->address && $poly->address === $arb->address && $arb->address === $base->address && str_starts_with($eth->address, '0x'));
$assert('evm-distinct-chainIds', [$eth->chainId, $poly->chainId, $arb->chainId, $base->chainId] === [1, 137, 42161, 8453]);
$assert('tron-prefix-41', str_starts_with($tron->address, 'b58:41'));
$assert('evm-warm-under-128kib', $evmWarmPeak < 131072);
$assert('evm-cold-under-128kib', $evmColdPeak < 131072);

// 2. Solana PUBLIC_ONLY
$solPubWiring = GenericProviderWiring::fromMap([
    'ed25519-point-ops' => new LabEd25519PointProvider(),
    'raw-base58-encoder' => new LabRawBase58EncoderProvider(),
], [
    'ed25519-point-ops' => Ed25519PointProvider::class,
    'raw-base58-encoder' => RawBase58EncoderProvider::class,
]);
$solWarmPack = buildSolanaPublicOnlyPack();
$tmp = ProtocolAssembly::fromPack($solWarmPack, $solPubWiring);
unset($tmp);
gc_collect_cycles();

$m0 = memory_get_usage(); memory_reset_peak_usage(); $p0 = memory_get_peak_usage(); $t0 = hrtime(true);
$solWarmAsm = ProtocolAssembly::fromPack($solWarmPack, $solPubWiring);
$solWarmUs = round((hrtime(true) - $t0) / 1000.0, 2);
$solWarmPeak = memory_get_peak_usage() - $p0;
$solWarmRet = memory_get_usage() - $m0;

gc_collect_cycles();
$m0 = memory_get_usage(); memory_reset_peak_usage(); $p0 = memory_get_peak_usage(); $t0 = hrtime(true);
$solColdAsm = ProtocolAssembly::fromPack(buildSolanaPublicOnlyPack(), $solPubWiring);
$solColdUs = round((hrtime(true) - $t0) / 1000.0, 2);
$solColdPeak = memory_get_peak_usage() - $p0;
$solColdRet = memory_get_usage() - $m0;

$solMain = $solWarmAsm->execute('solana-mainnet', 'solana-ed25519-public', ['ed25519PublicKey' => str_repeat("\x55", 32)]);
$solDev = $solWarmAsm->execute('solana-devnet', 'solana-ed25519-public', ['ed25519PublicKey' => str_repeat("\x55", 32)]);
$assert('solana-2-routes', count($solWarmAsm->supportedRoutes()) === 2);
$assert('solana-clusters', $solMain->cluster === 'mainnet-beta' && $solDev->cluster === 'devnet');
$assert('solana-same-address', $solMain->address === $solDev->address && str_starts_with($solMain->address, 'sol58:'));
$assert('solana-warm-under-128kib', $solWarmPeak < 131072);
$assert('solana-cold-under-128kib', $solColdPeak < 131072);

// 3. Solana SLIP-0010 CP-09 Counter-Proofs
$solSecWiring = GenericProviderWiring::fromMap([
    'slip0010-ed25519' => new LabSlip0010Provider(),
    'raw-base58-encoder' => new LabRawBase58EncoderProvider(),
], [
    'slip0010-ed25519' => Slip0010HardenedEd25519Provider::class,
    'raw-base58-encoder' => RawBase58EncoderProvider::class,
]);

$blockedTier = false;
try {
    ProtocolAssembly::fromPack(buildSolanaSlip0010Pack(SecurityTier::PUBLIC_ONLY, false), $solSecWiring);
} catch (CoreException $e) {
    $blockedTier = ($e->reason === CoreFailureReason::INVALID_DEFINITION && $e->detailCode === 'security-tier-violation');
}
$assert('solana-slip0010-secret-blocked-in-public-only', $blockedTier);

$blockedLeak = false;
try {
    ProtocolAssembly::fromPack(buildSolanaSlip0010Pack(SecurityTier::SECRET, true), $solSecWiring);
} catch (CoreException $e) {
    $blockedLeak = ($e->reason === CoreFailureReason::INVALID_DEFINITION && $e->detailCode === 'sensitivity-leak');
}
$assert('solana-slip0010-raw-seed-leak-blocked', $blockedLeak);

$solSecAsm = ProtocolAssembly::fromPack(buildSolanaSlip0010Pack(SecurityTier::SECRET, false), $solSecWiring);
$canarySeed = 'SOLANA_MASTER_SEED_CANARY_999999';
$solSecRes = $solSecAsm->execute('solana-mainnet', 'solana-slip0010-hardened', ['seed' => $canarySeed, 'hardenedPath' => [44, 501, 0, 0]]);
$assert('solana-slip0010-opted-in-clear-boundary-ok', str_starts_with($solSecRes->address, 'sol58:') && !str_contains($solSecRes->address, $canarySeed));

// 4. Core cycle-safe detachIfAliased() & detachDataDeep() + EnvironmentCheck immutability (Finding 7)
$mut = 'original';
$aliased = ['a' => 1, 'nested' => ['deep' => ['x' => &$mut]]];
$detAliased = detachIfAliased($aliased);
$mut = 'MUTATED';
$assert('detach-if-aliased-copies-and-blocks-mutation', $detAliased['nested']['deep']['x'] === 'original');

$flows = bitcoinM07Flows();
gc_collect_cycles();
$m0 = memory_get_usage(); $dDeep = detachDataDeep($flows); $deepB = memory_get_usage() - $m0; unset($dDeep);
gc_collect_cycles();
$m0 = memory_get_usage(); $dSmart = detachIfAliased($flows); $smartB = memory_get_usage() - $m0; unset($dSmart);
$assert('detach-if-aliased-skips-const-copy', ($deepB - $smartB) > 30000);

$cyc = [];
$cyc['self'] = &$cyc;
$cycAliasedRejected = false;
try { detachIfAliased($cyc); } catch (CoreException $e) {
    $cycAliasedRejected = ($e->reason === CoreFailureReason::INVALID_DEFINITION && $e->detailCode === 'cyclic-data');
}
$assert('detach-if-aliased-rejects-cycle', $cycAliasedRejected);

$cycDeepRejected = false;
try { detachDataDeep($cyc); } catch (CoreException $e) {
    $cycDeepRejected = ($e->reason === CoreFailureReason::INVALID_DEFINITION && $e->detailCode === 'cyclic-data');
}
$assert('detach-data-deep-rejects-cycle', $cycDeepRejected);
unset($cyc);

$envFlag = false;
$envObj = new EnvironmentCheck(['php-64bit' => &$envFlag]);
$envFlag = true;
$envAliasBlocked = false;
try { $envObj->verify(); } catch (CoreException $e) {
    $envAliasBlocked = ($e->reason === CoreFailureReason::ENVIRONMENT_FAILURE);
}
$assert('environment-check-blocks-reference-mutation', $envAliasBlocked);

// 5. Mechanical Guardrail 3 neutrality check: zero Bitcoin* symbols in EVM/Tron pack builder & ops (Finding 5)
$selfSrc = file_get_contents(__FILE__);
$evmSectionStart = strpos((string) $selfSrc, 'final class EvmTronPackOps');
$evmSectionEnd = strpos((string) $selfSrc, 'function buildSolanaPublicOnlyPack');
$evmSlice = ($evmSectionStart !== false && $evmSectionEnd !== false)
    ? substr((string) $selfSrc, $evmSectionStart, $evmSectionEnd - $evmSectionStart)
    : '';
$assert('evm-tron-zero-bitcoin-symbols', $evmSlice !== '' && !str_contains($evmSlice, 'Bitcoin'));

// 6. Policy P3 boundary hardening checks (Finding 2)
// 6a: Solana admitEd25519 provider RuntimeException -> PROVIDER_FAILURE (not MALFORMED_INPUT!)
$solThrowWiring = GenericProviderWiring::fromMap([
    'ed25519-point-ops' => new class implements Ed25519PointProvider {
        public string $label = 'spy:ed-throw';
        public function admitPoint(#[\SensitiveParameter] string $compressed): string { throw new \RuntimeException('vendor-fault'); }
        public function addScalarToPoint(#[\SensitiveParameter] string $p, #[\SensitiveParameter] string $s): string { return $p; }
        public function scalarMultPoint(#[\SensitiveParameter] string $s, #[\SensitiveParameter] string $p): string { return $p; }
    },
    'raw-base58-encoder' => new LabRawBase58EncoderProvider(),
], [
    'ed25519-point-ops' => Ed25519PointProvider::class,
    'raw-base58-encoder' => RawBase58EncoderProvider::class,
]);
$solProviderFault = false;
try {
    ProtocolAssembly::fromPack(buildSolanaPublicOnlyPack(), $solThrowWiring)
        ->execute('solana-mainnet', 'solana-ed25519-public', ['ed25519PublicKey' => str_repeat("\x55", 32)]);
} catch (CoreException $e) {
    $solProviderFault = ($e->reason === CoreFailureReason::PROVIDER_FAILURE && $e->detailCode === null && $e->setupDiagnostic === null);
}
$assert('p3-solana-provider-runtime-exception-is-provider-failure', $solProviderFault);

// 6b: EVM keccak256 provider spoofing INVALID_DEFINITION -> downgraded to PROVIDER_FAILURE, null detail & diagnostic
$evmSpoofWiring = GenericProviderWiring::fromMap([
    'sha256' => new LabSha256Provider(),
    'ripemd160' => new LabRipemd160Provider(),
    'hmac-sha512' => new LabHmacSha512Provider(),
    'secp256k1-point-ops' => new LabSecp256k1PointProvider(),
    'secp256k1-decompress-64b' => new LabEvmUncompressedPointProvider(),
    'keccak256' => new class implements Keccak256Provider {
        public string $label = 'spy:keccak-spoof';
        public function hash(#[\SensitiveParameter] string $bytes): string {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'forged-runtime');
        }
    },
    'base58check' => new LabBase58CheckProvider(),
], [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'secp256k1-point-ops' => Secp256k1PointProvider::class,
    'secp256k1-decompress-64b' => EvmUncompressedPointProvider::class,
    'keccak256' => Keccak256Provider::class,
    'base58check' => Base58CheckProvider::class,
]);
$evmSpoofBlocked = false;
try {
    ProtocolAssembly::fromPack(buildMultiChainStablecoinPack(), $evmSpoofWiring)
        ->execute('ethereum', 'evm-eoa', ['extendedPublicKey' => 'xpub-spoof', 'relativePath' => [0]]);
} catch (CoreException $e) {
    $evmSpoofBlocked = ($e->reason === CoreFailureReason::PROVIDER_FAILURE && $e->detailCode === null && $e->setupDiagnostic === null);
}
$assert('p3-evm-spoofed-invalid-definition-blocked', $evmSpoofBlocked);

// 6c: Base58Check input-admitting MALFORMED_INPUT preserved; Sha256 ENVIRONMENT_FAILURE preserved with stripped inner frame
$b58MalformedPreserved = false;
try {
    ProtocolAssembly::fromPack(buildBitcoinM07Pack(), defaultBitcoinM07Wiring([
        'base58check' => new class implements Base58CheckProvider {
            public string $label = 'spy:b58-malformed';
            public function decode(#[\SensitiveParameter] string $text): string {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'bad-checksum');
            }
            public function encode(string $payload): string { return 'b58:' . bin2hex($payload); }
        },
    ]))->execute('mainnet', 'p2wpkh', ['extendedPublicKey' => 'bad-xpub', 'relativePath' => [0]]);
} catch (CoreException $e) {
    $b58MalformedPreserved = ($e->reason === CoreFailureReason::MALFORMED_INPUT && $e->detailCode === null && $e->setupDiagnostic === null);
}
$assert('p3-b58-decode-malformed-input-preserved', $b58MalformedPreserved);

$innerCanary = 'INNER_VENDOR_FRAME_CANARY_554433';
$shaEnvStripped = false;
try {
    ProtocolAssembly::fromPack(buildBitcoinM07Pack(), defaultBitcoinM07Wiring([
        'sha256' => new class($innerCanary) implements Sha256Provider {
            public string $label = 'spy:sha-env';
            public function __construct(private string $secret) {}
            private function innerVendorHelper(string $unmarked): never {
                throw new CoreException(CoreFailureReason::ENVIRONMENT_FAILURE, 'forged-detail');
            }
            public function hash(#[\SensitiveParameter] string $bytes): string { $this->innerVendorHelper($this->secret); }
        },
    ]))->execute('mainnet', 'p2wpkh', ['extendedPublicKey' => 'xpub-env-test', 'relativePath' => [0]]);
} catch (CoreException $e) {
    $traceStr = $e->getTraceAsString();
    $shaEnvStripped = ($e->reason === CoreFailureReason::ENVIRONMENT_FAILURE
        && $e->detailCode === null
        && $e->setupDiagnostic === null
        && !str_contains($traceStr, $innerCanary)
        && !str_contains($traceStr, 'innerVendorHelper'));
}
$assert('p3-sha-env-preserved-and-inner-frame-stripped', $shaEnvStripped);

// 7. Closed SetupDiagnostic checks (Issue #48 Finding 1 & DeepSeek Finding 8)
$baseM07 = buildBitcoinM07Pack();
$dupFlows = $baseM07->flows;
$dupFlows[] = $baseM07->flows[0];
$dupDiagOk = false;
try {
    ProtocolAssembly::fromPack(new ProtocolPack(
        $baseM07->protocolId, $baseM07->revisionId, $baseM07->maxSecurityTier,
        $baseM07->networkSchema, $baseM07->networks, $baseM07->capabilities,
        $baseM07->contracts, $baseM07->projections, $dupFlows, $baseM07->routeSpecs,
        $baseM07->requiredProviderContracts, $baseM07->preludeLabel,
    ), defaultBitcoinM07Wiring());
} catch (CoreException $e) {
    $d = $e->setupDiagnostic;
    $dupDiagOk = ($e->reason === CoreFailureReason::INVALID_DEFINITION
        && $d instanceof SetupDiagnostic
        && $d->code === 'duplicate-flow'
        && $d->compositionId === 'hash160'
        && $d->field === 'id'
        && $d->entryIndex === 1
        && $d->duplicateEntryIndex === 6);
}
$assert('setup-diagnostic-duplicate-flow-positions', $dupDiagOk);

$missingOccRoutes = $baseM07->routeSpecs;
$r0 = $missingOccRoutes[0];
$missingOccRoutes[0] = new RouteSpec($r0->networkId, $r0->policy, $r0->rootFlow, $r0->expectedBodyContract, [], $r0->entryAdapter, $r0->resultAdapter);
$missingOccOk = false;
try {
    ProtocolAssembly::fromPack(new ProtocolPack(
        $baseM07->protocolId, $baseM07->revisionId, $baseM07->maxSecurityTier,
        $baseM07->networkSchema, $baseM07->networks, $baseM07->capabilities,
        $baseM07->contracts, $baseM07->projections, $baseM07->flows, $missingOccRoutes,
        $baseM07->requiredProviderContracts, $baseM07->preludeLabel,
    ), defaultBitcoinM07Wiring());
} catch (CoreException $e) {
    $d = $e->setupDiagnostic;
    $missingOccOk = ($e->reason === CoreFailureReason::INVALID_DEFINITION
        && $d instanceof SetupDiagnostic
        && $d->code === 'missing-occurrence-binding'
        && $d->compositionId === 'public-address'
        && $d->field === 'at'
        && $d->occurrencePath === ['encode']);
}
$assert('setup-diagnostic-missing-occurrence-path', $missingOccOk);

// S1/S2/S3 security counter-proofs + disabled serialization
$badFlowIdFlows = $baseM07->flows;
$secretCrlf = "SECRET_XPUB_CANARY_9999\r\nFAKE_LOG";
$badFlowIdFlows[0]['id'] = $secretCrlf;
$s1Ok = false;
try {
    ProtocolAssembly::fromPack(new ProtocolPack(
        $baseM07->protocolId, $baseM07->revisionId, $baseM07->maxSecurityTier,
        $baseM07->networkSchema, $baseM07->networks, $baseM07->capabilities,
        $baseM07->contracts, $baseM07->projections, $badFlowIdFlows, $baseM07->routeSpecs,
        $baseM07->requiredProviderContracts, $baseM07->preludeLabel,
    ), defaultBitcoinM07Wiring());
} catch (CoreException $e) {
    $d = $e->setupDiagnostic;
    $s1Ok = ($d instanceof SetupDiagnostic
        && $d->code === 'invalid-flow-id'
        && $d->compositionId === null
        && $d->field === 'id'
        && $d->entryIndex === 1
        && !str_contains($e->getMessage(), 'SECRET_XPUB_CANARY_9999')
        && !str_contains($e->getTraceAsString(), 'SECRET_XPUB_CANARY_9999'));
}
$assert('setup-diagnostic-s1-blocks-secret-and-crlf', $s1Ok);

$s2Diag = SetupDiagnostic::create(code: 'invalid-flow-id', compositionId: str_repeat('A', 102400), field: 'id', entryIndex: 2);
$assert('setup-diagnostic-s2-rejects-oversized-100kb', $s2Diag->compositionId === null && $s2Diag->entryIndex === 2);

$s3Ex = new CoreException(CoreFailureReason::MALFORMED_INPUT, null, SetupDiagnostic::create(code: 'duplicate-flow', compositionId: 'hash160', entryIndex: 1));
$assert('setup-diagnostic-s3-stripped-on-runtime-failure', $s3Ex->setupDiagnostic === null);

$diagSerBlocked = false;
try { serialize($s2Diag); } catch (\BadMethodCallException) { $diagSerBlocked = true; }
$assert('setup-diagnostic-serialization-blocked', $diagSerBlocked);

// 8. Reproducible cold & warm measurements across ALL 6 protocol families (Finding 4)
$measureFamily = static function (callable $buildPack, GenericProviderWiring $w): array {
    $warmPack = $buildPack();
    $t = ProtocolAssembly::fromPack($warmPack, $w);
    unset($t);
    gc_collect_cycles();

    $m0 = memory_get_usage(); memory_reset_peak_usage(); $p0 = memory_get_peak_usage(); $t0 = hrtime(true);
    $aW = ProtocolAssembly::fromPack($warmPack, $w);
    $wUs = round((hrtime(true) - $t0) / 1000.0, 2);
    $wPeak = memory_get_peak_usage() - $p0;
    $wRet = memory_get_usage() - $m0;
    unset($aW, $warmPack);
    gc_collect_cycles();

    $m0 = memory_get_usage(); memory_reset_peak_usage(); $p0 = memory_get_peak_usage(); $t0 = hrtime(true);
    $aC = ProtocolAssembly::fromPack($buildPack(), $w);
    $cUs = round((hrtime(true) - $t0) / 1000.0, 2);
    $cPeak = memory_get_peak_usage() - $p0;
    $cRet = memory_get_usage() - $m0;
    unset($aC);
    gc_collect_cycles();

    return [
        'warm_us' => $wUs, 'warm_peak_b' => $wPeak, 'warm_peak_kib' => round($wPeak / 1024, 2), 'warm_retained_b' => $wRet,
        'cold_us' => $cUs, 'cold_peak_b' => $cPeak, 'cold_peak_kib' => round($cPeak / 1024, 2), 'cold_retained_b' => $cRet,
        'cold_under_128kib' => $cPeak < 131072,
    ];
};

$allFamilies = [
    'bitcoin_m07_6r' => $measureFamily(static fn () => buildBitcoinM07Pack(), defaultBitcoinM07Wiring()),
    'bitcoin_taproot_8r' => $measureFamily(static fn () => buildBitcoinM07TaprootPack(), defaultBitcoinTaprootWiring()),
    'bch_cashaddr_2r' => $measureFamily(static fn () => buildBchCashAddrPack(), defaultBchWiring()),
    'monero_xmr_6r' => $measureFamily(static fn () => buildMoneroXmrPack(), defaultMoneroWiring()),
    'evm_tron_5r' => [
        'warm_us' => $evmWarmUs, 'warm_peak_b' => $evmWarmPeak, 'warm_peak_kib' => round($evmWarmPeak / 1024, 2), 'warm_retained_b' => $evmWarmRet,
        'cold_us' => $evmColdUs, 'cold_peak_b' => $evmColdPeak, 'cold_peak_kib' => round($evmColdPeak / 1024, 2), 'cold_retained_b' => $evmColdRet,
        'cold_under_128kib' => $evmColdPeak < 131072,
    ],
    'solana_public_2r' => [
        'warm_us' => $solWarmUs, 'warm_peak_b' => $solWarmPeak, 'warm_peak_kib' => round($solWarmPeak / 1024, 2), 'warm_retained_b' => $solWarmRet,
        'cold_us' => $solColdUs, 'cold_peak_b' => $solColdPeak, 'cold_peak_kib' => round($solColdPeak / 1024, 2), 'cold_retained_b' => $solColdRet,
        'cold_under_128kib' => $solColdPeak < 131072,
    ],
];
foreach ($allFamilies as $famName => $famMetrics) {
    $assert('all-families-cold-under-128kib-' . $famName, $famMetrics['cold_under_128kib']);
}

echo json_encode([
    'php_version' => PHP_VERSION,
    'checks_passed' => $checks,
    'all_6_families_budgets' => $allFamilies,
    'detach_savings' => [
        'detachDataDeep_bytes' => $deepB,
        'detachIfAliased_bytes' => $smartB,
        'saved_bytes' => $deepB - $smartB,
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
