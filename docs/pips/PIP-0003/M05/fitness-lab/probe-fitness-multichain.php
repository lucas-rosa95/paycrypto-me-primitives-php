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
use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
use PayCryptoMe\FitnessLab\CandidateA\NetworkSchema;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
use PayCryptoMe\FitnessLab\CandidateA\SecurityTier;
use PayCryptoMe\FitnessLab\Packs\Base58CheckProvider;
use PayCryptoMe\FitnessLab\Packs\BitcoinPackOps;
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
use function PayCryptoMe\FitnessLab\Packs\bitcoinM07Flows;
use function PayCryptoMe\FitnessLab\Packs\bitcoinSharedCapabilities;
use function PayCryptoMe\FitnessLab\Packs\bitcoinSharedProjections;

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
        $raw = $dec->decompress64((string) $in['compressedPublicKey']);
        if (strlen($raw) !== 64) {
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
        $d = $k->hash((string) $in['bytes']);
        if (strlen($d) !== 32) {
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
        return ['address' => $b58->encode((string) $in['payload'])];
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
        try {
            $ok = $ed->admitPoint((string) $in['publicKey']);
        } catch (\Throwable) {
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
        return ['publicKey' => $slip->deriveHardenedPublicKey((string) $in['seed'], (array) $in['hardenedPath'])];
    }

    public static function rawBase58Encode(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        /** @var RawBase58EncoderProvider $b58 */
        $b58 = $wiring->get('raw-base58-encoder');
        return ['address' => $b58->encodeRaw((string) $in['publicKey'])];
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

    $btcCaps = bitcoinSharedCapabilities();
    $caps = [
        $btcCaps['extended-public-key-admission'],
        $btcCaps['ckd-public-path'],
        new CapabilityDescriptor(
            id: 'secp256k1-decompress-64b',
            ownership: 'delegated',
            providerContracts: ['secp256k1-decompress-64b'],
            inputs: ['compressedPublicKey' => ['derived-compressed-public-key']],
            parameters: [],
            outputs: ['uncompressed64' => 'uncompressed-secp256k1-64b'],
            handler: [EvmTronPackOps::class, 'decompress'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes64'],
        ),
        new CapabilityDescriptor(
            id: 'keccak256',
            ownership: 'delegated',
            providerContracts: ['keccak256'],
            inputs: ['bytes' => ['uncompressed-secp256k1-64b']],
            parameters: [],
            outputs: ['digest' => 'keccak256-digest'],
            handler: [EvmTronPackOps::class, 'keccak256'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes32'],
        ),
        new CapabilityDescriptor(
            id: 'evm-address-encode',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keccakDigest' => ['keccak256-digest']],
            parameters: [],
            outputs: ['address' => 'string-address'],
            handler: [EvmTronPackOps::class, 'evmAddressEncode'],
            outputValidator: [EvmTronPackOps::class, 'validateNonEmptyStr'],
        ),
        new CapabilityDescriptor(
            id: 'tron-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keccakDigest' => ['keccak256-digest']],
            parameters: ['addressPrefix' => ['hex-prefix-1']],
            outputs: ['payload' => 'tron-payload-21b'],
            handler: [EvmTronPackOps::class, 'tronPayload'],
            outputValidator: [EvmTronPackOps::class, 'validateBytes21'],
        ),
        new CapabilityDescriptor(
            id: 'tron-base58-encode',
            ownership: 'delegated',
            providerContracts: ['base58check'],
            inputs: ['payload' => ['tron-payload-21b']],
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

    $entry = [BitcoinPackOps::class, 'entryAdapter'];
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
        projections: bitcoinSharedProjections(),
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
        new CapabilityDescriptor('ed25519-point-admit', 'delegated', ['ed25519-point-ops'], ['publicKey' => ['ed25519-public-key']], [], ['admittedKey' => 'admitted-ed25519-key'], [SolanaPackOps::class, 'admitEd25519'], [EvmTronPackOps::class, 'validateBytes32']),
        new CapabilityDescriptor('raw-base58-encode', 'delegated', ['raw-base58-encoder'], ['publicKey' => ['admitted-ed25519-key']], [], ['address' => 'solana-address'], [SolanaPackOps::class, 'rawBase58Encode'], [EvmTronPackOps::class, 'validateNonEmptyStr']),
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
            inputs: ['seed' => ['master-seed'], 'hardenedPath' => ['hardened-path']],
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
            inputs: ['publicKey' => ['admitted-ed25519-key', 'master-seed']],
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

/**
 * Reference-aware detach prototype: avoids de-interning compile-time constant PHP arrays
 * when no PHP `&` reference exists anywhere in the subtree, while strictly copying aliased subtrees.
 */
function detachIfAliased(mixed $value, bool &$copied): mixed
{
    if (!is_array($value)) {
        if (is_string($value)) {
            return '' . $value;
        }
        if (is_int($value) || is_float($value) || is_bool($value) || $value === null) {
            return $value;
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
    }
    $localCopied = false;
    $out = [];
    foreach ($value as $k => $v) {
        if (\ReflectionReference::fromArrayElement($value, $k) !== null) {
            $localCopied = true;
        }
        $childCopied = false;
        $cleanV = detachIfAliased($v, $childCopied);
        if ($childCopied) {
            $localCopied = true;
        }
        if ($localCopied) {
            if ($out === []) {
                foreach ($value as $ek => $ev) {
                    if ($ek === $k) {
                        break;
                    }
                    $out[is_string($ek) ? ('' . $ek) : $ek] = $ev;
                }
            }
            $out[is_string($k) ? ('' . $k) : $k] = $cleanV;
        }
    }
    if ($localCopied) {
        $copied = true;
        return $out;
    }
    return $value;
}

// =========================================================================
// Execute All Multi-Chain Checks & Measurements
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

// 4. Reference-aware detachIfAliased() proof
$mut = 'original';
$aliased = ['a' => 1, 'nested' => ['deep' => ['x' => &$mut]]];
$wasCopiedAliased = false;
$detAliased = detachIfAliased($aliased, $wasCopiedAliased);
$mut = 'MUTATED';
$assert('detach-if-aliased-copies-and-blocks-mutation', $wasCopiedAliased && $detAliased['nested']['deep']['x'] === 'original');

$flows = bitcoinM07Flows();
gc_collect_cycles();
$m0 = memory_get_usage(); $dDeep = detachDataDeep($flows); $deepB = memory_get_usage() - $m0; unset($dDeep);
gc_collect_cycles();
$wasCopiedConst = false;
$m0 = memory_get_usage(); $dSmart = detachIfAliased($flows, $wasCopiedConst); $smartB = memory_get_usage() - $m0; unset($dSmart);
$assert('detach-if-aliased-skips-const-copy', !$wasCopiedConst && ($deepB - $smartB) > 30000);

echo json_encode([
    'php_version' => PHP_VERSION,
    'checks_passed' => $checks,
    'evm_tron' => [
        'warm_us' => $evmWarmUs, 'warm_peak_b' => $evmWarmPeak, 'warm_retained_b' => $evmWarmRet,
        'cold_us' => $evmColdUs, 'cold_peak_b' => $evmColdPeak, 'cold_retained_b' => $evmColdRet,
    ],
    'solana_public' => [
        'warm_us' => $solWarmUs, 'warm_peak_b' => $solWarmPeak, 'warm_retained_b' => $solWarmRet,
        'cold_us' => $solColdUs, 'cold_peak_b' => $solColdPeak, 'cold_retained_b' => $solColdRet,
    ],
    'detach_savings' => [
        'detachDataDeep_bytes' => $deepB,
        'detachIfAliased_bytes' => $smartB,
        'saved_bytes' => $deepB - $smartB,
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
