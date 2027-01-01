<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Bitcoin;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Internal\Core\CapabilityDescriptor;
use PayCryptoMe\Primitives\Internal\Core\ContractSpec;
use PayCryptoMe\Primitives\Internal\Core\NetworkSchema;
use PayCryptoMe\Primitives\Internal\Core\ProtocolNetworkDefinition;
use PayCryptoMe\Primitives\Internal\Core\ProtocolPack;
use PayCryptoMe\Primitives\Internal\Core\RouteSpec;
use PayCryptoMe\Primitives\Internal\Core\SecurityTier;
use PayCryptoMe\Primitives\Internal\Shared\Bip32PackOps;
use PayCryptoMe\Primitives\Internal\Shared\CoreProviderBridge;
use PayCryptoMe\Primitives\Internal\Shared\SharedPackValidators;

/**
 * @internal
 */
final class BitcoinPackBuilder
{
    public const string M06_DIGEST = 'b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4';
    public const string M07_DIGEST = 'f36cb33f615815ff61de1b37a58c92bce35e8cd7a24c3805e9543a0490837262';

    private function __construct() {}

    /**
     * Literal M06 P2PKH Pack Recipe (G12):
     * - 3 flows: hash160, public-address, p2pkh-address
     * - 2 routes: mainnet/p2pkh, testnet/p2pkh
     * - 5 contracts: sha256, ripemd160, hmac-sha512, secp256k1-point-ops, base58check
     * - Pinned digest: b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4
     */
    public static function buildBitcoinM06P2pkhPack(): ProtocolPack
    {
        $schema = self::networkSchema();
        $networks = self::shippedProtocolNetworks($schema);
        $entry = [Bip32PackOps::class, 'entryAdapter'];
        $result = [BitcoinPackOps::class, 'resultAdapter'];

        $routes = [
            new RouteSpec(
                networkId: 'mainnet',
                policy: AddressPolicy::P2PKH->value,
                rootFlow: 'public-address',
                expectedBodyContract: 'public-address',
                targets: [['at' => ['encode'], 'composition' => 'p2pkh-address']],
                entryAdapter: $entry,
                resultAdapter: $result,
            ),
            new RouteSpec(
                networkId: 'testnet',
                policy: AddressPolicy::P2PKH->value,
                rootFlow: 'public-address',
                expectedBodyContract: 'public-address',
                targets: [['at' => ['encode'], 'composition' => 'p2pkh-address']],
                entryAdapter: $entry,
                resultAdapter: $result,
            ),
        ];

        return new ProtocolPack(
            protocolId: 'bitcoin',
            revisionId: 'bitcoin-m06-p2pkh-v1',
            maxSecurityTier: SecurityTier::PUBLIC_ONLY,
            networkSchema: $schema,
            networks: $networks,
            capabilities: self::m06Capabilities(),
            contracts: self::contracts(),
            projections: Bip32PackOps::sharedProjections(),
            flows: self::m06Flows(),
            routeSpecs: $routes,
            requiredProviderContracts: CoreProviderBridge::M06_CONTRACTS,
            preludeLabel: 'raw-public-request-admission',
        );
    }

    /**
     * Complete M07 Pack Recipe:
     * - 5 flows, 6 routes, 6 contracts
     * - Pinned digest: f36cb33f615815ff61de1b37a58c92bce35e8cd7a24c3805e9543a0490837262
     */
    public static function buildBitcoinM07Pack(): ProtocolPack
    {
        $schema = self::networkSchema();
        $networks = self::shippedProtocolNetworks($schema);
        $entry = [Bip32PackOps::class, 'entryAdapter'];
        $result = [BitcoinPackOps::class, 'resultAdapter'];

        $routes = [];
        foreach (['mainnet', 'testnet'] as $netId) {
            foreach ([
                AddressPolicy::P2PKH->value => 'p2pkh-address',
                AddressPolicy::P2SH_P2WPKH->value => 'nested-witness-address',
                AddressPolicy::P2WPKH->value => 'native-witness-address',
            ] as $policy => $terminal) {
                $routes[] = new RouteSpec(
                    networkId: $netId,
                    policy: $policy,
                    rootFlow: 'public-address',
                    expectedBodyContract: 'public-address',
                    targets: [['at' => ['encode'], 'composition' => $terminal]],
                    entryAdapter: $entry,
                    resultAdapter: $result,
                );
            }
        }

        return new ProtocolPack(
            protocolId: 'bitcoin',
            revisionId: 'bitcoin-m07-v1',
            maxSecurityTier: SecurityTier::PUBLIC_ONLY,
            networkSchema: $schema,
            networks: $networks,
            capabilities: self::m07Capabilities(),
            contracts: self::contracts(),
            projections: Bip32PackOps::sharedProjections(),
            flows: self::m07Flows(),
            routeSpecs: $routes,
            requiredProviderContracts: CoreProviderBridge::M07_CONTRACTS,
            preludeLabel: 'raw-public-request-admission',
        );
    }

    private static function networkSchema(): NetworkSchema
    {
        return new NetworkSchema(
            requiredParameters: [
                'p2pkhVersion' => [SharedPackValidators::class, 'hexByte'],
                'p2shVersion' => [SharedPackValidators::class, 'hexByte'],
                'segwitHrp' => [SharedPackValidators::class, 'hrpString'],
            ],
            allowedPolicies: [
                AddressPolicy::P2PKH->value => true,
                AddressPolicy::P2SH_P2WPKH->value => true,
                AddressPolicy::P2WPKH->value => true,
            ],
            projectedParameterTypes: [
                'p2pkhVersion' => 'p2pkh-version',
                'p2shVersion' => 'p2sh-version',
                'segwitHrp' => 'segwit-hrp',
            ],
            policyMetadataValidator: [SharedPackValidators::class, 'bip32PolicyMeta'],
        );
    }

    /** @return list<ProtocolNetworkDefinition> */
    private static function shippedProtocolNetworks(NetworkSchema $schema): array
    {
        return [
            ProtocolNetworkDefinition::fromSchema(
                $schema,
                'mainnet',
                ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc'],
                [
                    AddressPolicy::P2PKH->value => ['publicVersion' => '0488b21e'],
                    AddressPolicy::P2SH_P2WPKH->value => ['publicVersion' => '049d7cb2'],
                    AddressPolicy::P2WPKH->value => ['publicVersion' => '04b24746'],
                ],
            ),
            ProtocolNetworkDefinition::fromSchema(
                $schema,
                'testnet',
                ['p2pkhVersion' => '6f', 'p2shVersion' => 'c4', 'segwitHrp' => 'tb'],
                [
                    AddressPolicy::P2PKH->value => ['publicVersion' => '043587cf'],
                    AddressPolicy::P2SH_P2WPKH->value => ['publicVersion' => '044a5262'],
                    AddressPolicy::P2WPKH->value => ['publicVersion' => '045f1cf6'],
                ],
            ),
        ];
    }

    /** @return array<string, CapabilityDescriptor> */
    private static function m06Capabilities(): array
    {
        return Bip32PackOps::sharedCapabilities() + [
            'p2pkh-payload' => new CapabilityDescriptor(
                id: 'p2pkh-payload',
                ownership: 'owned',
                providerContracts: [],
                inputs: ['keyHash' => ['hash160-digest' => true]],
                parameters: ['version' => ['p2pkh-version' => true]],
                outputs: ['payload' => 'p2pkh-payload'],
                handler: [BitcoinPackOps::class, 'p2pkhPayload'],
                outputValidator: [SharedPackValidators::class, 'bytes21'],
                lineageTransfer: [BitcoinPackOps::class, 'linP2pkhPayload'],
            ),
            'base58check-encode' => new CapabilityDescriptor(
                id: 'base58check-encode',
                ownership: 'delegated',
                providerContracts: ['base58check'],
                inputs: ['payload' => ['p2pkh-payload' => true, 'p2sh-payload' => true]],
                parameters: [],
                outputs: ['address' => 'address-text'],
                handler: [BitcoinPackOps::class, 'base58Encode'],
                outputValidator: [SharedPackValidators::class, 'nonEmptyString'],
                lineageTransfer: [BitcoinPackOps::class, 'linBase58Encode'],
            ),
            'public-address-result' => new CapabilityDescriptor(
                id: 'public-address-result',
                ownership: 'owned',
                providerContracts: [],
                inputs: ['request' => ['admitted-public-request' => true], 'address' => ['address-text' => true]],
                parameters: [],
                outputs: ['result' => 'public-address-result'],
                handler: [BitcoinPackOps::class, 'publicAddressResult'],
                outputValidator: [BitcoinPackOps::class, 'validateResultPort'],
                lineageTransfer: [BitcoinPackOps::class, 'linPublicAddressResult'],
            ),
        ];
    }

    /** @return array<string, CapabilityDescriptor> */
    private static function m07Capabilities(): array
    {
        return self::m06Capabilities() + [
            'witness-v0-keyhash-script' => new CapabilityDescriptor(
                id: 'witness-v0-keyhash-script',
                ownership: 'owned',
                providerContracts: [],
                inputs: ['keyHash' => ['hash160-digest' => true]],
                parameters: [],
                outputs: ['script' => 'witness-v0-keyhash-script'],
                handler: [BitcoinPackOps::class, 'witnessV0Script'],
                outputValidator: [SharedPackValidators::class, 'bytes22'],
                lineageTransfer: [BitcoinPackOps::class, 'linWitnessV0Script'],
            ),
            'p2sh-payload' => new CapabilityDescriptor(
                id: 'p2sh-payload',
                ownership: 'owned',
                providerContracts: [],
                inputs: ['scriptHash' => ['hash160-digest' => true]],
                parameters: ['version' => ['p2sh-version' => true]],
                outputs: ['payload' => 'p2sh-payload'],
                handler: [BitcoinPackOps::class, 'p2shPayload'],
                outputValidator: [SharedPackValidators::class, 'bytes21'],
                lineageTransfer: [BitcoinPackOps::class, 'linP2shPayload'],
            ),
            'segwit-v0-keyhash-encode' => new CapabilityDescriptor(
                id: 'segwit-v0-keyhash-encode',
                ownership: 'delegated',
                providerContracts: ['segwit-v0-keyhash-encoder'],
                inputs: ['program' => ['hash160-digest' => true]],
                parameters: ['hrp' => ['segwit-hrp' => true]],
                outputs: ['address' => 'address-text'],
                handler: [BitcoinPackOps::class, 'segwitV0Encode'],
                outputValidator: [SharedPackValidators::class, 'nonEmptyString'],
                lineageTransfer: [BitcoinPackOps::class, 'linSegwitV0Encode'],
            ),
        ];
    }

    /** @return list<ContractSpec> */
    private static function contracts(): array
    {
        return [
            new ContractSpec(
                id: 'hash160',
                inputs: ['bytes' => 'bytes'],
                parameters: [],
                outputs: ['digest' => 'hash160-digest'],
                exportVerifier: [BitcoinPackOps::class, 'verifyHash160Export'],
            ),
            new ContractSpec(
                id: 'key-hash-address',
                inputs: ['keyHash' => 'hash160-digest'],
                parameters: ['network' => 'network-context'],
                outputs: ['address' => 'address-text'],
                inputRequiredSubjects: ['keyHash' => 'derived-compressed-public-key'],
                exportVerifier: [BitcoinPackOps::class, 'verifyKeyHashAddressExport'],
            ),
            new ContractSpec(
                id: 'public-address',
                inputs: ['request' => 'admitted-public-request'],
                parameters: ['network' => 'network-context'],
                outputs: ['result' => 'public-address-result'],
                exportVerifier: [BitcoinPackOps::class, 'verifyPublicAddressExport'],
            ),
        ];
    }

    /** @return list<array<string, mixed>> */
    private static function m06Flows(): array
    {
        return [
            [
                'id' => 'hash160',
                'contract' => 'hash160',
                'steps' => [
                    ['id' => 'sha', 'capability' => 'sha256', 'inputs' => ['bytes' => ['input' => 'bytes']], 'parameters' => []],
                    ['id' => 'ripe', 'capability' => 'ripemd160', 'inputs' => ['bytes' => ['step' => 'sha', 'output' => 'digest']], 'parameters' => []],
                ],
                'outputs' => ['digest' => ['step' => 'ripe', 'output' => 'digest']],
            ],
            [
                'id' => 'public-address',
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
                        'id' => 'keyhash',
                        'composition' => 'hash160',
                        'inputs' => ['bytes' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'encode',
                        'intent' => 'key-hash-address',
                        'inputs' => ['keyHash' => ['step' => 'keyhash', 'output' => 'digest']],
                        'parameters' => ['network' => ['parameter' => 'network']],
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
            ],
            [
                'id' => 'p2pkh-address',
                'contract' => 'key-hash-address',
                'steps' => [
                    [
                        'id' => 'payload',
                        'capability' => 'p2pkh-payload',
                        'inputs' => ['keyHash' => ['input' => 'keyHash']],
                        'parameters' => ['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2pkhVersion']],
                    ],
                    [
                        'id' => 'encode',
                        'capability' => 'base58check-encode',
                        'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                        'parameters' => [],
                    ],
                ],
                'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
            ],
        ];
    }

    /** @return list<array<string, mixed>> */
    private static function m07Flows(): array
    {
        $flows = self::m06Flows();
        $flows[] = [
            'id' => 'nested-witness-address',
            'contract' => 'key-hash-address',
            'steps' => [
                [
                    'id' => 'script',
                    'capability' => 'witness-v0-keyhash-script',
                    'inputs' => ['keyHash' => ['input' => 'keyHash']],
                    'parameters' => [],
                ],
                [
                    'id' => 'scripthash',
                    'composition' => 'hash160',
                    'inputs' => ['bytes' => ['step' => 'script', 'output' => 'script']],
                    'parameters' => [],
                ],
                [
                    'id' => 'payload',
                    'capability' => 'p2sh-payload',
                    'inputs' => ['scriptHash' => ['step' => 'scripthash', 'output' => 'digest']],
                    'parameters' => ['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2shVersion']],
                ],
                [
                    'id' => 'encode',
                    'capability' => 'base58check-encode',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ];
        $flows[] = [
            'id' => 'native-witness-address',
            'contract' => 'key-hash-address',
            'steps' => [
                [
                    'id' => 'encode',
                    'capability' => 'segwit-v0-keyhash-encode',
                    'inputs' => ['program' => ['input' => 'keyHash']],
                    'parameters' => ['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ];

        return $flows;
    }
}
