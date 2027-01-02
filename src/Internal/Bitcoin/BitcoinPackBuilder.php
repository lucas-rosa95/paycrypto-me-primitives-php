<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Bitcoin;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Internal\Core\CapabilityDescriptor;
use PayCryptoMe\Primitives\Internal\Core\CapabilityOwnership;
use PayCryptoMe\Primitives\Internal\Core\ContractSpec;
use PayCryptoMe\Primitives\Internal\Core\NetworkSchema;
use PayCryptoMe\Primitives\Internal\Core\ProtocolNetworkDefinition;
use PayCryptoMe\Primitives\Internal\Core\ProtocolPack;
use PayCryptoMe\Primitives\Internal\Core\RouteSpec;
use PayCryptoMe\Primitives\Internal\Core\SecurityTier;
use PayCryptoMe\Primitives\Internal\Shared\Bip32PackOps;
use PayCryptoMe\Primitives\Internal\Shared\CoreProviderBridge;
use PayCryptoMe\Primitives\Internal\Shared\ProviderContractId;
use PayCryptoMe\Primitives\Internal\Shared\SharedPackValidators;

/**
 * @internal
 */
final class BitcoinPackBuilder
{
    public const string M06_DIGEST = 'b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4';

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
                networkId: BitcoinNetwork::MAINNET->value,
                policy: AddressPolicy::P2PKH->value,
                rootFlow: 'public-address',
                expectedBodyContract: 'public-address',
                targets: [['at' => ['encode'], 'composition' => 'p2pkh-address']],
                entryAdapter: $entry,
                resultAdapter: $result,
            ),
            new RouteSpec(
                networkId: BitcoinNetwork::TESTNET->value,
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
        $shipped = NetworkDefinitions::shipped();
        $networks = [];
        foreach (BitcoinNetwork::cases() as $network) {
            $def = $shipped->get($network);
            $policyMeta = [];
            foreach (AddressPolicy::cases() as $policy) {
                $policyMeta[$policy->value] = [
                    'publicVersion' => bin2hex($def->publicVersionBytesForPolicy($policy)),
                ];
            }
            $networks[] = ProtocolNetworkDefinition::fromSchema(
                $schema,
                $def->identifier,
                [
                    'p2pkhVersion' => $def->p2pkhVersionHex,
                    'p2shVersion' => $def->p2shVersionHex,
                    'segwitHrp' => $def->segwitHrp,
                ],
                $policyMeta,
            );
        }

        return $networks;
    }

    /** @return array<string, CapabilityDescriptor> */
    private static function m06Capabilities(): array
    {
        return Bip32PackOps::sharedCapabilities() + [
            'p2pkh-payload' => new CapabilityDescriptor(
                id: 'p2pkh-payload',
                ownership: CapabilityOwnership::OWNED,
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
                ownership: CapabilityOwnership::DELEGATED,
                providerContracts: [ProviderContractId::BASE58CHECK->value],
                inputs: ['payload' => ['p2pkh-payload' => true, 'p2sh-payload' => true]],
                parameters: [],
                outputs: ['address' => 'address-text'],
                handler: [BitcoinPackOps::class, 'base58Encode'],
                outputValidator: [SharedPackValidators::class, 'nonEmptyString'],
                lineageTransfer: [BitcoinPackOps::class, 'linBase58Encode'],
            ),
            'public-address-result' => new CapabilityDescriptor(
                id: 'public-address-result',
                ownership: CapabilityOwnership::OWNED,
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
}
