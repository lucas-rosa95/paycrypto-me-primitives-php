<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;

final readonly class NetworkDefinitions
{
    /** @var array<string, NetworkDefinition> */
    private array $byId;

    /** @param array<string, NetworkDefinition> $byId */
    private function __construct(array $byId)
    {
        $this->byId = $byId;
    }

    /** Returns the closed shipped Bitcoin catalog ('mainnet', 'testnet'). No per-network methods (M02 O05). */
    public static function shipped(): self
    {
        $mainnet = NetworkDefinition::define(
            identifier: BitcoinNetwork::MAINNET->value,
            p2pkhVersionHex: '00',
            p2shVersionHex: '05',
            segwitHrp: 'bc',
            p2pkhPublicVersionHex: '0488b21e',
            p2shP2wpkhPublicVersionHex: '049d7cb2',
            p2wpkhPublicVersionHex: '04b24746',
        );
        $testnet = NetworkDefinition::define(
            identifier: BitcoinNetwork::TESTNET->value,
            p2pkhVersionHex: '6f',
            p2shVersionHex: 'c4',
            segwitHrp: 'tb',
            p2pkhPublicVersionHex: '043587cf',
            p2shP2wpkhPublicVersionHex: '044a5262',
            p2wpkhPublicVersionHex: '045f1cf6',
        );

        return new self([
            BitcoinNetwork::MAINNET->value => $mainnet,
            BitcoinNetwork::TESTNET->value => $testnet,
        ]);
    }

    /**
     * @throws PrimitivesException MALFORMED_INPUT (empty string) | UNSUPPORTED_INTENT (unknown identifier).
     */
    public function get(BitcoinNetwork|string $identifier): NetworkDefinition
    {
        $id = $identifier instanceof BitcoinNetwork ? $identifier->value : $identifier;
        if ($id === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return $this->byId[$id]
            ?? throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
    }

    /**
     * @throws PrimitivesException UNSUPPORTED_INTENT (unknown id) | INVALID_DEFINITION (conflicting parameters).
     */
    public function resolveEquivalent(NetworkDefinition $network): NetworkDefinition
    {
        $shipped = $this->byId[$network->identifier]
            ?? throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        if ($shipped !== $network && !$shipped->semanticallyEquals($network)) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'conflicting-network-definition', field: 'networks'),
            );
        }

        return $shipped;
    }

    /** @return list<string> ['mainnet', 'testnet'] */
    public function identifiers(): array
    {
        return array_keys($this->byId);
    }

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
}
