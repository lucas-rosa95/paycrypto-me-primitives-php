<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;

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
    public static function shipped(): self
    {
        $mainnet = NetworkDefinition::fromEntries([
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [
                ['0488b21e', AddressPolicy::P2PKH],
                ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
                ['04b24746', AddressPolicy::P2WPKH],
            ]],
        ]);
        $testnet = NetworkDefinition::fromEntries([
            ['identifier', 'testnet'],
            ['p2pkhVersion', '6f'],
            ['p2shVersion', 'c4'],
            ['segwitHrp', 'tb'],
            ['publicVersions', [
                ['043587cf', AddressPolicy::P2PKH],
                ['044a5262', AddressPolicy::P2SH_P2WPKH],
                ['045f1cf6', AddressPolicy::P2WPKH],
            ]],
        ]);

        return new self([
            'mainnet' => $mainnet,
            'testnet' => $testnet,
        ]);
    }

    /**
     * @throws PrimitivesException MALFORMED_INPUT (non-string or empty) | UNSUPPORTED_INTENT (unknown identifier).
     */
    public function get(mixed $identifier): NetworkDefinition
    {
        if (!is_string($identifier) || $identifier === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return $this->byId[$identifier]
            ?? throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
    }

    /**
     * @throws PrimitivesException MALFORMED_INPUT (not NetworkDefinition) | UNSUPPORTED_INTENT (unknown id) | INVALID_DEFINITION (conflicting parameters).
     */
    public function resolveEquivalent(mixed $network): NetworkDefinition
    {
        if (!$network instanceof NetworkDefinition) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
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

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('NetworkDefinitions cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('NetworkDefinitions cannot be unserialized.');
    }
}
