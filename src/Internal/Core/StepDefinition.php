<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Immutable typed internal step DTO parsed once by VerifiedFlowCatalogue.
 *
 * @internal
 */
final readonly class StepDefinition
{
    /**
     * @param 'capability'|'composition'|'intent' $kind
     * @param array<string, OriginRef> $inputs
     * @param array<string, OriginRef> $parameters
     */
    public function __construct(
        public string $id,
        public string $kind,
        public string $target,
        public array $inputs,
        public array $parameters,
    ) {}

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}
