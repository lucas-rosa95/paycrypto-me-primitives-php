<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Immutable typed internal flow DTO parsed once by VerifiedFlowCatalogue.
 *
 * @internal
 */
final readonly class FlowDefinition
{
    /**
     * @param non-empty-list<StepDefinition> $steps
     * @param array<string, OriginRef> $outputs
     */
    public function __construct(
        public string $id,
        public string $contract,
        public array $steps,
        public array $outputs,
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
