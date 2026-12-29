<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Lean runtime-only capability entry retained on ProtocolAssembly AFTER setup verification.
 * Drops all setup-only semantic port maps, tier maps, and lineageTransfer callables.
 *
 * @internal
 */
final readonly class RuntimeCapability
{
    /**
     * @param 'owned'|'delegated' $ownership
     * @param list<string> $providerContracts
     * @param list<string> $inputPorts
     * @param list<string> $paramPorts
     * @param list<string> $outputPorts
     * @param \Closure|(array{0: class-string, 1: string}&callable) $handler
     * @param \Closure|(array{0: class-string, 1: string}&callable) $outputValidator
     */
    public function __construct(
        public string $id,
        public string $ownership,
        public string $securityTierName,
        public array $providerContracts,
        public array $inputPorts,
        public array $paramPorts,
        public array $outputPorts,
        public \Closure|array $handler,
        public \Closure|array $outputValidator,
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
