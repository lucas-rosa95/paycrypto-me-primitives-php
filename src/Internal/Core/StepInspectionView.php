<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Detached readonly inspection DTO for a single expanded step.
 *
 * @internal
 */
final readonly class StepInspectionView
{
    /** @var list<string> */
    public array $at;
    /** @var list<string> */
    public array $providerContracts;
    /** @var array<string, string> */
    public array $providerLabels;
    /** @var array<string, mixed> */
    public array $inputs;
    /** @var array<string, mixed> */
    public array $parameters;
    /** @var list<string> */
    public array $outputs;

    /**
     * @param array<mixed> $at
     * @param list<string> $providerContracts
     * @param array<string, string> $providerLabels
     * @param array<string, mixed> $inputs
     * @param array<string, mixed> $parameters
     * @param list<string> $outputs
     */
    public function __construct(
        #[\SensitiveParameter]
        array $at,
        public string $capability,
        public CapabilityOwnership $ownership,
        public string $securityTier,
        #[\SensitiveParameter]
        array $providerContracts,
        #[\SensitiveParameter]
        array $providerLabels,
        #[\SensitiveParameter]
        array $inputs,
        #[\SensitiveParameter]
        array $parameters,
        #[\SensitiveParameter]
        array $outputs,
    ) {
        if (!array_is_list($at)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-at');
        }
        $cleanAt = [];
        foreach ($at as $seg) {
            if (!is_string($seg) || $seg === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-at');
            }
            $cleanAt[] = $seg;
        }
        $this->at = $cleanAt;
        $this->providerContracts = CoreDetacher::detachIfAliased($providerContracts);
        $this->providerLabels = CoreDetacher::detachIfAliased($providerLabels);
        $this->inputs = CoreDetacher::detachIfAliased($inputs);
        $this->parameters = CoreDetacher::detachIfAliased($parameters);
        $this->outputs = CoreDetacher::detachIfAliased($outputs);
    }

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
