<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class GenericProviderWiring
{
    /**
     * @param array<string, object> $providers
     */
    private function __construct(
        private array $providers,
    ) {}

    public static function fromMap(
        #[\SensitiveParameter]
        mixed $providers,
        mixed $requiredContracts,
        ?EnvironmentCheck $envCheck = null,
    ): self {
        if (!is_array($requiredContracts) || $requiredContracts === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-required-contracts');
        }
        if (!is_array($providers)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'providers-not-array');
        }

        $contracts = [];
        foreach ($requiredContracts as $contractName => $interfaceName) {
            if (!is_string($contractName) || $contractName === ''
                || !is_string($interfaceName) || $interfaceName === ''
                || (!interface_exists($interfaceName) && !class_exists($interfaceName))
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-required-contracts');
            }
            $contracts[$contractName] = $interfaceName;
        }

        $bound = [];
        foreach ($providers as $contractName => $provider) {
            if (!is_string($contractName) || $contractName === '' || !isset($contracts[$contractName])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-provider-contract');
            }
            $expected = $contracts[$contractName];
            if (!is_object($provider) || $provider instanceof \Closure || !$provider instanceof $expected) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-provider-instance');
            }
            $bound[$contractName] = $provider;
        }

        if (count($bound) !== count($contracts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-provider-contract');
        }

        if ($envCheck !== null) {
            $envCheck->verify();
        }

        return new self($bound);
    }

    public function get(mixed $contract): object
    {
        if (!is_string($contract) || $contract === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-contract-name');
        }

        return $this->providers[$contract]
            ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-provider-contract');
    }

    /** @param array<mixed> $expectedContracts */
    public function assertExactContracts(array $expectedContracts): void
    {
        if ($expectedContracts === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-required-contracts');
        }
        foreach ($expectedContracts as $contract => $expectedInterface) {
            if (!is_string($contract) || $contract === ''
                || !is_string($expectedInterface) || $expectedInterface === ''
                || (!interface_exists($expectedInterface) && !class_exists($expectedInterface))
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-required-contracts');
            }
            if (!isset($this->providers[$contract])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-provider-contract');
            }
            if (!$this->providers[$contract] instanceof $expectedInterface) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-provider-instance');
            }
        }
        if (count($this->providers) !== count($expectedContracts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unexpected-provider-contract');
        }
    }

    /** @return array<string, string> Detached scalar labels ONLY — never live provider objects */
    public function contractLabels(): array
    {
        $labels = [];
        foreach ($this->providers as $contract => $provider) {
            $labels[$contract] = CoreGuards::providerLabel($provider);
        }
        ksort($labels, SORT_STRING);

        return $labels;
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
