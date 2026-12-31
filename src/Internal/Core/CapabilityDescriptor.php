<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class CapabilityDescriptor
{
    public string $id;
    /** @var 'owned'|'delegated' */
    public string $ownership;
    /** @var list<string> */
    public array $providerContracts;
    /** @var array<string, array<string, true>> */
    public array $inputs;
    /** @var array<string, array<string, true>> */
    public array $parameters;
    /** @var array<string, string> */
    public array $outputs;
    /** @var array<string, SecurityTier> */
    public array $inputTiers;
    /** @var array<string, SecurityTier> */
    public array $outputTiers;
    public SecurityTier $securityTier;
    /** @var \Closure|(array{0: class-string, 1: string}&callable) */
    public \Closure|array $handler;
    /** @var \Closure|(array{0: class-string, 1: string}&callable) */
    public \Closure|array $outputValidator;
    /** @var \Closure|(array{0: class-string, 1: string}&callable)|null */
    public \Closure|array|null $lineageTransfer;

    /**
     * @param array<mixed> $providerContracts
     * @param array<mixed> $inputs
     * @param array<mixed> $parameters
     * @param array<mixed> $outputs
     * @param \Closure|array<mixed> $handler
     * @param \Closure|array<mixed> $outputValidator
     * @param \Closure|array<mixed>|null $lineageTransfer
     * @param array<mixed> $inputTiers
     * @param array<mixed> $outputTiers
     */
    public function __construct(
        string $id,
        string $ownership,
        array $providerContracts,
        array $inputs,
        array $parameters,
        array $outputs,
        \Closure|array $handler,
        \Closure|array $outputValidator,
        \Closure|array|null $lineageTransfer = null,
        SecurityTier $securityTier = SecurityTier::PUBLIC_ONLY,
        array $inputTiers = [],
        array $outputTiers = [],
    ) {
        $this->id = CoreIdentifiers::validateIdentifier($id, 'invalid-capability-id');
        if ($ownership !== 'owned' && $ownership !== 'delegated') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-capability-ownership');
        }
        $this->ownership = $ownership;

        $cleanContracts = [];
        foreach ($providerContracts as $c) {
            $cleanContracts[] = CoreIdentifiers::validateNonEmptyString(
                $c,
                CoreFailureReason::INVALID_DEFINITION,
                'invalid-provider-contract',
            );
        }
        if (array_is_list($providerContracts)) {
            /** @var list<string> $detachedContracts */
            $detachedContracts = CoreDetacher::detachIfAliased($providerContracts);
            $this->providerContracts = $detachedContracts;
        } else {
            $this->providerContracts = $cleanContracts;
        }

        $canonicalInputs = CoreGuards::canonicalAllowedTypeMap($inputs);
        if ($canonicalInputs !== null) {
            $this->inputs = CoreDetacher::detachIfAliased($canonicalInputs);
        } else {
            $cleanIn = [];
            foreach ($inputs as $port => $allowed) {
                $pName = CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
                $typeList = is_array($allowed) ? $allowed : [$allowed];
                if ($typeList === []) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-allowed-types');
                }
                $typeMap = [];
                foreach ($typeList as $t) {
                    $typeMap[CoreIdentifiers::validateIdentifier($t, 'invalid-semantic-type')] = true;
                }
                $cleanIn[$pName] = $typeMap;
            }
            $this->inputs = $cleanIn;
        }

        $canonicalParams = CoreGuards::canonicalAllowedTypeMap($parameters);
        if ($canonicalParams !== null) {
            $this->parameters = CoreDetacher::detachIfAliased($canonicalParams);
        } else {
            $cleanParams = [];
            foreach ($parameters as $port => $allowed) {
                $pName = CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
                $typeList = is_array($allowed) ? $allowed : [$allowed];
                if ($typeList === []) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-allowed-types');
                }
                $typeMap = [];
                foreach ($typeList as $t) {
                    $typeMap[CoreIdentifiers::validateIdentifier($t, 'invalid-semantic-type')] = true;
                }
                $cleanParams[$pName] = $typeMap;
            }
            $this->parameters = $cleanParams;
        }

        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'capability-outputs-empty');
        }
        $cleanOutputs = [];
        foreach ($outputs as $port => $semType) {
            $pName = CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
            $cleanOutputs[$pName] = CoreIdentifiers::validateIdentifier($semType, 'invalid-semantic-type');
        }
        if (count($cleanOutputs) === count($outputs)) {
            /** @var array<string, string> $detachedOutputs */
            $detachedOutputs = CoreDetacher::detachIfAliased($outputs);
            $this->outputs = $detachedOutputs;
        } else {
            $this->outputs = $cleanOutputs;
        }

        $cleanInTiers = [];
        foreach ($inputTiers as $port => $tier) {
            if (!is_string($port) || !isset($this->inputs[$port]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-input-tier');
            }
            $cleanInTiers[$port] = $tier;
        }
        $this->inputTiers = $cleanInTiers;

        $cleanOutTiers = [];
        foreach ($outputTiers as $port => $tier) {
            if (!is_string($port) || !isset($this->outputs[$port]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-output-tier');
            }
            $cleanOutTiers[$port] = $tier;
        }
        $this->outputTiers = $cleanOutTiers;

        $this->securityTier = $securityTier;
        $this->handler = CoreGuards::validateCallable($handler, 'invalid-capability-handler');
        $this->outputValidator = CoreGuards::validateCallable($outputValidator, 'invalid-output-validator');
        $this->lineageTransfer = $lineageTransfer !== null
            ? CoreGuards::validateCallable($lineageTransfer, 'invalid-lineage-transfer')
            : null;
    }

    public function toRuntimeCapability(): RuntimeCapability
    {
        return new RuntimeCapability(
            $this->id,
            $this->ownership,
            $this->securityTier->name,
            $this->providerContracts,
            array_keys($this->inputs),
            array_keys($this->parameters),
            array_keys($this->outputs),
            $this->handler,
            $this->outputValidator,
        );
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
