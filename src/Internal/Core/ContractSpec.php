<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class ContractSpec
{
    public string $id;
    /** @var array<string, string> */
    public array $inputs;
    /** @var array<string, string> */
    public array $parameters;
    /** @var array<string, string> */
    public array $outputs;
    /** @var array<string, SecurityTier> */
    public array $inputTiers;
    /** @var array<string, SecurityTier> */
    public array $outputTiers;
    /** @var array<string, string> */
    public array $inputRequiredSubjects;
    /** @var \Closure|(array{0: class-string, 1: string}&callable)|null */
    public \Closure|array|null $exportVerifier;
    public bool $allowZeroStepExport;

    /**
     * @param array<mixed> $inputs
     * @param array<mixed> $parameters
     * @param array<mixed> $outputs
     * @param array<mixed> $inputTiers
     * @param array<mixed> $outputTiers
     * @param array<mixed> $inputRequiredSubjects
     * @param \Closure|array<mixed>|null $exportVerifier
     */
    public function __construct(
        string $id,
        array $inputs,
        array $parameters,
        array $outputs,
        array $inputTiers = [],
        array $outputTiers = [],
        array $inputRequiredSubjects = [],
        \Closure|array|null $exportVerifier = null,
        bool $allowZeroStepExport = false,
    ) {
        $this->id = CoreIdentifiers::validateIdentifier($id, 'invalid-contract-id');
        foreach ($inputs as $p => $t) {
            CoreIdentifiers::validateIdentifier($p, 'invalid-port-name');
            CoreIdentifiers::validateIdentifier($t, 'invalid-semantic-type');
        }
        foreach ($parameters as $p => $t) {
            CoreIdentifiers::validateIdentifier($p, 'invalid-port-name');
            CoreIdentifiers::validateIdentifier($t, 'invalid-semantic-type');
        }
        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'contract-outputs-empty');
        }
        foreach ($outputs as $p => $t) {
            CoreIdentifiers::validateIdentifier($p, 'invalid-port-name');
            CoreIdentifiers::validateIdentifier($t, 'invalid-semantic-type');
        }
        /** @var array<string, string> $detachedInputs */
        $detachedInputs = CoreDetacher::detachIfAliased($inputs);
        /** @var array<string, string> $detachedParams */
        $detachedParams = CoreDetacher::detachIfAliased($parameters);
        /** @var array<string, string> $detachedOutputs */
        $detachedOutputs = CoreDetacher::detachIfAliased($outputs);
        $this->inputs = $detachedInputs;
        $this->parameters = $detachedParams;
        $this->outputs = $detachedOutputs;

        $cleanInTiers = [];
        foreach ($inputTiers as $p => $tier) {
            if (!is_string($p) || !isset($inputs[$p]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-input-tier');
            }
            $cleanInTiers[$p] = $tier;
        }
        $this->inputTiers = $cleanInTiers;

        $cleanOutTiers = [];
        foreach ($outputTiers as $p => $tier) {
            if (!is_string($p) || !isset($outputs[$p]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-output-tier');
            }
            $cleanOutTiers[$p] = $tier;
        }
        $this->outputTiers = $cleanOutTiers;
        foreach ($inputRequiredSubjects as $p => $subjectType) {
            if (!is_string($p) || !isset($inputs[$p])) {
                // Preserve exact validation sequence: port identifier first, then membership.
                CoreIdentifiers::validateIdentifier($p, 'invalid-port-name');
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'subject-port-not-in-inputs');
            }
            CoreIdentifiers::validateIdentifier($p, 'invalid-port-name');
            CoreIdentifiers::validateIdentifier($subjectType, 'invalid-subject-type');
        }
        /** @var array<string, string> $detachedSubjects */
        $detachedSubjects = CoreDetacher::detachIfAliased($inputRequiredSubjects);
        $this->inputRequiredSubjects = $detachedSubjects;
        $this->exportVerifier = $exportVerifier !== null
            ? CoreGuards::validateCallable($exportVerifier, 'invalid-export-verifier')
            : null;
        $this->allowZeroStepExport = $allowZeroStepExport;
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
