<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class NetworkSchema
{
    /** @var array<string, \Closure|(array{0: class-string, 1: string}&callable)> */
    public array $requiredParameters;
    /** @var array<string, true> */
    public array $allowedPolicies;
    /** @var array<string, string> */
    public array $projectedParameterTypes;
    /** @var \Closure|(array{0: class-string, 1: string}&callable)|null */
    public \Closure|array|null $policyMetadataValidator;

    /**
     * @param array<mixed> $requiredParameters
     * @param array<mixed> $allowedPolicies
     * @param array<mixed> $projectedParameterTypes
     * @param \Closure|array<mixed>|null $policyMetadataValidator
     */
    public function __construct(
        array $requiredParameters,
        array $allowedPolicies,
        array $projectedParameterTypes,
        \Closure|array|null $policyMetadataValidator = null,
    ) {
        if ($allowedPolicies === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-allowed-policies');
        }
        $cleanParams = [];
        foreach ($requiredParameters as $field => $validator) {
            $name = CoreIdentifiers::validateIdentifier($field, 'invalid-schema-field');
            $cleanParams[$name] = CoreGuards::validateCallable($validator, 'invalid-schema-validator');
        }
        $cleanPolicies = [];
        foreach ($allowedPolicies as $policy => $flag) {
            if ($flag !== true) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-allowed-policy');
            }
            $cleanPolicies[CoreIdentifiers::validateIdentifier($policy, 'invalid-policy-id')] = true;
        }
        $cleanProj = [];
        foreach ($projectedParameterTypes as $field => $semType) {
            $name = CoreIdentifiers::validateIdentifier($field, 'invalid-projection-field');
            if (!isset($cleanParams[$name])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'projection-field-not-in-schema');
            }
            $cleanProj[$name] = CoreIdentifiers::validateIdentifier($semType, 'invalid-semantic-type');
        }
        $this->requiredParameters = $cleanParams;
        $this->allowedPolicies = $cleanPolicies;
        $this->projectedParameterTypes = $cleanProj;
        $this->policyMetadataValidator = $policyMetadataValidator !== null
            ? CoreGuards::validateCallable($policyMetadataValidator, 'invalid-policy-meta-validator')
            : null;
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
