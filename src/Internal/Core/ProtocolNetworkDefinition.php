<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class ProtocolNetworkDefinition implements FieldProjectable
{
    /**
     * @param array<string, mixed> $parameterRoles
     * @param array<string, array<string, mixed>> $policyMetadata
     */
    private function __construct(
        public string $identifier,
        private array $parameterRoles,
        private array $policyMetadata,
    ) {}

    public static function fromSchema(
        NetworkSchema $schema,
        mixed $identifier,
        #[\SensitiveParameter]
        mixed $parameters,
        #[\SensitiveParameter]
        mixed $policyMetadata = [],
    ): self {
        $cleanIdentifier = CoreIdentifiers::validateIdentifier($identifier, 'invalid-network-identifier');
        if (!is_array($parameters)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'network-parameters-not-array');
        }
        if (!is_array($policyMetadata)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-metadata-not-array');
        }

        $validatedParams = [];
        foreach ($parameters as $field => $rawValue) {
            if (!is_string($field) || !isset($schema->requiredParameters[$field])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-network-parameter');
            }
            $validator = $schema->requiredParameters[$field];
            try {
                $normalized = $validator($rawValue);
            } catch (CoreException $e) {
                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'network-parameter-validation-failed');
            }
            $validatedParams[$field] = CoreDetacher::detachIfAliased($normalized);
        }
        if (count($validatedParams) !== count($schema->requiredParameters)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-network-parameter');
        }
        ksort($validatedParams, SORT_STRING);

        $validatedMeta = [];
        foreach ($policyMetadata as $policy => $rawMeta) {
            if (!is_string($policy) || !isset($schema->allowedPolicies[$policy])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-network-policy');
            }
            if ($schema->policyMetadataValidator !== null) {
                $metaValidator = $schema->policyMetadataValidator;
                try {
                    $normMeta = $metaValidator($policy, $rawMeta);
                } catch (CoreException $e) {
                    throw new CoreException($e->reason, $e->detailCode);
                } catch (\Throwable) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-metadata-validation-failed');
                }
                if (!is_array($normMeta)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-policy-metadata');
                }
                /** @var array<string, mixed> $normMeta */
                $validatedMeta[$policy] = CoreDetacher::detachIfAliased($normMeta);
            } else {
                if (!is_array($rawMeta)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-policy-metadata');
                }
                /** @var array<string, mixed> $rawMeta */
                $validatedMeta[$policy] = CoreDetacher::detachIfAliased($rawMeta);
            }
        }
        ksort($validatedMeta, SORT_STRING);

        return new self($cleanIdentifier, $validatedParams, $validatedMeta);
    }

    public function projectField(string $field): mixed
    {
        if (!array_key_exists($field, $this->parameterRoles)) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-network-field');
        }

        return $this->parameterRoles[$field];
    }

    /** @return array<string, mixed> */
    public function parameterRoles(): array
    {
        return CoreDetacher::detachIfAliased($this->parameterRoles);
    }

    /** @return ?array<string, mixed> */
    public function policyMetadata(string $policy): ?array
    {
        if (!array_key_exists($policy, $this->policyMetadata)) {
            return null;
        }

        return CoreDetacher::detachIfAliased($this->policyMetadata[$policy]);
    }

    /** @return array<string, array<string, mixed>> */
    public function allPolicyMetadata(): array
    {
        return CoreDetacher::detachIfAliased($this->policyMetadata);
    }

    public function semanticallyEquals(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->parameterRoles === $other->parameterRoles
            && $this->policyMetadata === $other->policyMetadata;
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
