<?php
declare(strict_types=1);

namespace PayCryptoMe\FitnessLab\CandidateA;

// Protocol-agnostic composition core (Candidate A — M05 Architectural Fitness).
// Contains ZERO protocol-specific identifiers, schemas, capabilities, or codecs.
// All protocol semantics live exclusively in independent ProtocolPack modules.

// =========================================================================
// Security Tier & Core Failure Taxonomy
// =========================================================================

enum SecurityTier: int
{
    case PUBLIC_ONLY = 0;
    case VIEW_ONLY = 1;
    case SECRET = 2;

    public function exceeds(self $limit): bool
    {
        return $this->value > $limit->value;
    }

    public static function max(self $a, self $b): self
    {
        return $a->value >= $b->value ? $a : $b;
    }
}

enum CoreFailureReason: string
{
    case MALFORMED_INPUT = 'malformed_input';
    case UNSUPPORTED_INTENT = 'unsupported_intent';
    case INCOMPATIBLE_INTENT = 'incompatible_intent';
    case INVALID_DEFINITION = 'invalid_definition';
    case DERIVATION_REJECTED = 'derivation_rejected';
    case BOUNDS_EXCEEDED = 'bounds_exceeded';
    case ENVIRONMENT_FAILURE = 'environment_failure';
    case PROVIDER_FAILURE = 'provider_failure';
    case INTERNAL_FAILURE = 'internal_failure';
}

/**
 * Protocol-agnostic core exception.
 * - Fixed safe message ($reason->value), code 0, previous = null.
 * - Never embeds sensitive values or vendor exception messages.
 * - Optional safe ASCII slug $detailCode carries setup or protocol-internal diagnostic codes.
 */
final class CoreException extends \RuntimeException
{
    public readonly ?string $detailCode;

    public function __construct(
        public readonly CoreFailureReason $reason,
        ?string $detailCode = null,
    ) {
        if ($detailCode !== null && preg_match('/\A[a-z0-9._:-]{1,64}\z/', $detailCode) === 1) {
            $this->detailCode = '' . $detailCode;
        } else {
            $this->detailCode = null;
        }
        parent::__construct($reason->value, 0, null);
    }
}

// =========================================================================
// Core Pure Helpers (F3-Safe Validation & Deep Reference Detachment)
// =========================================================================

const IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

function validateIdentifier(#[\SensitiveParameter] mixed $value, string $detail = 'invalid-identifier'): string
{
    if (!is_string($value) || $value === '' || preg_match(IDENTIFIER_PATTERN, $value) !== 1) {
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, $detail);
    }
    return '' . $value;
}

function validateNonEmptyString(#[\SensitiveParameter] mixed $value, CoreFailureReason $reason = CoreFailureReason::MALFORMED_INPUT, ?string $detail = null): string
{
    if (!is_string($value) || $value === '') {
        throw new CoreException($reason, $detail);
    }
    return '' . $value;
}

/**
 * Validates either a \Closure or an immutable static method callable [class-string, methodName].
 * Static method callables avoid per-instance closure allocations while staying strictly stateless.
 *
 * @return \Closure|array{0: class-string, 1: string}
 */
function validateCallable(mixed $fn, string $detail = 'invalid-callable'): \Closure|array
{
    if ($fn instanceof \Closure) {
        return $fn;
    }
    if (is_array($fn)
        && count($fn) === 2
        && array_is_list($fn)
        && is_string($fn[0]) && $fn[0] !== ''
        && is_string($fn[1]) && $fn[1] !== ''
        && class_exists($fn[0])
        && is_callable($fn)
    ) {
        $rm = new \ReflectionMethod($fn[0], $fn[1]);
        if ($rm->isPublic() && $rm->isStatic()) {
            /** @var class-string $cls */
            $cls = '' . $fn[0];
            return [$cls, '' . $fn[1]];
        }
    }
    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, $detail);
}

/**
 * Deeply detaches PHP reference aliases on arrays and scalar leaves.
 * Rejects resources and closures to keep pure data records immutable.
 */
function detachDataDeep(#[\SensitiveParameter] mixed $value): mixed
{
    if (is_array($value)) {
        $copy = [];
        foreach ($value as $k => $v) {
            $key = is_string($k) ? ('' . $k) : $k;
            $copy[$key] = detachDataDeep($v);
        }
        return $copy;
    }
    if (is_string($value)) {
        return '' . $value;
    }
    if (is_int($value) || is_float($value) || is_bool($value) || $value === null) {
        return $value;
    }
    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
}

function providerLabel(object $provider): string
{
    if (property_exists($provider, 'label')) {
        $rp = new \ReflectionProperty($provider, 'label');
        if ($rp->isPublic()) {
            $val = $rp->getValue($provider);
            if (is_string($val) && $val !== '') {
                return '' . $val;
            }
        }
    }
    return get_class($provider);
}

// =========================================================================
// Field Projection Contract & Generic Network Definitions
// =========================================================================

interface FieldProjectable
{
    public function projectField(string $field): mixed;
}

final readonly class NetworkSchema
{
    /** @var array<string, \Closure|array{0: class-string, 1: string}> */
    public array $requiredParameters;
    /** @var array<string, true> */
    public array $allowedPolicies;
    /** @var array<string, string> */
    public array $projectedParameterTypes;
    /** @var \Closure|array{0: class-string, 1: string}|null */
    public \Closure|array|null $policyMetadataValidator;

    /**
     * @param array<string, \Closure|array{0: class-string, 1: string}> $requiredParameters
     * @param array<string, true> $allowedPolicies
     * @param array<string, string> $projectedParameterTypes
     * @param \Closure|array{0: class-string, 1: string}|null $policyMetadataValidator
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
            $name = validateIdentifier($field, 'invalid-schema-field');
            $cleanParams[$name] = validateCallable($validator, 'invalid-schema-validator');
        }
        $cleanPolicies = [];
        foreach ($allowedPolicies as $policy => $flag) {
            if ($flag !== true) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-allowed-policy');
            }
            $cleanPolicies[validateIdentifier($policy, 'invalid-policy-id')] = true;
        }
        $cleanProj = [];
        foreach ($projectedParameterTypes as $field => $semType) {
            $name = validateIdentifier($field, 'invalid-projection-field');
            if (!isset($cleanParams[$name])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'projection-field-not-in-schema');
            }
            $cleanProj[$name] = validateIdentifier($semType, 'invalid-semantic-type');
        }
        $this->requiredParameters = $cleanParams;
        $this->allowedPolicies = $cleanPolicies;
        $this->projectedParameterTypes = $cleanProj;
        $this->policyMetadataValidator = $policyMetadataValidator !== null
            ? validateCallable($policyMetadataValidator, 'invalid-policy-meta-validator')
            : null;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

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
        #[\SensitiveParameter] mixed $parameters,
        #[\SensitiveParameter] mixed $policyMetadata = [],
    ): self {
        $cleanIdentifier = validateIdentifier($identifier, 'invalid-network-identifier');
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
            $validatedParams['' . $field] = detachDataDeep($normalized);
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
                $validatedMeta['' . $policy] = detachDataDeep($normMeta);
            } else {
                if (!is_array($rawMeta)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-policy-metadata');
                }
                $validatedMeta['' . $policy] = detachDataDeep($rawMeta);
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
        return detachDataDeep($this->parameterRoles);
    }

    /** @return ?array<string, mixed> */
    public function policyMetadata(string $policy): ?array
    {
        if (!array_key_exists($policy, $this->policyMetadata)) {
            return null;
        }
        return detachDataDeep($this->policyMetadata[$policy]);
    }

    /** @return array<string, array<string, mixed>> */
    public function allPolicyMetadata(): array
    {
        return detachDataDeep($this->policyMetadata);
    }

    public function semanticallyEquals(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->parameterRoles === $other->parameterRoles
            && $this->policyMetadata === $other->policyMetadata;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Environment Check & Generic Provider Wiring
// =========================================================================

final readonly class EnvironmentCheck
{
    /** @param array<string, bool> $facilities */
    public function __construct(private array $facilities = []) {}

    public function verify(): void
    {
        foreach ($this->facilities as $name => $ok) {
            if ($ok !== true) {
                throw new CoreException(CoreFailureReason::ENVIRONMENT_FAILURE, 'missing-facility');
            }
        }
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class GenericProviderWiring
{
    /**
     * @param array<string, object> $providers
     * @param array<string, class-string> $contractInterfaces
     */
    private function __construct(
        private array $providers,
        private array $contractInterfaces,
    ) {}

    public static function fromMap(
        #[\SensitiveParameter] mixed $providers,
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
            $contracts['' . $contractName] = '' . $interfaceName;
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
            $bound['' . $contractName] = $provider;
        }

        if (count($bound) !== count($contracts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-provider-contract');
        }

        if ($envCheck !== null) {
            $envCheck->verify();
        }

        return new self($bound, $contracts);
    }

    public function get(mixed $contract): object
    {
        if (!is_string($contract) || $contract === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-contract-name');
        }
        return $this->providers[$contract]
            ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-provider-contract');
    }

    /** @param array<string, class-string> $expectedContracts */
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
            $labels['' . $contract] = providerLabel($provider);
        }
        ksort($labels, SORT_STRING);
        return $labels;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Explicit Setup Resource Limits (F3-Safe)
// =========================================================================

final readonly class AssemblyLimits
{
    private function __construct(
        public int $maxFlows,
        public int $maxStepsPerFlow,
        public int $maxExpandedNodesPerRoute,
        public int $maxTotalExpandedNodes,
        public int $maxOccurrenceDepth,
    ) {}

    public static function fromValues(
        mixed $maxFlows,
        mixed $maxStepsPerFlow,
        mixed $maxExpandedNodesPerRoute,
        mixed $maxTotalExpandedNodes,
        mixed $maxOccurrenceDepth,
    ): self {
        foreach ([$maxFlows, $maxStepsPerFlow, $maxExpandedNodesPerRoute, $maxTotalExpandedNodes, $maxOccurrenceDepth] as $val) {
            if (!is_int($val) || $val <= 0) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-assembly-limit');
            }
        }
        if ($maxTotalExpandedNodes < $maxExpandedNodesPerRoute) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-assembly-limit');
        }
        return new self(
            $maxFlows,
            $maxStepsPerFlow,
            $maxExpandedNodesPerRoute,
            $maxTotalExpandedNodes,
            $maxOccurrenceDepth,
        );
    }

    public static function defaultLimits(): self
    {
        return new self(
            maxFlows: 32,
            maxStepsPerFlow: 64,
            maxExpandedNodesPerRoute: 128,
            maxTotalExpandedNodes: 512,
            maxOccurrenceDepth: 16,
        );
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Lineage Facts (Multi-Parent Fan-In DAG + Security Tier Propagation)
// =========================================================================

final readonly class LineageFact
{
    /**
     * @param list<string> $sourceOrigins
     * @param list<string> $networkOrigins
     * @param array<string, mixed> $tags
     */
    public array $sourceOrigins;
    public array $networkOrigins;
    public array $tags;

    public function __construct(
        public string $type,
        public string $originId,
        #[\SensitiveParameter] array $sourceOrigins,
        #[\SensitiveParameter] array $networkOrigins,
        public SecurityTier $sensitivity = SecurityTier::PUBLIC_ONLY,
        public ?string $subjectType = null,
        public ?string $terminalPolicy = null,
        #[\SensitiveParameter] array $tags = [],
    ) {
        $this->sourceOrigins = detachDataDeep($sourceOrigins);
        $this->networkOrigins = detachDataDeep($networkOrigins);
        $this->tags = detachDataDeep($tags);
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

/**
 * @param array<string, LineageFact> $inFacts
 * @param array<string, LineageFact> $paramFacts
 * @return list<string>
 */
function mergeSourceOrigins(array $inFacts, array $paramFacts = []): array
{
    $set = [];
    foreach ($inFacts as $fact) {
        $set[$fact->originId] = true;
        foreach ($fact->sourceOrigins as $src) {
            $set[$src] = true;
        }
    }
    foreach ($paramFacts as $fact) {
        foreach ($fact->sourceOrigins as $src) {
            $set[$src] = true;
        }
    }
    $list = array_keys($set);
    sort($list, SORT_STRING);
    return $list;
}

/**
 * @param array<string, LineageFact> $inFacts
 * @param array<string, LineageFact> $paramFacts
 * @return list<string>
 */
function mergeNetworkOrigins(array $inFacts, array $paramFacts = []): array
{
    $set = [];
    foreach ($inFacts as $fact) {
        foreach ($fact->networkOrigins as $net) {
            $set[$net] = true;
        }
    }
    foreach ($paramFacts as $fact) {
        foreach ($fact->networkOrigins as $net) {
            $set[$net] = true;
        }
    }
    $list = array_keys($set);
    sort($list, SORT_STRING);
    return $list;
}

/**
 * @param array<string, LineageFact> $inFacts
 * @param array<string, LineageFact> $paramFacts
 */
function maxFactSensitivity(array $inFacts, array $paramFacts = []): SecurityTier
{
    $max = SecurityTier::PUBLIC_ONLY;
    foreach ($inFacts as $fact) {
        $max = SecurityTier::max($max, $fact->sensitivity);
    }
    foreach ($paramFacts as $fact) {
        $max = SecurityTier::max($max, $fact->sensitivity);
    }
    return $max;
}

// =========================================================================
// Single-Source-of-Truth Capability Descriptor, Compact Runtime Entry & Pack DTOs
// =========================================================================

final readonly class RouteRuntimeContext
{
    /**
     * @param array<string, ProtocolNetworkDefinition> $allNetworks
     * @param array<string, mixed> $meta
     */
    public array $meta;

    public function __construct(
        public ProtocolNetworkDefinition $network,
        public string $policy,
        public array $allNetworks,
        #[\SensitiveParameter] array $meta = [],
    ) {
        $this->meta = detachDataDeep($meta);
    }
}

/**
 * Lean runtime-only capability entry retained on ProtocolAssembly AFTER setup verification.
 * Drops all setup-only semantic port maps, tier maps, and lineageTransfer callables.
 */
final readonly class RuntimeCapability
{
    /**
     * @param 'owned'|'delegated' $ownership
     * @param list<string> $providerContracts
     * @param list<string> $outputPorts
     * @param \Closure|array{0: class-string, 1: string} $handler
     * @param \Closure|array{0: class-string, 1: string} $outputValidator
     */
    public function __construct(
        public string $id,
        public string $ownership,
        public string $securityTierName,
        public bool $clearsSensitivity,
        public array $providerContracts,
        public array $outputPorts,
        public \Closure|array $handler,
        public \Closure|array $outputValidator,
    ) {}

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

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
    public bool $clearsSensitivity;
    /** @var \Closure|array{0: class-string, 1: string} */
    public \Closure|array $handler;
    /** @var \Closure|array{0: class-string, 1: string} */
    public \Closure|array $outputValidator;
    /** @var \Closure|array{0: class-string, 1: string}|null */
    public \Closure|array|null $lineageTransfer;

    /**
     * @param 'owned'|'delegated' $ownership
     * @param list<string> $providerContracts
     * @param array<string, list<string>|string> $inputs
     * @param array<string, list<string>|string> $parameters
     * @param array<string, string> $outputs
     * @param \Closure|array{0: class-string, 1: string} $handler
     * @param \Closure|array{0: class-string, 1: string} $outputValidator
     * @param \Closure|array{0: class-string, 1: string}|null $lineageTransfer
     * @param array<string, SecurityTier> $inputTiers
     * @param array<string, SecurityTier> $outputTiers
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
        bool $clearsSensitivity = false,
    ) {
        $this->id = validateIdentifier($id, 'invalid-capability-id');
        if ($ownership !== 'owned' && $ownership !== 'delegated') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-capability-ownership');
        }
        $this->ownership = $ownership;

        $cleanContracts = [];
        foreach ($providerContracts as $c) {
            $cleanContracts[] = validateNonEmptyString($c, CoreFailureReason::INVALID_DEFINITION, 'invalid-provider-contract');
        }
        $this->providerContracts = $cleanContracts;

        $cleanIn = [];
        foreach ($inputs as $port => $allowed) {
            $pName = validateIdentifier($port, 'invalid-port-name');
            $typeList = is_array($allowed) ? $allowed : [$allowed];
            if ($typeList === []) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-allowed-types');
            }
            $typeMap = [];
            foreach ($typeList as $t) {
                $typeMap[validateIdentifier($t, 'invalid-semantic-type')] = true;
            }
            $cleanIn[$pName] = $typeMap;
        }
        $this->inputs = $cleanIn;

        $cleanParams = [];
        foreach ($parameters as $port => $allowed) {
            $pName = validateIdentifier($port, 'invalid-port-name');
            $typeList = is_array($allowed) ? $allowed : [$allowed];
            if ($typeList === []) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-allowed-types');
            }
            $typeMap = [];
            foreach ($typeList as $t) {
                $typeMap[validateIdentifier($t, 'invalid-semantic-type')] = true;
            }
            $cleanParams[$pName] = $typeMap;
        }
        $this->parameters = $cleanParams;

        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'capability-outputs-empty');
        }
        $cleanOut = [];
        foreach ($outputs as $port => $semType) {
            $cleanOut[validateIdentifier($port, 'invalid-port-name')] = validateIdentifier($semType, 'invalid-semantic-type');
        }
        $this->outputs = $cleanOut;

        $cleanInTiers = [];
        foreach ($inputTiers as $port => $tier) {
            if (!isset($cleanIn[$port]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-input-tier');
            }
            $cleanInTiers[$port] = $tier;
        }
        $this->inputTiers = $cleanInTiers;

        $cleanOutTiers = [];
        foreach ($outputTiers as $port => $tier) {
            if (!isset($cleanOut[$port]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-output-tier');
            }
            $cleanOutTiers[$port] = $tier;
        }
        $this->outputTiers = $cleanOutTiers;

        $this->securityTier = $securityTier;
        $this->clearsSensitivity = $clearsSensitivity;
        $this->handler = validateCallable($handler, 'invalid-capability-handler');
        $this->outputValidator = validateCallable($outputValidator, 'invalid-output-validator');
        $this->lineageTransfer = $lineageTransfer !== null
            ? validateCallable($lineageTransfer, 'invalid-lineage-transfer')
            : null;
    }

    public function toRuntimeCapability(): RuntimeCapability
    {
        return new RuntimeCapability(
            $this->id,
            $this->ownership,
            $this->securityTier->name,
            $this->clearsSensitivity,
            $this->providerContracts,
            array_keys($this->outputs),
            $this->handler,
            $this->outputValidator,
        );
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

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
    /** @var \Closure|array{0: class-string, 1: string}|null */
    public \Closure|array|null $exportVerifier;
    public bool $allowZeroStepExport;

    /**
     * @param array<string, string> $inputs
     * @param array<string, string> $parameters
     * @param array<string, string> $outputs
     * @param array<string, SecurityTier> $inputTiers
     * @param array<string, SecurityTier> $outputTiers
     * @param array<string, string> $inputRequiredSubjects
     * @param \Closure|array{0: class-string, 1: string}|null $exportVerifier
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
        $this->id = validateIdentifier($id, 'invalid-contract-id');
        $cleanIn = [];
        foreach ($inputs as $p => $t) {
            $cleanIn[validateIdentifier($p, 'invalid-port-name')] = validateIdentifier($t, 'invalid-semantic-type');
        }
        $cleanParams = [];
        foreach ($parameters as $p => $t) {
            $cleanParams[validateIdentifier($p, 'invalid-port-name')] = validateIdentifier($t, 'invalid-semantic-type');
        }
        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'contract-outputs-empty');
        }
        $cleanOut = [];
        foreach ($outputs as $p => $t) {
            $cleanOut[validateIdentifier($p, 'invalid-port-name')] = validateIdentifier($t, 'invalid-semantic-type');
        }
        $this->inputs = $cleanIn;
        $this->parameters = $cleanParams;
        $this->outputs = $cleanOut;

        $cleanInTiers = [];
        foreach ($inputTiers as $p => $tier) {
            if (!isset($cleanIn[$p]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-input-tier');
            }
            $cleanInTiers[$p] = $tier;
        }
        $this->inputTiers = $cleanInTiers;

        $cleanOutTiers = [];
        foreach ($outputTiers as $p => $tier) {
            if (!isset($cleanOut[$p]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-output-tier');
            }
            $cleanOutTiers[$p] = $tier;
        }
        $this->outputTiers = $cleanOutTiers;
        $cleanSubjects = [];
        foreach ($inputRequiredSubjects as $p => $subjectType) {
            $port = validateIdentifier($p, 'invalid-port-name');
            if (!isset($cleanIn[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'subject-port-not-in-inputs');
            }
            $cleanSubjects[$port] = validateIdentifier($subjectType, 'invalid-subject-type');
        }
        $this->inputRequiredSubjects = $cleanSubjects;
        $this->exportVerifier = $exportVerifier !== null
            ? validateCallable($exportVerifier, 'invalid-export-verifier')
            : null;
        $this->allowZeroStepExport = $allowZeroStepExport;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class RouteSpec
{
    public string $networkId;
    public string $policy;
    public string $rootFlow;
    public string $expectedBodyContract;
    /** @var list<array{at: list<string>, composition: string}> */
    public array $targets;
    /** @var \Closure|array{0: class-string, 1: string}|null */
    public \Closure|array|null $entryAdapter;
    /** @var \Closure|array{0: class-string, 1: string}|null */
    public \Closure|array|null $resultAdapter;

    /**
     * @param list<array{at: list<string>, composition: string}> $targets
     * @param \Closure|array{0: class-string, 1: string}|null $entryAdapter
     * @param \Closure|array{0: class-string, 1: string}|null $resultAdapter
     */
    public function __construct(
        string $networkId,
        string $policy,
        string $rootFlow,
        string $expectedBodyContract,
        #[\SensitiveParameter] array $targets = [],
        \Closure|array|null $entryAdapter = null,
        \Closure|array|null $resultAdapter = null,
    ) {
        $this->networkId = validateIdentifier($networkId, 'invalid-network-identifier');
        $this->policy = validateIdentifier($policy, 'invalid-policy-id');
        $this->rootFlow = validateIdentifier($rootFlow, 'invalid-flow-id');
        $this->expectedBodyContract = validateIdentifier($expectedBodyContract, 'invalid-contract-id');
        $this->targets = detachDataDeep($targets);
        $this->entryAdapter = $entryAdapter !== null ? validateCallable($entryAdapter, 'invalid-entry-adapter') : null;
        $this->resultAdapter = $resultAdapter !== null ? validateCallable($resultAdapter, 'invalid-result-adapter') : null;
    }

    public function routeKey(): string
    {
        return $this->networkId . '/' . $this->policy;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class ProtocolPack
{
    public string $protocolId;
    public string $revisionId;
    public SecurityTier $maxSecurityTier;
    public NetworkSchema $networkSchema;
    /** @var list<ProtocolNetworkDefinition> */
    public array $networks;
    /** @var array<string, CapabilityDescriptor> */
    public array $capabilities;
    /** @var array<string, ContractSpec> */
    public array $contracts;
    /** @var array<string, array<string, string>> */
    public array $projections;
    /** @var list<array<string, mixed>> */
    public array $flows;
    /** @var list<RouteSpec> */
    public array $routeSpecs;
    /** @var array<string, class-string> */
    public array $requiredProviderContracts;
    public ?string $preludeLabel;

    /**
     * @param list<ProtocolNetworkDefinition> $networks
     * @param list<CapabilityDescriptor>|array<string, CapabilityDescriptor> $capabilities
     * @param list<ContractSpec>|array<string, ContractSpec> $contracts
     * @param array<string, array<string, string>> $projections
     * @param list<array<string, mixed>> $flows
     * @param list<RouteSpec> $routeSpecs
     * @param array<string, class-string> $requiredProviderContracts
     */
    public function __construct(
        string $protocolId,
        string $revisionId,
        SecurityTier $maxSecurityTier,
        NetworkSchema $networkSchema,
        array $networks,
        array $capabilities,
        array $contracts,
        array $projections,
        #[\SensitiveParameter] array $flows,
        array $routeSpecs,
        array $requiredProviderContracts,
        ?string $preludeLabel = null,
    ) {
        $this->protocolId = validateIdentifier($protocolId, 'invalid-protocol-id');
        $this->revisionId = validateIdentifier($revisionId, 'invalid-revision-id');
        $this->maxSecurityTier = $maxSecurityTier;
        $this->networkSchema = $networkSchema;

        if ($networks === [] || !array_is_list($networks)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-pack-networks');
        }
        $cleanNetworks = [];
        foreach ($networks as $net) {
            if (!$net instanceof ProtocolNetworkDefinition) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-network-definition');
            }
            $cleanNetworks[] = $net;
        }
        $this->networks = $cleanNetworks;

        $capMap = [];
        foreach ($capabilities as $cap) {
            if (!$cap instanceof CapabilityDescriptor) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-capability-descriptor');
            }
            if (isset($capMap[$cap->id])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-capability');
            }
            $capMap[$cap->id] = $cap;
        }
        $this->capabilities = $capMap;

        $contractMap = [];
        foreach ($contracts as $c) {
            if (!$c instanceof ContractSpec) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-spec');
            }
            if (isset($contractMap[$c->id])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-contract');
            }
            $contractMap[$c->id] = $c;
        }
        $this->contracts = $contractMap;

        if ($routeSpecs === [] || !array_is_list($routeSpecs)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'routes-not-nonempty-list');
        }
        $cleanRoutes = [];
        foreach ($routeSpecs as $spec) {
            if (!$spec instanceof RouteSpec) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-spec');
            }
            $cleanRoutes[] = $spec;
        }

        $this->projections = detachDataDeep($projections);
        $this->flows = detachDataDeep($flows);
        $this->routeSpecs = $cleanRoutes;
        $this->requiredProviderContracts = detachDataDeep($requiredProviderContracts);
        $this->preludeLabel = $preludeLabel !== null ? validateIdentifier($preludeLabel, 'invalid-prelude-label') : null;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Detached Readonly Inspection DTOs (2A Single-Source-of-Truth)
// =========================================================================

final readonly class StepInspectionView
{
    public array $at;
    public array $providerContracts;
    public array $providerLabels;
    public array $inputs;
    public array $parameters;
    public array $outputs;

    /**
     * @param list<string> $at
     * @param list<string> $providerContracts
     * @param array<string, string> $providerLabels
     * @param array<string, mixed> $inputs
     * @param array<string, mixed> $parameters
     * @param list<string> $outputs
     */
    public function __construct(
        #[\SensitiveParameter] array $at,
        public string $capability,
        public string $ownership,
        public string $securityTier,
        public bool $clearsSensitivity,
        #[\SensitiveParameter] array $providerContracts,
        #[\SensitiveParameter] array $providerLabels,
        #[\SensitiveParameter] array $inputs,
        #[\SensitiveParameter] array $parameters,
        #[\SensitiveParameter] array $outputs,
    ) {
        if (!array_is_list($at)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-at');
        }
        $cleanAt = [];
        foreach ($at as $seg) {
            if (!is_string($seg) || $seg === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-at');
            }
            $cleanAt[] = '' . $seg;
        }
        $this->at = $cleanAt;
        $this->providerContracts = detachDataDeep($providerContracts);
        $this->providerLabels = detachDataDeep($providerLabels);
        $this->inputs = detachDataDeep($inputs);
        $this->parameters = detachDataDeep($parameters);
        $this->outputs = detachDataDeep($outputs);
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class RouteInspectionView
{
    public array $steps;
    public array $outputs;

    /**
     * @param list<StepInspectionView> $steps
     * @param array<string, mixed> $outputs
     */
    public function __construct(
        public string $routeKey,
        public string $networkId,
        public string $policy,
        public string $bodyContract,
        public string $rootFlow,
        public int $stepCount,
        #[\SensitiveParameter] array $steps,
        #[\SensitiveParameter] array $outputs,
    ) {
        if (!array_is_list($steps) || $stepCount < 0 || $stepCount !== count($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-steps');
        }
        $stepList = [];
        foreach ($steps as $stepView) {
            if (!$stepView instanceof StepInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-inspection-view');
            }
            $stepList[] = $stepView;
        }
        $this->steps = $stepList;
        $this->outputs = detachDataDeep($outputs);
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class AssemblyInspectionView
{
    public array $supportedRoutes;
    public array $providerBindings;
    public array $routes;

    /**
     * @param list<string> $supportedRoutes
     * @param array<string, string> $providerBindings
     * @param array<string, RouteInspectionView> $routes
     */
    public function __construct(
        public string $protocolId,
        public string $revisionId,
        public string $maxSecurityTier,
        public string $catalogueDigest,
        public ?string $preludeLabel,
        #[\SensitiveParameter] array $supportedRoutes,
        #[\SensitiveParameter] array $providerBindings,
        #[\SensitiveParameter] array $routes,
    ) {
        if (!array_is_list($supportedRoutes)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-supported-routes');
        }
        $cleanSupported = [];
        foreach ($supportedRoutes as $rk) {
            if (!is_string($rk) || $rk === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-supported-routes');
            }
            $cleanSupported[] = '' . $rk;
        }
        $this->supportedRoutes = $cleanSupported;
        $this->providerBindings = detachDataDeep($providerBindings);
        $routeMap = [];
        foreach ($routes as $rk => $routeView) {
            if (!is_string($rk) || $rk === '' || !$routeView instanceof RouteInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-inspection-view');
            }
            $routeMap['' . $rk] = $routeView;
        }
        $this->routes = $routeMap;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Sealed Verified Flow Catalogue & Bound Route (Shared Route Templates)
// =========================================================================

// Origin tuple tags (compact int tags for low setup memory & fast dispatch):
//   0 => [0, string $rootInputPort]
//   1 => [1, string $rootParamPort]
//   2 => [2, string $nodeKey, string $outputPort]
//   3 => [3, array $baseOriginTuple, string $fieldName]

final readonly class VerifiedFlowCatalogue
{
    /**
     * @param array<string, ProtocolNetworkDefinition> $networksById
     * @param array<string, array<string, mixed>> $indexedFlows
     * @param array<string, array<string, string>> $projections
     */
    private function __construct(
        public ProtocolPack $pack,
        public string $catalogueDigest,
        public array $networksById,
        public array $indexedFlows,
        public array $projections,
    ) {}

    public static function fromPack(ProtocolPack $pack, ?AssemblyLimits $limits = null): self
    {
        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();

        if ($pack->flows === [] || !array_is_list($pack->flows)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flows-not-nonempty-list');
        }
        if (count($pack->flows) > $effectiveLimits->maxFlows) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        // 1. Validate security tiers on all pack contracts and capabilities against pack maxSecurityTier.
        foreach ($pack->contracts as $contract) {
            foreach ($contract->inputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
            foreach ($contract->outputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
        }
        foreach ($pack->capabilities as $cap) {
            if ($cap->securityTier->exceeds($pack->maxSecurityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
            }
            foreach ($cap->inputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
            foreach ($cap->outputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
        }

        // 2. Index networks (unique identifiers).
        $networksById = [];
        foreach ($pack->networks as $net) {
            if (!$net instanceof ProtocolNetworkDefinition) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-network-definition');
            }
            if (isset($networksById[$net->identifier])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-network');
            }
            $networksById[$net->identifier] = $net;
        }

        // 3. Parse & index flows ONCE (enforcing maxStepsPerFlow and contract existence).
        $indexedFlows = [];
        $digestCtx = hash_init('sha256');
        hash_update($digestCtx, $pack->protocolId . "\0" . $pack->revisionId . "\0");
        foreach ($pack->flows as $rawFlow) {
            $parsed = self::parseFlow($rawFlow, $pack->contracts, $effectiveLimits->maxStepsPerFlow);
            $id = $parsed['id'];
            if (isset($indexedFlows[$id])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-flow');
            }
            $indexedFlows[$id] = $parsed;
            self::hashParsedFlow($digestCtx, $parsed);
        }
        $catalogueDigest = hash_final($digestCtx);

        // 4. Build combined projection map (pack projections + network schema projected fields).
        $projections = $pack->projections;
        if ($pack->networkSchema->projectedParameterTypes !== []) {
            $existingNetProj = $projections['network-context'] ?? [];
            $projections['network-context'] = $existingNetProj + $pack->networkSchema->projectedParameterTypes;
        }

        return new self($pack, $catalogueDigest, $networksById, $indexedFlows, $projections);
    }

    /**
     * @param array<string, ContractSpec> $contracts
     * @return array<string, mixed>
     */
    private static function parseFlow(mixed $rawFlow, array $contracts, int $maxSteps): array
    {
        if (!is_array($rawFlow)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flow-not-array');
        }
        $id = validateIdentifier($rawFlow['id'] ?? null, 'invalid-flow-id');
        $contractId = validateIdentifier($rawFlow['contract'] ?? null, 'invalid-contract-id');
        if (!isset($contracts[$contractId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
        }
        $steps = $rawFlow['steps'] ?? null;
        if (!is_array($steps) || !array_is_list($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'steps-not-list');
        }
        if (count($steps) > $maxSteps) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        $parsedSteps = [];
        $seenSteps = [];
        foreach ($steps as $rawStep) {
            if (!is_array($rawStep)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'step-not-array');
            }
            if (!array_key_exists('inputs', $rawStep) || !is_array($rawStep['inputs'])
                || !array_key_exists('parameters', $rawStep) || !is_array($rawStep['parameters'])
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-bindings');
            }
            $stepId = validateIdentifier($rawStep['id'] ?? null, 'invalid-step-id');
            if (isset($seenSteps[$stepId])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-step');
            }
            $seenSteps[$stepId] = true;

            $kinds = 0;
            $kind = '';
            $target = '';
            foreach (['capability', 'composition', 'intent'] as $k) {
                if (array_key_exists($k, $rawStep)) {
                    ++$kinds;
                    $kind = $k;
                    $target = validateIdentifier($rawStep[$k], 'invalid-step-target');
                }
            }
            if ($kinds !== 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            $parsedSteps[] = [
                'id' => $stepId,
                'kind' => $kind,
                'target' => $target,
                'inputs' => self::parseBindings($rawStep['inputs']),
                'parameters' => self::parseBindings($rawStep['parameters']),
            ];
        }

        $outputs = self::parseBindings($rawFlow['outputs'] ?? null);
        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flow-outputs-empty');
        }

        return [
            'id' => $id,
            'contract' => $contractId,
            'steps' => $parsedSteps,
            'outputs' => $outputs,
        ];
    }

    /** @return array<string, array<string, mixed>> */
    private static function parseBindings(mixed $raw): array
    {
        if (!is_array($raw)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'bindings-not-array');
        }
        if ($raw === []) {
            return [];
        }
        $out = [];
        if (array_is_list($raw)) {
            foreach ($raw as $entry) {
                if (!is_array($entry) || count($entry) !== 1) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-binding-entry');
                }
                $port = array_key_first($entry);
                $pName = validateIdentifier($port, 'invalid-port-name');
                if (isset($out[$pName])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-port-binding');
                }
                $out[$pName] = self::parseRef($entry[$port]);
            }
        } else {
            foreach ($raw as $port => $ref) {
                $pName = validateIdentifier($port, 'invalid-port-name');
                $out[$pName] = self::parseRef($ref);
            }
        }
        return $out;
    }

    /** @return array<string, mixed> */
    private static function parseRef(mixed $ref): array
    {
        if (!is_array($ref)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-source-ref');
        }
        if (isset($ref['input']) && count($ref) === 1) {
            return ['kind' => 'input', 'port' => validateIdentifier($ref['input'], 'invalid-port-name')];
        }
        if (isset($ref['parameter']) && count($ref) === 1) {
            return ['kind' => 'parameter', 'port' => validateIdentifier($ref['parameter'], 'invalid-port-name')];
        }
        if (isset($ref['step'], $ref['output']) && count($ref) === 2) {
            return [
                'kind' => 'output',
                'step' => validateIdentifier($ref['step'], 'invalid-step-id'),
                'output' => validateIdentifier($ref['output'], 'invalid-port-name'),
            ];
        }
        if (isset($ref['from'], $ref['field']) && count($ref) === 2) {
            $inner = self::parseRef($ref['from']);
            if ($inner['kind'] === 'field') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nested-projection');
            }
            return [
                'kind' => 'field',
                'from' => $inner,
                'field' => validateIdentifier($ref['field'], 'invalid-field-name'),
            ];
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-shape');
    }

    /** @param array<string, mixed> $parsed */
    private static function hashParsedFlow(\HashContext $ctx, array $parsed): void
    {
        $steps = $parsed['steps'];
        $outputs = $parsed['outputs'];
        hash_update($ctx, "F\0" . $parsed['id'] . "\0" . $parsed['contract'] . "\0" . count($steps) . "\0" . count($outputs) . "\0");
        foreach ($steps as $step) {
            $inputs = $step['inputs'];
            $params = $step['parameters'];
            hash_update($ctx, "S\0" . $step['id'] . "\0" . $step['kind'] . "\0" . $step['target'] . "\0" . count($inputs) . "\0" . count($params) . "\0");
            foreach ($inputs as $port => $ref) {
                hash_update($ctx, "I\0" . $port . "\0");
                self::hashFlowRef($ctx, $ref);
            }
            foreach ($params as $port => $ref) {
                hash_update($ctx, "P\0" . $port . "\0");
                self::hashFlowRef($ctx, $ref);
            }
        }
        foreach ($outputs as $port => $ref) {
            hash_update($ctx, "O\0" . $port . "\0");
            self::hashFlowRef($ctx, $ref);
        }
    }

    /** @param array<string, mixed> $ref */
    private static function hashFlowRef(\HashContext $ctx, array $ref): void
    {
        $kind = $ref['kind'];
        if ($kind === 'input' || $kind === 'parameter') {
            hash_update($ctx, $kind . "\0" . $ref['port'] . "\0");
        } elseif ($kind === 'output') {
            hash_update($ctx, "output\0" . $ref['step'] . "\0" . $ref['output'] . "\0");
        } elseif ($kind === 'field') {
            hash_update($ctx, "field\0");
            self::hashFlowRef($ctx, $ref['from']);
            hash_update($ctx, $ref['field'] . "\0");
        } else {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
        }
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class BoundRoute
{
    /**
     * @param list<array{at: list<string>, key: string, cap: string, in: array<string, array<int, mixed>>, param: array<string, array<int, mixed>>}> $nodes
     * @param array<string, array<int, mixed>> $outputs
     * @param \Closure|array{0: class-string, 1: string}|null $entryAdapter
     * @param \Closure|array{0: class-string, 1: string}|null $resultAdapter
     */
    private function __construct(
        public string $routeKey,
        public ProtocolNetworkDefinition $network,
        public string $policy,
        public string $bodyContract,
        public string $rootFlow,
        public array $nodes,
        public array $outputs,
        public \Closure|array|null $entryAdapter,
        public \Closure|array|null $resultAdapter,
    ) {}

    /**
     * Sealed verified builder: enforces limits, expands route, verifies reached subcompositions,
     * verifies multi-input DAG lineage + SecurityTier, validates required provider contracts, and
     * shares verified immutable node/export templates across networks sharing (rootFlow, contract, policy, targets).
     *
     * @param array<string, true> $verifiedSubCache
     * @param array<string, array{nodes: list<array{at: list<string>, key: string, cap: string, in: array<string, array<int, mixed>>, param: array<string, array<int, mixed>>}>, outputs: array<string, array<int, mixed>>}> $verifiedTemplateCache
     */
    public static function fromVerifiedCatalogue(
        VerifiedFlowCatalogue $catalogue,
        RouteSpec $spec,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        AssemblyLimits $limits,
        int &$totalNodesBudget = 0,
        array &$verifiedSubCache = [],
        array &$verifiedTemplateCache = [],
    ): self {
        if ($totalNodesBudget < 0) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'negative-total-budget');
        }
        if ($totalNodesBudget > $limits->maxTotalExpandedNodes) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        $workingBudget = $totalNodesBudget;
        $pack = $catalogue->pack;
        $net = $catalogue->networksById[$spec->networkId]
            ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-route-network');
        if (!isset($pack->networkSchema->allowedPolicies[$spec->policy])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-route-policy');
        }
        if (!isset($catalogue->indexedFlows[$spec->rootFlow])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-root-flow');
        }
        $rootContractId = $catalogue->indexedFlows[$spec->rootFlow]['contract'];
        if ($rootContractId !== $spec->expectedBodyContract) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'wrong-body-contract');
        }

        $bindings = self::normalizeTargets($spec->targets);
        ksort($bindings, SORT_STRING);
        $templateKey = $spec->rootFlow . "\0" . $rootContractId . "\0" . $spec->policy . "\0" . self::encodeTargetsKey($bindings);

        if (isset($verifiedTemplateCache[$templateKey])) {
            $cached = $verifiedTemplateCache[$templateKey];
            $cachedCount = count($cached['nodes']);
            $cachedMaxDepth = $cached['maxDepth'] ?? 1;
            $cachedMaxSteps = $cached['maxSteps'] ?? 0;
            if ($cachedCount > $limits->maxExpandedNodesPerRoute
                || $cachedMaxDepth > $limits->maxOccurrenceDepth
                || $cachedMaxSteps > $limits->maxStepsPerFlow
                || $cachedCount > $limits->maxTotalExpandedNodes - $workingBudget
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
            }
            $totalNodesBudget = $workingBudget + $cachedCount;
            return new self(
                $spec->routeKey(),
                $net,
                $spec->policy,
                $rootContractId,
                $spec->rootFlow,
                $cached['nodes'],
                $cached['outputs'],
                $spec->entryAdapter,
                $spec->resultAdapter,
            );
        }

        $routeNodeBudget = 0;
        $limitStack = [];
        $maxDepthReached = 0;
        $maxStepsReached = 0;
        self::enforceLimitsWalk(
            $catalogue->indexedFlows,
            $spec->rootFlow,
            [],
            0,
            $bindings,
            $limits,
            $routeNodeBudget,
            $workingBudget,
            $limitStack,
            $maxDepthReached,
            $maxStepsReached,
        );
        unset($limitStack);

        $expandedNodes = [];
        $usedBindings = [];
        $reachedSubs = [];
        $rootContract = $pack->contracts[$rootContractId];

        $rootInOrigins = [];
        foreach ($rootContract->inputs as $p => $_t) {
            $rootInOrigins[$p] = [0, $p];
        }
        $rootParamOrigins = [];
        foreach ($rootContract->parameters as $p => $_t) {
            $rootParamOrigins[$p] = [1, $p];
        }

        $exports = self::expandFlow(
            $spec->rootFlow,
            $catalogue->indexedFlows,
            $pack->contracts,
            $pack->capabilities,
            $bindings,
            $usedBindings,
            $expandedNodes,
            $reachedSubs,
            [],
            $rootInOrigins,
            $rootParamOrigins,
            [],
        );
        if (count($usedBindings) !== count($bindings)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unused-occurrence-binding');
        }
        if ($expandedNodes === [] && !$rootContract->allowZeroStepExport) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'zero-step-not-permitted');
        }

        // Verify every reached subcomposition ONCE (cached across routes).
        foreach ($reachedSubs as $subId => $_) {
            $subCacheKey = $subId . "\0" . $spec->policy;
            if (isset($verifiedSubCache[$subCacheKey])) {
                continue;
            }
            $subFlow = $catalogue->indexedFlows[$subId];
            $subContract = $pack->contracts[$subFlow['contract']];
            $subInOrigins = [];
            foreach ($subContract->inputs as $p => $_t) {
                $subInOrigins[$p] = [0, $p];
            }
            $subParamOrigins = [];
            foreach ($subContract->parameters as $p => $_t) {
                $subParamOrigins[$p] = [1, $p];
            }
            $subNodes = [];
            $subUsed = [];
            $subNested = [];
            $subExports = self::expandFlow(
                $subId,
                $catalogue->indexedFlows,
                $pack->contracts,
                $pack->capabilities,
                [],
                $subUsed,
                $subNodes,
                $subNested,
                [],
                $subInOrigins,
                $subParamOrigins,
                [],
            );
            self::verifyRouteLineage(
                $subNodes,
                $subExports,
                $subContract,
                $pack->capabilities,
                $catalogue->projections,
                $spec->policy,
                $pack->maxSecurityTier,
            );
            $verifiedSubCache[$subCacheKey] = true;
            unset($subNodes, $subExports, $subUsed, $subNested);
        }

        // Verify complete expanded route DAG lineage + SecurityTier.
        self::verifyRouteLineage(
            $expandedNodes,
            $exports,
            $rootContract,
            $pack->capabilities,
            $catalogue->projections,
            $spec->policy,
            $pack->maxSecurityTier,
        );

        // Verify every capability's required provider contracts are bound.
        foreach ($expandedNodes as $node) {
            $desc = $pack->capabilities[$node['cap']];
            foreach ($desc->providerContracts as $reqContract) {
                $wiring->get($reqContract);
            }
        }

        $verifiedTemplateCache[$templateKey] = [
            'nodes' => $expandedNodes,
            'outputs' => $exports,
            'maxDepth' => $maxDepthReached,
            'maxSteps' => $maxStepsReached,
        ];
        $totalNodesBudget = $workingBudget;

        return new self(
            $spec->routeKey(),
            $net,
            $spec->policy,
            $rootContractId,
            $spec->rootFlow,
            $expandedNodes,
            $exports,
            $spec->entryAdapter,
            $spec->resultAdapter,
        );
    }

    /** @param array<string, string> $sortedBindings */
    private static function encodeTargetsKey(array $sortedBindings): string
    {
        if ($sortedBindings === []) {
            return '';
        }
        $parts = [];
        foreach ($sortedBindings as $pathKey => $comp) {
            $parts[] = $pathKey . '=' . $comp;
        }
        return implode("\x1f", $parts);
    }

    /**
     * @param list<array{at: list<string>, composition: string}> $targets
     * @return array<string, string>
     */
    private static function normalizeTargets(mixed $targets): array
    {
        if (!is_array($targets) || !array_is_list($targets)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-targets');
        }
        $map = [];
        foreach ($targets as $entry) {
            if (!is_array($entry)
                || count($entry) !== 2
                || !array_key_exists('at', $entry)
                || !array_key_exists('composition', $entry)
                || !is_array($entry['at'])
                || $entry['at'] === []
                || !array_is_list($entry['at'])
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-target-entry');
            }
            $parts = [];
            foreach ($entry['at'] as $seg) {
                $parts[] = validateIdentifier($seg, 'invalid-occurrence-segment');
            }
            $key = implode("\0", $parts);
            if (isset($map[$key])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-occurrence-binding');
            }
            $map[$key] = validateIdentifier($entry['composition'], 'invalid-composition-id');
        }
        return $map;
    }

    /**
     * @param array<string, array<string, mixed>> $flows
     * @param list<string> $prefix
     * @param array<string, string> $bindings
     * @param array<string, true> $stack
     */
    private static function enforceLimitsWalk(
        array $flows,
        string $flowId,
        array $prefix,
        int $depth,
        array $bindings,
        AssemblyLimits $limits,
        int &$routeNodes,
        int &$totalNodes,
        array &$stack,
        int &$maxDepthReached = 0,
        int &$maxStepsReached = 0,
    ): void {
        if (!isset($flows[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
        }
        if (isset($stack[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'composition-cycle');
        }
        $steps = $flows[$flowId]['steps'] ?? null;
        if (!is_array($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-flow');
        }
        $stepCount = count($steps);
        if ($stepCount > $maxStepsReached) {
            $maxStepsReached = $stepCount;
        }
        if ($stepCount > $limits->maxStepsPerFlow) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        $stack[$flowId] = true;
        $childDepth = $depth + 1;
        if ($childDepth > $maxDepthReached) {
            $maxDepthReached = $childDepth;
        }
        if ($childDepth > $limits->maxOccurrenceDepth) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        foreach ($steps as $step) {
            if (!is_array($step) || !isset($step['kind']) || !is_string($step['kind'])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            if ($step['kind'] === 'capability') {
                if ($routeNodes >= $limits->maxExpandedNodesPerRoute || $totalNodes >= $limits->maxTotalExpandedNodes) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                ++$routeNodes;
                ++$totalNodes;
                continue;
            }
            if (!isset($step['id']) || !is_string($step['id']) || $step['id'] === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            $childAt = [...$prefix, $step['id']];
            if ($step['kind'] === 'intent') {
                $pKey = implode("\0", $childAt);
                if (!isset($bindings[$pKey])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-occurrence-binding');
                }
                $childId = $bindings[$pKey];
            } elseif ($step['kind'] === 'composition' && isset($step['target']) && is_string($step['target'])) {
                $childId = $step['target'];
            } else {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            self::enforceLimitsWalk($flows, $childId, $childAt, $childDepth, $bindings, $limits, $routeNodes, $totalNodes, $stack, $maxDepthReached, $maxStepsReached);
        }

        unset($stack[$flowId]);
    }

    /**
     * @param array<string, array<string, mixed>> $flows
     * @param array<string, ContractSpec> $contracts
     * @param array<string, CapabilityDescriptor> $capabilities
     * @param array<string, string> $bindings
     * @param array<string, true> $usedBindings
     * @param list<array{at: list<string>, key: string, cap: string, in: array<string, array<int, mixed>>, param: array<string, array<int, mixed>>}> $nodes
     * @param array<string, true> $reachedSubs
     * @param list<string> $at
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, true> $stack
     * @return array<string, array<int, mixed>>
     */
    private static function expandFlow(
        string $flowId,
        array $flows,
        array $contracts,
        array $capabilities,
        array $bindings,
        array &$usedBindings,
        array &$nodes,
        array &$reachedSubs,
        array $at,
        array $inOrigins,
        array $paramOrigins,
        array $stack,
    ): array {
        if (!isset($flows[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
        }
        if (isset($stack[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'composition-cycle');
        }
        $stack[$flowId] = true;
        $flow = $flows[$flowId];
        $contract = $contracts[$flow['contract']];
        if ($flow['steps'] === [] && !$contract->allowZeroStepExport) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'steps-not-nonempty-list');
        }

        /** @var array<string, array<string, array<int, mixed>>> $earlier */
        $earlier = [];

        foreach ($flow['steps'] as $step) {
            $stepId = $step['id'];
            $kind = $step['kind'];
            $target = $step['target'];
            $pos = [...$at, $stepId];

            if ($kind === 'capability') {
                $desc = $capabilities[$target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
                $boundIn = self::resolvePortBindings($step['inputs'], array_keys($desc->inputs), $inOrigins, $paramOrigins, $earlier);
                $boundParams = self::resolvePortBindings($step['parameters'], array_keys($desc->parameters), $inOrigins, $paramOrigins, $earlier);
                $nodeKey = implode("\0", $pos);
                $nodes[] = [
                    'at' => $pos,
                    'key' => $nodeKey,
                    'cap' => $target,
                    'in' => $boundIn,
                    'param' => $boundParams,
                ];
                $stepOut = [];
                foreach (array_keys($desc->outputs) as $outPort) {
                    $stepOut[$outPort] = [2, $nodeKey, $outPort];
                }
                $earlier[$stepId] = $stepOut;
                continue;
            }

            if ($kind === 'intent') {
                $pKey = implode("\0", $pos);
                if (!isset($bindings[$pKey])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-occurrence-binding');
                }
                $expectedContract = $contracts[$target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
                $selectedFlowId = $bindings[$pKey];
                if (!isset($flows[$selectedFlowId]) || $flows[$selectedFlowId]['contract'] !== $target) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'selected-contract-mismatch');
                }
                $usedBindings[$pKey] = true;
                $childFlowId = $selectedFlowId;
                $childContract = $expectedContract;
            } else {
                if (!isset($flows[$target])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
                }
                $childFlowId = $target;
                $childContract = $contracts[$flows[$target]['contract']];
            }

            $reachedSubs[$childFlowId] = true;
            $boundIn = self::resolvePortBindings($step['inputs'], array_keys($childContract->inputs), $inOrigins, $paramOrigins, $earlier);
            $boundParams = self::resolvePortBindings($step['parameters'], array_keys($childContract->parameters), $inOrigins, $paramOrigins, $earlier);

            $earlier[$stepId] = self::expandFlow(
                $childFlowId,
                $flows,
                $contracts,
                $capabilities,
                $bindings,
                $usedBindings,
                $nodes,
                $reachedSubs,
                $pos,
                $boundIn,
                $boundParams,
                $stack,
            );
        }

        return self::resolvePortBindings($flow['outputs'], array_keys($contract->outputs), $inOrigins, $paramOrigins, $earlier);
    }

    /**
     * @param array<string, array<string, mixed>> $bindings
     * @param list<string> $expectedPorts
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, array<string, array<int, mixed>>> $earlier
     * @return array<string, array<int, mixed>>
     */
    private static function resolvePortBindings(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        if (count($bindings) !== count($expectedPorts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'port-binding-count-mismatch');
        }
        $resolved = [];
        foreach ($expectedPorts as $port) {
            if (!isset($bindings[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            }
            $resolved[$port] = self::resolveRefOrigin($bindings[$port], $inOrigins, $paramOrigins, $earlier);
        }
        return $resolved;
    }

    /**
     * @param array<string, mixed> $ref
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, array<string, array<int, mixed>>> $earlier
     * @return array<int, mixed>
     */
    private static function resolveRefOrigin(
        array $ref,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        return match ($ref['kind']) {
            'input' => $inOrigins[$ref['port']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port'),
            'parameter' => $paramOrigins[$ref['port']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port'),
            'output' => $earlier[$ref['step']][$ref['output']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-or-future-output'),
            'field' => [3, self::resolveRefOrigin($ref['from'], $inOrigins, $paramOrigins, $earlier), $ref['field']],
            default => throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind'),
        };
    }

    /**
     * Multi-input DAG lineage + SecurityTier verifier.
     *
     * @param list<array{at: list<string>, key: string, cap: string, in: array<string, array<int, mixed>>, param: array<string, array<int, mixed>>}> $nodes
     * @param array<string, array<int, mixed>> $exports
     * @param array<string, CapabilityDescriptor> $capabilities
     * @param array<string, array<string, string>> $projections
     */
    private static function verifyRouteLineage(
        array $nodes,
        array $exports,
        ContractSpec $contract,
        array $capabilities,
        array $projections,
        string $policy,
        SecurityTier $maxSecurityTier,
    ): void {
        /** @var array<string, LineageFact> $rootInputFacts */
        $rootInputFacts = [];
        $rootInputIds = [];
        foreach ($contract->inputs as $port => $semType) {
            $tier = $contract->inputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
            if ($tier->exceeds($maxSecurityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
            }
            $originId = 'in:' . $port;
            $rootInputIds[$port] = $originId;
            $rootInputFacts[$port] = new LineageFact(
                type: $semType,
                originId: $originId,
                sourceOrigins: [$originId],
                networkOrigins: [],
                sensitivity: $tier,
                subjectType: $contract->inputRequiredSubjects[$port] ?? null,
            );
        }

        /** @var array<string, LineageFact> $rootParamFacts */
        $rootParamFacts = [];
        $rootParamIds = [];
        foreach ($contract->parameters as $port => $semType) {
            $originId = 'param:' . $port;
            $rootParamIds[$port] = $originId;
            $netOrigins = $semType === 'network-context' ? [$originId] : [];
            $rootParamFacts[$port] = new LineageFact(
                type: $semType,
                originId: $originId,
                sourceOrigins: [],
                networkOrigins: $netOrigins,
                sensitivity: SecurityTier::PUBLIC_ONLY,
            );
        }

        /** @var array<string, array<string, LineageFact>> $produced */
        $produced = [];

        foreach ($nodes as $node) {
            $nodeKey = $node['key'];
            if (isset($produced[$nodeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-node-path');
            }
            $desc = $capabilities[$node['cap']];

            $inFacts = [];
            foreach ($desc->inputs as $port => $allowedTypes) {
                $fact = self::resolveFact($node['in'][$port], $rootInputFacts, $rootParamFacts, $produced, $projections);
                if (!isset($allowedTypes[$fact->type])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-semantic-type');
                }
                $acceptedTier = $desc->inputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
                if ($fact->sensitivity->exceeds($acceptedTier) || $fact->sensitivity->exceeds($desc->securityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                $inFacts[$port] = $fact;
            }

            $paramFacts = [];
            foreach ($desc->parameters as $port => $allowedTypes) {
                $fact = self::resolveFact($node['param'][$port], $rootInputFacts, $rootParamFacts, $produced, $projections);
                if (!isset($allowedTypes[$fact->type])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'parameter-role-mismatch');
                }
                if ($fact->sensitivity->exceeds(SecurityTier::PUBLIC_ONLY) || $fact->sensitivity->exceeds($desc->securityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                $paramFacts[$port] = $fact;
            }

            $netOrigins = mergeNetworkOrigins($inFacts, $paramFacts);
            if (count($netOrigins) > 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
            }

            $maxInTier = maxFactSensitivity($inFacts, $paramFacts);
            if ($maxInTier->exceeds($desc->securityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
            }
            $mergedSources = mergeSourceOrigins($inFacts, $paramFacts);

            if ($desc->lineageTransfer !== null) {
                $transferFn = $desc->lineageTransfer;
                $derivedFacts = $transferFn($nodeKey, $inFacts, $paramFacts, $policy);
                if (!is_array($derivedFacts)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-lineage-transfer');
                }
            } else {
                $derivedFacts = [];
                foreach ($desc->outputs as $outPort => $outType) {
                    $declaredOutTier = $desc->outputTiers[$outPort] ?? SecurityTier::PUBLIC_ONLY;
                    $effectiveTier = $desc->clearsSensitivity
                        ? $declaredOutTier
                        : SecurityTier::max($maxInTier, $declaredOutTier);
                    $derivedFacts[$outPort] = new LineageFact(
                        type: $outType,
                        originId: 'out:' . $nodeKey . ':' . $outPort,
                        sourceOrigins: $mergedSources,
                        networkOrigins: $netOrigins,
                        sensitivity: $effectiveTier,
                    );
                }
            }

            // Enforce output port completeness, declared type, and non-downgrading sensitivity invariant!
            $finalNodeFacts = [];
            foreach ($desc->outputs as $outPort => $expectedOutType) {
                $fact = $derivedFacts[$outPort]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-lineage-output');
                if (!$fact instanceof LineageFact || $fact->type !== $expectedOutType) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'lineage-output-type-mismatch');
                }
                $declaredOutTier = $desc->outputTiers[$outPort] ?? SecurityTier::PUBLIC_ONLY;
                if (!$desc->clearsSensitivity && $maxInTier->exceeds($fact->sensitivity)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                if ($declaredOutTier->exceeds($fact->sensitivity)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                if ($fact->sensitivity->exceeds($maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
                $finalNodeFacts[$outPort] = $fact;
            }
            $produced[$nodeKey] = $finalNodeFacts;
        }

        // Verify contract exports (semantic type + SecurityTier + optional contract verifier).
        $exportFacts = [];
        foreach ($contract->outputs as $port => $expectedType) {
            if (!isset($exports[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-export');
            }
            $fact = self::resolveFact($exports[$port], $rootInputFacts, $rootParamFacts, $produced, $projections);
            if ($fact->type !== $expectedType) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-export-type');
            }
            $allowedExportTier = $contract->outputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
            if ($fact->sensitivity->exceeds($allowedExportTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
            }
            $exportFacts[$port] = $fact;
        }

        if ($contract->exportVerifier !== null) {
            $verifier = $contract->exportVerifier;
            $verifier($exportFacts, $rootInputIds, $rootParamIds, $policy);
        }
    }

    /**
     * @param array<int, mixed> $origin
     * @param array<string, LineageFact> $rootInputs
     * @param array<string, LineageFact> $rootParams
     * @param array<string, array<string, LineageFact>> $produced
     * @param array<string, array<string, string>> $projections
     */
    private static function resolveFact(
        array $origin,
        array $rootInputs,
        array $rootParams,
        array $produced,
        array $projections,
    ): LineageFact {
        $tag = $origin[0];
        if ($tag === 0) {
            return $rootInputs[$origin[1]]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if ($tag === 1) {
            return $rootParams[$origin[1]]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if ($tag === 2) {
            return $produced[$origin[1]][$origin[2]]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-node-output');
        }
        if ($tag === 3) {
            $base = self::resolveFact($origin[1], $rootInputs, $rootParams, $produced, $projections);
            $field = (string) $origin[2];
            $targetType = $projections[$base->type][$field]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-field-projection');
            return new LineageFact(
                type: $targetType,
                originId: $base->originId . '.' . $field,
                sourceOrigins: $base->sourceOrigins,
                networkOrigins: $base->networkOrigins,
                sensitivity: $base->sensitivity,
                subjectType: $base->subjectType,
                terminalPolicy: $base->terminalPolicy,
                tags: $base->tags,
            );
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-origin-tag');
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Direct Frame Executor (Multi-Output, Multi-Input, Fan-Out/Fan-In DAGs)
// =========================================================================

final class DirectFrameExecutor
{
    /**
     * @param array<string, RuntimeCapability> $capabilities
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, ProtocolNetworkDefinition> $allNetworks
     * @param array<string, mixed> $contextMeta
     * @return array<string, mixed>
     */
    public static function execute(
        BoundRoute $route,
        array $capabilities,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        array $allNetworks,
        #[\SensitiveParameter] array $contextMeta = [],
    ): array {
        if ($route->nodes === []) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'empty-bound-route');
        }

        $ctx = new RouteRuntimeContext($route->network, $route->policy, $allNetworks, $contextMeta);
        /** @var array<string, array<string, mixed>> $frame */
        $frame = [];

        foreach ($route->nodes as $node) {
            $capId = $node['cap'];
            $cap = $capabilities[$capId]
                ?? throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-capability');

            $resolvedIn = [];
            foreach ($node['in'] as $port => $origin) {
                $resolvedIn[$port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams);
            }
            $resolvedParams = [];
            foreach ($node['param'] as $port => $origin) {
                $resolvedParams[$port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams);
            }

            try {
                $handler = $cap->handler;
                $rawOut = $handler($resolvedIn, $resolvedParams, $wiring, $ctx);
            } catch (CoreException $e) {
                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(
                    $cap->ownership === 'delegated' ? CoreFailureReason::PROVIDER_FAILURE : CoreFailureReason::INTERNAL_FAILURE,
                );
            }

            if (!is_array($rawOut)) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'invalid-step-output-map');
            }

            $validator = $cap->outputValidator;
            $stepFrame = [];
            foreach ($cap->outputPorts as $outPort) {
                if (!array_key_exists($outPort, $rawOut)) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'missing-step-output-port');
                }
                try {
                    $stepFrame[$outPort] = $validator($outPort, $rawOut[$outPort]);
                } catch (CoreException $e) {
                    throw new CoreException($e->reason, $e->detailCode);
                } catch (\Throwable) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
            }
            $frame[$node['key']] = $stepFrame;
        }

        $exported = [];
        foreach ($route->outputs as $port => $origin) {
            $exported[$port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams);
        }
        return $exported;
    }

    /**
     * @param array<int, mixed> $origin
     * @param array<string, array<string, mixed>> $frame
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     */
    private static function readOrigin(
        array $origin,
        #[\SensitiveParameter] array $frame,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
    ): mixed {
        $tag = $origin[0];
        if ($tag === 2) {
            $key = $origin[1];
            $port = $origin[2];
            if (!isset($frame[$key]) || !array_key_exists($port, $frame[$key])) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'uninitialized-frame-slot');
            }
            return $frame[$key][$port];
        }
        if ($tag === 0) {
            $port = $origin[1];
            if (!array_key_exists($port, $rootInputs)) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-root-input');
            }
            return $rootInputs[$port];
        }
        if ($tag === 1) {
            $port = $origin[1];
            if (!array_key_exists($port, $rootParams)) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-root-param');
            }
            return $rootParams[$port];
        }
        if ($tag === 3) {
            $base = self::readOrigin($origin[1], $frame, $rootInputs, $rootParams);
            if (!$base instanceof FieldProjectable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'non-projectable-value');
            }
            return $base->projectField((string) $origin[2]);
        }
        throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
    }
}

// =========================================================================
// Sealed Protocol Assembly (Memory-Disciplined Setup, Zero @internal Backdoors)
// =========================================================================

final readonly class ProtocolAssembly
{
    public string $protocolId;
    public string $revisionId;
    public SecurityTier $maxSecurityTier;
    public string $catalogueDigest;
    /** @var list<string> */
    private array $routeKeys;

    /**
     * @param array<string, ProtocolNetworkDefinition> $networksById
     * @param array<string, RuntimeCapability> $capabilities
     * @param array<string, BoundRoute> $routes
     */
    private function __construct(
        string $protocolId,
        string $revisionId,
        SecurityTier $maxSecurityTier,
        string $catalogueDigest,
        private ?string $preludeLabel,
        private array $networksById,
        private array $capabilities,
        private array $routes,
        private GenericProviderWiring $wiring,
    ) {
        $this->protocolId = $protocolId;
        $this->revisionId = $revisionId;
        $this->maxSecurityTier = $maxSecurityTier;
        $this->catalogueDigest = $catalogueDigest;
        $this->routeKeys = array_keys($routes);
    }

    public static function fromPack(
        ProtocolPack $pack,
        GenericProviderWiring $wiring,
        ?AssemblyLimits $limits = null,
    ): self {
        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();
        $wiring->assertExactContracts($pack->requiredProviderContracts);

        if ($pack->routeSpecs === [] || !array_is_list($pack->routeSpecs)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'routes-not-nonempty-list');
        }

        $catalogue = VerifiedFlowCatalogue::fromPack($pack, $effectiveLimits);

        $boundRoutes = [];
        $verifiedSubCache = [];
        $verifiedTemplateCache = [];
        $totalNodesBudget = 0;
        $usedCaps = [];

        foreach ($pack->routeSpecs as $spec) {
            if (!$spec instanceof RouteSpec) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-spec');
            }
            $routeKey = $spec->routeKey();
            if (isset($boundRoutes[$routeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-route');
            }
            $bound = BoundRoute::fromVerifiedCatalogue(
                $catalogue,
                $spec,
                $wiring,
                $effectiveLimits,
                $totalNodesBudget,
                $verifiedSubCache,
                $verifiedTemplateCache,
            );
            foreach ($bound->nodes as $node) {
                $usedCaps[$node['cap']] = true;
            }
            $boundRoutes[$routeKey] = $bound;
        }

        // Retain ONLY lean runtime capability entries (dropping setup-only port maps & lineageTransfer!).
        $runtimeCaps = [];
        foreach ($usedCaps as $capId => $_) {
            $runtimeCaps[$capId] = $pack->capabilities[$capId]->toRuntimeCapability();
        }

        $protocolId = $pack->protocolId;
        $revisionId = $pack->revisionId;
        $maxSecurityTier = $pack->maxSecurityTier;
        $preludeLabel = $pack->preludeLabel;
        $catalogueDigest = $catalogue->catalogueDigest;
        $networksById = $catalogue->networksById;

        // Release ALL setup-only structures before finalizing assembly!
        unset($catalogue, $verifiedSubCache, $verifiedTemplateCache, $usedCaps);

        return new self(
            $protocolId,
            $revisionId,
            $maxSecurityTier,
            $catalogueDigest,
            $preludeLabel,
            $networksById,
            $runtimeCaps,
            $boundRoutes,
            $wiring,
        );
    }

    /**
     * Public execution boundary (F3-safe).
     * Accepts network identifier string OR ProtocolNetworkDefinition (checked for exact semantic equivalence).
     */
    public function execute(
        mixed $network,
        mixed $policy,
        #[\SensitiveParameter] mixed $request,
    ): mixed {
        if ($network instanceof ProtocolNetworkDefinition) {
            $boundNet = $this->networksById[$network->identifier]
                ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-network');
            if ($boundNet !== $network && !$boundNet->semanticallyEquals($network)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'conflicting-network-definition');
            }
            $netId = $boundNet->identifier;
        } elseif (is_string($network) && $network !== '') {
            $boundNet = $this->networksById[$network]
                ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-network');
            $netId = $boundNet->identifier;
        } else {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-network');
        }

        if (!is_string($policy) || $policy === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-policy');
        }

        $routeKey = $netId . '/' . $policy;
        $route = $this->routes[$routeKey]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-route');

        $contextMeta = [];
        if ($route->entryAdapter !== null) {
            try {
                $entryAdapter = $route->entryAdapter;
                $adapted = $entryAdapter($boundNet, $policy, $request, $this->networksById);
            } catch (CoreException $e) {
                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            if (!is_array($adapted) || !isset($adapted['rootInputs']) || !is_array($adapted['rootInputs'])) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-entry-adapter-output');
            }
            $rootInputs = $adapted['rootInputs'];
            $rootParams = isset($adapted['rootParams']) && is_array($adapted['rootParams'])
                ? $adapted['rootParams']
                : ['network' => $boundNet];
            if (isset($adapted['contextMeta']) && is_array($adapted['contextMeta'])) {
                $contextMeta = $adapted['contextMeta'];
            }
        } else {
            if (!is_array($request)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'request-not-array');
            }
            $rootInputs = $request;
            $rootParams = ['network' => $boundNet];
        }

        $exports = DirectFrameExecutor::execute(
            $route,
            $this->capabilities,
            $rootInputs,
            $rootParams,
            $this->wiring,
            $this->networksById,
            $contextMeta,
        );

        if ($route->resultAdapter !== null) {
            try {
                $resultAdapter = $route->resultAdapter;
                return $resultAdapter($exports, $boundNet, $policy, $contextMeta);
            } catch (CoreException $e) {
                throw new CoreException($e->reason, $e->detailCode);
            } catch (\Throwable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
        }

        return $exports;
    }

    /** @return list<string> Detached list of supported route keys */
    public function supportedRoutes(): array
    {
        $out = [];
        foreach ($this->routeKeys as $k) {
            $out[] = '' . $k;
        }
        return $out;
    }

    /** Single-source-of-truth 2A detached readonly inspection DTO for the whole assembly. */
    public function inspect(): AssemblyInspectionView
    {
        $providerBindings = $this->wiring->contractLabels();
        $routeViews = [];
        foreach ($this->routes as $routeKey => $route) {
            $routeViews['' . $routeKey] = $this->buildRouteView($route, $providerBindings);
        }
        return new AssemblyInspectionView(
            '' . $this->protocolId,
            '' . $this->revisionId,
            $this->maxSecurityTier->name,
            '' . $this->catalogueDigest,
            $this->preludeLabel !== null ? ('' . $this->preludeLabel) : null,
            $this->supportedRoutes(),
            $providerBindings,
            $routeViews,
        );
    }

    /** Single-source-of-truth 2A detached readonly inspection DTO for a single route (F3-safe). */
    public function inspectRoute(mixed $routeKey): RouteInspectionView
    {
        if (!is_string($routeKey) || $routeKey === '') {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-route-key');
        }
        $route = $this->routes[$routeKey]
            ?? throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-route');
        return $this->buildRouteView($route, $this->wiring->contractLabels());
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    // ---------------------------------------------------------------------
    // Private Inspection Helpers
    // ---------------------------------------------------------------------

    /** @param array<string, string> $providerBindings */
    private function buildRouteView(BoundRoute $route, array $providerBindings): RouteInspectionView
    {
        $steps = [];
        foreach ($route->nodes as $node) {
            $cap = $this->capabilities[$node['cap']];
            $stepLabels = [];
            foreach ($cap->providerContracts as $contractName) {
                $stepLabels['' . $contractName] = '' . ($providerBindings[$contractName] ?? 'unbound');
            }
            $inView = [];
            foreach ($node['in'] as $port => $origin) {
                $inView['' . $port] = self::describeOrigin($origin);
            }
            $paramView = [];
            foreach ($node['param'] as $port => $origin) {
                $paramView['' . $port] = self::describeOrigin($origin);
            }
            $outPorts = [];
            foreach ($cap->outputPorts as $outPort) {
                $outPorts[] = '' . $outPort;
            }
            $atCopy = [];
            foreach ($node['at'] as $seg) {
                $atCopy[] = '' . $seg;
            }
            $contractsCopy = [];
            foreach ($cap->providerContracts as $c) {
                $contractsCopy[] = '' . $c;
            }
            $steps[] = new StepInspectionView(
                $atCopy,
                '' . $cap->id,
                $cap->ownership,
                $cap->securityTierName,
                $cap->clearsSensitivity,
                $contractsCopy,
                $stepLabels,
                $inView,
                $paramView,
                $outPorts,
            );
        }

        $outView = [];
        foreach ($route->outputs as $port => $origin) {
            $outView['' . $port] = self::describeOrigin($origin);
        }

        return new RouteInspectionView(
            '' . $route->routeKey,
            '' . $route->network->identifier,
            '' . $route->policy,
            '' . $route->bodyContract,
            '' . $route->rootFlow,
            count($steps),
            $steps,
            $outView,
        );
    }

    /** @param array<int, mixed> $origin */
    private static function describeOrigin(array $origin): array
    {
        return match ($origin[0]) {
            0 => ['kind' => 'input', 'port' => '' . $origin[1]],
            1 => ['kind' => 'parameter', 'port' => '' . $origin[1]],
            2 => ['kind' => 'output', 'at' => explode("\0", (string) $origin[1]), 'port' => '' . $origin[2]],
            3 => ['kind' => 'field', 'from' => self::describeOrigin($origin[1]), 'field' => '' . $origin[2]],
            default => ['kind' => 'unknown'],
        };
    }
}
