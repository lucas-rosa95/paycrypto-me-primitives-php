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
 * Closed, bounded, validated setup diagnostic DTO (Issue #48 Finding 1).
 * - Populated lazily ONLY on setup-time INVALID_DEFINITION failures (structurally null on runtime errors).
 * - Rejects unvalidated identifiers, oversized strings (> 64 B), control characters / CRLF, and unknown fields
 *   before storing them, preventing accidental secret echo or log injection.
 */
final readonly class SetupDiagnostic
{
    public const MAX_ID_BYTES = 64;
    public const MAX_OCCURRENCE_SEGMENTS = 16;
    public const MAX_ORDINAL = 65535;
    public const ALLOWED_FIELDS = [
        'id' => true,
        'contract' => true,
        'inputs' => true,
        'parameters' => true,
        'outputs' => true,
        'steps' => true,
        'target' => true,
        'set' => true,
        'at' => true,
        'composition' => true,
        'root' => true,
        'targets' => true,
        'limits' => true,
    ];

    /** @param ?list<string> $occurrencePath */
    private function __construct(
        public string $code,
        public ?string $compositionId,
        public ?string $field,
        public ?int $entryIndex,
        public ?int $duplicateEntryIndex,
        public ?int $stepOrdinal,
        public ?array $occurrencePath,
        public ?string $bindingSetId,
        public ?string $rootCompositionId,
    ) {}

    public static function create(
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] ?string $compositionId = null,
        #[\SensitiveParameter] ?string $field = null,
        ?int $entryIndex = null,
        ?int $duplicateEntryIndex = null,
        ?int $stepOrdinal = null,
        #[\SensitiveParameter] ?array $occurrencePath = null,
        #[\SensitiveParameter] ?string $bindingSetId = null,
        #[\SensitiveParameter] ?string $rootCompositionId = null,
    ): self {
        $safeCode = preg_match('/\A[a-z0-9._:-]{1,64}\z/', $code) === 1 ? $code : 'invalid-definition';
        $safeField = ($field !== null && isset(self::ALLOWED_FIELDS[$field])) ? $field : null;
        $safeEntry = ($entryIndex !== null && $entryIndex >= 1 && $entryIndex <= self::MAX_ORDINAL) ? $entryIndex : null;
        $safeDupEntry = ($duplicateEntryIndex !== null && $duplicateEntryIndex >= 1 && $duplicateEntryIndex <= self::MAX_ORDINAL) ? $duplicateEntryIndex : null;
        $safeStep = ($stepOrdinal !== null && $stepOrdinal >= 1 && $stepOrdinal <= self::MAX_ORDINAL) ? $stepOrdinal : null;

        $safeOcc = null;
        if ($occurrencePath !== null && array_is_list($occurrencePath) && count($occurrencePath) > 0 && count($occurrencePath) <= self::MAX_OCCURRENCE_SEGMENTS) {
            $cleanOcc = [];
            $allValid = true;
            foreach ($occurrencePath as $seg) {
                $s = is_string($seg) ? self::safeIdentifier($seg) : null;
                if ($s === null) {
                    $allValid = false;
                    break;
                }
                $cleanOcc[] = $s;
            }
            if ($allValid) {
                $safeOcc = $cleanOcc;
            }
        }

        return new self(
            $safeCode,
            self::safeIdentifier($compositionId),
            $safeField,
            $safeEntry,
            $safeDupEntry,
            $safeStep,
            $safeOcc,
            self::safeIdentifier($bindingSetId),
            self::safeIdentifier($rootCompositionId),
        );
    }

    private static function safeIdentifier(#[\SensitiveParameter] ?string $val): ?string
    {
        if ($val === null || $val === '' || strlen($val) > self::MAX_ID_BYTES) {
            return null;
        }
        return preg_match(IDENTIFIER_PATTERN, $val) === 1 ? $val : null;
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
 * Protocol-agnostic core exception.
 * - Fixed safe message ($reason->value), code 0, previous = null.
 * - Never embeds sensitive values or vendor exception messages.
 * - Optional safe ASCII slug $detailCode carries setup or protocol-internal diagnostic codes.
 * - Optional closed $setupDiagnostic is structurally null for every non-INVALID_DEFINITION reason.
 */
final class CoreException extends \RuntimeException
{
    public readonly ?string $detailCode;
    public readonly ?SetupDiagnostic $setupDiagnostic;

    public function __construct(
        public readonly CoreFailureReason $reason,
        ?string $detailCode = null,
        #[\SensitiveParameter] ?SetupDiagnostic $setupDiagnostic = null,
    ) {
        if ($detailCode !== null && preg_match('/\A[a-z0-9._:-]{1,64}\z/', $detailCode) === 1) {
            $this->detailCode = $detailCode;
        } else {
            $this->detailCode = null;
        }
        $this->setupDiagnostic = ($reason === CoreFailureReason::INVALID_DEFINITION) ? $setupDiagnostic : null;
        parent::__construct($reason->value, 0, null);
    }
}

enum ProviderBoundaryKind: string
{
    case INPUT_ADMITTING = 'input-admitting';
    case INTERNAL_STAGE = 'internal-stage';
}

/**
 * Policy P3 unified provider boundary: every delegated provider call is wrapped by exactly one
 * boundary kind. Allowed adapter-normalized reasons are preserved (fresh exception, no detail,
 * no previous/foreign stack frames); everything else becomes PROVIDER_FAILURE.
 */
final class ProviderBoundary
{
    /** @var array<string, array<string, true>> */
    private const ALLOWED = [
        'input-admitting' => [
            'malformed_input' => true,
            'environment_failure' => true,
            'provider_failure' => true,
        ],
        'internal-stage' => [
            'environment_failure' => true,
            'provider_failure' => true,
        ],
    ];

    /**
     * @template T
     * @param callable(): T $call
     * @return T
     */
    public static function call(ProviderBoundaryKind $kind, #[\SensitiveParameter] callable $call): mixed
    {
        try {
            return $call();
        } catch (CoreException $e) {
            $reason = isset(self::ALLOWED[$kind->value][$e->reason->value])
                ? $e->reason
                : CoreFailureReason::PROVIDER_FAILURE;
            throw new CoreException($reason);
        } catch (\Throwable) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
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
    return $value;
}

function validateNonEmptyString(#[\SensitiveParameter] mixed $value, CoreFailureReason $reason = CoreFailureReason::MALFORMED_INPUT, ?string $detail = null): string
{
    if (!is_string($value) || $value === '') {
        throw new CoreException($reason, $detail);
    }
    return $value;
}

/**
 * Validates either a \Closure or an immutable static method callable [class-string, methodName].
 * Static method callables avoid per-instance closure allocations while staying strictly stateless.
 * Returns the original (immutable/COW) callable array when unaliased; copies only when it holds
 * PHP references so caller mutation cannot reach stored callables.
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
            /** @var array{0: class-string, 1: string} $clean */
            $clean = detachIfAliased($fn);
            return $clean;
        }
    }
    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, $detail);
}

/**
 * Deeply detaches PHP reference aliases on arrays and scalar leaves.
 * Rejects resources and closures to keep pure data records immutable.
 * Always produces an owned deep copy (cycle- and depth-guarded).
 */
function detachDataDeep(#[\SensitiveParameter] mixed $value): mixed
{
    $active = [];
    return detachDataDeepNode($value, $active, 0);
}

/**
 * @param array<string, true> $active
 */
function detachDataDeepNode(#[\SensitiveParameter] mixed $value, array &$active, int $depth): mixed
{
    if (is_array($value)) {
        if ($depth > 256) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nesting-too-deep');
        }
        $copy = [];
        foreach ($value as $k => $v) {
            $ref = \ReflectionReference::fromArrayElement($value, $k);
            $rid = null;
            if ($ref !== null) {
                $rid = $ref->getId();
                if (isset($active[$rid])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'cyclic-data');
                }
                $active[$rid] = true;
            }
            $copy[$k] = detachDataDeepNode($v, $active, $depth + 1);
            if ($rid !== null) {
                unset($active[$rid]);
            }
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

/**
 * Reference-aware immutable detachment: returns the input unchanged when no PHP `&`
 * reference exists anywhere in the subtree (preserving immutable PHP constant arrays and
 * interning), copying only aliased paths. Cycle- and depth-guarded.
 */
function detachIfAliased(#[\SensitiveParameter] mixed $value): mixed
{
    $active = [];
    $copied = false;
    return detachIfAliasedNode($value, $active, 0, $copied);
}

/**
 * @param array<string, true> $active
 */
function detachIfAliasedNode(#[\SensitiveParameter] mixed $value, array &$active, int $depth, bool &$copied): mixed
{
    if (!is_array($value)) {
        if (is_string($value) || is_int($value) || is_float($value) || is_bool($value) || $value === null) {
            $copied = false;
            return $value;
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
    }
    if ($depth > 256) {
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nesting-too-deep');
    }
    $started = false;
    $out = [];
    foreach ($value as $k => $v) {
        $ref = \ReflectionReference::fromArrayElement($value, $k);
        $rid = null;
        $childCopied = false;
        if (is_array($v)) {
            if ($ref !== null) {
                $rid = $ref->getId();
                if (isset($active[$rid])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'cyclic-data');
                }
                $active[$rid] = true;
                $clean = detachIfAliasedNode($v, $active, $depth + 1, $childCopied);
                unset($active[$rid]);
                $elemCopied = true;
            } else {
                $clean = detachIfAliasedNode($v, $active, $depth + 1, $childCopied);
                $elemCopied = $childCopied;
            }
        } elseif (is_string($v) || is_int($v) || is_float($v) || is_bool($v) || $v === null) {
            $clean = $v;
            $elemCopied = $ref !== null;
        } else {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'non-data-value');
        }
        if (!$started && $elemCopied) {
            $out = [];
            foreach ($value as $ek => $ev) {
                if ($ek === $k) {
                    break;
                }
                $out[$ek] = $ev;
            }
            $started = true;
        }
        if ($started) {
            $out[$k] = $clean;
        }
    }
    if ($started) {
        $copied = true;
        return $out;
    }
    $copied = false;
    return $value;
}

function providerLabel(object $provider): string
{
    if (property_exists($provider, 'label')) {
        $rp = new \ReflectionProperty($provider, 'label');
        if ($rp->isPublic()) {
            $val = $rp->getValue($provider);
            if (is_string($val) && $val !== '') {
                return $val;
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
            $validatedParams[$field] = detachIfAliased($normalized);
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
                $validatedMeta[$policy] = detachIfAliased($normMeta);
            } else {
                if (!is_array($rawMeta)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-policy-metadata');
                }
                $validatedMeta[$policy] = detachIfAliased($rawMeta);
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
        return detachIfAliased($this->parameterRoles);
    }

    /** @return ?array<string, mixed> */
    public function policyMetadata(string $policy): ?array
    {
        if (!array_key_exists($policy, $this->policyMetadata)) {
            return null;
        }
        return detachIfAliased($this->policyMetadata[$policy]);
    }

    /** @return array<string, array<string, mixed>> */
    public function allPolicyMetadata(): array
    {
        return detachIfAliased($this->policyMetadata);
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
    /** @var array<string, bool> */
    private array $facilities;

    /** @param mixed $facilities array<string, bool> validated & rebuilt to drop PHP reference aliases */
    public function __construct(#[\SensitiveParameter] mixed $facilities = [])
    {
        if (!is_array($facilities)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-environment-facilities');
        }
        $clean = [];
        foreach ($facilities as $name => $ok) {
            if (!is_string($name) || $name === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-environment-facility');
            }
            if (!is_bool($ok)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-environment-facility');
            }
            $clean[$name] = $ok;
        }
        $this->facilities = $clean;
    }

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
            $labels[$contract] = providerLabel($provider);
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
        $this->sourceOrigins = detachIfAliased($sourceOrigins);
        $this->networkOrigins = detachIfAliased($networkOrigins);
        $this->tags = detachIfAliased($tags);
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
        $this->meta = detachIfAliased($meta);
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
     * @param list<string> $inputPorts
     * @param list<string> $paramPorts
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
        public array $inputPorts,
        public array $paramPorts,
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

/**
 * Validates an already-canonical port => list<semanticType> map of true flags without rebuilding it.
 * Returns the original map (still to be reference-detached by caller) or null when legacy normalization is required.
 *
 * @param array<string, mixed> $map
 * @return ?array<string, mixed>
 */
function canonicalAllowedTypeMap(array $map): ?array
{
    foreach ($map as $allowed) {
        if (!is_array($allowed) || $allowed === []) {
            return null;
        }
        foreach ($allowed as $type => $flag) {
            if ($flag !== true || !is_string($type)) {
                return null;
            }
        }
    }
    foreach ($map as $port => $allowed) {
        validateIdentifier($port, 'invalid-port-name');
        foreach ($allowed as $type => $flag) {
            validateIdentifier($type, 'invalid-semantic-type');
        }
    }
    return $map;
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

        foreach ($providerContracts as $c) {
            validateNonEmptyString($c, CoreFailureReason::INVALID_DEFINITION, 'invalid-provider-contract');
        }
        if (array_is_list($providerContracts)) {
            $this->providerContracts = detachIfAliased($providerContracts);
        } else {
            $cleanContracts = [];
            foreach ($providerContracts as $c) {
                $cleanContracts[] = $c;
            }
            $this->providerContracts = $cleanContracts;
        }

        $canonicalInputs = canonicalAllowedTypeMap($inputs);
        if ($canonicalInputs !== null) {
            $this->inputs = detachIfAliased($inputs);
        } else {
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
        }

        $canonicalParams = canonicalAllowedTypeMap($parameters);
        if ($canonicalParams !== null) {
            $this->parameters = detachIfAliased($parameters);
        } else {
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
        }

        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'capability-outputs-empty');
        }
        foreach ($outputs as $port => $semType) {
            validateIdentifier($port, 'invalid-port-name');
            validateIdentifier($semType, 'invalid-semantic-type');
        }
        $this->outputs = detachIfAliased($outputs);

        $cleanInTiers = [];
        foreach ($inputTiers as $port => $tier) {
            if (!isset($this->inputs[$port]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-input-tier');
            }
            $cleanInTiers[$port] = $tier;
        }
        $this->inputTiers = $cleanInTiers;

        $cleanOutTiers = [];
        foreach ($outputTiers as $port => $tier) {
            if (!isset($this->outputs[$port]) || !$tier instanceof SecurityTier) {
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
            array_keys($this->inputs),
            array_keys($this->parameters),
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
        foreach ($inputs as $p => $t) {
            validateIdentifier($p, 'invalid-port-name');
            validateIdentifier($t, 'invalid-semantic-type');
        }
        foreach ($parameters as $p => $t) {
            validateIdentifier($p, 'invalid-port-name');
            validateIdentifier($t, 'invalid-semantic-type');
        }
        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'contract-outputs-empty');
        }
        foreach ($outputs as $p => $t) {
            validateIdentifier($p, 'invalid-port-name');
            validateIdentifier($t, 'invalid-semantic-type');
        }
        $this->inputs = detachIfAliased($inputs);
        $this->parameters = detachIfAliased($parameters);
        $this->outputs = detachIfAliased($outputs);

        $cleanInTiers = [];
        foreach ($inputTiers as $p => $tier) {
            if (!isset($inputs[$p]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-input-tier');
            }
            $cleanInTiers[$p] = $tier;
        }
        $this->inputTiers = $cleanInTiers;

        $cleanOutTiers = [];
        foreach ($outputTiers as $p => $tier) {
            if (!isset($outputs[$p]) || !$tier instanceof SecurityTier) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-output-tier');
            }
            $cleanOutTiers[$p] = $tier;
        }
        $this->outputTiers = $cleanOutTiers;
        foreach ($inputRequiredSubjects as $p => $subjectType) {
            if (!is_string($p) || !isset($inputs[$p])) {
                // Preserve exact validation sequence: port identifier first, then membership.
                validateIdentifier($p, 'invalid-port-name');
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'subject-port-not-in-inputs');
            }
            validateIdentifier($p, 'invalid-port-name');
            validateIdentifier($subjectType, 'invalid-subject-type');
        }
        $this->inputRequiredSubjects = detachIfAliased($inputRequiredSubjects);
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
        $this->targets = detachIfAliased($targets);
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

        $this->projections = detachIfAliased($projections);
        $this->flows = detachIfAliased($flows);
        $this->routeSpecs = $cleanRoutes;
        $this->requiredProviderContracts = detachIfAliased($requiredProviderContracts);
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
            $cleanAt[] = $seg;
        }
        $this->at = $cleanAt;
        $this->providerContracts = detachIfAliased($providerContracts);
        $this->providerLabels = detachIfAliased($providerLabels);
        $this->inputs = detachIfAliased($inputs);
        $this->parameters = detachIfAliased($parameters);
        $this->outputs = detachIfAliased($outputs);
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
        $this->outputs = detachIfAliased($outputs);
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
            $cleanSupported[] = $rk;
        }
        $this->supportedRoutes = $cleanSupported;
        $this->providerBindings = detachIfAliased($providerBindings);
        $routeMap = [];
        foreach ($routes as $rk => $routeView) {
            if (!is_string($rk) || $rk === '' || !$routeView instanceof RouteInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-inspection-view');
            }
            $routeMap[$rk] = $routeView;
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

        // 3. Validate & hash flows ONCE in declaration order, retaining the already-detached raw flow arrays.
        $indexedFlows = [];
        $digestCtx = hash_init('sha256');
        hash_update($digestCtx, $pack->protocolId . "\0" . $pack->revisionId . "\0");
        foreach ($pack->flows as $flowIdx => $rawFlow) {
            $entryOrdinal = $flowIdx + 1;
            $flow = self::validateFlow($rawFlow, $pack->contracts, $effectiveLimits->maxStepsPerFlow, $entryOrdinal);
            $id = $flow['id'];
            if (isset($indexedFlows[$id])) {
                // Collision-only linear scan for first 1-based entry index (zero happy-path cost).
                $firstIdx = array_search($id, array_keys($indexedFlows), true);
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'duplicate-flow',
                    SetupDiagnostic::create(
                        code: 'duplicate-flow',
                        compositionId: $id,
                        field: 'id',
                        entryIndex: is_int($firstIdx) ? $firstIdx + 1 : 1,
                        duplicateEntryIndex: $entryOrdinal,
                    ),
                );
            }
            $indexedFlows[$id] = $flow;
            self::hashFlow($digestCtx, $flow);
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
     * Validates a raw C2 flow declaration in exact parse order without materializing a duplicate
     * normalized flow tree; returns the validated raw flow array (already reference-detached by ProtocolPack).
     *
     * @param array<string, ContractSpec> $contracts
     * @return array<string, mixed>
     */
    private static function validateFlow(mixed $rawFlow, array $contracts, int $maxSteps, int $entryOrdinal = 1): array
    {
        if (!is_array($rawFlow)) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'flow-not-array',
                SetupDiagnostic::create(code: 'flow-not-array', entryIndex: $entryOrdinal),
            );
        }
        $rawId = $rawFlow['id'] ?? null;
        try {
            $flowId = validateIdentifier($rawId, 'invalid-flow-id');
        } catch (CoreException) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'invalid-flow-id',
                SetupDiagnostic::create(
                    code: 'invalid-flow-id',
                    compositionId: is_string($rawId) ? $rawId : null,
                    field: 'id',
                    entryIndex: $entryOrdinal,
                ),
            );
        }
        $contractId = validateIdentifier($rawFlow['contract'] ?? null, 'invalid-contract-id');
        if (!isset($contracts[$contractId])) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'unknown-contract',
                SetupDiagnostic::create(code: 'unknown-contract', compositionId: $flowId, field: 'contract', entryIndex: $entryOrdinal),
            );
        }
        $steps = $rawFlow['steps'] ?? null;
        if (!is_array($steps) || !array_is_list($steps)) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'steps-not-list',
                SetupDiagnostic::create(code: 'steps-not-list', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        if (count($steps) > $maxSteps) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'resource-limit-exceeded',
                SetupDiagnostic::create(code: 'resource-limit-exceeded', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        $seenSteps = [];
        foreach ($steps as $stepIdx => $rawStep) {
            $stepOrdinal = $stepIdx + 1;
            if (!is_array($rawStep)) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'step-not-array',
                    SetupDiagnostic::create(code: 'step-not-array', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            if (!array_key_exists('inputs', $rawStep) || !is_array($rawStep['inputs'])
                || !array_key_exists('parameters', $rawStep) || !is_array($rawStep['parameters'])
            ) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'invalid-step-bindings',
                    SetupDiagnostic::create(code: 'invalid-step-bindings', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            $stepId = validateIdentifier($rawStep['id'] ?? null, 'invalid-step-id');
            if (isset($seenSteps[$stepId])) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'duplicate-step',
                    SetupDiagnostic::create(code: 'duplicate-step', compositionId: $flowId, field: 'id', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            $seenSteps[$stepId] = true;

            $kinds = 0;
            foreach (['capability', 'composition', 'intent'] as $k) {
                if (array_key_exists($k, $rawStep)) {
                    ++$kinds;
                    validateIdentifier($rawStep[$k], 'invalid-step-target');
                }
            }
            if ($kinds !== 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            self::validateBindings($rawStep['inputs']);
            self::validateBindings($rawStep['parameters']);
        }

        $outputs = $rawFlow['outputs'] ?? null;
        self::validateBindings($outputs);
        if ($outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flow-outputs-empty');
        }

        return $rawFlow;
    }

    private static function validateBindings(mixed $raw): void
    {
        if (!is_array($raw)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'bindings-not-array');
        }
        if ($raw === []) {
            return;
        }
        if (array_is_list($raw)) {
            $seen = [];
            foreach ($raw as $entry) {
                if (!is_array($entry) || count($entry) !== 1) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-binding-entry');
                }
                $port = array_key_first($entry);
                $pName = validateIdentifier($port, 'invalid-port-name');
                if (isset($seen[$pName])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-port-binding');
                }
                $seen[$pName] = true;
                self::validateRefKind($entry[$port]);
            }
        } else {
            foreach ($raw as $port => $ref) {
                validateIdentifier($port, 'invalid-port-name');
                self::validateRefKind($ref);
            }
        }
    }

    private static function validateRefKind(mixed $ref): string
    {
        if (!is_array($ref)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-source-ref');
        }
        if (isset($ref['input']) && count($ref) === 1) {
            validateIdentifier($ref['input'], 'invalid-port-name');
            return 'input';
        }
        if (isset($ref['parameter']) && count($ref) === 1) {
            validateIdentifier($ref['parameter'], 'invalid-port-name');
            return 'parameter';
        }
        if (isset($ref['step'], $ref['output']) && count($ref) === 2) {
            validateIdentifier($ref['step'], 'invalid-step-id');
            validateIdentifier($ref['output'], 'invalid-port-name');
            return 'output';
        }
        if (isset($ref['from'], $ref['field']) && count($ref) === 2) {
            $innerKind = self::validateRefKind($ref['from']);
            if ($innerKind === 'field') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nested-projection');
            }
            validateIdentifier($ref['field'], 'invalid-field-name');
            return 'field';
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-shape');
    }

    /** @param array<string, mixed> $flow */
    private static function hashFlow(\HashContext $ctx, array $flow): void
    {
        $steps = $flow['steps'];
        $outputs = $flow['outputs'];
        hash_update($ctx, "F\0" . $flow['id'] . "\0" . $flow['contract'] . "\0" . count($steps) . "\0" . count($outputs) . "\0");
        foreach ($steps as $step) {
            if (isset($step['capability'])) {
                $kind = 'capability';
            } elseif (isset($step['composition'])) {
                $kind = 'composition';
            } else {
                $kind = 'intent';
            }
            $target = $step[$kind];
            $inputs = $step['inputs'];
            $params = $step['parameters'];
            hash_update($ctx, "S\0" . $step['id'] . "\0" . $kind . "\0" . $target . "\0" . count($inputs) . "\0" . count($params) . "\0");
            self::hashBindings($ctx, 'I', $inputs);
            self::hashBindings($ctx, 'P', $params);
        }
        self::hashBindings($ctx, 'O', $outputs);
    }

    /** @param array<string, mixed> $raw */
    private static function hashBindings(\HashContext $ctx, string $prefix, array $raw): void
    {
        if ($raw === []) {
            return;
        }
        if (array_is_list($raw)) {
            foreach ($raw as $entry) {
                $port = array_key_first($entry);
                hash_update($ctx, $prefix . "\0" . $port . "\0");
                self::hashRawRef($ctx, $entry[$port]);
            }
            return;
        }
        foreach ($raw as $port => $ref) {
            hash_update($ctx, $prefix . "\0" . $port . "\0");
            self::hashRawRef($ctx, $ref);
        }
    }

    /** @param array<string, mixed> $ref */
    private static function hashRawRef(\HashContext $ctx, array $ref): void
    {
        if (isset($ref['input']) && count($ref) === 1) {
            hash_update($ctx, "input\0" . $ref['input'] . "\0");
            return;
        }
        if (isset($ref['parameter']) && count($ref) === 1) {
            hash_update($ctx, "parameter\0" . $ref['parameter'] . "\0");
            return;
        }
        if (isset($ref['step'], $ref['output']) && count($ref) === 2) {
            hash_update($ctx, "output\0" . $ref['step'] . "\0" . $ref['output'] . "\0");
            return;
        }
        if (isset($ref['from'], $ref['field']) && count($ref) === 2) {
            hash_update($ctx, "field\0");
            self::hashRawRef($ctx, $ref['from']);
            hash_update($ctx, $ref['field'] . "\0");
            return;
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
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
            $rootInOrigins[$p] = 'i' . $p;
        }
        $rootParamOrigins = [];
        foreach ($rootContract->parameters as $p => $_t) {
            $rootParamOrigins[$p] = 'p' . $p;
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
                $subInOrigins[$p] = 'i' . $p;
            }
            $subParamOrigins = [];
            foreach ($subContract->parameters as $p => $_t) {
                $subParamOrigins[$p] = 'p' . $p;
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
            $desc = $pack->capabilities[$node[1]];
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
            if (!is_array($step)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            if (array_key_exists('kind', $step)) {
                if (!is_string($step['kind'])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
                }
                $kind = $step['kind'];
                $target = $step['target'] ?? null;
            } else {
                if (isset($step['capability']) && is_string($step['capability'])) {
                    $kind = 'capability';
                    $target = $step['capability'];
                } elseif (isset($step['composition']) && is_string($step['composition'])) {
                    $kind = 'composition';
                    $target = $step['composition'];
                } elseif (isset($step['intent']) && is_string($step['intent'])) {
                    $kind = 'intent';
                    $target = $step['intent'];
                } else {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
                }
            }
            if ($kind === 'capability') {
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
            if ($kind === 'intent') {
                $pKey = implode("\0", $childAt);
                if (!isset($bindings[$pKey])) {
                    throw new CoreException(
                        CoreFailureReason::INVALID_DEFINITION,
                        'missing-occurrence-binding',
                        SetupDiagnostic::create(
                            code: 'missing-occurrence-binding',
                            compositionId: $flowId,
                            field: 'at',
                            occurrencePath: $childAt,
                        ),
                    );
                }
                $childId = $bindings[$pKey];
            } elseif ($kind === 'composition' && isset($target) && is_string($target)) {
                $childId = $target;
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
     * @param list<array{0: string, 1: string, 2: array<string, string>, 3: array<string, string>}> $nodes
     * @param array<string, true> $reachedSubs
     * @param list<string> $at
     * @param array<string, array<int, mixed>> $inOrigins
     * @param array<string, array<int, mixed>> $paramOrigins
     * @param array<string, true> $stack
     * @return array<string, string>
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

        /** @var array<string, array<string, string>> $earlier */
        $earlier = [];

        foreach ($flow['steps'] as $step) {
            $stepId = $step['id'];
            if (isset($step['capability'])) {
                $kind = 'capability';
                $target = $step['capability'];
            } elseif (isset($step['composition'])) {
                $kind = 'composition';
                $target = $step['composition'];
            } else {
                $kind = 'intent';
                $target = $step['intent'];
            }
            $pos = [...$at, $stepId];

            if ($kind === 'capability') {
                $desc = $capabilities[$target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
                $boundIn = self::resolveRawPortBindingList($step['inputs'], array_keys($desc->inputs), $inOrigins, $paramOrigins, $earlier);
                $boundParams = self::resolveRawPortBindingList($step['parameters'], array_keys($desc->parameters), $inOrigins, $paramOrigins, $earlier);
                $nodeKey = implode("\0", $pos);
                $nodes[] = [$nodeKey, $target, $boundIn, $boundParams];
                $stepOut = [];
                foreach (array_keys($desc->outputs) as $outPort) {
                    $stepOut[$outPort] = 'o' . $nodeKey . "\0" . $outPort;
                }
                $earlier[$stepId] = $stepOut;
                continue;
            }

            if ($kind === 'intent') {
                $pKey = implode("\0", $pos);
                if (!isset($bindings[$pKey])) {
                    throw new CoreException(
                        CoreFailureReason::INVALID_DEFINITION,
                        'missing-occurrence-binding',
                        SetupDiagnostic::create(
                            code: 'missing-occurrence-binding',
                            compositionId: $flowId,
                            field: 'at',
                            occurrencePath: $pos,
                        ),
                    );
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
            $boundIn = self::resolveRawPortBindings($step['inputs'], array_keys($childContract->inputs), $inOrigins, $paramOrigins, $earlier);
            $boundParams = self::resolveRawPortBindings($step['parameters'], array_keys($childContract->parameters), $inOrigins, $paramOrigins, $earlier);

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

        return self::resolveRawPortBindings($flow['outputs'], array_keys($contract->outputs), $inOrigins, $paramOrigins, $earlier);
    }

    /**
     * @param array<mixed> $bindings Raw C2 binding collection (assoc port => ref or list of single-entry maps)
     * @param list<string> $expectedPorts
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return array<string, string>
     */
    private static function resolveRawPortBindings(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        $lookup = self::rawBindingLookup($bindings, $expectedPorts);
        $resolved = [];
        foreach ($expectedPorts as $port) {
            if (!isset($lookup[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            }
            $resolved[$port] = self::resolveRawRefOrigin($lookup[$port], $inOrigins, $paramOrigins, $earlier);
        }
        return $resolved;
    }

    /**
     * Packed origin list aligned to expected port order (compact node representation).
     *
     * @param array<mixed> $bindings
     * @param list<string> $expectedPorts
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return list<string>
     */
    private static function resolveRawPortBindingList(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        $lookup = self::rawBindingLookup($bindings, $expectedPorts);
        $resolved = [];
        foreach ($expectedPorts as $port) {
            if (!isset($lookup[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            }
            $resolved[] = self::resolveRawRefOrigin($lookup[$port], $inOrigins, $paramOrigins, $earlier);
        }
        return $resolved;
    }

    /**
     * @param array<mixed> $bindings
     * @param list<string> $expectedPorts
     * @return array<mixed>
     */
    private static function rawBindingLookup(array $bindings, array $expectedPorts): array
    {
        if (count($bindings) !== count($expectedPorts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'port-binding-count-mismatch');
        }
        if ($bindings !== [] && array_is_list($bindings)) {
            $lookup = [];
            foreach ($bindings as $entry) {
                $port = array_key_first($entry);
                $lookup[$port] = $entry[$port];
            }
            return $lookup;
        }
        return $bindings;
    }

    /**
     * @param array<string, mixed> $ref Raw C2 reference declaration
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return string Encoded origin: i<port>, p<port>, o<nodeKey>\0<outPort>, f<base>\0<field>
     */
    private static function resolveRawRefOrigin(
        array $ref,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): string {
        if (isset($ref['input']) && count($ref) === 1) {
            return $inOrigins[$ref['input']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if (isset($ref['parameter']) && count($ref) === 1) {
            return $paramOrigins[$ref['parameter']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if (isset($ref['step'], $ref['output']) && count($ref) === 2) {
            return $earlier[$ref['step']][$ref['output']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-or-future-output');
        }
        if (isset($ref['from'], $ref['field']) && count($ref) === 2) {
            return 'f' . self::resolveRawRefOrigin($ref['from'], $inOrigins, $paramOrigins, $earlier) . "\0" . $ref['field'];
        }
        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
    }

    /**
     * Multi-input DAG lineage + SecurityTier verifier.
     *
     * @param list<array{0: string, 1: string, 2: array<string, string>, 3: array<string, string>}> $nodes
     * @param array<string, string> $exports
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
            $nodeKey = $node[0];
            if (isset($produced[$nodeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-node-path');
            }
            $desc = $capabilities[$node[1]];

            $inFacts = [];
            $inIdx = 0;
            foreach ($desc->inputs as $port => $allowedTypes) {
                $fact = self::resolveFact($node[2][$inIdx], $rootInputFacts, $rootParamFacts, $produced, $projections);
                ++$inIdx;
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
            $paramIdx = 0;
            foreach ($desc->parameters as $port => $allowedTypes) {
                $fact = self::resolveFact($node[3][$paramIdx], $rootInputFacts, $rootParamFacts, $produced, $projections);
                ++$paramIdx;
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
     * @param string $origin Encoded origin tuple
     * @param array<string, LineageFact> $rootInputs
     * @param array<string, LineageFact> $rootParams
     * @param array<string, array<string, LineageFact>> $produced
     * @param array<string, array<string, string>> $projections
     */
    private static function resolveFact(
        string $origin,
        array $rootInputs,
        array $rootParams,
        array $produced,
        array $projections,
    ): LineageFact {
        $tag = $origin[0];
        if ($tag === 'i') {
            $port = substr($origin, 1);
            return $rootInputs[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if ($tag === 'p') {
            $port = substr($origin, 1);
            return $rootParams[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            $key = substr($origin, 1, $last - 1);
            $port = substr($origin, $last + 1);
            return $produced[$key][$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-node-output');
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            $base = self::resolveFact(substr($origin, 1, $last - 1), $rootInputs, $rootParams, $produced, $projections);
            $field = substr($origin, $last + 1);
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
            $capId = $node[1];
            $cap = $capabilities[$capId]
                ?? throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-capability');

            $resolvedIn = [];
            $inIdx = 0;
            foreach ($cap->inputPorts as $port) {
                $resolvedIn[$port] = self::readOrigin($node[2][$inIdx], $frame, $rootInputs, $rootParams);
                ++$inIdx;
            }
            $resolvedParams = [];
            $paramIdx = 0;
            foreach ($cap->paramPorts as $port) {
                $resolvedParams[$port] = self::readOrigin($node[3][$paramIdx], $frame, $rootInputs, $rootParams);
                ++$paramIdx;
            }

            try {
                $handler = $cap->handler;
                $rawOut = $handler($resolvedIn, $resolvedParams, $wiring, $ctx);
            } catch (CoreException $e) {
                if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                    throw new CoreException(
                        $cap->ownership === 'delegated'
                            ? CoreFailureReason::PROVIDER_FAILURE
                            : CoreFailureReason::INTERNAL_FAILURE,
                    );
                }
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
                    if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                        throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                    }
                    throw new CoreException($e->reason, $e->detailCode);
                } catch (\Throwable) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
            }
            $frame[$node[0]] = $stepFrame;
        }

        $exported = [];
        foreach ($route->outputs as $port => $origin) {
            $exported[$port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams);
        }
        return $exported;
    }

    /**
     * @param string $origin Encoded origin tuple
     * @param array<string, array<string, mixed>> $frame
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     */
    private static function readOrigin(
        string $origin,
        #[\SensitiveParameter] array $frame,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
    ): mixed {
        $tag = $origin[0];
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            $key = substr($origin, 1, $last - 1);
            $port = substr($origin, $last + 1);
            if (!isset($frame[$key]) || !array_key_exists($port, $frame[$key])) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'uninitialized-frame-slot');
            }
            return $frame[$key][$port];
        }
        if ($tag === 'i') {
            $port = substr($origin, 1);
            if (!array_key_exists($port, $rootInputs)) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-root-input');
            }
            return $rootInputs[$port];
        }
        if ($tag === 'p') {
            $port = substr($origin, 1);
            if (!array_key_exists($port, $rootParams)) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'missing-root-param');
            }
            return $rootParams[$port];
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            $base = self::readOrigin(substr($origin, 1, $last - 1), $frame, $rootInputs, $rootParams);
            if (!$base instanceof FieldProjectable) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'non-projectable-value');
            }
            return $base->projectField(substr($origin, $last + 1));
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
                $usedCaps[$node[1]] = true;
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
                if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                    throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                }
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
                if ($e->reason === CoreFailureReason::INVALID_DEFINITION) {
                    throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
                }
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
            $out[] = $k;
        }
        return $out;
    }

    /** Single-source-of-truth 2A detached readonly inspection DTO for the whole assembly. */
    public function inspect(): AssemblyInspectionView
    {
        $providerBindings = $this->wiring->contractLabels();
        $routeViews = [];
        foreach ($this->routes as $routeKey => $route) {
            $routeViews[$routeKey] = $this->buildRouteView($route, $providerBindings);
        }
        return new AssemblyInspectionView(
            $this->protocolId,
            $this->revisionId,
            $this->maxSecurityTier->name,
            $this->catalogueDigest,
            $this->preludeLabel,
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
            $cap = $this->capabilities[$node[1]];
            $stepLabels = [];
            foreach ($cap->providerContracts as $contractName) {
                $stepLabels[$contractName] = $providerBindings[$contractName] ?? 'unbound';
            }
            $inView = [];
            $inIdx = 0;
            foreach ($cap->inputPorts as $port) {
                $inView[$port] = self::describeOrigin($node[2][$inIdx]);
                ++$inIdx;
            }
            $paramView = [];
            $paramIdx = 0;
            foreach ($cap->paramPorts as $port) {
                $paramView[$port] = self::describeOrigin($node[3][$paramIdx]);
                ++$paramIdx;
            }
            $outPorts = [];
            foreach ($cap->outputPorts as $outPort) {
                $outPorts[] = $outPort;
            }
            $atCopy = explode("\0", $node[0]);
            $contractsCopy = [];
            foreach ($cap->providerContracts as $c) {
                $contractsCopy[] = $c;
            }
            $steps[] = new StepInspectionView(
                $atCopy,
                $cap->id,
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
            $outView[$port] = self::describeOrigin($origin);
        }

        return new RouteInspectionView(
            $route->routeKey,
            $route->network->identifier,
            $route->policy,
            $route->bodyContract,
            $route->rootFlow,
            count($steps),
            $steps,
            $outView,
        );
    }

    /** @param string $origin */
    private static function describeOrigin(string $origin): array
    {
        $tag = $origin[0];
        if ($tag === 'i') {
            return ['kind' => 'input', 'port' => substr($origin, 1)];
        }
        if ($tag === 'p') {
            return ['kind' => 'parameter', 'port' => substr($origin, 1)];
        }
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            return [
                'kind' => 'output',
                'at' => explode("\0", substr($origin, 1, $last - 1)),
                'port' => substr($origin, $last + 1),
            ];
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            return [
                'kind' => 'field',
                'from' => self::describeOrigin(substr($origin, 1, $last - 1)),
                'field' => substr($origin, $last + 1),
            ];
        }
        return ['kind' => 'unknown'];
    }
}
