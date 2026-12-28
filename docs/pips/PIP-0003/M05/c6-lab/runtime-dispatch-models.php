<?php
declare(strict_types=1);

namespace M05C6Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeFieldProjection;
use M05C2Lab\ProbeOriginBuild;
use M05C2Lab\ProbeOutputOrigin;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\ProbeRootParameter;
use M05C2Lab\Rejected;
use M05C3Lab\BoundedLineageChecker;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;
use M05C5Lab\AdmittedPlanRecord;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\AuditSourceCapture;
use M05C5Lab\Base58CheckProvider;
use M05C5Lab\CapabilityDouble;
use M05C5Lab\HmacSha512Provider;
use M05C5Lab\NetworkDefinitions;
use M05C5Lab\NetworkPairedSelection;
use M05C5Lab\OwnershipRejected;
use M05C5Lab\PairedCatalogueSelector;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\ProvisioningException;
use M05C5Lab\PublicPointOperationsProvider;
use M05C5Lab\QualificationCatalogue;
use M05C5Lab\Ripemd160Provider;
use M05C5Lab\SegwitV0KeyHashEncoderProvider;
use M05C5Lab\Sha256Provider;
use M05C5Lab\ShippedCatalogues;
use const M05C5Lab\DELEGATED_CAPABILITY_CONTRACTS;
use const M05C5Lab\REQUIRED_M06_P2PKH_CONTRACTS;
use const M05C5Lab\REQUIRED_M07_CONTRACTS;
use function M05C2Lab\indexFlow;
use function M05C2Lab\resolvePlan;
use function M05C2Lab\selectedFlow;
use function M05C3Lab\semanticCatalogue;
use function M05C4Entry\bindAdmitNetworkParameter;
use function M05C4Entry\c4RouteCatalogue;
use function M05C5Lab\canonicalTargetsDigest;
use function M05C5Lab\collectOccurrenceCompositionMap;
use function M05C5Lab\encodeOccurrencePathKey;
use function M05C5Lab\exactCatalogueDigestFromIndexedFlows;
use function M05C5Lab\verifyPublicEntryDescriptorForSelections;
use function M05C5Lab\verifyReachedSubcompositionsForRoot;

require_once __DIR__ . '/../c5-lab/ownership-recovery-models.php';

// Offline M05/C6 laboratory models — Areas 1, 2, 3 (Setup & Runtime, consolidated post-agreement).
// Layered directly over agreed C2, C3, C4, and C5 machinery without modifying prior stages:
//   - Area 3: C6FailureReason, C6PrimitivesException (fixed safe message, code 0, previous = null),
//     C6PointAdditionOutcome (3.2A INTERNAL_FAILURE agreed winner vs 3.2B INVALID_CHILD control),
//     serialization guards (3.3A \BadMethodCallException agreed winner vs 3.3B C6PrimitivesException control),
//     owned-code defect normalization (3.1A INTERNAL_FAILURE agreed winner vs 3.1B raw \Error control),
//     and #[\SensitiveParameter] stack-trace redaction under zend.exception_ignore_args=0.
//   - Area 1: BoundRoutePlan (private constructor vs UncheckedRouteArrayPlan control),
//     pure connection-driven dataflow (zero $state['script'] heuristics),
//     agreed default execution mechanism:
//       1A DirectNodeFrameExecutor (single-source-of-truth associative frame over verified ProbeCapabilityNode list)
//     plus explicit comparative controls ONLY:
//       1B SlotCompiledExecutor (naive setup-time object-AST lowering into CompiledStep/CompiledBinding objects)
//       1B-Compact CompactSlotLoweringControl (fair deduplicated tuple-array lowering, zero extra PHP objects)
//       1C ClosurePipelineExecutor (setup-time compiled step closure pipeline)
//   - Area 2: Single-source-of-truth inspection views derived directly from bound assembly state:
//       2A Detached readonly DTOs (agreed winner: AssemblyInspectionView / RouteInspectionView / StepInspectionView)
//       2B Deep-detached associative arrays (comparative control: inspectAsArray() / inspectRouteAsArray())

// =========================================================================
// Area 3 — Failure Taxonomy, Outcome & Immutable Value Objects
// =========================================================================

enum C6FailureReason: string
{
    case MALFORMED_INPUT = 'malformed_input';
    case UNSUPPORTED_INTENT = 'unsupported_intent';
    case UNSUPPORTED_VERSION = 'unsupported_version';
    case INCOMPATIBLE_INTENT = 'incompatible_intent';
    case PATH_BOUNDS = 'path_bounds';
    case INVALID_CHILD = 'invalid_child';
    case INVALID_DEFINITION = 'invalid_definition';
    case ENVIRONMENT_FAILURE = 'environment_failure';
    case PROVIDER_FAILURE = 'provider_failure';
    case INTERNAL_FAILURE = 'internal_failure';
}

enum C6DefectPolicy
{
    case NORMALIZE_INTERNAL_FAILURE; // Candidate 3.1A
    case RAW_ERROR_CONTROL;          // Candidate 3.1B
}

function failureReasonFromName(
    string $name,
    C6FailureReason $fallback = C6FailureReason::INTERNAL_FAILURE,
): C6FailureReason {
    return match ($name) {
        'MALFORMED_INPUT', 'malformed_input' => C6FailureReason::MALFORMED_INPUT,
        'UNSUPPORTED_INTENT', 'unsupported_intent' => C6FailureReason::UNSUPPORTED_INTENT,
        'UNSUPPORTED_VERSION', 'unsupported_version' => C6FailureReason::UNSUPPORTED_VERSION,
        'INCOMPATIBLE_INTENT', 'incompatible_intent' => C6FailureReason::INCOMPATIBLE_INTENT,
        'PATH_BOUNDS', 'path_bounds' => C6FailureReason::PATH_BOUNDS,
        'INVALID_CHILD', 'invalid_child' => C6FailureReason::INVALID_CHILD,
        'INVALID_DEFINITION', 'invalid_definition' => C6FailureReason::INVALID_DEFINITION,
        'ENVIRONMENT_FAILURE', 'environment_failure' => C6FailureReason::ENVIRONMENT_FAILURE,
        'PROVIDER_FAILURE', 'provider_failure' => C6FailureReason::PROVIDER_FAILURE,
        'INTERNAL_FAILURE', 'internal_failure' => C6FailureReason::INTERNAL_FAILURE,
        default => $fallback,
    };
}

/**
 * Unified Primitives-owned runtime & setup exception.
 * - Fixed safe message ($reason->value), code 0, previous = null.
 * - NEVER embeds keys, chain codes, paths, or vendor text.
 * - Optional $setupDetail is populated ONLY for C2/setup INVALID_DEFINITION diagnostics.
 */
final class C6PrimitivesException extends \RuntimeException
{
    public readonly ?string $setupDetail;

    public function __construct(
        public readonly C6FailureReason $reason,
        ?string $setupDetail = null,
    ) {
        $this->setupDetail = ($reason === C6FailureReason::INVALID_DEFINITION && $setupDetail !== null)
            ? '' . $setupDetail
            : null;
        parent::__construct($reason->value, 0, null);
    }
}

/**
 * Decision 3.2: Explicit immutable point-addition outcome value object.
 * - finite(mixed): strict F3 raw-type + 33-byte 0x02/0x03 compressed shape check -> PROVIDER_FAILURE.
 * - compressedPublicKey() (Candidate 3.2A): throws INTERNAL_FAILURE if called on infinity without checking isInfinity().
 * - compressedPublicKeyAsInvalidChild() (Candidate 3.2B): throws INVALID_CHILD on infinity (comparative control).
 * - Disabled __serialize/__unserialize (Candidate 3.3A): \BadMethodCallException.
 */
final readonly class C6PointAdditionOutcome
{
    private function __construct(
        private bool $infinity,
        #[\SensitiveParameter] private ?string $compressedPublicKey,
    ) {}

    public static function finite(#[\SensitiveParameter] mixed $compressedPublicKey): self
    {
        if (!is_string($compressedPublicKey)
            || strlen($compressedPublicKey) !== 33
            || ($compressedPublicKey[0] !== "\x02" && $compressedPublicKey[0] !== "\x03")
        ) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }
        return new self(false, '' . $compressedPublicKey);
    }

    public static function confirmedInfinity(): self
    {
        return new self(true, null);
    }

    public function isInfinity(): bool
    {
        return $this->infinity;
    }

    /** Candidate 3.2A: Accessing compressed key on infinity is an owned-code defect -> INTERNAL_FAILURE. */
    public function compressedPublicKey(): string
    {
        if ($this->infinity || $this->compressedPublicKey === null) {
            throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
        }
        return $this->compressedPublicKey;
    }

    /** Candidate 3.2B (control): Accessing compressed key on infinity throws INVALID_CHILD. */
    public function compressedPublicKeyAsInvalidChild(): string
    {
        if ($this->infinity || $this->compressedPublicKey === null) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_CHILD);
        }
        return $this->compressedPublicKey;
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
 * Candidate 3.3B comparative control: disabled serialization throws C6PrimitivesException(INTERNAL_FAILURE)
 * instead of \BadMethodCallException (Candidate 3.3A).
 */
final readonly class SerializationGuardControl33B
{
    public function __construct(public string $tag = 'control-33b') {}

    public function __serialize(): array
    {
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
    }

    public function __unserialize(array $data): void
    {
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
    }
}

/**
 * Immutable public-address derivation result with detached relativePath list and 3.3A serialization guard.
 */
final readonly class C6PublicAddressResult
{
    public string $address;
    public string $network;
    public string $policy;
    /** @var non-empty-list<int> */
    public array $relativePath;

    public function __construct(
        #[\SensitiveParameter] mixed $address,
        mixed $network,
        mixed $policy,
        #[\SensitiveParameter] mixed $relativePath,
    ) {
        if (!is_string($address) || $address === ''
            || !is_string($network) || $network === ''
            || !is_string($policy) || $policy === ''
            || !is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $detachedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedPath[] = $coord;
        }
        $this->address = '' . $address;
        $this->network = '' . $network;
        $this->policy = '' . $policy;
        $this->relativePath = $detachedPath;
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
 * Immutable admitted public request carried inside the private synchronous execution frame.
 * Exposes projected field 'relativePath' so $request.relativePath executes authentically.
 */
final readonly class C6AdmittedPublicRequest
{
    public string $networkId;
    public string $policy;
    public string $extendedPublicKey;
    /** @var non-empty-list<int> */
    public array $relativePath;

    public function __construct(
        mixed $networkId,
        mixed $policy,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
    ) {
        if (!is_string($networkId) || $networkId === ''
            || !is_string($policy) || $policy === ''
            || !is_string($extendedPublicKey) || $extendedPublicKey === ''
            || !is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $detachedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedPath[] = $coord;
        }
        $this->networkId = '' . $networkId;
        $this->policy = '' . $policy;
        $this->extendedPublicKey = '' . $extendedPublicKey;
        $this->relativePath = $detachedPath;
    }

    public function field(mixed $name): mixed
    {
        if (!is_string($name)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        if ($name === 'relativePath') {
            return [...$this->relativePath];
        }
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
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
 * Immutable raw-binary extended public node carried inside the private synchronous execution frame.
 * Exposes projected field 'publicKey' so derive.node.publicKey executes authentically.
 */
final readonly class C6ExtendedPublicNode
{
    public string $version;
    public int $depth;
    public string $parentFingerprint;
    public int $childNumber;
    public string $chainCode;
    public string $publicKey;

    public function __construct(
        #[\SensitiveParameter] mixed $version,
        #[\SensitiveParameter] mixed $depth,
        #[\SensitiveParameter] mixed $parentFingerprint,
        #[\SensitiveParameter] mixed $childNumber,
        #[\SensitiveParameter] mixed $chainCode,
        #[\SensitiveParameter] mixed $publicKey,
    ) {
        if (!is_string($version) || strlen($version) !== 4
            || !is_int($depth) || $depth < 0 || $depth > 255
            || !is_string($parentFingerprint) || strlen($parentFingerprint) !== 4
            || !is_int($childNumber) || $childNumber < 0 || $childNumber > 4294967295
            || !is_string($chainCode) || strlen($chainCode) !== 32
            || !is_string($publicKey) || strlen($publicKey) !== 33
            || ($publicKey[0] !== "\x02" && $publicKey[0] !== "\x03")
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $this->version = '' . $version;
        $this->depth = $depth;
        $this->parentFingerprint = '' . $parentFingerprint;
        $this->childNumber = $childNumber;
        $this->chainCode = '' . $chainCode;
        $this->publicKey = '' . $publicKey;
    }

    public function field(mixed $name): mixed
    {
        if (!is_string($name)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        if ($name === 'publicKey') {
            return $this->publicKey;
        }
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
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
// Deterministic C6 Provider Doubles (Contract Boundary Testing Only —
// ZERO cryptographic algorithms or standardized codecs implemented)
// =========================================================================

interface C6OutcomePublicPointOperationsProvider extends PublicPointOperationsProvider
{
    public function addScalarOutcome(
        #[\SensitiveParameter] string $compressed,
        #[\SensitiveParameter] string $tweak,
    ): C6PointAdditionOutcome;
}

final class LabC6PublicPointOperationsProvider implements C6OutcomePublicPointOperationsProvider
{
    private int $addScalarCalls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-ecc',
        public readonly bool $faultOnAdmit = false,
        public readonly bool $faultOnAddScalar = false,
        public readonly int $returnInfinityOnCall = 0,
        public readonly ?string $badAdmitReturn = null,
        public readonly ?string $badAddScalarReturn = null,
        public readonly string $faultMessage = 'vendor-ecc-failure',
    ) {}

    public function admit(#[\SensitiveParameter] string $compressed): string
    {
        if ($this->faultOnAdmit) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badAdmitReturn !== null) {
            return $this->badAdmitReturn;
        }
        return $compressed;
    }

    public function addScalar(
        #[\SensitiveParameter] string $compressed,
        #[\SensitiveParameter] string $tweak,
    ): string {
        $outcome = $this->addScalarOutcome($compressed, $tweak);
        return $outcome->isInfinity() ? '' : $outcome->compressedPublicKey();
    }

    public function addScalarOutcome(
        #[\SensitiveParameter] string $compressed,
        #[\SensitiveParameter] string $tweak,
    ): C6PointAdditionOutcome {
        ++$this->addScalarCalls;
        if ($this->faultOnAddScalar) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badAddScalarReturn !== null) {
            return C6PointAdditionOutcome::finite($this->badAddScalarReturn);
        }
        if ($this->returnInfinityOnCall > 0 && $this->addScalarCalls === $this->returnInfinityOnCall) {
            return C6PointAdditionOutcome::confirmedInfinity();
        }
        // Deterministic non-cryptographic test double (uses PHP built-in sha256 strictly as fixture PRF).
        $derived = "\x02" . hash('sha256', $this->label . "\0" . $compressed . "\0" . $tweak, true);
        return C6PointAdditionOutcome::finite($derived);
    }

    public function addScalarCallCount(): int
    {
        return $this->addScalarCalls;
    }
}

final class LabC6Sha256Provider implements Sha256Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-sha256',
        public readonly int $failOnCall = 0,
        public readonly ?string $badReturn = null,
        public readonly string $faultMessage = 'vendor-sha256-failure',
    ) {}

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return hash('sha256', $this->label . "\0" . $bytes, true);
    }

    public function callCount(): int
    {
        return $this->calls;
    }
}

final class LabC6Ripemd160Provider implements Ripemd160Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-ripemd160',
        public readonly int $failOnCall = 0,
        public readonly ?string $badReturn = null,
        public readonly string $faultMessage = 'vendor-ripemd160-failure',
    ) {}

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return substr(hash('sha256', $this->label . "\0" . $bytes, true), 0, 20);
    }

    public function callCount(): int
    {
        return $this->calls;
    }
}

final class LabC6HmacSha512Provider implements HmacSha512Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-hmac512',
        public readonly int $failOnCall = 0,
        public readonly ?string $badReturn = null,
        public readonly string $faultMessage = 'vendor-hmac512-failure',
    ) {}

    public function mac(
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] string $data,
    ): string {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return hash('sha512', $this->label . "\0" . $key . "\0" . $data, true);
    }
}

final readonly class LabC6Base58CheckProvider implements Base58CheckProvider
{
    /** @param array<string, string> $decodePayloadMap */
    public function __construct(
        public string $label = 'lab-c6-b58',
        public bool $faultOnDecode = false,
        public bool $faultOnEncode = false,
        public ?string $overridePrefix = null,
        public ?string $badDecodeReturn = null,
        public ?string $badEncodeReturn = null,
        public string $faultMessage = 'vendor-base58-failure',
        public array $decodePayloadMap = [],
    ) {}

    public function decode(#[\SensitiveParameter] string $text): string
    {
        if ($this->faultOnDecode) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badDecodeReturn !== null) {
            return $this->badDecodeReturn;
        }
        if (isset($this->decodePayloadMap[$text])) {
            return $this->decodePayloadMap[$text];
        }
        return "decoded:$text";
    }

    public function encode(string $payload): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badEncodeReturn !== null) {
            return $this->badEncodeReturn;
        }
        return ($this->overridePrefix ?? 'b58:') . bin2hex($payload);
    }
}

final readonly class LabC6SegwitV0EncoderProvider implements SegwitV0KeyHashEncoderProvider
{
    public function __construct(
        public string $label = 'lab-c6-segwit',
        public bool $faultOnEncode = false,
        public ?string $overridePrefix = null,
        public ?string $badReturn = null,
        public string $faultMessage = 'vendor-segwit-failure',
    ) {}

    public function encode(string $hrp, string $program): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException($this->faultMessage);
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        $prefix = $this->overridePrefix ?? ($hrp . '1q');
        return $prefix . bin2hex($program);
    }
}

// =========================================================================
// Area 2 — Capability Ownership Metadata & Detached Inspection DTOs (2A / 2B)
// =========================================================================

/**
 * Exact ownership & contracted lower-provider metadata for every admitted capability.
 * Distinguishes direct delegated capabilities from owned capabilities that compose contracted providers.
 */
const CAPABILITY_OWNERSHIP_METADATA = [
    'extended-public-key-admission' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => ['base58check', 'public-point-operations'],
        'outputPort' => 'node',
    ],
    'ckd-public-path' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => ['hmac-sha512', 'sha256', 'ripemd160', 'public-point-operations'],
        'outputPort' => 'node',
    ],
    'sha256' => [
        'ownership' => 'delegated',
        'providerContract' => 'sha256',
        'providerContracts' => ['sha256'],
        'outputPort' => 'digest',
    ],
    'ripemd160' => [
        'ownership' => 'delegated',
        'providerContract' => 'ripemd160',
        'providerContracts' => ['ripemd160'],
        'outputPort' => 'digest',
    ],
    'p2pkh-payload' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => [],
        'outputPort' => 'payload',
    ],
    'witness-v0-keyhash-script' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => [],
        'outputPort' => 'script',
    ],
    'p2sh-payload' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => [],
        'outputPort' => 'payload',
    ],
    'base58check-encode' => [
        'ownership' => 'delegated',
        'providerContract' => 'base58check',
        'providerContracts' => ['base58check'],
        'outputPort' => 'address',
    ],
    'segwit-v0-keyhash-encode' => [
        'ownership' => 'delegated',
        'providerContract' => 'segwit-v0-keyhash-encoder',
        'providerContracts' => ['segwit-v0-keyhash-encoder'],
        'outputPort' => 'address',
    ],
    'public-address-result' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => [],
        'outputPort' => 'result',
    ],
    'make-result' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => [],
        'outputPort' => 'result',
    ],
    'second-result-fixture' => [
        'ownership' => 'owned',
        'providerContract' => null,
        'providerContracts' => [],
        'outputPort' => 'result',
    ],
];

/** Extracts an immutable scalar provider label string — NEVER exposes a live provider object or private/protected state. */
function providerLabel(object $provider): string
{
    $class = get_class($provider);
    $publicProps = get_object_vars($provider);
    if (isset($publicProps['label']) && is_string($publicProps['label']) && $publicProps['label'] !== '') {
        return $class . '#' . $publicProps['label'];
    }
    return $class;
}

/**
 * Deeply detaches a scalar/array tree by rebuilding every nested array by value,
 * stripping any PHP `&` reference slots from caller-supplied arrays and rejecting
 * objects or resources (including closed resources) with MALFORMED_INPUT.
 *
 * @param array<int|string, mixed> $input
 * @return array<int|string, mixed>
 */
function detachArrayDeep(#[\SensitiveParameter] array $input): array
{
    $out = [];
    foreach ($input as $k => $v) {
        if (is_array($v)) {
            $out[$k] = detachArrayDeep($v);
        } elseif ($v === null || is_scalar($v)) {
            $out[$k] = $v;
        } else {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
    }
    return $out;
}

/**
 * Validates and deeply detaches a readonly C2 resolved origin object.
 * - ProbeRootInput: requires non-empty NUL-free port and rebuilds by value.
 * - ProbeRootParameter: requires non-empty NUL-free port & context and rebuilds by value.
 * - ProbeOutputOrigin: validates non-empty list of non-empty strings without '/' or NUL and non-empty
 *   NUL-free port, rebuilding the path by value (stripping `&`-aliases and rejecting nested objects/resources/arrays).
 * - ProbeFieldProjection: requires $allowFieldProjection === true (rejecting nested projections),
 *   non-empty NUL-free field, and recursively validates & rebuilds $from with $allowFieldProjection = false.
 * Returns null if $value is not one of the four C2 origin classes.
 */
function detachImmutableC2Origin(
    #[\SensitiveParameter] mixed $value,
    bool $allowFieldProjection = true,
): ProbeRootInput|ProbeRootParameter|ProbeOutputOrigin|ProbeFieldProjection|null {
    if ($value instanceof ProbeRootInput) {
        if (!is_string($value->port) || $value->port === '' || str_contains($value->port, "\0")) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        return new ProbeRootInput('' . $value->port);
    }
    if ($value instanceof ProbeRootParameter) {
        if (!is_string($value->port) || $value->port === '' || str_contains($value->port, "\0")
            || !is_string($value->context) || $value->context === '' || str_contains($value->context, "\0")
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        return new ProbeRootParameter('' . $value->port, '' . $value->context);
    }
    if ($value instanceof ProbeOutputOrigin) {
        if (!is_array($value->path) || $value->path === [] || !array_is_list($value->path)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        if (!is_string($value->port) || $value->port === '' || str_contains($value->port, "\0")) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $detachedPath = [];
        foreach ($value->path as $seg) {
            if (!is_string($seg) || $seg === '' || str_contains($seg, "\0") || str_contains($seg, '/')) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedPath[] = '' . $seg;
        }
        return new ProbeOutputOrigin($detachedPath, '' . $value->port);
    }
    if ($value instanceof ProbeFieldProjection) {
        if (!$allowFieldProjection) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        if (!is_string($value->field) || $value->field === '' || str_contains($value->field, "\0")) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $detachedFrom = detachImmutableC2Origin($value->from, false);
        if ($detachedFrom === null) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        return new ProbeFieldProjection($detachedFrom, '' . $value->field);
    }
    return null;
}

/**
 * Strictly validates and detaches caller-supplied outputs for BoundRoutePlan::unoptedZeroNodeControl(),
 * requiring a port-to-C2-origin map (`array<non-empty-string, ProbeRootInput|ProbeRootParameter|ProbeOutputOrigin|ProbeFieldProjection>`),
 * stripping PHP `&` reference slots and rejecting bare scalars, raw arrays, integer/empty/NUL keys,
 * arbitrary objects (e.g. \stdClass), resources, nested projections, and empty origin fields with MALFORMED_INPUT.
 *
 * @param array<int|string, mixed> $input
 * @return array<string, ProbeRootInput|ProbeRootParameter|ProbeOutputOrigin|ProbeFieldProjection>
 */
function detachUnoptedControlOutputs(#[\SensitiveParameter] array $input): array
{
    $out = [];
    foreach ($input as $k => $v) {
        if (!is_string($k) || $k === '' || str_contains($k, "\0")) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $detachedOrigin = detachImmutableC2Origin($v);
        if ($detachedOrigin === null) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $out['' . $k] = $detachedOrigin;
    }
    return $out;
}

/**
 * Up-front structural pre-validation of a C3 semantic catalogue BEFORE calling
 * BoundedLineageChecker::verify(), preventing PHP E_WARNINGs (undefined keys, non-array
 * foreach targets, offset errors) and TypeErrors on malformed caller-supplied catalogues.
 *
 * @param array<string, mixed> $c3Catalogue
 */
function assertValidC3CatalogueShape(#[\SensitiveParameter] array $c3Catalogue): void
{
    foreach (['contracts', 'projections', 'capabilities'] as $topKey) {
        if (!array_key_exists($topKey, $c3Catalogue) || !is_array($c3Catalogue[$topKey])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }
    }

    foreach ($c3Catalogue['contracts'] as $contractName => $spec) {
        if (!is_string($contractName) || $contractName === '' || !is_array($spec)) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }
        foreach (['inputs', 'parameters', 'outputs'] as $mapKey) {
            if (!array_key_exists($mapKey, $spec) || !is_array($spec[$mapKey])) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
            }
            foreach ($spec[$mapKey] as $port => $semanticType) {
                if (!is_string($port) || $port === '' || !is_string($semanticType) || $semanticType === '') {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
                }
            }
        }
        if (array_key_exists('inputSubjects', $spec)) {
            if (!is_array($spec['inputSubjects'])) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
            }
            foreach ($spec['inputSubjects'] as $port => $subjectType) {
                if (!is_string($port) || $port === ''
                    || ($subjectType !== null && (!is_string($subjectType) || $subjectType === ''))
                ) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
                }
            }
        }
        if (array_key_exists('allowZeroStepExport', $spec) && !is_bool($spec['allowZeroStepExport'])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }
    }

    foreach ($c3Catalogue['projections'] as $sourceType => $fieldMap) {
        if (!is_string($sourceType) || $sourceType === '' || !is_array($fieldMap)) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }
        foreach ($fieldMap as $field => $targetType) {
            if (!is_string($field) || $field === '' || !is_string($targetType) || $targetType === '') {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
            }
        }
    }

    foreach ($c3Catalogue['capabilities'] as $capName => $capSpec) {
        if (!is_string($capName) || $capName === '' || !is_array($capSpec)) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }
        foreach (['inputs', 'parameters'] as $mapKey) {
            if (!array_key_exists($mapKey, $capSpec) || !is_array($capSpec[$mapKey])) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
            }
            foreach ($capSpec[$mapKey] as $port => $allowedMap) {
                if (!is_string($port) || $port === '' || !is_array($allowedMap)) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
                }
                foreach ($allowedMap as $allowedType => $flag) {
                    if (!is_string($allowedType) || $allowedType === '' || !is_bool($flag)) {
                        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
                    }
                }
            }
        }
        if (!array_key_exists('outputs', $capSpec) || !is_array($capSpec['outputs'])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }
        foreach ($capSpec['outputs'] as $port => $outputType) {
            if (!is_string($port) || $port === '' || !is_string($outputType) || $outputType === '') {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
            }
        }
    }
}

/** @return array<string, mixed> Deep-detached scalar description of a C2 resolved origin record. */
function detachOriginForInspection(#[\SensitiveParameter] mixed $origin): array
{
    if ($origin instanceof ProbeRootInput) {
        return ['kind' => 'root-input', 'port' => $origin->port];
    }
    if ($origin instanceof ProbeRootParameter) {
        return ['kind' => 'root-parameter', 'port' => $origin->port, 'context' => $origin->context];
    }
    if ($origin instanceof ProbeOutputOrigin) {
        return ['kind' => 'step-output', 'path' => [...$origin->path], 'port' => $origin->port];
    }
    if ($origin instanceof ProbeFieldProjection) {
        return [
            'kind' => 'field-projection',
            'from' => detachOriginForInspection($origin->from),
            'field' => $origin->field,
        ];
    }
    throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
}

/** Candidate 2A: Detached readonly step inspection DTO (F3-safe + deep `&`-alias detached). */
final readonly class StepInspectionView
{
    public int $index;
    /** @var list<string> */
    public array $occurrencePath;
    public string $capability;
    public string $ownership;
    public ?string $providerContract;
    public ?string $providerLabel;
    /** @var list<string> */
    public array $providerContracts;
    /** @var array<string, string> */
    public array $providerLabels;
    public ?string $tier2DoubleLabel;
    /** @var array<string, array<string, mixed>> */
    public array $inputs;
    /** @var array<string, array<string, mixed>> */
    public array $parameters;

    public function __construct(
        #[\SensitiveParameter] mixed $index,
        #[\SensitiveParameter] mixed $occurrencePath,
        #[\SensitiveParameter] mixed $capability,
        #[\SensitiveParameter] mixed $ownership,
        #[\SensitiveParameter] mixed $providerContract,
        #[\SensitiveParameter] mixed $providerLabel,
        #[\SensitiveParameter] mixed $providerContracts,
        #[\SensitiveParameter] mixed $providerLabels,
        #[\SensitiveParameter] mixed $tier2DoubleLabel,
        #[\SensitiveParameter] mixed $inputs,
        #[\SensitiveParameter] mixed $parameters,
    ) {
        if (!is_int($index) || $index < 0
            || !is_array($occurrencePath) || !array_is_list($occurrencePath)
            || !is_string($capability) || $capability === ''
            || ($ownership !== 'owned' && $ownership !== 'delegated')
            || ($providerContract !== null && (!is_string($providerContract) || $providerContract === ''))
            || ($providerLabel !== null && (!is_string($providerLabel) || $providerLabel === ''))
            || !is_array($providerContracts) || !array_is_list($providerContracts)
            || !is_array($providerLabels)
            || ($tier2DoubleLabel !== null && (!is_string($tier2DoubleLabel) || $tier2DoubleLabel === ''))
            || !is_array($inputs)
            || !is_array($parameters)
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }

        $detachedPath = [];
        foreach ($occurrencePath as $seg) {
            if (!is_string($seg) || $seg === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedPath[] = $seg;
        }

        $detachedContracts = [];
        foreach ($providerContracts as $c) {
            if (!is_string($c) || $c === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedContracts[] = $c;
        }

        $detachedLabels = [];
        foreach ($providerLabels as $k => $v) {
            if (!is_string($k) || $k === '' || !is_string($v) || $v === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedLabels[$k] = $v;
        }

        $detachedInputs = [];
        foreach ($inputs as $k => $v) {
            if (!is_string($k) || $k === '' || !is_array($v)) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedInputs[$k] = detachArrayDeep($v);
        }

        $detachedParams = [];
        foreach ($parameters as $k => $v) {
            if (!is_string($k) || $k === '' || !is_array($v)) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedParams[$k] = detachArrayDeep($v);
        }

        $this->index = $index;
        $this->occurrencePath = $detachedPath;
        $this->capability = $capability;
        $this->ownership = $ownership;
        $this->providerContract = $providerContract;
        $this->providerLabel = $providerLabel;
        $this->providerContracts = $detachedContracts;
        $this->providerLabels = $detachedLabels;
        $this->tier2DoubleLabel = $tier2DoubleLabel;
        $this->inputs = $detachedInputs;
        $this->parameters = $detachedParams;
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

/** Candidate 2A: Detached readonly route inspection DTO (F3-safe + deep `&`-alias detached). */
final readonly class RouteInspectionView
{
    public string $routeKey;
    public string $networkId;
    public string $policy;
    public string $root;
    public string $bindingSetId;
    public string $targetsDigest;
    /** @var array<string, string> */
    public array $occurrenceCompositionMap;
    /** @var list<StepInspectionView> */
    public array $steps;
    /** @var array<string, array<string, mixed>> */
    public array $exports;

    public function __construct(
        #[\SensitiveParameter] mixed $routeKey,
        #[\SensitiveParameter] mixed $networkId,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $root,
        #[\SensitiveParameter] mixed $bindingSetId,
        #[\SensitiveParameter] mixed $targetsDigest,
        #[\SensitiveParameter] mixed $occurrenceCompositionMap,
        #[\SensitiveParameter] mixed $steps,
        #[\SensitiveParameter] mixed $exports,
    ) {
        if (!is_string($routeKey) || $routeKey === ''
            || !is_string($networkId) || $networkId === ''
            || !is_string($policy) || $policy === ''
            || !is_string($root) || $root === ''
            || !is_string($bindingSetId) || $bindingSetId === ''
            || !is_string($targetsDigest) || $targetsDigest === ''
            || !is_array($occurrenceCompositionMap)
            || !is_array($steps) || !array_is_list($steps)
            || !is_array($exports)
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }

        $detachedOccMap = [];
        foreach ($occurrenceCompositionMap as $k => $v) {
            if (!is_string($k) || $k === '' || !is_string($v) || $v === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedOccMap[$k] = $v;
        }

        $detachedSteps = [];
        foreach ($steps as $step) {
            if (!$step instanceof StepInspectionView) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedSteps[] = $step;
        }

        $detachedExports = [];
        foreach ($exports as $k => $v) {
            if (!is_string($k) || $k === '' || !is_array($v)) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedExports[$k] = detachArrayDeep($v);
        }

        $this->routeKey = $routeKey;
        $this->networkId = $networkId;
        $this->policy = $policy;
        $this->root = $root;
        $this->bindingSetId = $bindingSetId;
        $this->targetsDigest = $targetsDigest;
        $this->occurrenceCompositionMap = $detachedOccMap;
        $this->steps = $detachedSteps;
        $this->exports = $detachedExports;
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

/** Candidate 2A: Detached readonly assembly inspection DTO (F3-safe + deep `&`-alias detached). */
final readonly class AssemblyInspectionView
{
    public ?string $revisionId;
    public string $boundaryKind;
    public string $executionMode;
    public string $catalogueDigest;
    public ?string $preludeCapability;
    /** @var list<string> */
    public array $supportedRoutes;
    /** @var array<string, string> */
    public array $providerBindings;
    /** @var array<string, string> */
    public array $capabilityDoubles;
    /** @var array<string, RouteInspectionView> */
    public array $routes;

    public function __construct(
        #[\SensitiveParameter] mixed $revisionId,
        #[\SensitiveParameter] mixed $boundaryKind,
        #[\SensitiveParameter] mixed $executionMode,
        #[\SensitiveParameter] mixed $catalogueDigest,
        #[\SensitiveParameter] mixed $preludeCapability,
        #[\SensitiveParameter] mixed $supportedRoutes,
        #[\SensitiveParameter] mixed $providerBindings,
        #[\SensitiveParameter] mixed $capabilityDoubles,
        #[\SensitiveParameter] mixed $routes,
    ) {
        if (($revisionId !== null && (!is_string($revisionId) || $revisionId === ''))
            || !is_string($boundaryKind) || $boundaryKind === ''
            || !is_string($executionMode) || $executionMode === ''
            || !is_string($catalogueDigest) || $catalogueDigest === ''
            || ($preludeCapability !== null && (!is_string($preludeCapability) || $preludeCapability === ''))
            || !is_array($supportedRoutes) || !array_is_list($supportedRoutes)
            || !is_array($providerBindings)
            || !is_array($capabilityDoubles)
            || !is_array($routes)
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }

        $detachedSupported = [];
        foreach ($supportedRoutes as $rk) {
            if (!is_string($rk) || $rk === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedSupported[] = $rk;
        }

        $detachedBindings = [];
        foreach ($providerBindings as $k => $v) {
            if (!is_string($k) || $k === '' || !is_string($v) || $v === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedBindings[$k] = $v;
        }

        $detachedDoubles = [];
        foreach ($capabilityDoubles as $k => $v) {
            if (!is_string($k) || $k === '' || !is_string($v) || $v === '') {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedDoubles[$k] = $v;
        }

        $detachedRoutes = [];
        foreach ($routes as $k => $v) {
            if (!is_string($k) || $k === '' || !$v instanceof RouteInspectionView) {
                throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
            }
            $detachedRoutes[$k] = $v;
        }

        $this->revisionId = $revisionId;
        $this->boundaryKind = $boundaryKind;
        $this->executionMode = $executionMode;
        $this->catalogueDigest = $catalogueDigest;
        $this->preludeCapability = $preludeCapability;
        $this->supportedRoutes = $detachedSupported;
        $this->providerBindings = $detachedBindings;
        $this->capabilityDoubles = $detachedDoubles;
        $this->routes = $detachedRoutes;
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
// Area 1 — Bound Plan Types & Comparative Execution Engines (1A / 1B / 1C)
// =========================================================================

enum CapabilityOp: int
{
    case EXTENDED_PUBLIC_KEY_ADMISSION = 1;
    case CKD_PUBLIC_PATH = 2;
    case SHA256 = 3;
    case RIPEMD160 = 4;
    case P2PKH_PAYLOAD = 5;
    case WITNESS_V0_KEYHASH_SCRIPT = 6;
    case P2SH_PAYLOAD = 7;
    case BASE58CHECK_ENCODE = 8;
    case SEGWIT_V0_KEYHASH_ENCODE = 9;
    case PUBLIC_ADDRESS_RESULT = 10;
    case MAKE_RESULT = 11;
    case SECOND_RESULT_FIXTURE = 12;

    public static function fromCapability(#[\SensitiveParameter] mixed $capability): self
    {
        if (!is_string($capability)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        return match ($capability) {
            'extended-public-key-admission' => self::EXTENDED_PUBLIC_KEY_ADMISSION,
            'ckd-public-path' => self::CKD_PUBLIC_PATH,
            'sha256' => self::SHA256,
            'ripemd160' => self::RIPEMD160,
            'p2pkh-payload' => self::P2PKH_PAYLOAD,
            'witness-v0-keyhash-script' => self::WITNESS_V0_KEYHASH_SCRIPT,
            'p2sh-payload' => self::P2SH_PAYLOAD,
            'base58check-encode' => self::BASE58CHECK_ENCODE,
            'segwit-v0-keyhash-encode' => self::SEGWIT_V0_KEYHASH_ENCODE,
            'public-address-result' => self::PUBLIC_ADDRESS_RESULT,
            'make-result' => self::MAKE_RESULT,
            'second-result-fixture' => self::SECOND_RESULT_FIXTURE,
            default => throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE),
        };
    }

    public function outputPort(): string
    {
        return match ($this) {
            self::EXTENDED_PUBLIC_KEY_ADMISSION, self::CKD_PUBLIC_PATH => 'node',
            self::SHA256, self::RIPEMD160 => 'digest',
            self::P2PKH_PAYLOAD, self::P2SH_PAYLOAD => 'payload',
            self::WITNESS_V0_KEYHASH_SCRIPT => 'script',
            self::BASE58CHECK_ENCODE, self::SEGWIT_V0_KEYHASH_ENCODE => 'address',
            self::PUBLIC_ADDRESS_RESULT, self::MAKE_RESULT, self::SECOND_RESULT_FIXTURE => 'result',
        };
    }
}

/**
 * Pre-resolved step or export binding for Candidate 1B (SlotCompiledExecutor).
 * References either root input port, root parameter port, or integer producer slot + optional field projection.
 */
final readonly class CompiledBinding
{
    public const SOURCE_ROOT_INPUT = 1;
    public const SOURCE_ROOT_PARAM = 2;
    public const SOURCE_SLOT = 3;

    public function __construct(
        public string $port,
        public int $kind,
        public string|int $sourceRef,
        public ?string $sourcePort = null,
        public ?string $field = null,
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
 * Single compiled capability step for Candidate 1B (SlotCompiledExecutor).
 */
final readonly class CompiledStep
{
    /**
     * @param list<CompiledBinding> $inputs
     * @param list<CompiledBinding> $parameters
     * @param list<string> $at
     */
    public function __construct(
        public int $slot,
        public CapabilityOp $op,
        public string $capability,
        public string $outputPort,
        public array $inputs,
        public array $parameters,
        public array $at,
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
 * Candidate 1B setup-time compiled route plan: lowers verified ProbeCapabilityNode list and exports
 * into flat integer-indexed slot operations (zero eval(), zero codegen, zero runtime pathKey() hashing).
 */
final readonly class CompiledRoutePlan
{
    /**
     * @param list<CompiledStep> $steps
     * @param array<string, CompiledBinding> $exports
     */
    private function __construct(
        public array $steps,
        public array $exports,
        public ?int $exportSlot,
        public ?string $exportPort,
    ) {}

    /**
     * @param list<ProbeCapabilityNode> $nodes
     * @param array<string, mixed> $outputs
     */
    public static function compile(#[\SensitiveParameter] array $nodes, #[\SensitiveParameter] array $outputs): self
    {
        $slotByOccurrence = [];
        $steps = [];

        foreach ($nodes as $slot => $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            $op = CapabilityOp::fromCapability($node->capability);
            $compiledInputs = [];
            foreach ($node->inputs as $port => $origin) {
                $compiledInputs[] = self::compileBinding((string) $port, $origin, $slotByOccurrence);
            }
            $compiledParams = [];
            foreach ($node->parameters as $port => $origin) {
                $compiledParams[] = self::compileBinding((string) $port, $origin, $slotByOccurrence);
            }
            $steps[] = new CompiledStep(
                $slot,
                $op,
                $node->capability,
                $op->outputPort(),
                $compiledInputs,
                $compiledParams,
                $node->at,
            );
            $slotByOccurrence[implode("\0", $node->at)] = [$slot, $op->outputPort()];
        }

        $compiledExports = [];
        foreach ($outputs as $port => $origin) {
            $compiledExports[(string) $port] = self::compileBinding((string) $port, $origin, $slotByOccurrence);
        }

        $exportSlot = null;
        $exportPort = null;
        if (count($compiledExports) === 1 && isset($compiledExports['result'])) {
            $primary = $compiledExports['result'];
            if ($primary->kind === CompiledBinding::SOURCE_SLOT
                && is_int($primary->sourceRef)
                && $primary->field === null
            ) {
                $exportSlot = $primary->sourceRef;
                $exportPort = 'result';
            }
        }

        return new self($steps, $compiledExports, $exportSlot, $exportPort);
    }

    /** @param array<string, array{0: int, 1: string}> $slotByOccurrence */
    private static function compileBinding(#[\SensitiveParameter] string $port, #[\SensitiveParameter] mixed $origin, #[\SensitiveParameter] array $slotByOccurrence): CompiledBinding
    {
        $field = null;
        if ($origin instanceof ProbeFieldProjection) {
            $field = $origin->field;
            $origin = $origin->from;
        }
        if ($origin instanceof ProbeRootInput) {
            return new CompiledBinding($port, CompiledBinding::SOURCE_ROOT_INPUT, $origin->port, null, $field);
        }
        if ($origin instanceof ProbeRootParameter) {
            return new CompiledBinding($port, CompiledBinding::SOURCE_ROOT_PARAM, $origin->port, null, $field);
        }
        if ($origin instanceof ProbeOutputOrigin) {
            $occKey = implode("\0", $origin->path);
            if (!isset($slotByOccurrence[$occKey])) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            [$producerSlot, $producerPort] = $slotByOccurrence[$occKey];
            if ($producerPort !== $origin->port) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            return new CompiledBinding($port, CompiledBinding::SOURCE_SLOT, $producerSlot, $origin->port, $field);
        }
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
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
 * Candidate 1C setup-time compiled closure pipeline: compiles each step's binding resolvers and
 * capability handler into PHP closures (zero eval(), flat closure list so stack stays O(1)).
 */
final readonly class ClosureRoutePipeline
{
    /** @param list<\Closure> $stepClosures */
    private function __construct(
        public array $stepClosures,
        public \Closure $exportClosure,
    ) {}

    /**
     * @param list<ProbeCapabilityNode> $nodes
     * @param array<string, mixed> $outputs
     */
    public static function compile(#[\SensitiveParameter] array $nodes, #[\SensitiveParameter] array $outputs): self
    {
        $stepClosures = [];
        foreach ($nodes as $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            $op = CapabilityOp::fromCapability($node->capability);
            $occKey = implode("\0", $node->at);
            $outPort = $op->outputPort();
            $cap = $node->capability;
            $at = $node->at;

            $inputResolvers = [];
            foreach ($node->inputs as $port => $origin) {
                $inputResolvers[(string) $port] = self::buildOriginResolver($origin);
            }
            $paramResolvers = [];
            foreach ($node->parameters as $port => $origin) {
                $paramResolvers[(string) $port] = self::buildOriginResolver($origin);
            }

            $stepClosures[] = static function (
                #[\SensitiveParameter] array &$frame,
                #[\SensitiveParameter] array $rootInputs,
                #[\SensitiveParameter] array $rootParams,
                #[\SensitiveParameter] ProviderWiring $wiring,
                #[\SensitiveParameter] array $capabilityDoubles,
                Network $boundNetwork,
                #[\SensitiveParameter] string $policy,
                #[\SensitiveParameter] ?array $expectedPath,
                ?AuditExecutionLog $log,
                C6DefectPolicy $defectPolicy,
                ?NetworkDefinitions $admittedDefinitions = null,
            ) use ($op, $cap, $at, $occKey, $outPort, $inputResolvers, $paramResolvers): void {
                $resolvedInputs = [];
                foreach ($inputResolvers as $port => $resolver) {
                    $resolvedInputs[$port] = $resolver($frame, $rootInputs, $rootParams, $defectPolicy);
                }
                $resolvedParams = [];
                foreach ($paramResolvers as $port => $resolver) {
                    $resolvedParams[$port] = $resolver($frame, $rootInputs, $rootParams, $defectPolicy);
                }
                $value = invokeCapabilityStep(
                    $op,
                    $cap,
                    $at,
                    $resolvedInputs,
                    $resolvedParams,
                    $wiring,
                    $capabilityDoubles,
                    $boundNetwork,
                    $policy,
                    $expectedPath,
                    $log,
                    $defectPolicy,
                    $admittedDefinitions,
                );
                $frame[$occKey][$outPort] = $value;
            };
        }

        $exportResolvers = [];
        foreach ($outputs as $port => $origin) {
            $exportResolvers[(string) $port] = self::buildOriginResolver($origin);
        }

        $exportClosure = static function (
            #[\SensitiveParameter] array $frame,
            #[\SensitiveParameter] array $rootInputs,
            #[\SensitiveParameter] array $rootParams,
            C6DefectPolicy $defectPolicy,
        ) use ($exportResolvers): array {
            $result = [];
            foreach ($exportResolvers as $port => $resolver) {
                $result[$port] = $resolver($frame, $rootInputs, $rootParams, $defectPolicy);
            }
            return $result;
        };

        return new self($stepClosures, $exportClosure);
    }

    private static function buildOriginResolver(#[\SensitiveParameter] mixed $origin): \Closure
    {
        if ($origin instanceof ProbeFieldProjection) {
            $inner = self::buildOriginResolver($origin->from);
            $field = $origin->field;
            return static function (
                #[\SensitiveParameter] array $frame,
                #[\SensitiveParameter] array $rootInputs,
                #[\SensitiveParameter] array $rootParams,
                C6DefectPolicy $defectPolicy,
            ) use ($inner, $field): mixed {
                $base = $inner($frame, $rootInputs, $rootParams, $defectPolicy);
                return projectFieldValue($base, $field, $defectPolicy);
            };
        }
        if ($origin instanceof ProbeRootInput) {
            $port = $origin->port;
            return static function (
                #[\SensitiveParameter] array $frame,
                #[\SensitiveParameter] array $rootInputs,
                #[\SensitiveParameter] array $rootParams,
                C6DefectPolicy $defectPolicy,
            ) use ($port): mixed {
                if (!array_key_exists($port, $rootInputs)) {
                    handleOwnedDefect("Missing root input '$port'", $defectPolicy);
                }
                return $rootInputs[$port];
            };
        }
        if ($origin instanceof ProbeRootParameter) {
            $port = $origin->port;
            return static function (
                #[\SensitiveParameter] array $frame,
                #[\SensitiveParameter] array $rootInputs,
                #[\SensitiveParameter] array $rootParams,
                C6DefectPolicy $defectPolicy,
            ) use ($port): mixed {
                if (!array_key_exists($port, $rootParams)) {
                    handleOwnedDefect("Missing root parameter '$port'", $defectPolicy);
                }
                return $rootParams[$port];
            };
        }
        if ($origin instanceof ProbeOutputOrigin) {
            $occKey = implode("\0", $origin->path);
            $port = $origin->port;
            return static function (
                #[\SensitiveParameter] array $frame,
                #[\SensitiveParameter] array $rootInputs,
                #[\SensitiveParameter] array $rootParams,
                C6DefectPolicy $defectPolicy,
            ) use ($occKey, $port): mixed {
                if (!isset($frame[$occKey]) || !array_key_exists($port, $frame[$occKey])) {
                    handleOwnedDefect("Uninitialized frame slot '$occKey:$port'", $defectPolicy);
                }
                return $frame[$occKey][$port];
            };
        }
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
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
 * Dedicated internal bound route plan constructed strictly from verified C2/C3/C4/C5 pipelines.
 * Private constructor AND proof-enforcing static factories make it impossible for callers to forge
 * arbitrary nodes/exports or mint zeroNodeOptIn = true without passing both opt-in AND C3 verification.
 */
final readonly class BoundRoutePlan
{
    /**
     * @param list<ProbeCapabilityNode> $nodes
     * @param array<string, mixed> $outputs
     */
    private function __construct(
        public string $routeKey,
        public Network $network,
        public string $policy,
        public array $nodes,
        public array $outputs,
        public PlanProvenance $provenance,
        public bool $zeroNodeOptIn,
        public ?CompiledRoutePlan $compiledPlan,
        public ?ClosureRoutePipeline $closurePipeline,
    ) {}

    /**
     * Verified C6 setup pipeline:
     *   1. C2 catalogue read (single-read $indexOnce = true or per-route comparative $indexOnce = false)
     *   2. Explicit AssemblyLimits enforcement BEFORE unbounded expansion allocation
     *   3. Streaming exact-order SHA-256 catalogue digest
     *   4. PairedCatalogueSelector + per-route C2/C3/C4 verification + deduplicated PlanProvenance
     *   5. Private BoundRoutePlan construction (always zeroNodeOptIn = false)
     *   6. 5B derive-public-address descriptor verification (for C4 public-address mode)
     *
     * @param list<array<string, mixed>> $source
     * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $bindingRows
     * @param ?array<string, true> $allowedPolicies
     * @return array{
     *     catalogueDigest: string,
     *     selector: PairedCatalogueSelector,
     *     boundPlans: array<string, BoundRoutePlan>,
     *     preludeCapability: ?string,
     *     c4Mode: bool,
     *     executionMode: string
     * }
     */
    public static function buildVerifiedAssemblyData(
        #[\SensitiveParameter] array $source,
        NetworkDefinitions $definitions,
        #[\SensitiveParameter] array $bindingRows,
        #[\SensitiveParameter] ?array $allowedPolicies,
        mixed $expectedBodyContract,
        mixed $requireNetworkPolicyVersion,
        mixed $c4PublicAddressMode,
        #[\SensitiveParameter] mixed $executionMode,
        mixed $revisionId,
        ?AssemblyLimits $limits,
        mixed $indexOnce = true,
        ?AuditSourceCapture $capture = null,
    ): array {
        $mode = validateExecutionMode($executionMode);
        if (!is_string($expectedBodyContract) || $expectedBodyContract === ''
            || !is_bool($requireNetworkPolicyVersion)
            || !is_bool($c4PublicAddressMode)
            || !is_bool($indexOnce)
            || ($revisionId !== null && (!is_string($revisionId) || $revisionId === ''))
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }

        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();
        if (!array_is_list($source) || $source === []) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'flows-not-list');
        }
        if (count($source) > $effectiveLimits->maxFlows) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        // 1. Validate & index catalogue once (or per-route in comparative $indexOnce = false benchmark mode).
        $flows = [];
        try {
            foreach ($source as $i => $row) {
                $parsed = selectedFlow($row, $i);
                if (count($parsed['steps']) > $effectiveLimits->maxStepsPerFlow) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                indexFlow($flows, $parsed);
            }
            $catalogueDigest = exactCatalogueDigestFromIndexedFlows($flows);
            $selector = PairedCatalogueSelector::fromBindingRows(
                $definitions,
                $bindingRows,
                $allowedPolicies,
                $requireNetworkPolicyVersion,
            );
        } catch (C6PrimitivesException $e) {
            throw $e;
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        } catch (Rejected|SemanticRejected|OwnershipRejected $e) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
        }

        $selections = $selector->allSelections();
        $strictCatalogue = $c4PublicAddressMode
            ? c4RouteCatalogue(withSeparateDepth: false, requireAdmitNetwork: true)
            : semanticCatalogue();
        $verifiedSubs = [];
        $boundPlans = [];
        $routePlansFor5B = [];
        $routeCheckMeta = [];
        $provenanceCache = [];
        $totalExpandedBudget = 0;

        foreach ($selections as $key => $sel) {
            try {
                if ($indexOnce) {
                    $routeFlows = $flows;
                } else {
                    // Comparative per-route catalogue reading (Area 4 benchmark control).
                    $routeFlows = [];
                    foreach ($source as $i => $row) {
                        $parsed = selectedFlow($row, $i);
                        if (count($parsed['steps']) > $effectiveLimits->maxStepsPerFlow) {
                            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                        }
                        indexFlow($routeFlows, $parsed);
                    }
                }

                // Enforce explicit expansion limits BEFORE unbounded resolvePlan() allocation!
                enforceExpansionLimits(
                    $routeFlows,
                    $sel->root,
                    $sel->targets,
                    $effectiveLimits,
                    $totalExpandedBudget,
                );

                $resolvedPlan = resolvePlan(
                    $routeFlows,
                    $sel->root,
                    $sel->targets,
                    $sel->network->identifier,
                    null,
                    $sel->set,
                    ProbeOriginBuild::WithNodeRecords,
                );
                verifyReachedSubcompositionsForRoot(
                    $routeFlows,
                    $sel->root,
                    $sel->targets,
                    $sel->network->identifier,
                    $sel->policy,
                    $strictCatalogue,
                    $verifiedSubs,
                );

                if ($c4PublicAddressMode) {
                    $finalPlan = bindAdmitNetworkParameter(
                        $resolvedPlan,
                        null,
                        projectRelativePath: true,
                        bindAdmitNetwork: true,
                    );
                } else {
                    $finalPlan = $resolvedPlan;
                }

                $report = BoundedLineageChecker::verify(
                    $finalPlan,
                    $routeFlows[$sel->root]['contract'],
                    $sel->policy,
                    $strictCatalogue,
                );
                if ($report->contract !== $expectedBodyContract) {
                    throw new SemanticRejected('wrong-body');
                }

                if ($c4PublicAddressMode) {
                    $resultExport = $report->exports['result'] ?? null;
                    $routeCheckMeta[$key] = [
                        'contract' => $report->contract,
                        'terminalPolicy' => $resultExport?->terminalPolicy,
                        'networkContext' => $resultExport?->networkOrigin?->context,
                    ];
                    unset($resultExport);
                }
                unset($report);

                $targetsDigest = canonicalTargetsDigest($sel->targets);
                $provKey = $sel->set . "\0" . $sel->root . "\0" . $targetsDigest;
                if (!isset($provenanceCache[$provKey])) {
                    $provenanceCache[$provKey] = new PlanProvenance(
                        $catalogueDigest,
                        $sel->set,
                        $sel->root,
                        $targetsDigest,
                        collectOccurrenceCompositionMap($routeFlows, $sel->root, $sel->targets),
                        $revisionId,
                    );
                }
                $provenance = $provenanceCache[$provKey];

                $compiledPlan = $mode === '1B' ? CompiledRoutePlan::compile($finalPlan['nodes'], $finalPlan['outputs']) : null;
                $closurePipeline = $mode === '1C' ? ClosureRoutePipeline::compile($finalPlan['nodes'], $finalPlan['outputs']) : null;
                $boundPlans[$key] = new self(
                    '' . $key,
                    $sel->network,
                    '' . $sel->policy,
                    $finalPlan['nodes'],
                    $finalPlan['outputs'],
                    $provenance,
                    false,
                    $compiledPlan,
                    $closurePipeline,
                );
                if ($c4PublicAddressMode) {
                    $routePlansFor5B[$key] = ['plan' => $finalPlan];
                }
                unset($resolvedPlan, $finalPlan, $routeFlows);
            } catch (C6PrimitivesException $e) {
                throw $e;
            } catch (Rejected|SemanticRejected|OwnershipRejected $e) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
            } catch (ProvisioningException $e) {
                throw new C6PrimitivesException(
                    failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                    $e->detail ?? $e->reason,
                );
            }
        }

        unset($flows, $routeFlows, $verifiedSubs, $strictCatalogue, $provenanceCache, $sel, $key);

        $preludeCapability = null;
        if ($c4PublicAddressMode) {
            try {
                $publicDesc = $selector->toPublicEntryDescriptor();
                $verifiedEntry = verifyPublicEntryDescriptorForSelections(
                    $publicDesc,
                    $selections,
                    $routePlansFor5B,
                    $routeCheckMeta,
                );
                $preludeCapability = (string) $verifiedEntry['prelude']['target'];
                unset($publicDesc, $verifiedEntry);
            } catch (Rejected|SemanticRejected|OwnershipRejected $e) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
            }
        }
        unset($routePlansFor5B, $routeCheckMeta, $selections);

        if ($capture !== null) {
            $capture->recordAssembly($catalogueDigest, $source, $bindingRows);
        }

        return [
            'catalogueDigest' => $catalogueDigest,
            'selector' => $selector,
            'boundPlans' => $boundPlans,
            'preludeCapability' => $preludeCapability,
            'c4Mode' => $c4PublicAddressMode,
            'executionMode' => $mode,
        ];
    }

    /**
     * Sealed zero-node opt-in builder: requires BOTH explicit per-contract opt-in AND C3 export-origin proof
     * BEFORE minting zeroNodeOptIn = true. Rejects weak-caller scalar coercions (MALFORMED_INPUT).
     *
     * @param array<string, array<string, mixed>> $normalizedFlows
     * @param list<array{at: list<string>, composition: string}> $targets
     * @param array<string, array<string, mixed>> $c2Contracts
     * @param array<string, mixed> $c3Catalogue
     */
    public static function fromVerifiedZeroNodeOptIn(
        #[\SensitiveParameter] array $normalizedFlows,
        #[\SensitiveParameter] mixed $root,
        #[\SensitiveParameter] array $targets,
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] array $c2Contracts,
        #[\SensitiveParameter] array $c3Catalogue,
        #[\SensitiveParameter] mixed $explicitContractOptIn,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): self {
        if (!is_string($root) || $root === ''
            || !is_string($policy) || $policy === ''
            || !is_bool($explicitContractOptIn)
        ) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $mode = validateExecutionMode($executionMode);
        if (!$explicitContractOptIn) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'zero-node-opt-in-required');
        }
        if (!isset($normalizedFlows[$root])
            || !is_array($normalizedFlows[$root])
            || !isset($normalizedFlows[$root]['contract'])
            || !is_string($normalizedFlows[$root]['contract'])
        ) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-root');
        }
        $contract = $normalizedFlows[$root]['contract'];
        assertValidC3CatalogueShape($c3Catalogue);
        $c2Spec = $c2Contracts[$contract] ?? null;
        $c3Spec = $c3Catalogue['contracts'][$contract] ?? null;
        if (!is_array($c2Spec) || !is_array($c3Spec)
            || ($c2Spec['testEmptySteps'] ?? false) !== true
            || ($c3Spec['allowZeroStepExport'] ?? false) !== true
        ) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'zero-node-contract-not-opted-in');
        }

        validateAndIndexTargets($targets);

        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();
        $budget = 0;
        $plan = expandFlowWithLimits(
            $normalizedFlows,
            $root,
            $targets,
            $network->identifier,
            $effectiveLimits,
            $budget,
            $c2Contracts,
            'zero-node-opt-in',
        );

        // Mandatory C3 export-origin proof BEFORE granting zeroNodeOptIn = true on BoundRoutePlan!
        try {
            BoundedLineageChecker::verify($plan, $contract, null, $c3Catalogue);
            $targetsDigest = canonicalTargetsDigest($targets);
        } catch (C6PrimitivesException $e) {
            throw $e;
        } catch (SemanticRejected|OwnershipRejected|Rejected $e) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        } catch (\Throwable) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }

        $prov = new PlanProvenance(
            hash('sha256', 'zero-node-opt-in:' . $root . ':' . $contract),
            'zero_node_opt_in',
            $root,
            $targetsDigest,
            [],
            null,
        );
        $compiledPlan = $mode === '1B' ? CompiledRoutePlan::compile($plan['nodes'], $plan['outputs']) : null;
        $closurePipeline = $mode === '1C' ? ClosureRoutePipeline::compile($plan['nodes'], $plan['outputs']) : null;
        return new self(
            $network->identifier . '/' . $policy,
            $network,
            '' . $policy,
            $plan['nodes'],
            $plan['outputs'],
            $prov,
            $plan['nodes'] === [],
            $compiledPlan,
            $closurePipeline,
        );
    }

    /**
     * Negative-control zero-node builder: ALWAYS hardcodes $nodes = [] and $zeroNodeOptIn = false
     * (deep-detaching caller-supplied $outputs) so it can NEVER dispatch — only proves fail-closed INTERNAL_FAILURE.
     */
    public static function unoptedZeroNodeControl(
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $outputs,
        #[\SensitiveParameter] mixed $executionMode = '1A',
    ): self {
        if (!is_string($policy) || $policy === '' || !is_array($outputs)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $mode = validateExecutionMode($executionMode);
        $detachedOutputs = detachUnoptedControlOutputs($outputs);
        $prov = new PlanProvenance(
            hash('sha256', 'zero-node-unopted-control'),
            'zero_node_control',
            'zero-control',
            canonicalTargetsDigest([]),
            [],
            null,
        );
        $compiledPlan = $mode === '1B' ? CompiledRoutePlan::compile([], $detachedOutputs) : null;
        $closurePipeline = $mode === '1C' ? ClosureRoutePipeline::compile([], $detachedOutputs) : null;
        return new self(
            $network->identifier . '/' . $policy,
            $network,
            '' . $policy,
            [],
            $detachedOutputs,
            $prov,
            false,
            $compiledPlan,
            $closurePipeline,
        );
    }

    /**
     * @internal Verified non-empty custom-contract route builder (e.g., 1,024-node C3-verified stress fixture).
     * Runs AssemblyLimits + C2 resolvePlan + C3 BoundedLineageChecker::verify() and ALWAYS sets zeroNodeOptIn = false.
     *
     * @param array<int|string, array<string, mixed>> $normalizedFlows
     * @param list<array{at: list<string>, composition: string}> $targets
     * @param array<string, array<string, mixed>> $c2Contracts
     * @param array<string, mixed> $c3Catalogue
     */
    public static function fromVerifiedCustomRoute(
        #[\SensitiveParameter] array $normalizedFlows,
        #[\SensitiveParameter] mixed $root,
        #[\SensitiveParameter] array $targets,
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] array $c2Contracts,
        #[\SensitiveParameter] array $c3Catalogue,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): self {
        if (!is_string($root) || $root === '' || !is_string($policy) || $policy === '') {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $mode = validateExecutionMode($executionMode);
        $rootContract = null;
        foreach ($normalizedFlows as $flow) {
            if (is_array($flow) && ($flow['id'] ?? null) === $root && isset($flow['contract']) && is_string($flow['contract'])) {
                $rootContract = $flow['contract'];
                break;
            }
        }
        if ($rootContract === null) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-root');
        }
        assertValidC3CatalogueShape($c3Catalogue);

        validateAndIndexTargets($targets);

        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();
        $budget = 0;
        $plan = expandFlowWithLimits(
            $normalizedFlows,
            $root,
            $targets,
            $network->identifier,
            $effectiveLimits,
            $budget,
            $c2Contracts,
            'verified-custom-route',
        );
        if ($plan['nodes'] === []) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'zero-step-not-permitted');
        }
        try {
            BoundedLineageChecker::verify($plan, $rootContract, null, $c3Catalogue);
            $targetsDigest = canonicalTargetsDigest($targets);
        } catch (C6PrimitivesException $e) {
            throw $e;
        } catch (SemanticRejected|OwnershipRejected|Rejected $e) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        } catch (\Throwable) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-semantic-catalogue');
        }

        $prov = new PlanProvenance(
            hash('sha256', 'verified-custom-route:' . $root . ':' . $rootContract),
            'verified_custom_route',
            $root,
            $targetsDigest,
            [],
            null,
        );
        $compiledPlan = $mode === '1B' ? CompiledRoutePlan::compile($plan['nodes'], $plan['outputs']) : null;
        $closurePipeline = $mode === '1C' ? ClosureRoutePipeline::compile($plan['nodes'], $plan['outputs']) : null;
        return new self(
            $network->identifier . '/' . $policy,
            $network,
            '' . $policy,
            $plan['nodes'],
            $plan['outputs'],
            $prov,
            false,
            $compiledPlan,
            $closurePipeline,
        );
    }

    /** @return array{nodes: list<ProbeCapabilityNode>, outputs: array<string, mixed>} */
    public function toPlanArray(): array
    {
        return [
            'nodes' => $this->nodes,
            'outputs' => $this->outputs,
        ];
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
 * Negative control (C2 ProbeUncheckedPlan analog): accepts an arbitrary caller-supplied plan array
 * without constructor provenance, proving how edited nodes/exports can reach a loose reader.
 */
final readonly class UncheckedRouteArrayPlan
{
    /** @param array{nodes: list<ProbeCapabilityNode>, outputs: array<string, mixed>} $plan */
    public function __construct(public array $plan) {}

    /**
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @return array<string, mixed>
     */
    public function invokeDirect(
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        Network $network,
        mixed $policy,
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
    ): array {
        return DirectNodeFrameExecutor::executeRawPlan(
            $this->plan['nodes'],
            $this->plan['outputs'],
            true,
            $rootInputs,
            $rootParams,
            $wiring,
            [],
            $network,
            $policy,
            $expectedPath,
            $log,
            $defectPolicy,
        );
    }
}

// =========================================================================
// Pure Connection-Driven Capability Step Execution & Shared Frame Helpers
// =========================================================================

function handleOwnedDefect(#[\SensitiveParameter] string $diagnostic, C6DefectPolicy $policy): never
{
    if ($policy === C6DefectPolicy::RAW_ERROR_CONTROL) {
        throw new \Error('RAW_OWNED_DEFECT:' . $diagnostic);
    }
    throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
}

function projectFieldValue(#[\SensitiveParameter] mixed $base, #[\SensitiveParameter] string $field, C6DefectPolicy $defectPolicy): mixed
{
    if ($base instanceof Network) {
        try {
            return $base->field($field);
        } catch (\Throwable) {
            handleOwnedDefect("Unknown Network field '$field'", $defectPolicy);
        }
    }
    if ($base instanceof C6AdmittedPublicRequest || $base instanceof C6ExtendedPublicNode) {
        if ($defectPolicy === C6DefectPolicy::RAW_ERROR_CONTROL) {
            try {
                return $base->field($field);
            } catch (C6PrimitivesException) {
                throw new \Error("RAW_OWNED_DEFECT:Unknown field '$field'");
            }
        }
        return $base->field($field);
    }
    handleOwnedDefect("Cannot project field '$field' from unsupported value", $defectPolicy);
}

function validatePathCoordinate(#[\SensitiveParameter] mixed $value): int
{
    if (!is_int($value) || $value < 0 || $value > 2147483647) {
        throw new C6PrimitivesException(C6FailureReason::PATH_BOUNDS);
    }
    return $value;
}

function admitExtendedPublicKey(
    #[\SensitiveParameter] C6AdmittedPublicRequest $request,
    Network $network,
    #[\SensitiveParameter] ProviderWiring $wiring,
    ?NetworkDefinitions $admittedDefinitions = null,
): C6ExtendedPublicNode {
    /** @var Base58CheckProvider $b58 */
    $b58 = $wiring->providerFor('base58check');
    try {
        $decoded = $b58->decode($request->extendedPublicKey);
    } catch (\Throwable) {
        throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
    }
    if (!is_string($decoded) || $decoded === '') {
        throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
    }

    // Raw 78-byte BIP-32 binary payload mode (strictly ANY non-"decoded:" Base58Check output).
    // Enforces exact M02 O02/O06 precedence:
    //   Exact 78B length -> Stage 2 (common metadata) -> Stage 3 (public-version eligibility across
    //   all admitted assembly networks) -> Stage 4a (recognized-version point validity + identity)
    //   -> Stage 4b (explicit intent compatibility).
    if (!str_starts_with($decoded, 'decoded:')) {
        if (strlen($decoded) !== 78) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }

        $versionBin = substr($decoded, 0, 4);
        $depth = ord($decoded[4]);
        $parentFp = substr($decoded, 5, 4);
        $unpacked = unpack('Nnum', substr($decoded, 9, 4));
        $childNum = is_array($unpacked) ? (int) $unpacked['num'] : 0;
        $chainCode = substr($decoded, 13, 32);
        $rawPubKey = substr($decoded, 45, 33);

        // Stage 2 — Common metadata: depth=0 requires zero parent fingerprint and zero child number.
        if ($depth === 0 && ($parentFp !== "\x00\x00\x00\x00" || $childNum !== 0)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }

        // Stage 3 — Public-version eligibility across ALL admitted networks in the assembly
        // (unknown version fails BEFORE point validity; cross-network admitted versions proceed to Stage 4a).
        $versionHex = bin2hex($versionBin);
        $mappedPolicy = $network->policyForVersion($versionHex);
        $versionRecognized = $mappedPolicy !== null;
        if (!$versionRecognized) {
            $definitions = $admittedDefinitions ?? NetworkDefinitions::shipped();
            foreach ($definitions->all() as $admittedNet) {
                if ($admittedNet->policyForVersion($versionHex) !== null) {
                    $versionRecognized = true;
                    break;
                }
            }
        }
        if (!$versionRecognized) {
            throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_VERSION);
        }

        // Stage 4a — Recognized-version point validity & exact identity contract:
        // bad compressed prefix / ECC admission fails BEFORE intent compatibility check.
        if ($rawPubKey[0] !== "\x02" && $rawPubKey[0] !== "\x03") {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        try {
            $admittedKey = $wiring->admitPublicPoint($rawPubKey);
        } catch (ProvisioningException) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }
        if ($admittedKey !== $rawPubKey) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }

        // Stage 4b — Explicit intent compatibility: AFTER point validity.
        if ($mappedPolicy === null || $mappedPolicy !== $request->policy) {
            throw new C6PrimitivesException(C6FailureReason::INCOMPATIBLE_INTENT);
        }

        return new C6ExtendedPublicNode($versionBin, $depth, $parentFp, $childNum, $chainCode, $admittedKey);
    }

    // Deterministic lab double mode (strictly gated on "decoded:<text>" prefix).
    $keyText = $request->extendedPublicKey;
    if (str_starts_with($keyText, 'malformed-key:') || str_starts_with($keyText, 'bad-b58:')) {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }
    if (str_starts_with($keyText, 'unsupported-ver:') || str_starts_with($keyText, 'version-unknown:')) {
        throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_VERSION);
    }
    if (str_starts_with($keyText, 'wrong-policy:') || str_starts_with($keyText, 'version-incompatible:')) {
        throw new C6PrimitivesException(C6FailureReason::INCOMPATIBLE_INTENT);
    }

    $versionsByPolicy = $network->versionsByPolicy();
    $versionHex = $versionsByPolicy[$request->policy] ?? null;
    if (!is_string($versionHex) || strlen($versionHex) !== 8) {
        throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_VERSION);
    }
    $versionBin = hex2bin($versionHex);
    if (!is_string($versionBin) || strlen($versionBin) !== 4) {
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
    }

    $depth = $keyText === 'fixture-key-depth-254' ? 254 : 3;
    // Construct deterministic 33-byte compressed point placeholder without embedding raw key text in errors.
    $seedBytes = substr(str_pad($keyText, 32, "\x00"), 0, 32);
    $candidatePubKey = "\x02" . $seedBytes;
    try {
        $admittedKey = $wiring->admitPublicPoint($candidatePubKey);
    } catch (ProvisioningException) {
        throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
    }
    if ($admittedKey !== $candidatePubKey) {
        throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
    }
    $chainCode = str_repeat("\x11", 32);
    return new C6ExtendedPublicNode($versionBin, $depth, "\x00\x00\x00\x00", 0, $chainCode, $admittedKey);
}

// Exact secp256k1 group order n (32-byte unsigned big-endian, matching C3 probe-infinity-outcome.php:83).
const C6_SECP256K1_N_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";

/**
 * Owned BIP-32 public CKD path derivation (C4 2C: mandatory pre-HMAC remaining-depth guard).
 * Enforces exact BIP-32 parse256(I_L) < n BEFORE point addition and computes the final-hop
 * immediate parent fingerprint ONLY AFTER point addition is confirmed finite.
 * Composes contracted hmac-sha512, sha256, ripemd160, and public-point-operations providers.
 *
 * @param non-empty-list<int> $relativePath
 */
function deriveCkdPublicPath(
    #[\SensitiveParameter] C6ExtendedPublicNode $parent,
    #[\SensitiveParameter] array $relativePath,
    #[\SensitiveParameter] ProviderWiring $wiring,
): C6ExtendedPublicNode {
    $steps = count($relativePath);
    if ($steps === 0 || $steps > 255 - $parent->depth) {
        throw new C6PrimitivesException(C6FailureReason::PATH_BOUNDS);
    }

    /** @var HmacSha512Provider $hmac */
    $hmac = $wiring->providerFor('hmac-sha512');
    /** @var PublicPointOperationsProvider $pointOps */
    $pointOps = $wiring->providerFor('public-point-operations');

    $curPubKey = $parent->publicKey;
    $curChainCode = $parent->chainCode;
    $curDepth = $parent->depth;
    $parentFp = $parent->parentFingerprint;
    $lastChild = $parent->childNumber;

    foreach ($relativePath as $idx => $child) {
        $coord = validatePathCoordinate($child);
        try {
            $hmacOut = $hmac->mac($curChainCode, $curPubKey . pack('N', $coord));
        } catch (\Throwable) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }
        if (!is_string($hmacOut) || strlen($hmacOut) !== 64) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }
        $il = substr($hmacOut, 0, 32);
        $ir = substr($hmacOut, 32, 32);

        // BIP-32 parse256(I_L) >= n pre-ECC guard BEFORE any point operation or parent-fingerprint hash.
        if (strcmp($il, C6_SECP256K1_N_BIN) >= 0) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_CHILD);
        }

        // Invoke public-point-operations via C6PointAdditionOutcome contract boundary BEFORE parent fingerprint.
        // Never map an empty-string return from a legacy PublicPointOperationsProvider to confirmed infinity;
        // construct a fresh C6PrimitivesException on catch so inner provider frames never leak on the trace.
        try {
            if ($pointOps instanceof C6OutcomePublicPointOperationsProvider) {
                $outcome = $pointOps->addScalarOutcome($curPubKey, $il);
            } else {
                $rawPoint = $pointOps->addScalar($curPubKey, $il);
                $outcome = C6PointAdditionOutcome::finite($rawPoint);
            }
        } catch (C6PrimitivesException $e) {
            throw new C6PrimitivesException($e->reason, $e->setupDetail);
        } catch (\Throwable) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }

        // Well-behaved consumer MUST check isInfinity() before reading compressedPublicKey().
        if ($outcome->isInfinity()) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_CHILD);
        }
        $nextPubKey = $outcome->compressedPublicKey();

        // Compute immediate parent fingerprint on the final hop ONLY AFTER child point is confirmed finite.
        if ($idx === $steps - 1) {
            try {
                $fpSha = $wiring->hashSha256($curPubKey);
                $fpRipe = $wiring->hashRipemd160($fpSha);
            } catch (ProvisioningException) {
                throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
            }
            $parentFp = substr($fpRipe, 0, 4);
        }

        $curPubKey = $nextPubKey;
        $curChainCode = $ir;
        ++$curDepth;
        $lastChild = $coord;
    }

    return new C6ExtendedPublicNode(
        $parent->version,
        $curDepth,
        $parentFp,
        $lastChild,
        $curChainCode,
        $curPubKey,
    );
}

/**
 * Validates a Tier-2 CapabilityDouble return value against the step's exact output contract
 * BEFORE publishing it into the private execution frame.
 */
function validateStepOutputContract(CapabilityOp $op, #[\SensitiveParameter] mixed $value): mixed
{
    return match ($op) {
        CapabilityOp::EXTENDED_PUBLIC_KEY_ADMISSION, CapabilityOp::CKD_PUBLIC_PATH =>
            $value instanceof C6ExtendedPublicNode
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
        CapabilityOp::SHA256 =>
            (is_string($value) && strlen($value) === 32)
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
        CapabilityOp::RIPEMD160 =>
            (is_string($value) && strlen($value) === 20)
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
        CapabilityOp::P2PKH_PAYLOAD, CapabilityOp::P2SH_PAYLOAD =>
            (is_string($value) && strlen($value) === 21)
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
        CapabilityOp::WITNESS_V0_KEYHASH_SCRIPT =>
            (is_string($value) && strlen($value) === 22)
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
        CapabilityOp::BASE58CHECK_ENCODE,
        CapabilityOp::SEGWIT_V0_KEYHASH_ENCODE,
        CapabilityOp::MAKE_RESULT,
        CapabilityOp::SECOND_RESULT_FIXTURE =>
            (is_string($value) && $value !== '')
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
        CapabilityOp::PUBLIC_ADDRESS_RESULT =>
            $value instanceof C6PublicAddressResult
                ? $value
                : throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE),
    };
}

/**
 * Shared boundary-enforcing capability invocation used identically by 1A, 1B, and 1C.
 * Reads ONLY explicitly resolved step inputs and parameters — ZERO ad-hoc $state heuristics!
 *
 * @param list<string> $at
 * @param array<string, mixed> $inputs
 * @param array<string, mixed> $parameters
 * @param array<string, CapabilityDouble> $capabilityDoubles
 * @param ?non-empty-list<int> $expectedPath
 */
function invokeCapabilityStep(
    CapabilityOp $op,
    #[\SensitiveParameter] string $capability,
    #[\SensitiveParameter] array $at,
    #[\SensitiveParameter] array $inputs,
    #[\SensitiveParameter] array $parameters,
    #[\SensitiveParameter] ProviderWiring $wiring,
    #[\SensitiveParameter] array $capabilityDoubles,
    Network $boundNetwork,
    #[\SensitiveParameter] string $policy,
    #[\SensitiveParameter] ?array $expectedPath,
    ?AuditExecutionLog $log,
    C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
    ?NetworkDefinitions $admittedDefinitions = null,
): mixed {
    if ($log !== null) {
        $log->trace[] = $capability;
    }

    // Tier 2: Qualification/audit contract-typed test double (always empty on ShippedAssemblyV6).
    if (isset($capabilityDoubles[$capability])) {
        $double = $capabilityDoubles[$capability];
        if ($log !== null) {
            $log->doubleCalls[] = ['capability' => $capability, 'label' => $double->label, 'at' => $at];
        }
        try {
            $out = ($double->handler)([
                'capability' => $capability,
                'at' => $at,
                'inputs' => $inputs,
                'parameters' => $parameters,
                'network' => $boundNetwork->identifier,
                'policy' => $policy,
            ]);
        } catch (C6PrimitivesException $e) {
            throw new C6PrimitivesException($e->reason, $e->setupDetail);
        } catch (\DomainException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->getMessage(), C6FailureReason::PROVIDER_FAILURE)
            );
        } catch (\Error $e) {
            // Allow Area 3 owned-defect tests to trigger unexpected owned \Error via explicit control tag.
            if (str_starts_with($e->getMessage(), 'INJECTED_OWNED_ERROR:')) {
                if ($defectPolicy === C6DefectPolicy::RAW_ERROR_CONTROL) {
                    throw $e;
                }
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        } catch (\Throwable) {
            throw new C6PrimitivesException(C6FailureReason::PROVIDER_FAILURE);
        }
        return validateStepOutputContract($op, $out);
    }

    // Tier 1: Owned capabilities execute directly; delegated capabilities execute through ProviderWiring.
    try {
        switch ($op) {
            case CapabilityOp::EXTENDED_PUBLIC_KEY_ADMISSION:
                $req = $inputs['request'] ?? null;
                $net = $parameters['network'] ?? null;
                if (!$req instanceof C6AdmittedPublicRequest || !$net instanceof Network) {
                    handleOwnedDefect('Invalid inputs to extended-public-key-admission', $defectPolicy);
                }
                $result = admitExtendedPublicKey($req, $net, $wiring, $admittedDefinitions);
                break;

            case CapabilityOp::CKD_PUBLIC_PATH:
                $parent = $inputs['parent'] ?? null;
                $path = $inputs['path'] ?? null;
                if (!$parent instanceof C6ExtendedPublicNode || !is_array($path) || $path === [] || !array_is_list($path)) {
                    handleOwnedDefect('Invalid inputs to ckd-public-path', $defectPolicy);
                }
                /** @var non-empty-list<int> $path */
                $result = deriveCkdPublicPath($parent, $path, $wiring);
                break;

            case CapabilityOp::SHA256:
                $bytes = $inputs['bytes'] ?? null;
                if (!is_string($bytes)) {
                    handleOwnedDefect('Invalid bytes input to sha256', $defectPolicy);
                }
                $result = $wiring->hashSha256($bytes);
                break;

            case CapabilityOp::RIPEMD160:
                $bytes = $inputs['bytes'] ?? null;
                if (!is_string($bytes)) {
                    handleOwnedDefect('Invalid bytes input to ripemd160', $defectPolicy);
                }
                $result = $wiring->hashRipemd160($bytes);
                break;

            case CapabilityOp::P2PKH_PAYLOAD:
                $keyHash = $inputs['keyHash'] ?? null;
                $version = $parameters['version'] ?? null;
                if (!is_string($keyHash) || strlen($keyHash) !== 20 || !is_string($version) || strlen($version) !== 1) {
                    handleOwnedDefect('Invalid inputs to p2pkh-payload', $defectPolicy);
                }
                $result = $version . $keyHash;
                break;

            case CapabilityOp::WITNESS_V0_KEYHASH_SCRIPT:
                $keyHash = $inputs['keyHash'] ?? null;
                if (!is_string($keyHash) || strlen($keyHash) !== 20) {
                    handleOwnedDefect('Invalid keyHash input to witness-v0-keyhash-script', $defectPolicy);
                }
                $result = "\x00\x14" . $keyHash;
                break;

            case CapabilityOp::P2SH_PAYLOAD:
                $scriptHash = $inputs['scriptHash'] ?? null;
                $version = $parameters['version'] ?? null;
                if (!is_string($scriptHash) || strlen($scriptHash) !== 20 || !is_string($version) || strlen($version) !== 1) {
                    handleOwnedDefect('Invalid inputs to p2sh-payload', $defectPolicy);
                }
                $result = $version . $scriptHash;
                break;

            case CapabilityOp::BASE58CHECK_ENCODE:
                $payload = $inputs['payload'] ?? null;
                if (!is_string($payload) || $payload === '') {
                    handleOwnedDefect('Invalid payload input to base58check-encode', $defectPolicy);
                }
                $result = $wiring->encodeBase58Check($payload);
                break;

            case CapabilityOp::SEGWIT_V0_KEYHASH_ENCODE:
                $program = $inputs['program'] ?? null;
                $hrp = $parameters['hrp'] ?? null;
                if (!is_string($program) || strlen($program) !== 20 || !is_string($hrp) || $hrp === '') {
                    handleOwnedDefect('Invalid inputs to segwit-v0-keyhash-encode', $defectPolicy);
                }
                $result = $wiring->encodeSegwitV0KeyHash($hrp, $program);
                break;

            case CapabilityOp::PUBLIC_ADDRESS_RESULT:
                $req = $inputs['request'] ?? null;
                $address = $inputs['address'] ?? null;
                if (!$req instanceof C6AdmittedPublicRequest || !is_string($address) || $address === '') {
                    handleOwnedDefect('Invalid inputs to public-address-result', $defectPolicy);
                }
                if ($req->networkId !== $boundNetwork->identifier
                    || $req->policy !== $policy
                    || ($expectedPath !== null && $req->relativePath !== $expectedPath)
                ) {
                    handleOwnedDefect('public-address-result runtime context mismatch', $defectPolicy);
                }
                $result = new C6PublicAddressResult($address, $req->networkId, $req->policy, $req->relativePath);
                break;

            case CapabilityOp::MAKE_RESULT:
                $addr = $inputs['address'] ?? null;
                if (!is_string($addr)) {
                    handleOwnedDefect('Invalid address input to make-result', $defectPolicy);
                }
                $result = 'make-result(' . $addr . ')';
                break;

            case CapabilityOp::SECOND_RESULT_FIXTURE:
                $addr = $inputs['address'] ?? null;
                if (!is_string($addr)) {
                    handleOwnedDefect('Invalid address input to second-result-fixture', $defectPolicy);
                }
                $result = 'second-result-fixture(' . $addr . ')';
                break;
        }
    } catch (C6PrimitivesException $e) {
        throw $e;
    } catch (ProvisioningException $e) {
        throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::PROVIDER_FAILURE));
    } catch (\Error $e) {
        if ($defectPolicy === C6DefectPolicy::RAW_ERROR_CONTROL) {
            throw $e;
        }
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
    } catch (\Throwable) {
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
    }

    return validateStepOutputContract($op, $result);
}

/**
 * Candidate 1A: Walks verified list<ProbeCapabilityNode> directly at invocation time
 * over a fresh private associative occurrence frame ($frame[occKey][$port]).
 */
final class DirectNodeFrameExecutor
{
    /**
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, CapabilityDouble> $capabilityDoubles
     * @param ?non-empty-list<int> $expectedPath
     * @return array<string, mixed>
     */
    public static function execute(
        #[\SensitiveParameter] BoundRoutePlan $plan,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        #[\SensitiveParameter] array $capabilityDoubles = [],
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        ?NetworkDefinitions $admittedDefinitions = null,
    ): array {
        return self::executeRawPlan(
            $plan->nodes,
            $plan->outputs,
            $plan->zeroNodeOptIn,
            $rootInputs,
            $rootParams,
            $wiring,
            $capabilityDoubles,
            $plan->network,
            $plan->policy,
            $expectedPath,
            $log,
            $defectPolicy,
            $admittedDefinitions,
        );
    }

    /**
     * @internal Shared raw-plan runner used by DirectNodeFrameExecutor and UncheckedRouteArrayPlan control.
     *
     * @param list<ProbeCapabilityNode> $nodes
     * @param array<string, mixed> $outputs
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, CapabilityDouble> $capabilityDoubles
     * @param ?non-empty-list<int> $expectedPath
     * @return array<string, mixed>
     */
    public static function executeRawPlan(
        #[\SensitiveParameter] array $nodes,
        #[\SensitiveParameter] array $outputs,
        #[\SensitiveParameter] mixed $zeroNodeOptIn,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        #[\SensitiveParameter] array $capabilityDoubles,
        Network $boundNetwork,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        ?NetworkDefinitions $admittedDefinitions = null,
    ): array {
        if (!is_bool($zeroNodeOptIn) || !is_string($policy) || $policy === '') {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        if ($nodes === [] && !$zeroNodeOptIn) {
            handleOwnedDefect('Zero-node plan dispatched without opt-in', $defectPolicy);
        }

        $frame = [];
        foreach ($nodes as $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                handleOwnedDefect('Non-ProbeCapabilityNode in plan', $defectPolicy);
            }
            if ($defectPolicy === C6DefectPolicy::RAW_ERROR_CONTROL) {
                try {
                    $op = CapabilityOp::fromCapability($node->capability);
                } catch (C6PrimitivesException) {
                    throw new \UnhandledMatchError("Unknown capability '{$node->capability}'");
                }
            } else {
                $op = CapabilityOp::fromCapability($node->capability);
            }

            $resolvedInputs = [];
            foreach ($node->inputs as $port => $origin) {
                $resolvedInputs[(string) $port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams, $defectPolicy);
            }
            $resolvedParams = [];
            foreach ($node->parameters as $port => $origin) {
                $resolvedParams[(string) $port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams, $defectPolicy);
            }

            $value = invokeCapabilityStep(
                $op,
                $node->capability,
                $node->at,
                $resolvedInputs,
                $resolvedParams,
                $wiring,
                $capabilityDoubles,
                $boundNetwork,
                $policy,
                $expectedPath,
                $log,
                $defectPolicy,
                $admittedDefinitions,
            );
            $frame[implode("\0", $node->at)][$op->outputPort()] = $value;
        }

        $exported = [];
        foreach ($outputs as $port => $origin) {
            $exported[(string) $port] = self::readOrigin($origin, $frame, $rootInputs, $rootParams, $defectPolicy);
        }
        return $exported;
    }

    /**
     * @param array<string, array<string, mixed>> $frame
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     */
    private static function readOrigin(
        #[\SensitiveParameter] mixed $origin,
        #[\SensitiveParameter] array $frame,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        C6DefectPolicy $defectPolicy,
    ): mixed {
        if ($origin instanceof ProbeFieldProjection) {
            $base = self::readOrigin($origin->from, $frame, $rootInputs, $rootParams, $defectPolicy);
            return projectFieldValue($base, $origin->field, $defectPolicy);
        }
        if ($origin instanceof ProbeRootInput) {
            if (!array_key_exists($origin->port, $rootInputs)) {
                handleOwnedDefect("Missing root input '{$origin->port}'", $defectPolicy);
            }
            return $rootInputs[$origin->port];
        }
        if ($origin instanceof ProbeRootParameter) {
            if (!array_key_exists($origin->port, $rootParams)) {
                handleOwnedDefect("Missing root parameter '{$origin->port}'", $defectPolicy);
            }
            return $rootParams[$origin->port];
        }
        if ($origin instanceof ProbeOutputOrigin) {
            $key = implode("\0", $origin->path);
            if (!isset($frame[$key]) || !array_key_exists($origin->port, $frame[$key])) {
                handleOwnedDefect("Uninitialized frame slot '$key:{$origin->port}'", $defectPolicy);
            }
            return $frame[$key][$origin->port];
        }
        handleOwnedDefect('Unsupported origin record', $defectPolicy);
    }
}

/**
 * Candidate 1B: Executes a setup-time CompiledRoutePlan over a flat integer-indexed $slots array
 * with zero runtime pathKey() string concatenation and zero nested associative frame lookups.
 */
final class SlotCompiledExecutor
{
    /**
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, CapabilityDouble> $capabilityDoubles
     * @param ?non-empty-list<int> $expectedPath
     * @return array<string, mixed>
     */
    public static function execute(
        #[\SensitiveParameter] BoundRoutePlan $plan,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        #[\SensitiveParameter] array $capabilityDoubles = [],
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        ?NetworkDefinitions $admittedDefinitions = null,
    ): array {
        $compiled = $plan->compiledPlan;
        if ($compiled === null) {
            handleOwnedDefect('BoundRoutePlan missing CompiledRoutePlan for 1B executor', $defectPolicy);
        }
        if ($compiled->steps === [] && !$plan->zeroNodeOptIn) {
            handleOwnedDefect('Zero-node plan dispatched without opt-in', $defectPolicy);
        }

        $slots = [];
        foreach ($compiled->steps as $step) {
            $resolvedInputs = [];
            foreach ($step->inputs as $binding) {
                $resolvedInputs[$binding->port] = self::readBinding($binding, $slots, $rootInputs, $rootParams, $defectPolicy);
            }
            $resolvedParams = [];
            foreach ($step->parameters as $binding) {
                $resolvedParams[$binding->port] = self::readBinding($binding, $slots, $rootInputs, $rootParams, $defectPolicy);
            }
            $slots[$step->slot] = invokeCapabilityStep(
                $step->op,
                $step->capability,
                $step->at,
                $resolvedInputs,
                $resolvedParams,
                $wiring,
                $capabilityDoubles,
                $plan->network,
                $plan->policy,
                $expectedPath,
                $log,
                $defectPolicy,
                $admittedDefinitions,
            );
        }

        if ($compiled->exportSlot !== null && $compiled->exportPort !== null) {
            if (!array_key_exists($compiled->exportSlot, $slots)) {
                handleOwnedDefect("Uninitialized export slot {$compiled->exportSlot}", $defectPolicy);
            }
            return [$compiled->exportPort => $slots[$compiled->exportSlot]];
        }

        $exported = [];
        foreach ($compiled->exports as $port => $binding) {
            $exported[$port] = self::readBinding($binding, $slots, $rootInputs, $rootParams, $defectPolicy);
        }
        return $exported;
    }

    /**
     * @param array<int, mixed> $slots
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     */
    private static function readBinding(
        #[\SensitiveParameter] CompiledBinding $binding,
        #[\SensitiveParameter] array $slots,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        C6DefectPolicy $defectPolicy,
    ): mixed {
        if ($binding->kind === CompiledBinding::SOURCE_SLOT) {
            if (!is_int($binding->sourceRef) || !array_key_exists($binding->sourceRef, $slots)) {
                handleOwnedDefect("Uninitialized slot {$binding->sourceRef}", $defectPolicy);
            }
            $val = $slots[$binding->sourceRef];
        } elseif ($binding->kind === CompiledBinding::SOURCE_ROOT_INPUT) {
            if (!is_string($binding->sourceRef) || !array_key_exists($binding->sourceRef, $rootInputs)) {
                handleOwnedDefect("Missing root input '{$binding->sourceRef}'", $defectPolicy);
            }
            $val = $rootInputs[$binding->sourceRef];
        } elseif ($binding->kind === CompiledBinding::SOURCE_ROOT_PARAM) {
            if (!is_string($binding->sourceRef) || !array_key_exists($binding->sourceRef, $rootParams)) {
                handleOwnedDefect("Missing root parameter '{$binding->sourceRef}'", $defectPolicy);
            }
            $val = $rootParams[$binding->sourceRef];
        } else {
            handleOwnedDefect('Invalid CompiledBinding kind', $defectPolicy);
        }

        if ($binding->field !== null) {
            return projectFieldValue($val, $binding->field, $defectPolicy);
        }
        return $val;
    }
}

/**
 * Candidate 1C: Executes a setup-time ClosureRoutePipeline over a fresh private frame.
 */
final class ClosurePipelineExecutor
{
    /**
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, CapabilityDouble> $capabilityDoubles
     * @param ?non-empty-list<int> $expectedPath
     * @return array<string, mixed>
     */
    public static function execute(
        #[\SensitiveParameter] BoundRoutePlan $plan,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        #[\SensitiveParameter] array $capabilityDoubles = [],
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        ?NetworkDefinitions $admittedDefinitions = null,
    ): array {
        $pipeline = $plan->closurePipeline;
        if ($pipeline === null) {
            handleOwnedDefect('BoundRoutePlan missing ClosureRoutePipeline for 1C executor', $defectPolicy);
        }
        if ($pipeline->stepClosures === [] && !$plan->zeroNodeOptIn) {
            handleOwnedDefect('Zero-node plan dispatched without opt-in', $defectPolicy);
        }

        $frame = [];
        foreach ($pipeline->stepClosures as $stepFn) {
            $stepFn(
                $frame,
                $rootInputs,
                $rootParams,
                $wiring,
                $capabilityDoubles,
                $plan->network,
                $plan->policy,
                $expectedPath,
                $log,
                $defectPolicy,
                $admittedDefinitions,
            );
        }

        return ($pipeline->exportClosure)($frame, $rootInputs, $rootParams, $defectPolicy);
    }
}

/**
 * Dispatches a BoundRoutePlan through the selected execution mode ('1A', '1B', or '1C').
 *
 * @param array<string, mixed> $rootInputs
 * @param array<string, mixed> $rootParams
 * @param array<string, CapabilityDouble> $capabilityDoubles
 * @param ?non-empty-list<int> $expectedPath
 * @return array<string, mixed>
 */
function dispatchBoundRoutePlan(
    #[\SensitiveParameter] mixed $executionMode,
    #[\SensitiveParameter] BoundRoutePlan $plan,
    #[\SensitiveParameter] array $rootInputs,
    #[\SensitiveParameter] array $rootParams,
    #[\SensitiveParameter] ProviderWiring $wiring,
    #[\SensitiveParameter] array $capabilityDoubles = [],
    #[\SensitiveParameter] ?array $expectedPath = null,
    ?AuditExecutionLog $log = null,
    C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
    ?NetworkDefinitions $admittedDefinitions = null,
): array {
    $mode = validateExecutionMode($executionMode);
    return match ($mode) {
        '1A' => DirectNodeFrameExecutor::execute(
            $plan,
            $rootInputs,
            $rootParams,
            $wiring,
            $capabilityDoubles,
            $expectedPath,
            $log,
            $defectPolicy,
            $admittedDefinitions,
        ),
        '1B' => SlotCompiledExecutor::execute(
            $plan,
            $rootInputs,
            $rootParams,
            $wiring,
            $capabilityDoubles,
            $expectedPath,
            $log,
            $defectPolicy,
            $admittedDefinitions,
        ),
        '1C' => ClosurePipelineExecutor::execute(
            $plan,
            $rootInputs,
            $rootParams,
            $wiring,
            $capabilityDoubles,
            $expectedPath,
            $log,
            $defectPolicy,
            $admittedDefinitions,
        ),
        default => handleOwnedDefect("Unknown execution mode '$executionMode'", $defectPolicy),
    };
}

/**
 * Comparative control ONLY (`1B-Compact`): fair deduplicated tuple-array lowering
 * with zero extra per-step/per-binding PHP objects (3 structural plans across 6 M07 routes).
 * Retained strictly as a comparative benchmark & CP-1 lowering-drift counterexample against
 * the agreed single-source-of-truth default `1A` (`DirectNodeFrameExecutor`).
 */
final class CompactSlotLoweringControl
{
    public const SRC_ROOT_INPUT = 1;
    public const SRC_ROOT_PARAM = 2;
    public const SRC_SLOT = 3;

    /**
     * Lowers verified ProbeCapabilityNode list + outputs into plain PHP tuple arrays (zero PHP objects).
     *
     * @param list<ProbeCapabilityNode> $nodes
     * @param array<string, mixed> $outputs
     * @return array{
     *     steps: list<array{
     *         0: int,
     *         1: CapabilityOp,
     *         2: string,
     *         3: list<string>,
     *         4: list<array{0: string, 1: int, 2: string|int, 3: ?string}>,
     *         5: list<array{0: string, 1: int, 2: string|int, 3: ?string}>
     *     }>,
     *     exports: array<string, array{0: string, 1: int, 2: string|int, 3: ?string}>,
     *     exportSlot: ?int
     * }
     */
    public static function compileTuplePlan(#[\SensitiveParameter] array $nodes, #[\SensitiveParameter] array $outputs): array
    {
        $slotByOccurrence = [];
        $steps = [];

        foreach ($nodes as $slot => $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            $op = CapabilityOp::fromCapability($node->capability);
            $inputs = [];
            foreach ($node->inputs as $port => $origin) {
                $inputs[] = self::compileBindingTuple((string) $port, $origin, $slotByOccurrence);
            }
            $params = [];
            foreach ($node->parameters as $port => $origin) {
                $params[] = self::compileBindingTuple((string) $port, $origin, $slotByOccurrence);
            }
            $steps[] = [$slot, $op, $node->capability, $node->at, $inputs, $params];
            $slotByOccurrence[implode("\0", $node->at)] = [$slot, $op->outputPort()];
        }

        $exports = [];
        foreach ($outputs as $port => $origin) {
            $exports[(string) $port] = self::compileBindingTuple((string) $port, $origin, $slotByOccurrence);
        }

        $exportSlot = null;
        if (count($exports) === 1 && isset($exports['result'])) {
            $primary = $exports['result'];
            if ($primary[1] === self::SRC_SLOT && is_int($primary[2]) && $primary[3] === null) {
                $exportSlot = $primary[2];
            }
        }

        return [
            'steps' => $steps,
            'exports' => $exports,
            'exportSlot' => $exportSlot,
        ];
    }

    /**
     * @param array<string, array{0: int, 1: string}> $slotByOccurrence
     * @return array{0: string, 1: int, 2: string|int, 3: ?string}
     */
    private static function compileBindingTuple(#[\SensitiveParameter] string $port, #[\SensitiveParameter] mixed $origin, #[\SensitiveParameter] array $slotByOccurrence): array
    {
        $field = null;
        if ($origin instanceof ProbeFieldProjection) {
            $field = $origin->field;
            $origin = $origin->from;
        }
        if ($origin instanceof ProbeRootInput) {
            return [$port, self::SRC_ROOT_INPUT, $origin->port, $field];
        }
        if ($origin instanceof ProbeRootParameter) {
            return [$port, self::SRC_ROOT_PARAM, $origin->port, $field];
        }
        if ($origin instanceof ProbeOutputOrigin) {
            $occKey = implode("\0", $origin->path);
            if (!isset($slotByOccurrence[$occKey])) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            [$producerSlot, $producerPort] = $slotByOccurrence[$occKey];
            if ($producerPort !== $origin->port) {
                throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
            }
            return [$port, self::SRC_SLOT, $producerSlot, $field];
        }
        throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);
    }

    /**
     * Executes a compact tuple plan over a flat integer-indexed $slots array.
     *
     * @param array{
     *     steps: list<array{
     *         0: int,
     *         1: CapabilityOp,
     *         2: string,
     *         3: list<string>,
     *         4: list<array{0: string, 1: int, 2: string|int, 3: ?string}>,
     *         5: list<array{0: string, 1: int, 2: string|int, 3: ?string}>
     *     }>,
     *     exports: array<string, array{0: string, 1: int, 2: string|int, 3: ?string}>,
     *     exportSlot: ?int
     * } $tuplePlan
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @param array<string, CapabilityDouble> $capabilityDoubles
     * @param ?non-empty-list<int> $expectedPath
     * @return array<string, mixed>
     */
    public static function executeTuplePlan(
        #[\SensitiveParameter] array $tuplePlan,
        #[\SensitiveParameter] mixed $zeroNodeOptIn,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        Network $boundNetwork,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] array $capabilityDoubles = [],
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        ?NetworkDefinitions $admittedDefinitions = null,
    ): array {
        if (!is_bool($zeroNodeOptIn) || !is_string($policy) || $policy === '') {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        $steps = $tuplePlan['steps'];
        if ($steps === [] && !$zeroNodeOptIn) {
            handleOwnedDefect('Zero-node plan dispatched without opt-in', $defectPolicy);
        }

        $slots = [];
        foreach ($steps as [$slot, $op, $capability, $at, $inBindings, $paramBindings]) {
            $resolvedInputs = [];
            foreach ($inBindings as $b) {
                $resolvedInputs[$b[0]] = self::readTupleBinding($b, $slots, $rootInputs, $rootParams, $defectPolicy);
            }
            $resolvedParams = [];
            foreach ($paramBindings as $b) {
                $resolvedParams[$b[0]] = self::readTupleBinding($b, $slots, $rootInputs, $rootParams, $defectPolicy);
            }
            $slots[$slot] = invokeCapabilityStep(
                $op,
                $capability,
                $at,
                $resolvedInputs,
                $resolvedParams,
                $wiring,
                $capabilityDoubles,
                $boundNetwork,
                $policy,
                $expectedPath,
                $log,
                $defectPolicy,
                $admittedDefinitions,
            );
        }

        $exportSlot = $tuplePlan['exportSlot'];
        if ($exportSlot !== null) {
            if (!array_key_exists($exportSlot, $slots)) {
                handleOwnedDefect("Uninitialized export slot $exportSlot", $defectPolicy);
            }
            return ['result' => $slots[$exportSlot]];
        }

        $exported = [];
        foreach ($tuplePlan['exports'] as $port => $b) {
            $exported[$port] = self::readTupleBinding($b, $slots, $rootInputs, $rootParams, $defectPolicy);
        }
        return $exported;
    }

    /**
     * @param array{0: string, 1: int, 2: string|int, 3: ?string} $binding
     * @param array<int, mixed> $slots
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     */
    private static function readTupleBinding(
        #[\SensitiveParameter] array $binding,
        #[\SensitiveParameter] array $slots,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        C6DefectPolicy $defectPolicy,
    ): mixed {
        [, $kind, $sourceRef, $field] = $binding;
        if ($kind === self::SRC_SLOT) {
            if (!is_int($sourceRef) || !array_key_exists($sourceRef, $slots)) {
                handleOwnedDefect("Uninitialized slot $sourceRef", $defectPolicy);
            }
            $val = $slots[$sourceRef];
        } elseif ($kind === self::SRC_ROOT_INPUT) {
            if (!is_string($sourceRef) || !array_key_exists($sourceRef, $rootInputs)) {
                handleOwnedDefect("Missing root input '$sourceRef'", $defectPolicy);
            }
            $val = $rootInputs[$sourceRef];
        } elseif ($kind === self::SRC_ROOT_PARAM) {
            if (!is_string($sourceRef) || !array_key_exists($sourceRef, $rootParams)) {
                handleOwnedDefect("Missing root parameter '$sourceRef'", $defectPolicy);
            }
            $val = $rootParams[$sourceRef];
        } else {
            handleOwnedDefect('Invalid compact binding kind', $defectPolicy);
        }

        if ($field !== null) {
            return projectFieldValue($val, $field, $defectPolicy);
        }
        return $val;
    }

    /**
     * Fair M07 setup comparative control: builds verified M07 data in single-read mode and compiles
     * ONLY 3 deduplicated compact tuple plans across the 6 network/policy routes (zero extra PHP objects).
     *
     * @return array{
     *     built: array<string, mixed>,
     *     tuplePlans: array<string, array<string, mixed>>,
     *     routeToTupleKey: array<string, string>
     * }
     */
    public static function buildDeduplicatedShippedM07(
        ProviderWiring $wiring,
        ?AssemblyLimits $limits = null,
    ): array {
        try {
            $wiring->assertExactContracts(REQUIRED_M07_CONTRACTS);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        }
        $revisionId = ShippedCatalogues::REVISION_M07_V1;
        $built = buildVerifiedAssemblyDataV6(
            ShippedCatalogues::sourceForRevision($revisionId),
            NetworkDefinitions::shipped(),
            ShippedCatalogues::bindingRowsForRevision($revisionId),
            ShippedCatalogues::M07_POLICIES,
            'public-address',
            true,
            true,
            '1A',
            $revisionId,
            $limits,
            true,
            null,
        );

        $tuplePlans = [];
        $routeToTupleKey = [];
        /** @var BoundRoutePlan $plan */
        foreach ($built['boundPlans'] as $routeKey => $plan) {
            $dedupKey = $plan->provenance->rootCompositionId . "\0" . $plan->provenance->targetsDigest;
            if (!isset($tuplePlans[$dedupKey])) {
                $tuplePlans[$dedupKey] = self::compileTuplePlan($plan->nodes, $plan->outputs);
            }
            $routeToTupleKey[$routeKey] = $dedupKey;
        }

        return [
            'built' => $built,
            'tuplePlans' => $tuplePlans,
            'routeToTupleKey' => $routeToTupleKey,
        ];
    }
}

// =========================================================================
// Single-Source-of-Truth Inspection Builders (2A DTOs & 2B Detached Arrays)
// =========================================================================

/** @return array<string, string> Contract -> detached provider label string (NEVER live object). */
function buildProviderBindingLabels(ProviderWiring $wiring): array
{
    $labels = [];
    foreach ($wiring->contractNames() as $contract) {
        $labels[$contract] = providerLabel($wiring->providerFor($contract));
    }
    return $labels;
}

/**
 * @param array<string, string> $providerBindings
 * @param array<string, CapabilityDouble> $capabilityDoubles
 */
function buildRouteInspectionView(
    BoundRoutePlan $plan,
    array $providerBindings,
    array $capabilityDoubles,
): RouteInspectionView {
    $steps = [];
    foreach ($plan->nodes as $idx => $node) {
        $cap = $node->capability;
        $meta = CAPABILITY_OWNERSHIP_METADATA[$cap]
            ?? throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);

        $contracts = $meta['providerContracts'];
        $stepLabels = [];
        foreach ($contracts as $c) {
            if (isset($providerBindings[$c])) {
                $stepLabels[$c] = $providerBindings[$c];
            }
        }
        $primaryContract = $meta['providerContract'];
        $primaryLabel = ($primaryContract !== null && isset($providerBindings[$primaryContract]))
            ? $providerBindings[$primaryContract]
            : null;
        $doubleLabel = isset($capabilityDoubles[$cap]) ? $capabilityDoubles[$cap]->label : null;

        $inputs = [];
        foreach ($node->inputs as $port => $origin) {
            $inputs[(string) $port] = detachOriginForInspection($origin);
        }
        $params = [];
        foreach ($node->parameters as $port => $origin) {
            $params[(string) $port] = detachOriginForInspection($origin);
        }

        $steps[] = new StepInspectionView(
            $idx,
            $node->at,
            $cap,
            $meta['ownership'],
            $primaryContract,
            $primaryLabel,
            $contracts,
            $stepLabels,
            $doubleLabel,
            $inputs,
            $params,
        );
    }

    $exports = [];
    foreach ($plan->outputs as $port => $origin) {
        $exports[(string) $port] = detachOriginForInspection($origin);
    }

    return new RouteInspectionView(
        $plan->routeKey,
        $plan->network->identifier,
        $plan->policy,
        $plan->provenance->rootCompositionId,
        $plan->provenance->bindingSetId,
        $plan->provenance->targetsDigest,
        $plan->provenance->occurrenceCompositionMap,
        $steps,
        $exports,
    );
}

/**
 * @param array<string, BoundRoutePlan> $boundPlans
 * @param array<string, CapabilityDouble> $capabilityDoubles
 */
function buildAssemblyInspectionView(
    ?string $revisionId,
    string $boundaryKind,
    string $executionMode,
    string $catalogueDigest,
    ?string $preludeCapability,
    array $boundPlans,
    ProviderWiring $wiring,
    array $capabilityDoubles,
): AssemblyInspectionView {
    $providerBindings = buildProviderBindingLabels($wiring);
    $doubleLabels = [];
    foreach ($capabilityDoubles as $cap => $double) {
        $doubleLabels[$cap] = $double->label;
    }
    $supportedRoutes = [];
    $routes = [];
    foreach ($boundPlans as $key => $plan) {
        $supportedRoutes[] = $key;
        $routes[$key] = buildRouteInspectionView($plan, $providerBindings, $capabilityDoubles);
    }
    return new AssemblyInspectionView(
        $revisionId,
        $boundaryKind,
        $executionMode,
        $catalogueDigest,
        $preludeCapability,
        $supportedRoutes,
        $providerBindings,
        $doubleLabels,
        $routes,
    );
}

/**
 * Candidate 2B: Deep-detached plain associative array view for a single route,
 * built directly from the exact same bound state (zero shadow copy).
 *
 * @param array<string, string> $providerBindings
 * @param array<string, CapabilityDouble> $capabilityDoubles
 * @return array<string, mixed>
 */
function buildRouteInspectionArray(
    BoundRoutePlan $plan,
    array $providerBindings,
    array $capabilityDoubles,
): array {
    $steps = [];
    foreach ($plan->nodes as $idx => $node) {
        $cap = $node->capability;
        $meta = CAPABILITY_OWNERSHIP_METADATA[$cap]
            ?? throw new C6PrimitivesException(C6FailureReason::INTERNAL_FAILURE);

        $contracts = [...$meta['providerContracts']];
        $stepLabels = [];
        foreach ($contracts as $c) {
            if (isset($providerBindings[$c])) {
                $stepLabels[$c] = $providerBindings[$c];
            }
        }
        $primaryContract = $meta['providerContract'];
        $primaryLabel = ($primaryContract !== null && isset($providerBindings[$primaryContract]))
            ? $providerBindings[$primaryContract]
            : null;
        $doubleLabel = isset($capabilityDoubles[$cap]) ? $capabilityDoubles[$cap]->label : null;

        $inputs = [];
        foreach ($node->inputs as $port => $origin) {
            $inputs[(string) $port] = detachOriginForInspection($origin);
        }
        $params = [];
        foreach ($node->parameters as $port => $origin) {
            $params[(string) $port] = detachOriginForInspection($origin);
        }

        $steps[] = [
            'index' => $idx,
            'occurrencePath' => [...$node->at],
            'capability' => $cap,
            'ownership' => $meta['ownership'],
            'providerContract' => $primaryContract,
            'providerLabel' => $primaryLabel,
            'providerContracts' => $contracts,
            'providerLabels' => $stepLabels,
            'tier2DoubleLabel' => $doubleLabel,
            'inputs' => $inputs,
            'parameters' => $params,
        ];
    }

    $occMap = [];
    foreach ($plan->provenance->occurrenceCompositionMap as $k => $v) {
        $occMap[$k] = $v;
    }
    $exports = [];
    foreach ($plan->outputs as $port => $origin) {
        $exports[(string) $port] = detachOriginForInspection($origin);
    }

    return [
        'routeKey' => $plan->routeKey,
        'networkId' => $plan->network->identifier,
        'policy' => $plan->policy,
        'root' => $plan->provenance->rootCompositionId,
        'bindingSetId' => $plan->provenance->bindingSetId,
        'targetsDigest' => $plan->provenance->targetsDigest,
        'occurrenceCompositionMap' => $occMap,
        'steps' => $steps,
        'exports' => $exports,
    ];
}

/**
 * Candidate 2B: Deep-detached plain associative array view for the whole assembly.
 *
 * @param array<string, BoundRoutePlan> $boundPlans
 * @param array<string, CapabilityDouble> $capabilityDoubles
 * @return array<string, mixed>
 */
function buildAssemblyInspectionArray(
    ?string $revisionId,
    string $boundaryKind,
    string $executionMode,
    string $catalogueDigest,
    ?string $preludeCapability,
    array $boundPlans,
    ProviderWiring $wiring,
    array $capabilityDoubles,
): array {
    $providerBindings = buildProviderBindingLabels($wiring);
    $doubleLabels = [];
    foreach ($capabilityDoubles as $cap => $double) {
        $doubleLabels[$cap] = $double->label;
    }
    $supportedRoutes = [];
    $routes = [];
    foreach ($boundPlans as $key => $plan) {
        $supportedRoutes[] = $key;
        $routes[$key] = buildRouteInspectionArray($plan, $providerBindings, $capabilityDoubles);
    }
    return [
        'revisionId' => $revisionId,
        'boundaryKind' => $boundaryKind,
        'executionMode' => $executionMode,
        'catalogueDigest' => $catalogueDigest,
        'preludeCapability' => $preludeCapability,
        'supportedRoutes' => $supportedRoutes,
        'providerBindings' => $providerBindings,
        'capabilityDoubles' => $doubleLabels,
        'routes' => $routes,
    ];
}

// =========================================================================
// Unified C6 Assembly Setup & Public Prelude / Dispatch Pipeline
// =========================================================================

function validateExecutionMode(#[\SensitiveParameter] mixed $executionMode): string
{
    if (!is_string($executionMode)) {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }
    if ($executionMode !== '1A' && $executionMode !== '1B' && $executionMode !== '1C') {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-execution-mode');
    }
    return $executionMode;
}

function validateRouteKeyInput(#[\SensitiveParameter] mixed $routeKey): string
{
    if (!is_string($routeKey) || $routeKey === '') {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }
    return $routeKey;
}

/**
 * Unified C6 setup pipeline:
 *   1. C2 catalogue read (single-read $indexOnce = true or per-route comparative $indexOnce = false)
 *   2. Explicit AssemblyLimits enforcement (maxFlows, maxStepsPerFlow, maxOccurrenceDepth,
 *      maxExpandedNodesPerRoute, maxTotalExpandedNodes) BEFORE unbounded expansion allocation
 *   3. Streaming exact-order SHA-256 catalogue digest
 *   4. PairedCatalogueSelector + per-route C2/C3/C4 verification + deduplicated PlanProvenance
 *   5. Compilation into BoundRoutePlan (with 1A/1B/1C engine artifact)
 *   6. 5B derive-public-address descriptor verification (for C4 public-address mode)
 *
 * @param list<array<string, mixed>> $source
 * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $bindingRows
 * @param ?array<string, true> $allowedPolicies
 * @return array{
 *     catalogueDigest: string,
 *     selector: PairedCatalogueSelector,
 *     boundPlans: array<string, BoundRoutePlan>,
 *     preludeCapability: ?string,
 *     c4Mode: bool,
 *     executionMode: string
 * }
 */
function buildVerifiedAssemblyDataV6(
    #[\SensitiveParameter] array $source,
    NetworkDefinitions $definitions,
    #[\SensitiveParameter] array $bindingRows,
    #[\SensitiveParameter] ?array $allowedPolicies,
    mixed $expectedBodyContract,
    mixed $requireNetworkPolicyVersion,
    mixed $c4PublicAddressMode,
    #[\SensitiveParameter] mixed $executionMode,
    mixed $revisionId,
    ?AssemblyLimits $limits,
    mixed $indexOnce = true,
    ?AuditSourceCapture $capture = null,
): array {
    return BoundRoutePlan::buildVerifiedAssemblyData(
        $source,
        $definitions,
        $bindingRows,
        $allowedPolicies,
        $expectedBodyContract,
        $requireNetworkPolicyVersion,
        $c4PublicAddressMode,
        $executionMode,
        $revisionId,
        $limits,
        $indexOnce,
        $capture,
    );
}

/**
 * Shared public-address runtime execution pipeline honoring M02 O06 Stage 1 order
 * and PHP-CONTRACTS.md:612 parameter order ($extendedPublicKey, $relativePath, $network, $policy).
 *
 * @param array<string, BoundRoutePlan> $boundPlans
 * @param array<string, CapabilityDouble> $capabilityDoubles
 */
function executePublicAddressEntryV6(
    ?string $preludeCapability,
    PairedCatalogueSelector $selector,
    array $boundPlans,
    string $executionMode,
    #[\SensitiveParameter] ProviderWiring $wiring,
    #[\SensitiveParameter] array $capabilityDoubles,
    #[\SensitiveParameter] mixed $extendedPublicKey,
    #[\SensitiveParameter] mixed $relativePath,
    mixed $network,
    mixed $policy,
    mixed $log = null,
    C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
): C6PublicAddressResult {
    if ($log !== null && !$log instanceof AuditExecutionLog) {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }

    if ($preludeCapability === null) {
        handleOwnedDefect('Missing 5B derive-public-address entry on non-C4 assembly', $defectPolicy);
    }

    if ($log !== null) {
        $log->trace[] = $preludeCapability;
    }

    // Stage 1a: Network definition admission & value-based semantic equivalence (M02 O06).
    try {
        $boundNetwork = $selector->definitions()->resolveEquivalent($network);
    } catch (ProvisioningException $e) {
        throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::MALFORMED_INPUT));
    }

    // Stage 1b: Relative path bounds (non-empty list 1..255 of exact non-hardened ints 0..2147483647).
    if (!is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
        throw new C6PrimitivesException(C6FailureReason::PATH_BOUNDS);
    }
    $ownedPath = [];
    foreach ($relativePath as $child) {
        $ownedPath[] = validatePathCoordinate($child);
    }

    // Stage 1c: Policy raw type + paired route selection.
    try {
        $selection = $selector->select($boundNetwork, $policy);
    } catch (ProvisioningException $e) {
        throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::UNSUPPORTED_INTENT));
    }

    // Stage 1d: Serialized extended public key raw envelope (exact non-empty string 1..160 B).
    if (!is_string($extendedPublicKey) || $extendedPublicKey === '' || strlen($extendedPublicKey) > 160) {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }

    $plan = $boundPlans[$selection->routeKey] ?? null;
    if ($plan === null) {
        handleOwnedDefect("Missing BoundRoutePlan for '{$selection->routeKey}'", $defectPolicy);
    }

    if ($log !== null) {
        $log->boundNetworks[] = $plan->network->identifier;
    }

    /** @var non-empty-list<int> $ownedPath */
    $admittedRequest = new C6AdmittedPublicRequest(
        $plan->network->identifier,
        $plan->policy,
        $extendedPublicKey,
        $ownedPath,
    );

    $exports = dispatchBoundRoutePlan(
        $executionMode,
        $plan,
        ['request' => $admittedRequest],
        ['network' => $plan->network],
        $wiring,
        $capabilityDoubles,
        $ownedPath,
        $log,
        $defectPolicy,
        $selector->definitions(),
    );

    $result = $exports['result'] ?? null;
    if (!$result instanceof C6PublicAddressResult) {
        handleOwnedDefect('Route export result is not C6PublicAddressResult', $defectPolicy);
    }
    return $result;
}

// =========================================================================
// Assembled Entry Points (ShippedAssemblyV6 & @internal QualificationAssemblyV6)
// =========================================================================

/**
 * Public shipped assembly boundary (C6):
 *   - Closed reviewed revisions only (M07: 6 routes, 46 nodes, 6 contracts; M06: 2 routes, 14 nodes, 5 contracts).
 *   - Tier 1 provider substitution ONLY via ProviderWiring.
 *   - Supports comparative execution modes '1A', '1B', '1C' and explicit AssemblyLimits.
 *   - Single-source-of-truth inspection via 2A DTOs (inspect()/inspectRoute()) and 2B arrays (inspectAsArray()/inspectRouteAsArray()).
 */
final readonly class ShippedAssemblyV6
{
    public string $catalogueDigest;
    /** @var list<string> */
    public array $supportedRoutes;

    /** @param array<string, BoundRoutePlan> $boundPlans */
    private function __construct(
        public string $revisionId,
        public string $boundaryKind,
        public string $executionMode,
        string $catalogueDigest,
        private PairedCatalogueSelector $selector,
        private array $boundPlans,
        private ?string $preludeCapability,
        private bool $c4Mode,
        private ProviderWiring $wiring,
    ) {
        $this->catalogueDigest = $catalogueDigest;
        $this->supportedRoutes = array_keys($boundPlans);
    }

    public static function buildShipped(
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): self {
        return self::buildShippedWithIndexingMode($wiring, $executionMode, true, $limits);
    }

    /**
     * @internal Supports Area 4 single-read ($indexOnce = true) vs per-route ($indexOnce = false) setup benchmark.
     */
    public static function buildShippedWithIndexingMode(
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        mixed $indexOnce = true,
        ?AssemblyLimits $limits = null,
    ): self {
        $mode = validateExecutionMode($executionMode);
        if (!is_bool($indexOnce)) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        try {
            $wiring->assertExactContracts(REQUIRED_M07_CONTRACTS);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        }
        $revisionId = ShippedCatalogues::REVISION_M07_V1;
        $built = buildVerifiedAssemblyDataV6(
            ShippedCatalogues::sourceForRevision($revisionId),
            NetworkDefinitions::shipped(),
            ShippedCatalogues::bindingRowsForRevision($revisionId),
            ShippedCatalogues::M07_POLICIES,
            'public-address',
            true,
            true,
            $mode,
            $revisionId,
            $limits,
            $indexOnce,
            null,
        );
        return new self(
            $revisionId,
            'shipped',
            $mode,
            $built['catalogueDigest'],
            $built['selector'],
            $built['boundPlans'],
            $built['preludeCapability'],
            $built['c4Mode'],
            $wiring,
        );
    }

    public static function buildM06P2pkh(
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): self {
        $mode = validateExecutionMode($executionMode);
        try {
            $wiring->assertExactContracts(REQUIRED_M06_P2PKH_CONTRACTS);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        }
        $revisionId = ShippedCatalogues::REVISION_M06_P2PKH_V1;
        $built = buildVerifiedAssemblyDataV6(
            ShippedCatalogues::sourceForRevision($revisionId),
            NetworkDefinitions::shipped(),
            ShippedCatalogues::bindingRowsForRevision($revisionId),
            ShippedCatalogues::M06_P2PKH_POLICIES,
            'public-address',
            true,
            true,
            $mode,
            $revisionId,
            $limits,
            true,
            null,
        );
        return new self(
            $revisionId,
            'shipped',
            $mode,
            $built['catalogueDigest'],
            $built['selector'],
            $built['boundPlans'],
            $built['preludeCapability'],
            $built['c4Mode'],
            $wiring,
        );
    }

    /**
     * Public-address derivation entry matching PHP-CONTRACTS.md:612 parameter order:
     *   derivePublic($extendedPublicKey, $relativePath, $network, $policy)
     */
    public function derivePublic(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
    ): C6PublicAddressResult {
        return executePublicAddressEntryV6(
            $this->preludeCapability,
            $this->selector,
            $this->boundPlans,
            $this->executionMode,
            $this->wiring,
            [],
            $extendedPublicKey,
            $relativePath,
            $network,
            $policy,
            $log,
            C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        );
    }

    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        try {
            return $this->selector->select($network, $policy);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::UNSUPPORTED_INTENT));
        }
    }

    public function selectionForRoute(mixed $routeKey): NetworkPairedSelection
    {
        $validKey = validateRouteKeyInput($routeKey);
        try {
            return $this->selector->selectByRouteKey($validKey);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::UNSUPPORTED_INTENT));
        }
    }

    public function provenanceForRoute(mixed $routeKey): PlanProvenance
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return $plan->provenance;
    }

    public function admittedPlanRecord(mixed $routeKey): AdmittedPlanRecord
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return new AdmittedPlanRecord(
            $plan->toPlanArray(),
            $plan->provenance,
            $plan->network->identifier,
            $plan->policy,
            $this->c4Mode,
        );
    }

    /** Candidate 2A: Detached readonly assembly inspection DTO. */
    public function inspect(): AssemblyInspectionView
    {
        return buildAssemblyInspectionView(
            $this->revisionId,
            $this->boundaryKind,
            $this->executionMode,
            $this->catalogueDigest,
            $this->preludeCapability,
            $this->boundPlans,
            $this->wiring,
            [],
        );
    }

    /** Candidate 2A: Detached readonly route inspection DTO (F3 safe). */
    public function inspectRoute(mixed $routeKey): RouteInspectionView
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return buildRouteInspectionView($plan, buildProviderBindingLabels($this->wiring), []);
    }

    /** Candidate 2B: Deep-detached plain associative array view for the whole assembly. */
    public function inspectAsArray(): array
    {
        return buildAssemblyInspectionArray(
            $this->revisionId,
            $this->boundaryKind,
            $this->executionMode,
            $this->catalogueDigest,
            $this->preludeCapability,
            $this->boundPlans,
            $this->wiring,
            [],
        );
    }

    /** Candidate 2B: Deep-detached plain associative array view for a single route (F3 safe). */
    public function inspectRouteAsArray(mixed $routeKey): array
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return buildRouteInspectionArray($plan, buildProviderBindingLabels($this->wiring), []);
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
 * @internal Non-public qualification/audit assembly boundary (C6).
 * Shares the EXACT SAME admission, limit enforcement, BoundRoutePlan compilation,
 * 1A/1B/1C executors, and 2A/2B single-source-of-truth inspection builders as ShippedAssemblyV6,
 * while supporting Signet, C1 synthetic flows, Tier 2 CapabilityDoubles, and stress fixtures.
 */
final readonly class QualificationAssemblyV6
{
    public ?string $revisionId;
    public string $catalogueDigest;
    /** @var list<string> */
    public array $supportedRoutes;

    /**
     * @param array<string, BoundRoutePlan> $boundPlans
     * @param array<string, CapabilityDouble> $capabilityDoubles
     */
    private function __construct(
        public string $profileLabel,
        public string $boundaryKind,
        public string $executionMode,
        string $catalogueDigest,
        private PairedCatalogueSelector $selector,
        private array $boundPlans,
        private ?string $preludeCapability,
        private bool $c4Mode,
        private ProviderWiring $wiring,
        private array $capabilityDoubles,
    ) {
        $this->revisionId = null;
        $this->catalogueDigest = $catalogueDigest;
        $this->supportedRoutes = array_keys($boundPlans);
    }

    /**
     * @param list<CapabilityDouble> $capabilityDoubles
     */
    public static function build(
        QualificationCatalogue $catalogue,
        ProviderWiring $wiring,
        array $capabilityDoubles = [],
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
        ?AuditSourceCapture $capture = null,
    ): self {
        $mode = validateExecutionMode($executionMode);
        try {
            $wiring->assertExactContracts($catalogue->requiredContracts);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(
                failureReasonFromName($e->reason, C6FailureReason::INVALID_DEFINITION),
                $e->detail ?? $e->reason,
            );
        }
        if (!array_is_list($capabilityDoubles)) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-capability-double');
        }
        $doublesByCap = [];
        foreach ($capabilityDoubles as $double) {
            if (!$double instanceof CapabilityDouble) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-capability-double');
            }
            if (isset($doublesByCap[$double->capability])) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'duplicate-capability-double');
            }
            $doublesByCap[$double->capability] = $double;
        }

        // Defer AuditSourceCapture until delegated-capability coverage also passes (CP-3.1 + F5).
        $built = buildVerifiedAssemblyDataV6(
            $catalogue->source,
            $catalogue->definitions,
            $catalogue->bindingRows,
            $catalogue->allowedPolicies,
            $catalogue->expectedBodyContract,
            $catalogue->requireNetworkPolicyVersion,
            $catalogue->c4PublicAddressMode,
            $mode,
            null,
            $limits,
            true,
            null,
        );

        $boundContracts = array_fill_keys($wiring->contractNames(), true);
        foreach ($built['boundPlans'] as $plan) {
            foreach ($plan->nodes as $node) {
                $cap = $node->capability;
                if (isset($doublesByCap[$cap]) || !isset(DELEGATED_CAPABILITY_CONTRACTS[$cap])) {
                    continue;
                }
                foreach (DELEGATED_CAPABILITY_CONTRACTS[$cap] as $reqContract) {
                    if (!isset($boundContracts[$reqContract])) {
                        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'missing-contract');
                    }
                }
            }
        }

        if ($capture !== null) {
            $capture->recordAssembly($built['catalogueDigest'], $catalogue->source, $catalogue->bindingRows);
        }

        return new self(
            $catalogue->profileLabel,
            'qualification-audit',
            $mode,
            $built['catalogueDigest'],
            $built['selector'],
            $built['boundPlans'],
            $built['preludeCapability'],
            $built['c4Mode'],
            $wiring,
            $doublesByCap,
        );
    }

    public function derivePublic(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
    ): C6PublicAddressResult {
        return $this->derivePublicWithDefectPolicy(
            $extendedPublicKey,
            $relativePath,
            $network,
            $policy,
            $log,
            C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        );
    }

    /**
     * @internal Comparative helper for Area 3 (3.1A NORMALIZE_INTERNAL_FAILURE vs 3.1B RAW_ERROR_CONTROL).
     */
    public function derivePublicWithDefectPolicy(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
    ): C6PublicAddressResult {
        return executePublicAddressEntryV6(
            $this->preludeCapability,
            $this->selector,
            $this->boundPlans,
            $this->executionMode,
            $this->wiring,
            $this->capabilityDoubles,
            $extendedPublicKey,
            $relativePath,
            $network,
            $policy,
            $log,
            $defectPolicy,
        );
    }

    /**
     * Executes a verified synthetic C1 independent-flow route (e.g. `pair` / `two-results`
     * or repeated-child stress fixture) through the EXACT SAME 1A/1B/1C executor.
     *
     * @return array{network: string, policy: string, outputs: array<string, mixed>}
     */
    public function executeSyntheticRoute(
        mixed $network,
        mixed $policy,
        #[\SensitiveParameter] mixed $address,
        mixed $log = null,
    ): array {
        if ($log !== null && !$log instanceof AuditExecutionLog) {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        if (!is_string($address) || $address === '') {
            throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
        }
        try {
            $sel = $this->selector->select($network, $policy);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::UNSUPPORTED_INTENT));
        }
        $plan = $this->boundPlans[$sel->routeKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);

        if ($log !== null) {
            $log->boundNetworks[] = $plan->network->identifier;
        }

        $exports = dispatchBoundRoutePlan(
            $this->executionMode,
            $plan,
            ['address' => $address],
            [],
            $this->wiring,
            $this->capabilityDoubles,
            null,
            $log,
            C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        );

        return [
            'network' => $plan->network->identifier,
            'policy' => $plan->policy,
            'outputs' => $exports,
        ];
    }

    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        try {
            return $this->selector->select($network, $policy);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::UNSUPPORTED_INTENT));
        }
    }

    public function selectionForRoute(mixed $routeKey): NetworkPairedSelection
    {
        $validKey = validateRouteKeyInput($routeKey);
        try {
            return $this->selector->selectByRouteKey($validKey);
        } catch (ProvisioningException $e) {
            throw new C6PrimitivesException(failureReasonFromName($e->reason, C6FailureReason::UNSUPPORTED_INTENT));
        }
    }

    public function provenanceForRoute(mixed $routeKey): PlanProvenance
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return $plan->provenance;
    }

    public function admittedPlanRecord(mixed $routeKey): AdmittedPlanRecord
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return new AdmittedPlanRecord(
            $plan->toPlanArray(),
            $plan->provenance,
            $plan->network->identifier,
            $plan->policy,
            $this->c4Mode,
        );
    }

    public function inspect(): AssemblyInspectionView
    {
        return buildAssemblyInspectionView(
            null,
            $this->boundaryKind,
            $this->executionMode,
            $this->catalogueDigest,
            $this->preludeCapability,
            $this->boundPlans,
            $this->wiring,
            $this->capabilityDoubles,
        );
    }

    public function inspectRoute(mixed $routeKey): RouteInspectionView
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return buildRouteInspectionView($plan, buildProviderBindingLabels($this->wiring), $this->capabilityDoubles);
    }

    public function inspectAsArray(): array
    {
        return buildAssemblyInspectionArray(
            null,
            $this->boundaryKind,
            $this->executionMode,
            $this->catalogueDigest,
            $this->preludeCapability,
            $this->boundPlans,
            $this->wiring,
            $this->capabilityDoubles,
        );
    }

    public function inspectRouteAsArray(mixed $routeKey): array
    {
        $validKey = validateRouteKeyInput($routeKey);
        $plan = $this->boundPlans[$validKey]
            ?? throw new C6PrimitivesException(C6FailureReason::UNSUPPORTED_INTENT);
        return buildRouteInspectionArray($plan, buildProviderBindingLabels($this->wiring), $this->capabilityDoubles);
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

if (!class_exists(AssemblyLimits::class, false)) {
    require_once __DIR__ . '/sizing-zero-node-models.php';
}
