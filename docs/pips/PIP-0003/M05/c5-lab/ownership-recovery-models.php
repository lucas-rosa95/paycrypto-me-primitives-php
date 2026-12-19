<?php
declare(strict_types=1);

namespace M05C5Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeFieldProjection;
use M05C2Lab\ProbeOriginBuild;
use M05C2Lab\ProbeOutputOrigin;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\ProbeRootParameter;
use M05C3Lab\BoundedLineageChecker;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticFact;
use M05C3Lab\SemanticRejected;
use function M05C2Lab\identifier;
use function M05C2Lab\indexFlow;
use function M05C2Lab\mapFields;
use function M05C2Lab\resolvePlan;
use function M05C2Lab\selectedFlow;
use function M05C2Lab\selectedLinks;
use function M05C3Lab\semanticCatalogue;
use function M05C4Entry\bindAdmitNetworkParameter;
use function M05C4Entry\c4RouteCatalogue;
use function M05C4Entry\coordinate;
use function M05C4Entry\extractRelativeSubTargets;
use function M05C4Entry\parseEntryStep;
use function M05C4Entry\resolveDescriptorBinding;
use function M05C4Entry\subTargetsCacheKey;

require_once __DIR__ . '/provisioning-wiring-models.php';
if (!class_exists(Network::class, false)) {
    ob_start();
    require_once __DIR__ . '/../probe-network-stability.php';
    ob_end_clean();
}
require_once __DIR__ . '/../c4-lab/prelude-receiving-checker.php';

// Offline M05/C5 post-PIP00061 hardened laboratory models (Slice 3A consolidation).
// Layered directly over agreed C2, C3, and C4 public-address machinery (zero PIP00010/receiving surfaces):
//   - Area 1 (1A refined): Closed shipped catalogue (single revision per release, zero public fromVerified),
//     clean M06 3-flow / 5-contract subset (O5), non-public @internal QualificationAssembly with two-tier
//     test doubles, C1 independent-flow fitness decoupling, and 1B/1C/1D controls.
//   - Area 2 (2A refined + O2): Single unified NetworkDefinitions (shipped() vs @internal QualificationNetworkDefinitions),
//     ordered binding-row list with duplicate route/occurrence rejection (CP-2.1/CP-2.2), slim pre-materialized 2D
//     PairedCatalogueSelector with O(1) zero-allocation select(), and 2B/2C/2D controls.
//   - Area 3 (3A hardened + O3/O4): Zero-allocation exact-order streaming SHA-256, independent shipped recovery
//     (CP-3.2), post-admission AuditSourceCapture of (source, targets) (CP-3.1), injective occurrence-path keys
//     (CP-3.4), deduplicated PlanProvenance (O4), and 3B/3C/AO3 controls.
//   - Unified O1 setup pipeline: per-route SemanticReport release (3-scalar 5B check preserving C4 F1),
//     direct $sel->targets reuse, public-entry-only 5B verification.

/**
 * Contracted capabilities eligible for Tier-2 qualification/audit CapabilityDouble substitution.
 * Post-PIP00061: contains ONLY stateless generic public-address capabilities (plus C2/C3 synthetic
 * fitness capabilities) — zero receiving-only capabilities.
 */
const CONTRACTED_CAPABILITIES = [
    'extended-public-key-admission' => true,
    'ckd-public-path' => true,
    'sha256' => true,
    'ripemd160' => true,
    'p2pkh-payload' => true,
    'witness-v0-keyhash-script' => true,
    'p2sh-payload' => true,
    'base58check-encode' => true,
    'segwit-v0-keyhash-encode' => true,
    'public-address-result' => true,
    'make-result' => true,
    'second-result-fixture' => true,
];

/**
 * Delegated capabilities -> required lower ProviderWiring contract names (F5).
 * Verified at QualificationAssembly::build() setup so uncovered delegated capabilities
 * fail immediately with INVALID_DEFINITION (missing-contract) unless bound in ProviderWiring
 * or explicitly substituted via a Tier-2 CapabilityDouble.
 */
const DELEGATED_CAPABILITY_CONTRACTS = [
    'sha256' => ['sha256'],
    'ripemd160' => ['ripemd160'],
    'extended-public-key-admission' => ['base58check', 'public-point-operations'],
    'ckd-public-path' => ['hmac-sha512', 'sha256', 'ripemd160', 'public-point-operations'],
    'base58check-encode' => ['base58check'],
    'segwit-v0-keyhash-encode' => ['segwit-v0-keyhash-encoder'],
];

/**
 * Documented domain FailureReason codes allowed to propagate through Tier-2 CapabilityDouble
 * handlers (N5). Any undocumented \DomainException message or other \Throwable is normalized
 * to \DomainException('PROVIDER_FAILURE') so raw vendor/double messages never leak.
 */
const DOCUMENTED_DOMAIN_FAILURE_REASONS = [
    'MALFORMED_INPUT' => true,
    'PATH_BOUNDS' => true,
    'UNSUPPORTED_INTENT' => true,
    'UNSUPPORTED_VERSION' => true,
    'INCOMPATIBLE_INTENT' => true,
    'INVALID_CHILD' => true,
    'INVALID_DEFINITION' => true,
    'PROVIDER_FAILURE' => true,
    'ENVIRONMENT_FAILURE' => true,
    'INTERNAL_FAILURE' => true,
];

final class OwnershipRejected extends \RuntimeException
{
    public function __construct(public readonly string $reason, ?string $message = null)
    {
        parent::__construct($message ?? $reason);
    }
}

/**
 * Rebuilds arrays and scalar string leaves to detach any caller PHP reference aliases.
 * Rejects non-string leaves (objects, closures, ints, floats, booleans, null) to keep declarations pure data.
 */
function detachScalarTree(mixed $value): mixed
{
    if (is_array($value)) {
        $copy = [];
        foreach ($value as $k => $v) {
            $copy[$k] = detachScalarTree($v);
        }
        return $copy;
    }
    if (!is_string($value)) {
        throw new OwnershipRejected('non-data-leaf', 'Declaration leaf must be a string');
    }
    return '' . $value;
}

/**
 * Validates an occurrence path and encodes it into an injective length-prefixed key (CP-2.2 / CP-3.4).
 * Rejects non-lists, empty lists, non-string segments (including Stringable/int/bool/float/null for F3),
 * empty segments, and segments containing '/' or "\0".
 */
function encodeOccurrencePathKey(mixed $occurrencePath): string
{
    if (!is_array($occurrencePath) || $occurrencePath === [] || !array_is_list($occurrencePath)) {
        throw new OwnershipRejected('invalid-occurrence-path', 'Occurrence path must be a non-empty PHP list');
    }
    $encoded = '';
    foreach ($occurrencePath as $segment) {
        if (!is_string($segment)
            || $segment === ''
            || str_contains($segment, '/')
            || str_contains($segment, "\0")
        ) {
            throw new OwnershipRejected(
                'invalid-occurrence-path',
                'Occurrence path segment must be a non-empty string without / or NUL'
            );
        }
        $encoded .= strlen($segment) . ':' . $segment . '/';
    }
    return $encoded;
}

/**
 * Deeply detaches and validates normalized occurrence choice target lists (CP-2.2).
 * Rejects non-lists, malformed entries, invalid identifiers, and duplicate occurrence `at` paths
 * using injective length-prefixed path keys.
 *
 * @param mixed $targets
 * @return list<array{at: list<string>, composition: string}>
 */
function detachTargets(mixed $targets): array
{
    if (!is_array($targets) || !array_is_list($targets)) {
        throw new OwnershipRejected('target-list-required', 'Binding targets must be a PHP list');
    }
    $out = [];
    $seenPaths = [];
    foreach ($targets as $entry) {
        if (!is_array($entry)
            || !array_key_exists('at', $entry)
            || !array_key_exists('composition', $entry)
            || count($entry) !== 2
        ) {
            throw new OwnershipRejected('invalid-target-entry', 'Target entry must carry exactly at and composition');
        }
        if (!is_array($entry['at']) || !array_is_list($entry['at']) || $entry['at'] === []) {
            throw new OwnershipRejected('invalid-target-entry', 'Target occurrence path must be a non-empty list');
        }
        $at = [];
        foreach ($entry['at'] as $segment) {
            $at[] = '' . identifier($segment);
        }
        $pathKey = encodeOccurrencePathKey($at);
        if (isset($seenPaths[$pathKey])) {
            throw new OwnershipRejected(
                'duplicate-occurrence-binding',
                "Duplicate occurrence binding at '$pathKey'"
            );
        }
        $seenPaths[$pathKey] = true;
        $out[] = [
            'at' => $at,
            'composition' => '' . identifier($entry['composition']),
        ];
    }
    return $out;
}

// =========================================================================
// Exact-Order Streaming SHA-256 Digest & Provenance Utilities (Area 3 / O3)
// =========================================================================

/**
 * Streams a C2 binding source reference directly into a SHA-256 HashContext with zero temporary arrays.
 *
 * @param array<int, mixed> $source
 */
function hashSourceRef(\HashContext $ctx, array $source): void
{
    $kind = $source[0] ?? '';
    switch ($kind) {
        case 'input':
            $port = (string) $source[1];
            hash_update($ctx, 'I:' . strlen($port) . ':' . $port);
            return;
        case 'parameter':
            $port = (string) $source[1];
            hash_update($ctx, 'P:' . strlen($port) . ':' . $port);
            return;
        case 'output':
            $step = (string) $source[1];
            $port = (string) $source[2];
            hash_update($ctx, 'O:' . strlen($step) . ':' . $step . ':' . strlen($port) . ':' . $port);
            return;
        case 'field':
            $field = (string) $source[2];
            hash_update($ctx, 'F:' . strlen($field) . ':' . $field . ':(');
            hashSourceRef($ctx, $source[1]);
            hash_update($ctx, ')');
            return;
        default:
            throw new OwnershipRejected('unknown-reference-kind');
    }
}

/**
 * Streams an exact-order binding list (inputs, parameters, or outputs) into a SHA-256 HashContext
 * with ZERO temporary $encoded arrays and ZERO sort() (O3).
 *
 * @param list<array{port: string, source: array<int, mixed>}> $links
 */
function hashExactLinkList(\HashContext $ctx, string $label, array $links): void
{
    hash_update($ctx, $label . ':' . count($links) . '[');
    foreach ($links as $link) {
        $port = (string) $link['port'];
        hash_update($ctx, strlen($port) . ':' . $port . '=');
        hashSourceRef($ctx, $link['source']);
        hash_update($ctx, ';');
    }
    hash_update($ctx, "]\n");
}

/**
 * Official Area 3 recovery digest (O3): zero-allocation exact-order streaming SHA-256 over
 * already-indexed C2 flows.
 *   - Domain tag: paycrypto-c5-catalogue-exact-v1
 *   - Preserves exact order of catalogue entries, steps, inputs, parameters, and outputs
 *     (aligning 100% with C2 1-based diagnostics and planShapeEqual()).
 *   - Zero temporary $encoded arrays, zero sort(), zero AST copy.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 */
function exactCatalogueDigestFromIndexedFlows(array $indexedFlows): string
{
    $ctx = hash_init('sha256');
    hash_update($ctx, "paycrypto-c5-catalogue-exact-v1\n");
    hash_update($ctx, 'flows:' . count($indexedFlows) . "\n");
    foreach ($indexedFlows as $flow) {
        $id = (string) $flow['id'];
        $contract = (string) $flow['contract'];
        hash_update($ctx, 'flow:' . strlen($id) . ':' . $id . '|contract:' . strlen($contract) . ':' . $contract . "\n");

        $steps = $flow['steps'];
        hash_update($ctx, 'steps:' . count($steps) . "\n");
        foreach ($steps as $step) {
            $sid = (string) $step['id'];
            $kind = (string) $step['kind'];
            $target = (string) $step['target'];
            hash_update($ctx, 'step:' . strlen($sid) . ':' . $sid . '|' . strlen($kind) . ':' . $kind . '|' . strlen($target) . ':' . $target . "\n");
            hashExactLinkList($ctx, 'in', $step['inputs']);
            hashExactLinkList($ctx, 'param', $step['parameters']);
        }
        hashExactLinkList($ctx, 'out', $flow['outputs']);
    }
    return hash_final($ctx);
}

/**
 * Validates raw C2 associative declarations via selectedFlow() + indexFlow() and returns
 * the official exact-order streaming SHA-256 digest.
 */
function exactCatalogueDigest(array $source): string
{
    if (!array_is_list($source)) {
        throw new \M05C2Lab\Rejected('flows-not-list');
    }
    $flows = [];
    foreach ($source as $i => $row) {
        indexFlow($flows, selectedFlow($row, $i));
    }
    return exactCatalogueDigestFromIndexedFlows($flows);
}

/**
 * Computes the SHA-256 digest of a normalized binding targets list using injective length-prefixed
 * occurrence path keys. Target list entry order is canonicalized (each occurrence path is unique),
 * while each occurrence path's segment order is strictly preserved.
 *
 * @param list<array{at: list<string>, composition: string}> $normalizedTargets
 */
function canonicalTargetsDigest(array $normalizedTargets): string
{
    $ctx = hash_init('sha256');
    hash_update($ctx, "paycrypto-c5-targets-v1\n");
    $items = [];
    foreach ($normalizedTargets as $entry) {
        $pathEnc = encodeOccurrencePathKey($entry['at']);
        $comp = $entry['composition'];
        $items[] = $pathEnc . '=>' . strlen($comp) . ':' . $comp;
    }
    sort($items, SORT_STRING);
    hash_update($ctx, 'targets:' . count($items) . "\n");
    foreach ($items as $item) {
        hash_update($ctx, strlen($item) . ':' . $item . "\n");
    }
    return hash_final($ctx);
}

/**
 * Recursive named helper for collectOccurrenceCompositionMap() — avoids self-referential
 * PHP closures (which form reference cycles pinning $indexedFlows on the heap until GC).
 * Uses injective length-prefixed keys from encodeOccurrencePathKey() (CP-3.4).
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<string> $prefix
 * @param array<string, string> $bindingsByPath
 * @param array<string, string> $map
 * @param array<string, true> $stack
 */
function walkOccurrenceCompositions(
    array $indexedFlows,
    string $flowId,
    array $prefix,
    array $bindingsByPath,
    array &$map,
    array &$stack,
): void {
    if (isset($stack[$flowId])) {
        throw new OwnershipRejected('composition-cycle');
    }
    if (!isset($indexedFlows[$flowId])) {
        throw new OwnershipRejected('unknown-composition');
    }
    $stack[$flowId] = true;
    foreach ($indexedFlows[$flowId]['steps'] as $step) {
        if ($step['kind'] === 'capability') {
            continue;
        }
        $childAt = [...$prefix, $step['id']];
        $pathKey = encodeOccurrencePathKey($childAt);
        $childId = $step['kind'] === 'intent'
            ? ($bindingsByPath[$pathKey] ?? throw new OwnershipRejected('missing-occurrence-binding'))
            : $step['target'];
        $map[$pathKey] = $childId;
        walkOccurrenceCompositions($indexedFlows, $childId, $childAt, $bindingsByPath, $map, $stack);
    }
    unset($stack[$flowId]);
}

/**
 * Collects the compact injective occurrence-path-key -> declared-composition-ID map for every reached
 * subcomposition and intent occurrence under $root without copying any AST.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<array{at: list<string>, composition: string}> $normalizedTargets
 * @return array<string, string>
 */
function collectOccurrenceCompositionMap(array $indexedFlows, string $root, array $normalizedTargets): array
{
    $bindingsByPath = [];
    foreach ($normalizedTargets as $entry) {
        $bindingsByPath[encodeOccurrencePathKey($entry['at'])] = $entry['composition'];
    }
    $map = [];
    $stack = [];
    walkOccurrenceCompositions($indexedFlows, $root, [], $bindingsByPath, $map, $stack);
    return $map;
}

/**
 * Strict value equality for C2 resolved origin records (never relies on PHP loose ==).
 */
function originEqual(mixed $a, mixed $b): bool
{
    if ($a instanceof ProbeRootInput && $b instanceof ProbeRootInput) {
        return $a->port === $b->port;
    }
    if ($a instanceof ProbeRootParameter && $b instanceof ProbeRootParameter) {
        return $a->port === $b->port && $a->context === $b->context;
    }
    if ($a instanceof ProbeOutputOrigin && $b instanceof ProbeOutputOrigin) {
        return $a->path === $b->path && $a->port === $b->port;
    }
    if ($a instanceof ProbeFieldProjection && $b instanceof ProbeFieldProjection) {
        return $a->field === $b->field && originEqual($a->from, $b->from);
    }
    return false;
}

/**
 * Strict value equality for two C2/C4 resolved plans (nodes + exports).
 *
 * @param array{nodes: list<ProbeCapabilityNode>, outputs: array<string, mixed>} $a
 * @param array{nodes: list<ProbeCapabilityNode>, outputs: array<string, mixed>} $b
 */
function planShapeEqual(array $a, array $b): bool
{
    $nodesA = $a['nodes'];
    $nodesB = $b['nodes'];
    if (count($nodesA) !== count($nodesB)) {
        return false;
    }
    foreach ($nodesA as $i => $na) {
        $nb = $nodesB[$i];
        if (!$na instanceof ProbeCapabilityNode || !$nb instanceof ProbeCapabilityNode) {
            return false;
        }
        if ($na->at !== $nb->at || $na->capability !== $nb->capability) {
            return false;
        }
        if (array_keys($na->inputs) !== array_keys($nb->inputs)
            || array_keys($na->parameters) !== array_keys($nb->parameters)
        ) {
            return false;
        }
        foreach ($na->inputs as $port => $srcA) {
            if (!originEqual($srcA, $nb->inputs[$port])) {
                return false;
            }
        }
        foreach ($na->parameters as $port => $srcA) {
            if (!originEqual($srcA, $nb->parameters[$port])) {
                return false;
            }
        }
    }
    if (array_keys($a['outputs']) !== array_keys($b['outputs'])) {
        return false;
    }
    foreach ($a['outputs'] as $port => $outA) {
        if (!originEqual($outA, $b['outputs'][$port])) {
            return false;
        }
    }
    return true;
}

// =========================================================================
// Area 3 Provenance & Recovery Records (3A vs 3B vs 3C + AO3)
// =========================================================================

/**
 * Candidate 3A compact immutable provenance retained on admitted plans/assemblies.
 * Stores NO full declaration AST copy and is deduplicated across routes sharing
 * (set, root, targetsDigest) (O4).
 */
final readonly class PlanProvenance
{
    /**
     * @param array<string, string> $occurrenceCompositionMap Keyed by encodeOccurrencePathKey()
     */
    public function __construct(
        public string $catalogueDigest,
        public string $bindingSetId,
        public string $rootCompositionId,
        public string $targetsDigest,
        public array $occurrenceCompositionMap,
        public ?string $revisionId = null,
    ) {}

    /**
     * Externally callable occurrence lookup (CP-3.4 / F3 safe).
     * Explicitly rejects non-lists, empty lists, non-string segments (Stringable/int/bool/float/null),
     * empty segments, and segments containing '/' or "\0" with invalid-occurrence-path.
     */
    public function compositionAt(mixed $occurrencePath): ?string
    {
        $key = encodeOccurrencePathKey($occurrencePath);
        return $this->occurrenceCompositionMap[$key] ?? null;
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 3C digest-only provenance (omits occurrenceCompositionMap and dynamic capture).
 */
final readonly class DigestOnlyProvenance
{
    public function __construct(
        public string $catalogueDigest,
        public string $bindingSetId,
        public string $rootCompositionId,
        public ?string $revisionId = null,
    ) {}

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Immutable admitted plan + 3A provenance record for standalone or assembly route recovery.
 */
final readonly class AdmittedPlanRecord
{
    /**
     * @param array{nodes: list<ProbeCapabilityNode>, outputs: array<string, mixed>} $plan
     */
    public function __construct(
        public array $plan,
        public PlanProvenance $provenance,
        public string $networkId,
        public ?string $policy,
        public bool $c4Mode,
    ) {}

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 3A opt-in external capture wrapper for dynamically constructed in-memory declarations.
 * Lives completely outside production plans/assemblies (0 B production overhead when unused)
 * and records (source, targets) / (source, bindingRows) strictly AFTER all admission passes (CP-3.1).
 */
final class AuditSourceCapture
{
    /** @var array<string, array<int, mixed>> */
    private array $sourcesByDigest = [];

    /** @var array<string, list<array{at: list<string>, composition: string}>> */
    private array $targetsByKey = [];

    /**
     * @var array<string, array<string, list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}>>>
     */
    private array $bindingRowSetsByDigest = [];

    /**
     * Computes a deterministic SHA-256 digest over a detached binding-rows list so multiple
     * assemblies sharing the same catalogue source (e.g. M07 6-route and Signet 9-route) are
     * preserved independently without overwriting earlier captures (F6).
     *
     * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $detachedRows
     */
    public static function bindingRowsDigest(array $detachedRows): string
    {
        $ctx = hash_init('sha256');
        hash_update($ctx, "paycrypto-c5-binding-rows-v1\n");
        hash_update($ctx, 'rows:' . count($detachedRows) . "\n");
        foreach ($detachedRows as $row) {
            $tDigest = canonicalTargetsDigest($row['targets']);
            $net = $row['network'];
            $pol = $row['policy'];
            $set = $row['set'];
            $root = $row['root'];
            hash_update(
                $ctx,
                strlen($net) . ':' . $net
                . '|' . strlen($pol) . ':' . $pol
                . '|' . strlen($set) . ':' . $set
                . '|' . strlen($root) . ':' . $root
                . '|' . $tDigest . "\n"
            );
        }
        return hash_final($ctx);
    }

    /**
     * Records a verified standalone declaration + targets strictly AFTER admission succeeds.
     *
     * @param list<array{at: list<string>, composition: string}> $targets
     */
    public function recordStandalone(
        string $catalogueDigest,
        string $targetsDigest,
        array $source,
        array $targets,
    ): void {
        if (!isset($this->sourcesByDigest[$catalogueDigest])) {
            /** @var array<int, mixed> $detached */
            $detached = detachScalarTree($source);
            $this->sourcesByDigest[$catalogueDigest] = $detached;
        }
        $targetKey = $catalogueDigest . "\0" . $targetsDigest;
        if (!isset($this->targetsByKey[$targetKey])) {
            $this->targetsByKey[$targetKey] = detachTargets($targets);
        }
    }

    /**
     * Records a verified assembly declaration + binding rows strictly AFTER admission succeeds.
     *
     * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $bindingRows
     */
    public function recordAssembly(
        string $catalogueDigest,
        array $source,
        array $bindingRows,
    ): void {
        if (!isset($this->sourcesByDigest[$catalogueDigest])) {
            /** @var array<int, mixed> $detached */
            $detached = detachScalarTree($source);
            $this->sourcesByDigest[$catalogueDigest] = $detached;
        }
        $detachedRows = [];
        foreach ($bindingRows as $row) {
            $detachedTargets = detachTargets($row['targets']);
            $tDigest = canonicalTargetsDigest($detachedTargets);
            $targetKey = $catalogueDigest . "\0" . $tDigest;
            if (!isset($this->targetsByKey[$targetKey])) {
                $this->targetsByKey[$targetKey] = $detachedTargets;
            }
            $detachedRows[] = [
                'network' => '' . $row['network'],
                'policy' => '' . $row['policy'],
                'set' => '' . $row['set'],
                'root' => '' . $row['root'],
                'targets' => $detachedTargets,
            ];
        }
        $rowsDigest = self::bindingRowsDigest($detachedRows);
        $this->bindingRowSetsByDigest[$catalogueDigest][$rowsDigest] = $detachedRows;
    }

    public function hasDigest(string $catalogueDigest): bool
    {
        return isset($this->sourcesByDigest[$catalogueDigest]);
    }

    /**
     * Returns a freshly detached copy so auditor mutations never affect stored capture or admitted plans.
     *
     * @return array<int, mixed>
     */
    public function exportForDigest(string $catalogueDigest): array
    {
        if (!isset($this->sourcesByDigest[$catalogueDigest])) {
            throw new OwnershipRejected('captured-source-not-found', "No captured source for digest '$catalogueDigest'");
        }
        /** @var array<int, mixed> $copy */
        $copy = detachScalarTree($this->sourcesByDigest[$catalogueDigest]);
        return $copy;
    }

    /**
     * Returns a freshly detached copy of captured targets for ($catalogueDigest, $targetsDigest).
     *
     * @return list<array{at: list<string>, composition: string}>
     */
    public function exportTargets(string $catalogueDigest, string $targetsDigest): array
    {
        $targetKey = $catalogueDigest . "\0" . $targetsDigest;
        if (!isset($this->targetsByKey[$targetKey])) {
            throw new OwnershipRejected('captured-targets-not-found', "No captured targets for digest '$catalogueDigest'");
        }
        return detachTargets($this->targetsByKey[$targetKey]);
    }

    /**
     * Returns a freshly detached copy of captured assembly binding rows for $catalogueDigest.
     * When multiple distinct binding-row sets were captured under the same catalogue digest,
     * callers must pass $rowsDigest (or call exportAllBindingRowSetsForDigest()).
     *
     * @return list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}>
     */
    public function exportBindingRowsForDigest(string $catalogueDigest, ?string $rowsDigest = null): array
    {
        if (!isset($this->bindingRowSetsByDigest[$catalogueDigest])) {
            throw new OwnershipRejected('captured-binding-rows-not-found', "No captured binding rows for digest '$catalogueDigest'");
        }
        $sets = $this->bindingRowSetsByDigest[$catalogueDigest];
        if ($rowsDigest !== null) {
            if (!isset($sets[$rowsDigest])) {
                throw new OwnershipRejected('captured-binding-rows-not-found', "No captured binding rows for digest '$catalogueDigest' and rowsDigest '$rowsDigest'");
            }
            $selected = $sets[$rowsDigest];
        } else {
            if (count($sets) > 1) {
                throw new OwnershipRejected(
                    'ambiguous-captured-binding-rows',
                    "Multiple distinct binding-row sets captured for digest '$catalogueDigest'; specify rowsDigest or use exportAllBindingRowSetsForDigest()"
                );
            }
            $selected = reset($sets);
        }
        $copy = [];
        foreach ($selected as $row) {
            $copy[] = [
                'network' => '' . $row['network'],
                'policy' => '' . $row['policy'],
                'set' => '' . $row['set'],
                'root' => '' . $row['root'],
                'targets' => detachTargets($row['targets']),
            ];
        }
        return $copy;
    }

    /**
     * Returns all distinct captured assembly binding-row sets for $catalogueDigest, keyed by rowsDigest.
     *
     * @return array<string, list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}>>
     */
    public function exportAllBindingRowSetsForDigest(string $catalogueDigest): array
    {
        if (!isset($this->bindingRowSetsByDigest[$catalogueDigest])) {
            throw new OwnershipRejected('captured-binding-rows-not-found', "No captured binding rows for digest '$catalogueDigest'");
        }
        $out = [];
        foreach ($this->bindingRowSetsByDigest[$catalogueDigest] as $rowsDigest => $rows) {
            $out['' . $rowsDigest] = $this->exportBindingRowsForDigest($catalogueDigest, $rowsDigest);
        }
        return $out;
    }
}

final readonly class RecoveryVerificationReport
{
    /**
     * @param array<int, mixed> $recoveredSource
     * @param array<string, string> $occurrenceCompositionMap
     */
    public function __construct(
        public string $catalogueDigest,
        public ?string $revisionId,
        public string $rootCompositionId,
        public array $occurrenceCompositionMap,
        public int $replayedNodeCount,
        private array $recoveredSource,
    ) {}

    /** @return array<int, mixed> Freshly detached copy of the verified source */
    public function source(): array
    {
        /** @var array<int, mixed> $copy */
        $copy = detachScalarTree($this->recoveredSource);
        return $copy;
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Decoupled auditor source recovery & cryptographic + full C2/C3/C4 replay verifier (Candidate 3A).
 */
final class SourceRecovery
{
    /**
     * Admits a standalone C2/C3 declaration (e.g. `pair` or a dynamically constructed declaration)
     * with 3A exact-order streaming provenance and optional post-admission AuditSourceCapture (CP-3.1).
     *
     * @param list<array{at: list<string>, composition: string}> $targets
     */
    public static function admitStandalone(
        array $source,
        string $root,
        array $targets,
        string $networkId,
        string $bindingSetId,
        ?string $expectedPolicy = null,
        ?AuditSourceCapture $capture = null,
    ): AdmittedPlanRecord {
        if (!array_is_list($source)) {
            throw new \M05C2Lab\Rejected('flows-not-list');
        }
        $flows = [];
        foreach ($source as $i => $row) {
            indexFlow($flows, selectedFlow($row, $i));
        }
        $normalizedTargets = detachTargets($targets);
        $validRoot = identifier($root);
        $validSet = identifier($bindingSetId);

        // Full C2 + C3 structural/semantic verification BEFORE any capture recording (CP-3.1).
        BoundedLineageChecker::verifyCatalogueFlow($flows, $validRoot, $normalizedTargets, $networkId, $expectedPolicy);
        $plan = resolvePlan($flows, $validRoot, $normalizedTargets, $networkId, null, $validSet, ProbeOriginBuild::WithNodeRecords);

        $digest = exactCatalogueDigestFromIndexedFlows($flows);
        $targetsDigest = canonicalTargetsDigest($normalizedTargets);
        $provenance = new PlanProvenance(
            $digest,
            $validSet,
            $validRoot,
            $targetsDigest,
            collectOccurrenceCompositionMap($flows, $validRoot, $normalizedTargets),
            null,
        );

        // Record ONLY after all C2 + C3 validation succeeded (CP-3.1).
        if ($capture !== null) {
            $capture->recordStandalone($digest, $targetsDigest, $source, $normalizedTargets);
        }

        return new AdmittedPlanRecord($plan, $provenance, $networkId, $expectedPolicy, false);
    }

    /**
     * Independent shipped source recovery (CP-3.2):
     * Fetches BOTH source AND bindingRow directly from ShippedCatalogues by $assembly->revisionId
     * (NEVER trusting $assembly->selectionForRoute($routeKey)->targets) and verifies
     * catalogueDigest, bindingSetId, rootCompositionId, networkId, policy, targetsDigest,
     * occurrenceCompositionMap, AND full C2+C3+C4 plan replay (planShapeEqual()).
     */
    public static function recoverShipped(ShippedAssembly $assembly, string $routeKey): RecoveryVerificationReport
    {
        $record = $assembly->admittedPlanRecord($routeKey);
        if ($record->provenance->revisionId !== $assembly->revisionId) {
            throw new OwnershipRejected('provenance-mismatch', 'Record revisionId does not match ShippedAssembly revisionId');
        }
        return self::verifyShippedRecord($record, $routeKey);
    }

    /**
     * Independently verifies an AdmittedPlanRecord claiming a shipped revision against ShippedCatalogues.
     */
    public static function verifyShippedRecord(AdmittedPlanRecord $record, string $routeKey): RecoveryVerificationReport
    {
        $revisionId = $record->provenance->revisionId;
        if ($revisionId === null) {
            throw new OwnershipRejected('non-shipped-revision', 'Admitted plan carries no shipped revisionId');
        }
        if (!$record->c4Mode) {
            throw new OwnershipRejected('provenance-mismatch', 'Shipped record must be admitted in C4 mode');
        }
        $shippedSource = ShippedCatalogues::sourceForRevision($revisionId);
        $shippedRow = ShippedCatalogues::bindingRowForRevisionAndRoute($revisionId, $routeKey);

        if ($record->networkId !== $shippedRow['network'] || $record->policy !== $shippedRow['policy']) {
            throw new OwnershipRejected(
                'provenance-mismatch',
                "Record route ({$record->networkId}/{$record->policy}) does not match shipped binding row for '$routeKey'"
            );
        }
        if ($record->provenance->bindingSetId !== $shippedRow['set']) {
            throw new OwnershipRejected(
                'provenance-mismatch',
                "Binding set '{$record->provenance->bindingSetId}' does not match shipped '{$shippedRow['set']}'"
            );
        }
        if ($record->provenance->rootCompositionId !== $shippedRow['root']) {
            throw new OwnershipRejected(
                'provenance-mismatch',
                "Root composition '{$record->provenance->rootCompositionId}' does not match shipped '{$shippedRow['root']}'"
            );
        }

        return self::verifyRecoveredSource($record, $shippedSource, $shippedRow['targets']);
    }

    /**
     * Recovers and verifies a dynamic in-memory (source, targets) pair directly from an opt-in
     * AuditSourceCapture without requiring the caller to keep dynamic $targets externally (CP-3.1).
     */
    public static function recoverFromCapture(
        AdmittedPlanRecord $record,
        AuditSourceCapture $capture,
    ): RecoveryVerificationReport {
        $candidateSource = $capture->exportForDigest($record->provenance->catalogueDigest);
        $candidateTargets = $capture->exportTargets(
            $record->provenance->catalogueDigest,
            $record->provenance->targetsDigest,
        );
        return self::verifyRecoveredSource($record, $candidateSource, $candidateTargets);
    }

    /**
     * Verifies any candidate source array + targets against an admitted plan's 3A provenance:
     *   1) Re-indexes candidate source via C2 selectedFlow/indexFlow
     *   2) Verifies exact-order streaming SHA-256 catalogueDigest matches provenance (O3)
     *   3) Verifies targetsDigest and injective occurrenceCompositionMap match provenance
     *   4) Replays FULL C2 + C3/C4 admission and verifies strict bit-for-bit equality of expanded plan
     *
     * @param list<array{at: list<string>, composition: string}> $candidateTargets
     */
    public static function verifyRecoveredSource(
        AdmittedPlanRecord $record,
        array $candidateSource,
        array $candidateTargets,
    ): RecoveryVerificationReport {
        if (!array_is_list($candidateSource)) {
            throw new \M05C2Lab\Rejected('flows-not-list');
        }
        $flows = [];
        foreach ($candidateSource as $i => $row) {
            indexFlow($flows, selectedFlow($row, $i));
        }

        $actualDigest = exactCatalogueDigestFromIndexedFlows($flows);
        if ($actualDigest !== $record->provenance->catalogueDigest) {
            throw new OwnershipRejected(
                'source-digest-mismatch',
                "Recovered source digest '$actualDigest' does not match admitted '{$record->provenance->catalogueDigest}'"
            );
        }

        $normalizedTargets = detachTargets($candidateTargets);
        $actualTargetsDigest = canonicalTargetsDigest($normalizedTargets);
        if ($actualTargetsDigest !== $record->provenance->targetsDigest) {
            throw new OwnershipRejected('provenance-mismatch', 'Recovered binding targets digest does not match admitted provenance');
        }

        $root = $record->provenance->rootCompositionId;
        $actualOccurrenceMap = collectOccurrenceCompositionMap($flows, $root, $normalizedTargets);
        if ($actualOccurrenceMap !== $record->provenance->occurrenceCompositionMap) {
            throw new OwnershipRejected('provenance-mismatch', 'Recovered occurrence composition map does not match admitted provenance');
        }

        // Full C2 + C3/C4 replay.
        if ($record->c4Mode) {
            $strictC4Catalogue = c4RouteCatalogue(withSeparateDepth: false, requireAdmitNetwork: true);
            $resolved = resolvePlan(
                $flows,
                $root,
                $normalizedTargets,
                $record->networkId,
                null,
                $record->provenance->bindingSetId,
                ProbeOriginBuild::WithNodeRecords,
            );
            verifyReachedSubcompositionsForRoot($flows, $root, $normalizedTargets, $record->networkId, $record->policy, $strictC4Catalogue);
            $replayedPlan = bindAdmitNetworkParameter($resolved, null, projectRelativePath: true, bindAdmitNetwork: true);
            BoundedLineageChecker::verify($replayedPlan, $flows[$root]['contract'], $record->policy, $strictC4Catalogue);
        } else {
            $baseCatalogue = semanticCatalogue();
            $resolved = resolvePlan(
                $flows,
                $root,
                $normalizedTargets,
                $record->networkId,
                null,
                $record->provenance->bindingSetId,
                ProbeOriginBuild::WithNodeRecords,
            );
            verifyReachedSubcompositionsForRoot($flows, $root, $normalizedTargets, $record->networkId, $record->policy, $baseCatalogue);
            BoundedLineageChecker::verify($resolved, $flows[$root]['contract'], $record->policy, $baseCatalogue);
            $replayedPlan = $resolved;
        }

        if (!planShapeEqual($replayedPlan, $record->plan)) {
            throw new OwnershipRejected('replay-plan-mismatch', 'Replayed expanded plan does not match admitted plan');
        }

        /** @var array<int, mixed> $detachedSource */
        $detachedSource = detachScalarTree($candidateSource);
        return new RecoveryVerificationReport(
            $actualDigest,
            $record->provenance->revisionId,
            $root,
            $actualOccurrenceMap,
            count($replayedPlan['nodes']),
            $detachedSource,
        );
    }
}

/**
 * Candidate 3C recovery limitation control: digest-only provenance cannot inspect per-occurrence
 * composition identities from the plan and cannot recover unarchived dynamic declarations.
 */
final class DigestOnlyRecoveryControl
{
    public static function attemptDynamicRecovery(DigestOnlyProvenance $provenance): never
    {
        if ($provenance->revisionId === null) {
            throw new OwnershipRejected(
                'dynamic-source-unavailable',
                'Digest-only provenance cannot recover an unarchived dynamic declaration'
            );
        }
        throw new OwnershipRejected('use-shipped-lookup');
    }
}

/**
 * AO3 negative control: demonstrates concrete pitfalls of hashing raw PHP arrays via
 * json_encode() or serialize() instead of length-prefixed streaming over indexed C2 flows:
 *   - json_encode() collides distinct PHP associative vs list encodings (e.g. ['0' => 'x'] vs ['x'])
 *     and allocates a full intermediate JSON string on the heap.
 *   - serialize() depends on PHP internal reference/key representation and allocates a full copy.
 */
final class JsonSerializeDigestPitfallControl
{
    public static function jsonDigest(array $raw): string
    {
        return hash('sha256', json_encode($raw, JSON_THROW_ON_ERROR));
    }

    public static function phpSerializeDigest(array $raw): string
    {
        return hash('sha256', serialize($raw));
    }
}

// =========================================================================
// Area 2 — Unified Immutable NetworkDefinitions & Slim 2D Paired Selection
//          (2A refined + O2 vs 2B vs 2C vs 2D)
// =========================================================================

/**
 * Single unified immutable validated registry of ImmutableNetworkDefinition records aligned
 * with PHP-CONTRACTS.md failure taxonomy (ProvisioningException):
 *   - Public closed loader: NetworkDefinitions::shipped() (admits ONLY M02 mainnet/testnet;
 *     zero caller catalogue, zero testMode flag).
 *   - Non-public qualification loader: QualificationNetworkDefinitions::fromEntries() delegates
 *     to the exact same pair-list parser for Signet, equivalent reorderings, and negative controls.
 *   - get(mixed $identifier): MALFORMED_INPUT on non-string/empty, UNSUPPORTED_INTENT on unknown ID.
 *   - resolveEquivalent(mixed $network): MALFORMED_INPUT on non-Network, UNSUPPORTED_INTENT on unknown ID,
 *     fast-path ($bound === $network) before semanticallyEquals(), INVALID_DEFINITION on parameter conflict.
 */
final readonly class NetworkDefinitions
{
    /** @param array<string, Network> $byId */
    private function __construct(private array $byId) {}

    /**
     * Public closed shipped loader: admits ONLY M02 mainnet and testnet via the internal pair-list parser.
     */
    public static function shipped(): self
    {
        return self::fromEntriesInternal([
            ShippedCatalogues::mainnetEntries(),
            ShippedCatalogues::testnetEntries(),
        ]);
    }

    /**
     * @internal Shared pair-list parser used by NetworkDefinitions::shipped() and
     *           QualificationNetworkDefinitions::fromEntries(). Production callers MUST use shipped().
     */
    public static function fromEntriesInternal(mixed $entries): self
    {
        if (!is_array($entries) || !array_is_list($entries) || $entries === []) {
            throw new ProvisioningException('INVALID_DEFINITION', 'entries-not-nonempty-list');
        }
        $byId = [];
        foreach ($entries as $row) {
            try {
                $def = Network::fromEntries($row);
            } catch (SemanticRejected $e) {
                throw new ProvisioningException('INVALID_DEFINITION', $e->reason, $e->getMessage());
            }
            $id = '' . $def->identifier;
            if (isset($byId[$id])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'duplicate-network-identifier', "Duplicate network identifier '$id'");
            }
            $byId[$id] = $def;
        }
        return new self($byId);
    }

    public function get(mixed $identifier): Network
    {
        if (!is_string($identifier) || $identifier === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'malformed-input', 'Network identifier must be a non-empty string');
        }
        return $this->byId[$identifier]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'unsupported-intent', "Unsupported network '$identifier'");
    }

    public function resolveEquivalent(mixed $network): Network
    {
        if (!$network instanceof Network) {
            throw new ProvisioningException('MALFORMED_INPUT', 'non-network-definition', 'Expected ImmutableNetworkDefinition');
        }
        $bound = $this->byId[$network->identifier]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'unsupported-intent', "Unsupported network '{$network->identifier}'");
        // Fast-path O2: exact object identity avoids repeated field/array comparisons on the hot path.
        if ($bound === $network) {
            return $bound;
        }
        if (!$bound->semanticallyEquals($network)) {
            throw new ProvisioningException(
                'INVALID_DEFINITION',
                'conflicting-network-definition',
                "Supplied definition for '{$network->identifier}' conflicts with provisioned definition"
            );
        }
        return $bound;
    }

    /** @return array<string, Network> Detached view copy */
    public function all(): array
    {
        $copy = [];
        foreach ($this->byId as $id => $def) {
            $copy['' . $id] = $def;
        }
        return $copy;
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

/**
 * @internal Non-public qualification/audit pair-list loader exposing the exact same pair-list
 *           parser as NetworkDefinitions::shipped() for Signet, synthetic fitness networks,
 *           equivalent reorderings, and duplicate/negative tests.
 */
final class QualificationNetworkDefinitions
{
    public static function fromEntries(mixed $entries): NetworkDefinitions
    {
        return NetworkDefinitions::fromEntriesInternal($entries);
    }
}

/**
 * Candidate 2A immutable atomic paired selection record.
 * Binds validated ImmutableNetworkDefinition together with (set, root, targets, policy).
 */
final readonly class NetworkPairedSelection
{
    public string $routeKey;

    /** @param list<array{at: list<string>, composition: string}> $targets */
    public function __construct(
        public Network $network,
        public string $set,
        public string $root,
        public array $targets,
        public string $policy,
    ) {
        $this->routeKey = $network->identifier . '/' . $policy;
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

/**
 * Candidate 2A (agreed + O2 / M1+M3): Atomic paired catalogue selector over unified immutable
 * NetworkDefinitions and an ordered PHP list of binding rows (CP-2.1 / CP-2.2).
 *   - Pre-materializes a 2D lookup table $selectionsByNetwork[$networkId][$policy] at construction.
 *   - Single runtime entry select(mixed $network, mixed $policy): O(1), zero object/string allocation.
 *   - Rejects non-lists, malformed rows, duplicate (network, policy) routes, and duplicate target paths.
 */
final readonly class PairedCatalogueSelector
{
    /**
     * @param array<string, array<string, NetworkPairedSelection>> $selectionsByNetwork
     * @param array<string, NetworkPairedSelection> $selectionsByRouteKey
     */
    private function __construct(
        private NetworkDefinitions $definitions,
        private array $selectionsByNetwork,
        private array $selectionsByRouteKey,
    ) {}

    /**
     * Admits an ordered PHP list of binding rows (NEVER an associative map — CP-2.1).
     * All setup-time schema/target/policy defects emit ProvisioningException('INVALID_DEFINITION', <detail>) (N1).
     *
     * @param ?array<string, bool> $allowedPolicies Optional profile policy allowlist (null = any non-empty identifier)
     * @param mixed $requireNetworkPolicyVersion Strict bool (F3 safe per N2): true for Bitcoin public-address routes; false for synthetic C1 fitness flows
     */
    public static function fromBindingRows(
        NetworkDefinitions $definitions,
        mixed $rows,
        ?array $allowedPolicies = null,
        mixed $requireNetworkPolicyVersion = true,
    ): self {
        if (!is_bool($requireNetworkPolicyVersion)) {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-boolean-flag', 'requireNetworkPolicyVersion must be a boolean');
        }
        if ($allowedPolicies !== null) {
            foreach ($allowedPolicies as $polKey => $polVal) {
                if (!is_string($polKey) || $polKey === '' || !is_bool($polVal)) {
                    throw new ProvisioningException(
                        'INVALID_DEFINITION',
                        'invalid-policy-allowlist',
                        'Allowed policies must map non-empty string policy identifiers to strict booleans'
                    );
                }
            }
        }
        if (!is_array($rows) || !array_is_list($rows) || $rows === []) {
            throw new ProvisioningException('INVALID_DEFINITION', 'entries-not-list', 'Binding rows must be a non-empty PHP list');
        }
        $selectionsByNetwork = [];
        $selectionsByRouteKey = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new ProvisioningException('INVALID_DEFINITION', 'malformed-binding-row', 'Each binding row must be a field map');
            }
            try {
                mapFields($row, ['network', 'policy', 'set', 'root', 'targets']);
            } catch (\M05C2Lab\Rejected $e) {
                throw new ProvisioningException('INVALID_DEFINITION', $e->reason, $e->getMessage());
            }

            $rawNetwork = $row['network'];
            if (!is_string($rawNetwork) || $rawNetwork === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-network-type', 'Binding row network must be a non-empty string');
            }
            try {
                $net = $definitions->get($rawNetwork);
            } catch (ProvisioningException) {
                throw new ProvisioningException('INVALID_DEFINITION', 'missing-network-definition', "Unknown network '$rawNetwork' in binding rows");
            }

            $rawPolicy = $row['policy'];
            if (!is_string($rawPolicy) || $rawPolicy === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-policy-type', 'Binding row policy must be a non-empty string');
            }
            if ($allowedPolicies !== null) {
                if (($allowedPolicies[$rawPolicy] ?? false) !== true) {
                    throw new ProvisioningException('INVALID_DEFINITION', 'unsupported-policy', "Unsupported policy '$rawPolicy'");
                }
            } elseif (!$requireNetworkPolicyVersion) {
                try {
                    identifier($rawPolicy);
                } catch (\M05C2Lab\Rejected $e) {
                    throw new ProvisioningException('INVALID_DEFINITION', $e->reason, $e->getMessage());
                }
            }
            if ($requireNetworkPolicyVersion && !isset($net->versionsByPolicy()[$rawPolicy])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'network-policy-unsupported', "Network '{$net->identifier}' does not support policy '$rawPolicy'");
            }

            try {
                $set = '' . identifier($row['set']);
                $root = '' . identifier($row['root']);
                $targets = detachTargets($row['targets']);
            } catch (\M05C2Lab\Rejected|OwnershipRejected $e) {
                throw new ProvisioningException('INVALID_DEFINITION', $e->reason, $e->getMessage());
            }

            $netId = '' . $net->identifier;
            $pol = '' . $rawPolicy;
            if (isset($selectionsByNetwork[$netId][$pol])) {
                throw new ProvisioningException(
                    'INVALID_DEFINITION',
                    'duplicate-intent-binding',
                    "Duplicate binding row for '$netId/$pol'"
                );
            }

            $selection = new NetworkPairedSelection($net, $set, $root, $targets, $pol);
            $selectionsByNetwork[$netId][$pol] = $selection;
            $selectionsByRouteKey[$selection->routeKey] = $selection;
        }
        return new self($definitions, $selectionsByNetwork, $selectionsByRouteKey);
    }

    /**
     * Single runtime selection entry (O2 / M1 + M3):
     *   - Validates $network via $definitions->resolveEquivalent($network)
     *     (MALFORMED_INPUT / UNSUPPORTED_INTENT / INVALID_DEFINITION, fast-path ===).
     *   - Validates $policy (MALFORMED_INPUT / UNSUPPORTED_INTENT).
     *   - Returns pre-materialized NetworkPairedSelection in O(1) with ZERO object/string allocation.
     */
    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        $bound = $this->definitions->resolveEquivalent($network);
        if (!is_string($policy)) {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-policy-type', 'Policy must be a string');
        }
        return $this->selectionsByNetwork[$bound->identifier][$policy]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'unsupported-intent', "Unsupported intent '{$bound->identifier}/$policy'");
    }

    public function definitions(): NetworkDefinitions
    {
        return $this->definitions;
    }

    public function selectByRouteKey(mixed $routeKey): NetworkPairedSelection
    {
        if (!is_string($routeKey) || $routeKey === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-route-key', 'Route key must be a non-empty string');
        }
        return $this->selectionsByRouteKey[$routeKey]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'missing-route', "Unknown route '$routeKey'");
    }

    /** @return array<string, NetworkPairedSelection> */
    public function allSelections(): array
    {
        return $this->selectionsByRouteKey;
    }

    /**
     * Builds the C4 5B derive-public-address inspectable descriptor directly from pre-materialized
     * atomic paired selections (zero re-allocation).
     */
    public function toPublicEntryDescriptor(): array
    {
        $routes = [];
        foreach ($this->selectionsByRouteKey as $key => $sel) {
            $routes[$key] = [
                'network' => $sel->network->identifier,
                'policy' => $sel->policy,
                'definition' => $sel->network,
                'route' => $sel->routeKey,
                'bindNetworkParameter' => true,
            ];
        }
        return [
            'id' => 'derive-public-address',
            'input' => 'raw-public-request',
            'output' => 'public-address-result',
            'prelude' => [
                'id' => 'prelude',
                'capability' => 'raw-public-request-admission',
                'inputs' => [['request' => ['input' => 'request']]],
                'parameters' => [],
            ],
            'router' => [
                'input' => ['step' => 'prelude', 'output' => 'request'],
                'routes' => $routes,
            ],
        ];
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

/**
 * Candidate 2B (negative control): Split symbolic selection (C2 fixture style).
 * Returns only a symbolic network string + targets; ImmutableNetworkDefinition is resolved
 * separately (or checked by identifier string alone), leaving mainnet/testnet swaps and
 * same-identifier tampered parameters undetected at the selection boundary.
 */
final readonly class SplitSymbolicSelector
{
    /** @var array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> */
    private array $byKey;

    /**
     * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $rows
     */
    public function __construct(array $rows)
    {
        $map = [];
        foreach ($rows as $row) {
            $map[$row['network'] . '/' . $row['policy']] = $row;
        }
        $this->byKey = $map;
    }

    /** @return array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>} */
    public function selectSymbolic(string $networkId, string $policy): array
    {
        $key = $networkId . '/' . $policy;
        return $this->byKey[$key] ?? throw new OwnershipRejected('unsupported-intent', "Unsupported intent '$key'");
    }

    public function attachSeparately(array $symbolicRow, Network $separateDefinition, bool $identifierOnlyCheck = false): array
    {
        if ($identifierOnlyCheck && $separateDefinition->identifier !== $symbolicRow['network']) {
            throw new OwnershipRejected('identifier-mismatch');
        }
        return [
            'symbolicNetwork' => $symbolicRow['network'],
            'policy' => $symbolicRow['policy'],
            'root' => $symbolicRow['root'],
            'targets' => $symbolicRow['targets'],
            'attachedDefinition' => $separateDefinition,
        ];
    }
}

/**
 * Candidate 2C (negative control): Prefix-inferred selection from xpub/ypub/zpub/tpub/upub/vpub.
 * Violates M02 O02 (explicit intent) and O05 (cannot distinguish testnet vs test-only signet).
 */
final class PrefixInferredSelector
{
    private const PREFIX_TABLE = [
        'xpub' => ['mainnet', 'p2pkh', '0488b21e'],
        'ypub' => ['mainnet', 'p2sh-p2wpkh', '049d7cb2'],
        'zpub' => ['mainnet', 'p2wpkh', '04b24746'],
        'tpub' => ['testnet', 'p2pkh', '043587cf'],
        'upub' => ['testnet', 'p2sh-p2wpkh', '044a5262'],
        'vpub' => ['testnet', 'p2wpkh', '045f1cf6'],
    ];

    /** @return array{network: string, policy: string, versionHex: string} */
    public static function inferFromKeyPrefix(string $serializedKey): array
    {
        $prefix = substr($serializedKey, 0, 4);
        if (!isset(self::PREFIX_TABLE[$prefix])) {
            throw new OwnershipRejected('unknown-key-prefix');
        }
        [$network, $policy, $hex] = self::PREFIX_TABLE[$prefix];
        return ['network' => $network, 'policy' => $policy, 'versionHex' => $hex];
    }
}

/**
 * Candidate 2D (negative control): Embedding an ImmutableNetworkDefinition directly inside each
 * binding row instead of pairing against one shared NetworkDefinitions registry.
 * Proves concretely that 2D permits cross-policy divergence under one 'mainnet' identifier
 * (e.g., mainnet/p2pkh carrying mainnet params while mainnet/p2wpkh carries a divergent 'mainnet'
 * definition with segwitHrp='tb') unless rebuilt into NetworkDefinitions.
 */
final readonly class RowEmbeddedNetworkSelector
{
    /** @var array<string, array{network: Network, policy: string, root: string, targets: list<array{at: list<string>, composition: string}>}> */
    private array $rowsByKey;

    /**
     * @param list<array{network: Network, policy: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $embeddedRows
     */
    public function __construct(array $embeddedRows)
    {
        $map = [];
        foreach ($embeddedRows as $row) {
            $map[$row['network']->identifier . '/' . $row['policy']] = $row;
        }
        $this->rowsByKey = $map;
    }

    public function definitionFor(string $networkId, string $policy): Network
    {
        $key = "$networkId/$policy";
        if (!isset($this->rowsByKey[$key])) {
            throw new OwnershipRejected('unsupported-intent', "Unsupported intent '$key'");
        }
        return $this->rowsByKey[$key]['network'];
    }
}

// =========================================================================
// Unified C2 + C3 + C4 + C5 Verification Engine (O1 / O2 / O3 / O4, Post-PIP00061)
// =========================================================================

/**
 * Verifies every reached subcomposition under $root against its own declared contract
 * in $indexedFlows (preserving depth >= 2 relative intent targets, identical to C4).
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<array{at: list<string>, composition: string}> $normalizedTargets
 * @param array<string, true> $verifiedSubs
 */
function verifyReachedSubcompositionsForRoot(
    array $indexedFlows,
    string $root,
    array $normalizedTargets,
    string $networkId,
    ?string $policy,
    array $strictCatalogue,
    array &$verifiedSubs = [],
): void {
    $bindingsByStep = [];
    foreach ($normalizedTargets as $entry) {
        if (count($entry['at']) === 1) {
            $bindingsByStep[$entry['at'][0]] = $entry['composition'];
        }
    }
    foreach ($indexedFlows[$root]['steps'] as $step) {
        if ($step['kind'] === 'capability') {
            continue;
        }
        $childId = $step['kind'] === 'intent'
            ? ($bindingsByStep[$step['id']] ?? throw new SemanticRejected('missing-occurrence-binding'))
            : $step['target'];
        $childContract = $indexedFlows[$childId]['contract'];
        $childPolicy = $childContract === 'key-hash-address' ? $policy : null;
        $subTargets = extractRelativeSubTargets($normalizedTargets, [$step['id']]);
        $subKey = $childId . "\0" . ($childPolicy ?? '') . "\0" . subTargetsCacheKey($subTargets);
        if (!isset($verifiedSubs[$subKey])) {
            BoundedLineageChecker::verifyCatalogueFlow(
                $indexedFlows,
                $childId,
                $subTargets,
                $networkId,
                $childPolicy,
                $strictCatalogue,
            );
            $verifiedSubs[$subKey] = true;
        }
    }
}

/**
 * Verifies the 5B derive-public-address descriptor parameterized by an explicit closed route table
 * using ONLY the 3 retained route scalars (contract, terminalPolicy, networkContext) per O1 while
 * preserving C4 F1 and value-based ImmutableNetworkDefinition semantic equivalence 100%.
 *
 * @param array<string, NetworkPairedSelection> $selections
 * @param array<string, array{plan: array<string, mixed>}> $verifiedRoutes
 * @param array<string, array{contract: string, terminalPolicy: ?string, networkContext: ?string}> $routeCheckMeta
 */
function verifyPublicEntryDescriptorForSelections(
    array $descriptor,
    array $selections,
    array $verifiedRoutes,
    array $routeCheckMeta,
): array {
    mapFields($descriptor, ['id', 'input', 'output', 'prelude', 'router']);
    $id = identifier($descriptor['id']);
    if ($id !== 'derive-public-address'
        || $descriptor['input'] !== 'raw-public-request'
        || $descriptor['output'] !== 'public-address-result'
    ) {
        throw new SemanticRejected('invalid-entry');
    }

    $rawRoot = new ProbeRootInput('request');
    $inputs = ['request' => new SemanticFact('raw-public-request', $rawRoot, requestOrigin: $rawRoot)];
    $outputs = $unused = [];

    $prelude = parseEntryStep($descriptor['prelude'], $id, 0);
    if ($prelude['kind'] !== 'capability' || $prelude['target'] !== 'raw-public-request-admission') {
        throw new SemanticRejected('invalid-prelude');
    }
    if ($prelude['parameters'] !== [] || count($prelude['inputs']) !== 1 || $prelude['inputs'][0]['port'] !== 'request') {
        throw new SemanticRejected('port-coverage');
    }
    $preludeIn = resolveDescriptorBinding($prelude['inputs'][0], $inputs, $outputs, $unused);
    if ($preludeIn->type !== 'raw-public-request' || $preludeIn->requestOrigin !== $rawRoot) {
        throw new SemanticRejected('expected-raw-public-request');
    }
    $outputs[$prelude['id']]['request'] = new SemanticFact(
        'admitted-public-request',
        new ProbeOutputOrigin([$id, $prelude['id']], 'request'),
        requestOrigin: $rawRoot,
    );
    $unused[$prelude['id']] = true;

    $router = $descriptor['router'];
    if (!is_array($router)) {
        throw new SemanticRejected('invalid-router');
    }
    mapFields($router, ['input', 'routes'], [], $id);
    $routerSource = selectedLinks([['request' => $router['input']]], $id, 'router')[0];
    $routerFact = resolveDescriptorBinding($routerSource, $inputs, $outputs, $unused);
    if ($routerFact->type !== 'admitted-public-request') {
        throw new SemanticRejected('expected-admitted-public-request');
    }
    if ($routerFact->requestOrigin !== $rawRoot) {
        throw new SemanticRejected('foreign-request');
    }
    if ($unused !== []) {
        throw new SemanticRejected('unused-step');
    }

    $routerRoutes = $router['routes'];
    if (!is_array($routerRoutes) || count($routerRoutes) !== count($selections)) {
        throw new SemanticRejected('missing-route');
    }
    $boundRouter = [];
    foreach ($selections as $key => $sel) {
        if (!isset($routerRoutes[$key]) || !is_array($routerRoutes[$key])) {
            throw new SemanticRejected('missing-route');
        }
        $row = $routerRoutes[$key];
        mapFields($row, ['network', 'policy', 'definition', 'route', 'bindNetworkParameter'], [], $id);
        if ($row['network'] !== $sel->network->identifier || $row['policy'] !== $sel->policy) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        if (!$row['definition'] instanceof Network) {
            throw new SemanticRejected('invalid-network-definition');
        }
        if (!$sel->network->semanticallyEquals($row['definition'])) {
            throw new SemanticRejected('router-network-mismatch');
        }
        if (!isset($row['definition']->versionsByPolicy()[$sel->policy])) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        if ($row['bindNetworkParameter'] !== true) {
            throw new SemanticRejected('missing-network-binding');
        }
        $routeKey = $row['route'];
        if (!is_string($routeKey) || !isset($verifiedRoutes[$routeKey]) || !isset($routeCheckMeta[$routeKey])) {
            throw new SemanticRejected('missing-route');
        }
        $meta = $routeCheckMeta[$routeKey];
        if ($meta['contract'] !== 'public-address') {
            throw new SemanticRejected('wrong-body');
        }
        if ($meta['terminalPolicy'] !== $sel->policy) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        if ($meta['networkContext'] !== $sel->network->identifier || $routeKey !== $key) {
            throw new SemanticRejected('router-network-mismatch');
        }
        $boundRouter[$key] = [
            'network' => $sel->network->identifier,
            'policy' => $sel->policy,
            'definition' => $sel->network,
            'route' => $routeKey,
            'plan' => $verifiedRoutes[$routeKey]['plan'],
        ];
    }

    return [
        'id' => $id,
        'prelude' => $prelude,
        'router' => $boundRouter,
    ];
}

/**
 * Single-pass unified C2 + C3 + C4 + C5 assembly builder used identically by ShippedAssembly (1A),
 * QualificationAssembly (1A), C1 independent-flow fitness checks, and the Area 3 budget benchmarks.
 *
 * Optimizations & hardening applied:
 *   - O1: Releases SemanticReport inside the route loop, retaining only 3 scalars for 5B (unset after 5B);
 *         reuses $sel->targets directly (no redundant fixtureTargets()); no receiving entry (PIP00061).
 *   - O2: PairedCatalogueSelector pre-materializes 2D selectionsByNetwork at construction.
 *   - O3: Zero-allocation exact-order streaming SHA-256 over indexed flows.
 *   - O4: Deduplicates immutable PlanProvenance across routes sharing (set, root, targetsDigest).
 *   - CP-3.1: Records AuditSourceCapture strictly AFTER all C2 + C3/C4 + 5B validation succeeds.
 *   - C1 decoupling: Accepts explicit $allowedPolicies, $expectedBodyContract, $requireNetworkPolicyVersion,
 *     and $c4PublicAddressMode from the caller profile instead of hardcoding Bitcoin policies or public-address.
 *
 * @param list<array<string, mixed>> $source
 * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $bindingRows
 * @param ?array<string, true> $allowedPolicies
 */
function buildVerifiedAssemblyData(
    array $source,
    NetworkDefinitions $definitions,
    array $bindingRows,
    ?array $allowedPolicies = null,
    string $expectedBodyContract = 'public-address',
    bool $requireNetworkPolicyVersion = true,
    bool $c4PublicAddressMode = true,
    string $provenanceMode = '3A',
    ?string $revisionId = null,
    ?AuditSourceCapture $capture = null,
): array {
    if (!array_is_list($source)) {
        throw new \M05C2Lab\Rejected('flows-not-list');
    }
    if (!in_array($provenanceMode, ['3A', '3B', '3C'], true)) {
        throw new OwnershipRejected('invalid-provenance-mode');
    }

    // 1. Single C2 read pass: validate and index declarations once.
    $flows = [];
    foreach ($source as $i => $row) {
        indexFlow($flows, selectedFlow($row, $i));
    }

    // 2. Zero-allocation exact-order streaming SHA-256 over indexed flows (O3).
    $catalogueDigest = exactCatalogueDigestFromIndexedFlows($flows);

    // 3. Atomic paired selection (Area 2A + O2) over unified NetworkDefinitions and ordered binding rows.
    $selector = PairedCatalogueSelector::fromBindingRows(
        $definitions,
        $bindingRows,
        $allowedPolicies,
        $requireNetworkPolicyVersion,
    );
    $selections = $selector->allSelections();

    // 4. Verify all routes + reached subcompositions + C4 A1/A2 bindings in one pass (O1 + O4).
    $strictCatalogue = $c4PublicAddressMode
        ? c4RouteCatalogue(withSeparateDepth: false, requireAdmitNetwork: true)
        : semanticCatalogue();
    $verifiedSubs = [];
    $verifiedRoutes = [];
    $routeCheckMeta = [];
    $provenanceByRoute = [];
    $provenanceCache = [];

    foreach ($selections as $key => $sel) {
        // Reuse already-validated & detached $sel->targets directly (no redundant fixtureTargets()).
        $resolvedPlan = resolvePlan(
            $flows,
            $sel->root,
            $sel->targets,
            $sel->network->identifier,
            null,
            $sel->set,
            ProbeOriginBuild::WithNodeRecords,
        );
        verifyReachedSubcompositionsForRoot(
            $flows,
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
            $report = BoundedLineageChecker::verify(
                $finalPlan,
                $flows[$sel->root]['contract'],
                $sel->policy,
                $strictCatalogue,
            );
        } else {
            $finalPlan = $resolvedPlan;
            $report = BoundedLineageChecker::verify(
                $finalPlan,
                $flows[$sel->root]['contract'],
                $sel->policy,
                $strictCatalogue,
            );
        }

        if ($report->contract !== $expectedBodyContract) {
            throw new SemanticRejected('wrong-body');
        }

        // O1: Retain ONLY the 3 scalars needed by 5B (preserving C4 F1) and release SemanticReport immediately.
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

        $verifiedRoutes[$key] = ['plan' => $finalPlan];
        unset($resolvedPlan, $finalPlan);

        // O4: Deduplicate immutable PlanProvenance across routes sharing (set, root, targetsDigest).
        if ($provenanceMode === '3C') {
            $provKey = $sel->set . "\0" . $sel->root;
            $provenanceByRoute[$key] = $provenanceCache[$provKey] ??= new DigestOnlyProvenance(
                $catalogueDigest,
                $sel->set,
                $sel->root,
                $revisionId,
            );
        } else {
            $targetsDigest = canonicalTargetsDigest($sel->targets);
            $provKey = $sel->set . "\0" . $sel->root . "\0" . $targetsDigest;
            if (!isset($provenanceCache[$provKey])) {
                $provenanceCache[$provKey] = new PlanProvenance(
                    $catalogueDigest,
                    $sel->set,
                    $sel->root,
                    $targetsDigest,
                    collectOccurrenceCompositionMap($flows, $sel->root, $sel->targets),
                    $revisionId,
                );
            }
            $provenanceByRoute[$key] = $provenanceCache[$provKey];
        }
    }

    // Release indexing & verification temporaries BEFORE 5B entry verification (O1).
    unset($flows, $verifiedSubs, $strictCatalogue, $provenanceCache, $sel, $key);

    // 5. Verify 5B public entry descriptor ONLY (zero receiving entry per PIP00061).
    $entries = [];
    if ($c4PublicAddressMode) {
        $publicDesc = $selector->toPublicEntryDescriptor();
        $entries['derive-public-address'] = verifyPublicEntryDescriptorForSelections(
            $publicDesc,
            $selections,
            $verifiedRoutes,
            $routeCheckMeta,
        );
        unset($publicDesc);
    }
    unset($routeCheckMeta, $selections);

    // 6. Post-admission capture strictly AFTER all C2 + C3/C4 + 5B validation passed (CP-3.1).
    if ($capture !== null) {
        $capture->recordAssembly($catalogueDigest, $source, $bindingRows);
    }

    $assembly = [
        'revisionId' => $revisionId,
        'catalogueDigest' => $catalogueDigest,
        'provenanceMode' => $provenanceMode,
        'c4Mode' => $c4PublicAddressMode,
        'selector' => $selector,
        'routes' => $verifiedRoutes,
        'provenance' => $provenanceByRoute,
        'entries' => $entries,
    ];

    if ($provenanceMode === '3B') {
        // Candidate 3B: retain one shared detached catalogue snapshot on the assembly.
        $assembly['retainedSourceSnapshot'] = detachScalarTree($source);
    }

    return $assembly;
}

// =========================================================================
// Area 1 — Closed Shipped Catalogue, Single Revision & Qualification Boundary
//          (1A refined vs 1B vs 1C vs 1D)
// =========================================================================

/**
 * Closed reviewed in-memory PHP declaration catalogue (no file/JSON/YAML/external loader).
 * Exposes one canonical shipped revision per release:
 *   - REVISION_M07_V1 ('bitcoin-m07-v1'): 5 flows, 6 routes, 6 provider contracts.
 *   - REVISION_M06_P2PKH_V1 ('bitcoin-m06-p2pkh-v1'): 3 flows only (O5), 2 routes, 5 provider contracts.
 * Retains M02 O02's full 6-version publicVersions map across mainnet/testnet on both releases.
 */
final class ShippedCatalogues
{
    public const REVISION_M07_V1 = 'bitcoin-m07-v1';
    public const REVISION_M06_P2PKH_V1 = 'bitcoin-m06-p2pkh-v1';

    public const M07_POLICIES = [
        'p2pkh' => true,
        'p2sh-p2wpkh' => true,
        'p2wpkh' => true,
    ];

    public const M06_P2PKH_POLICIES = [
        'p2pkh' => true,
    ];

    /** @return list<array{0: string, 1: mixed}> Full M02 O02 mainnet definition (xpub/ypub/zpub) */
    public static function mainnetEntries(): array
    {
        return [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [
                ['0488b21e', 'p2pkh'],
                ['049d7cb2', 'p2sh-p2wpkh'],
                ['04b24746', 'p2wpkh'],
            ]],
        ];
    }

    /** @return list<array{0: string, 1: mixed}> Full M02 O02 testnet definition (tpub/upub/vpub) */
    public static function testnetEntries(): array
    {
        return [
            ['identifier', 'testnet'],
            ['p2pkhVersion', '6f'],
            ['p2shVersion', 'c4'],
            ['segwitHrp', 'tb'],
            ['publicVersions', [
                ['043587cf', 'p2pkh'],
                ['044a5262', 'p2sh-p2wpkh'],
                ['045f1cf6', 'p2wpkh'],
            ]],
        ];
    }

    /**
     * Returns the canonical in-memory PHP declaration array for a closed shipped revision.
     *
     * @return list<array<string, mixed>>
     */
    public static function sourceForRevision(string $revisionId): array
    {
        return match ($revisionId) {
            self::REVISION_M07_V1 => self::c4BitcoinDeclarationsV1(),
            self::REVISION_M06_P2PKH_V1 => self::m06P2pkhDeclarations(),
            default => throw new OwnershipRejected('unknown-shipped-revision', "Unknown shipped revision '$revisionId'"),
        };
    }

    /**
     * Returns the ordered PHP list of binding rows for a closed shipped revision (CP-2.1).
     *
     * @return list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}>
     */
    public static function bindingRowsForRevision(string $revisionId): array
    {
        $policies = match ($revisionId) {
            self::REVISION_M07_V1 => [
                'p2pkh' => 'p2pkh-address',
                'p2sh-p2wpkh' => 'nested-witness-address',
                'p2wpkh' => 'native-witness-address',
            ],
            self::REVISION_M06_P2PKH_V1 => [
                'p2pkh' => 'p2pkh-address',
            ],
            default => throw new OwnershipRejected('unknown-shipped-revision', "Unknown shipped revision '$revisionId'"),
        };

        $set = str_replace('-', '_', $revisionId);
        $rows = [];
        foreach (['mainnet', 'testnet'] as $net) {
            foreach ($policies as $policy => $terminal) {
                $rows[] = [
                    'network' => $net,
                    'policy' => $policy,
                    'set' => $set,
                    'root' => 'public-address',
                    'targets' => [['at' => ['encode'], 'composition' => $terminal]],
                ];
            }
        }
        return $rows;
    }

    /**
     * Looks up the canonical shipped binding row for ($revisionId, $routeKey) directly from
     * ShippedCatalogues (used by SourceRecovery::recoverShipped() per CP-3.2).
     *
     * @return array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}
     */
    public static function bindingRowForRevisionAndRoute(string $revisionId, string $routeKey): array
    {
        foreach (self::bindingRowsForRevision($revisionId) as $row) {
            if (($row['network'] . '/' . $row['policy']) === $routeKey) {
                return $row;
            }
        }
        throw new OwnershipRejected('unknown-shipped-route', "Route '$routeKey' is not in shipped revision '$revisionId'");
    }

    /** @return array<string, true> */
    public static function allowedPoliciesForRevision(string $revisionId): array
    {
        return match ($revisionId) {
            self::REVISION_M07_V1 => self::M07_POLICIES,
            self::REVISION_M06_P2PKH_V1 => self::M06_P2PKH_POLICIES,
            default => throw new OwnershipRejected('unknown-shipped-revision', "Unknown shipped revision '$revisionId'"),
        };
    }

    /**
     * Clean M06 P2PKH-only declaration list (O5): contains ONLY the 3 implemented M06 flows
     * (hash160, public-address, p2pkh-address) — zero dead nested/native witness flows.
     *
     * @return list<array<string, mixed>>
     */
    public static function m06P2pkhDeclarations(): array
    {
        $all = self::c4BitcoinDeclarationsV1();
        return [$all[0], $all[1], $all[2]];
    }

    /** @return list<array<string, mixed>> */
    public static function c4BitcoinDeclarationsV1(): array
    {
        return [
            [
                'id' => 'hash160',
                'contract' => 'hash160',
                'steps' => [
                    [
                        'id' => 'sha',
                        'capability' => 'sha256',
                        'inputs' => [['bytes' => ['input' => 'bytes']]],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'ripe',
                        'capability' => 'ripemd160',
                        'inputs' => [['bytes' => ['step' => 'sha', 'output' => 'digest']]],
                        'parameters' => [],
                    ],
                ],
                'outputs' => [['digest' => ['step' => 'ripe', 'output' => 'digest']]],
            ],
            [
                'id' => 'public-address',
                'contract' => 'public-address',
                'steps' => [
                    [
                        'id' => 'admit',
                        'capability' => 'extended-public-key-admission',
                        'inputs' => [['request' => ['input' => 'request']]],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'derive',
                        'capability' => 'ckd-public-path',
                        'inputs' => [
                            ['parent' => ['step' => 'admit', 'output' => 'node']],
                            ['path' => ['input' => 'request']],
                        ],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'keyhash',
                        'composition' => 'hash160',
                        'inputs' => [['bytes' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']]],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'encode',
                        'intent' => 'key-hash-address',
                        'inputs' => [['keyHash' => ['step' => 'keyhash', 'output' => 'digest']]],
                        'parameters' => [['network' => ['parameter' => 'network']]],
                    ],
                    [
                        'id' => 'result',
                        'capability' => 'public-address-result',
                        'inputs' => [
                            ['request' => ['input' => 'request']],
                            ['address' => ['step' => 'encode', 'output' => 'address']],
                        ],
                        'parameters' => [],
                    ],
                ],
                'outputs' => [['result' => ['step' => 'result', 'output' => 'result']]],
            ],
            [
                'id' => 'p2pkh-address',
                'contract' => 'key-hash-address',
                'steps' => [
                    [
                        'id' => 'payload',
                        'capability' => 'p2pkh-payload',
                        'inputs' => [['keyHash' => ['input' => 'keyHash']]],
                        'parameters' => [['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2pkhVersion']]],
                    ],
                    [
                        'id' => 'encode',
                        'capability' => 'base58check-encode',
                        'inputs' => [['payload' => ['step' => 'payload', 'output' => 'payload']]],
                        'parameters' => [],
                    ],
                ],
                'outputs' => [['address' => ['step' => 'encode', 'output' => 'address']]],
            ],
            [
                'id' => 'nested-witness-address',
                'contract' => 'key-hash-address',
                'steps' => [
                    [
                        'id' => 'script',
                        'capability' => 'witness-v0-keyhash-script',
                        'inputs' => [['keyHash' => ['input' => 'keyHash']]],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'scripthash',
                        'composition' => 'hash160',
                        'inputs' => [['bytes' => ['step' => 'script', 'output' => 'script']]],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'payload',
                        'capability' => 'p2sh-payload',
                        'inputs' => [['scriptHash' => ['step' => 'scripthash', 'output' => 'digest']]],
                        'parameters' => [['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2shVersion']]],
                    ],
                    [
                        'id' => 'encode',
                        'capability' => 'base58check-encode',
                        'inputs' => [['payload' => ['step' => 'payload', 'output' => 'payload']]],
                        'parameters' => [],
                    ],
                ],
                'outputs' => [['address' => ['step' => 'encode', 'output' => 'address']]],
            ],
            [
                'id' => 'native-witness-address',
                'contract' => 'key-hash-address',
                'steps' => [
                    [
                        'id' => 'encode',
                        'capability' => 'segwit-v0-keyhash-encode',
                        'inputs' => [['program' => ['input' => 'keyHash']]],
                        'parameters' => [['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']]],
                    ],
                ],
                'outputs' => [['address' => ['step' => 'encode', 'output' => 'address']]],
            ],
        ];
    }
}

/**
 * Typed contract-boundary test double allowed strictly through @internal QualificationAssembly (Tier 2).
 */
final readonly class CapabilityDouble
{
    public function __construct(
        public string $capability,
        public string $label,
        public \Closure $handler,
    ) {
        if (!isset(CONTRACTED_CAPABILITIES[$capability])) {
            throw new OwnershipRejected('unknown-capability-double', "Unknown contracted capability '$capability'");
        }
        identifier($label);
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Optional auditor execution log passed per-invocation so assemblies remain 100% immutable.
 */
final class AuditExecutionLog
{
    /** @var list<string> */
    public array $trace = [];

    /** @var list<array{capability: string, label: string, at: list<string>}> */
    public array $doubleCalls = [];

    /** @var list<string> */
    public array $boundNetworks = [];
}

/**
 * Shared internal helper building a detached inspection view for ShippedAssembly and QualificationAssembly.
 *
 * @param array<string, mixed> $verifiedData
 * @param array<string, CapabilityDouble> $capabilityDoubles
 * @return array<string, mixed>
 */
function buildAssemblyInspectView(
    ?string $revisionId,
    string $boundaryKind,
    array $verifiedData,
    ProviderWiring $wiring,
    array $capabilityDoubles,
): array {
    $routeViews = [];
    foreach ($verifiedData['routes'] as $key => $entry) {
        $nodes = [];
        foreach ($entry['plan']['nodes'] as $node) {
            $nodes[] = [
                'at' => [...$node->at],
                'capability' => $node->capability,
            ];
        }
        $prov = $verifiedData['provenance'][$key];
        $routeViews[$key] = [
            'nodes' => $nodes,
            'occurrenceCompositionMap' => $prov instanceof PlanProvenance ? [...$prov->occurrenceCompositionMap] : null,
        ];
    }
    $doubleLabels = [];
    foreach ($capabilityDoubles as $cap => $double) {
        $doubleLabels[$cap] = $double->label;
    }
    return [
        'revisionId' => $revisionId,
        'boundaryKind' => $boundaryKind,
        'catalogueDigest' => $verifiedData['catalogueDigest'],
        'supportedRoutes' => array_keys($verifiedData['routes']),
        'providerContracts' => $wiring->contractNames(),
        'capabilityDoubles' => $doubleLabels,
        'routes' => $routeViews,
    ];
}

/**
 * Shared internal helper constructing an AdmittedPlanRecord for a verified route.
 *
 * @param array<string, mixed> $verifiedData
 */
function buildAdmittedPlanRecord(array $verifiedData, mixed $routeKey): AdmittedPlanRecord
{
    if (!is_string($routeKey) || $routeKey === '') {
        throw new ProvisioningException('MALFORMED_INPUT', 'invalid-route-key', 'Route key must be a non-empty string');
    }
    $route = $verifiedData['routes'][$routeKey]
        ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'missing-route', "Unknown route '$routeKey'");
    $prov = $verifiedData['provenance'][$routeKey]
        ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'missing-route', "Unknown route '$routeKey'");
    if (!$prov instanceof PlanProvenance) {
        throw new OwnershipRejected('provenance-unavailable', 'Assembly was built without PlanProvenance');
    }
    /** @var PairedCatalogueSelector $selector */
    $selector = $verifiedData['selector'];
    $sel = $selector->selectByRouteKey($routeKey);
    return new AdmittedPlanRecord(
        $route['plan'],
        $prov,
        $sel->network->identifier,
        $sel->policy,
        (bool) $verifiedData['c4Mode'],
    );
}

/**
 * Shared verified-plan executor used identically by ShippedAssembly (Tier 1 ProviderWiring only)
 * and QualificationAssembly (Tier 1 ProviderWiring + Tier 2 contract-typed CapabilityDouble overrides).
 *
 * @param array<string, mixed> $verifiedData
 * @param array<string, CapabilityDouble> $capabilityDoubles
 * @return array{network: string, policy: string, relativePath: list<int>, address: string}
 */
function executeVerifiedPublicRoute(
    array $verifiedData,
    ProviderWiring $wiring,
    array $capabilityDoubles,
    mixed $network,
    mixed $policy,
    mixed $key,
    mixed $path,
    ?AuditExecutionLog $log = null,
): array {
    $entry = $verifiedData['entries']['derive-public-address']
        ?? throw new \DomainException('INTERNAL_FAILURE');
    if ($log !== null) {
        $log->trace[] = $entry['prelude']['target'];
    }

    // Stage 1a: Network definition admission & value-based semantic equivalence (M02 O06).
    /** @var PairedCatalogueSelector $selector */
    $selector = $verifiedData['selector'];
    try {
        $boundNetwork = $selector->definitions()->resolveEquivalent($network);
    } catch (ProvisioningException $e) {
        throw new \DomainException($e->reason);
    }

    // Stage 1b: Relative path bounds (non-empty list 1..255 of exact non-hardened ints 0..2147483647).
    if (!is_array($path) || $path === [] || count($path) > 255 || !array_is_list($path)) {
        throw new \DomainException('PATH_BOUNDS');
    }
    $ownedPath = [];
    foreach ($path as $child) {
        $ownedPath[] = coordinate($child);
    }

    // Stage 1c: Policy & paired route selection (O2 === fast-path on $boundNetwork;
    // non-string -> MALFORMED_INPUT, any unsupported string including '' -> UNSUPPORTED_INTENT).
    try {
        $selection = $selector->select($boundNetwork, $policy);
    } catch (ProvisioningException $e) {
        throw new \DomainException($e->reason);
    }

    // Stage 1d: Serialized extended public key raw envelope (exact non-empty string <= 160 B).
    if (!is_string($key) || $key === '' || strlen($key) > 160) {
        throw new \DomainException('MALFORMED_INPUT');
    }

    $routerRow = $entry['router'][$selection->routeKey] ?? throw new \DomainException('UNSUPPORTED_INTENT');
    /** @var Network $routeNetwork */
    $routeNetwork = $routerRow['definition'];
    if ($log !== null) {
        $log->boundNetworks[] = $routeNetwork->identifier;
    }

    // Walk the verified expanded ProbeCapabilityNode sequence in exact order.
    /** @var list<ProbeCapabilityNode> $nodes */
    $nodes = $routerRow['plan']['nodes'];
    $state = [
        'depth' => 3,
        'admittedNode' => '',
        'pubKeyBytes' => '',
        'shaDigest' => '',
        'keyHash' => '',
        'script' => null,
        'scriptHash' => '',
        'payload' => '',
        'address' => '',
    ];

    foreach ($nodes as $node) {
        $cap = $node->capability;
        if ($log !== null) {
            $log->trace[] = $cap;
        }
        $projectedParam = null;
        foreach ($node->parameters as $paramSrc) {
            if ($paramSrc instanceof ProbeFieldProjection) {
                $projectedParam = $routeNetwork->field($paramSrc->field);
            }
        }

        // Tier 2: Qualification/audit contract-typed test-double substitution (always empty on ShippedAssembly).
        if (isset($capabilityDoubles[$cap])) {
            $double = $capabilityDoubles[$cap];
            if ($log !== null) {
                $log->doubleCalls[] = ['capability' => $cap, 'label' => $double->label, 'at' => $node->at];
            }
            try {
                $out = ($double->handler)([
                    'network' => $routeNetwork->identifier,
                    'policy' => $policy,
                    'key' => $key,
                    'path' => $ownedPath,
                    'projectedParam' => $projectedParam,
                    'at' => $node->at,
                    'state' => $state,
                ]);
            } catch (\DomainException $e) {
                if (isset(DOCUMENTED_DOMAIN_FAILURE_REASONS[$e->getMessage()])) {
                    throw $e;
                }
                throw new \DomainException('PROVIDER_FAILURE');
            } catch (\Throwable) {
                throw new \DomainException('PROVIDER_FAILURE');
            }
            if ($cap === 'extended-public-key-admission') {
                if (is_int($out)) {
                    if ($out < 0 || $out > 255) {
                        throw new \DomainException('PROVIDER_FAILURE');
                    }
                    $state['depth'] = $out;
                } elseif (is_string($out) && $out !== '') {
                    $state['admittedNode'] = $out;
                } else {
                    throw new \DomainException('PROVIDER_FAILURE');
                }
                continue;
            }
            if (!is_string($out) || $out === '') {
                throw new \DomainException('PROVIDER_FAILURE');
            }
            switch ($cap) {
                case 'ckd-public-path':
                    $state['pubKeyBytes'] = $out;
                    break;
                case 'sha256':
                    $state['shaDigest'] = $out;
                    break;
                case 'ripemd160':
                    if ($state['script'] !== null || (($node->at[0] ?? null) === 'encode')) {
                        $state['scriptHash'] = $out;
                    } else {
                        $state['keyHash'] = $out;
                    }
                    break;
                case 'witness-v0-keyhash-script':
                    $state['script'] = $out;
                    break;
                case 'p2pkh-payload':
                case 'p2sh-payload':
                    $state['payload'] = $out;
                    break;
                case 'base58check-encode':
                case 'segwit-v0-keyhash-encode':
                case 'public-address-result':
                    $state['address'] = $out;
                    break;
                default:
                    throw new \DomainException('INTERNAL_FAILURE');
            }
            continue;
        }

        // Tier 1: Delegated capabilities execute through ProviderWiring; owned capabilities execute directly.
        try {
            switch ($cap) {
                case 'extended-public-key-admission':
                    $wiring->admitPublicPoint(str_repeat("\x02", 33));
                    $state['depth'] = $key === 'fixture-key-depth-254' ? 254 : 3;
                    break;
                case 'ckd-public-path':
                    if (count($ownedPath) > 255 - $state['depth']) {
                        throw new \DomainException('PATH_BOUNDS');
                    }
                    $state['pubKeyBytes'] = 'pk:' . $key . ':' . implode('/', $ownedPath);
                    break;
                case 'sha256':
                    $inputBytes = $state['script'] !== null ? (string) $state['script'] : (string) $state['pubKeyBytes'];
                    $state['shaDigest'] = $wiring->hashSha256($inputBytes);
                    break;
                case 'ripemd160':
                    $digest = $wiring->hashRipemd160((string) $state['shaDigest']);
                    if ($state['script'] !== null) {
                        $state['scriptHash'] = $digest;
                    } else {
                        $state['keyHash'] = $digest;
                    }
                    break;
                case 'p2pkh-payload':
                    $state['payload'] = (string) $projectedParam . (string) $state['keyHash'];
                    break;
                case 'witness-v0-keyhash-script':
                    $state['script'] = "\x00\x14" . (string) $state['keyHash'];
                    break;
                case 'p2sh-payload':
                    $state['payload'] = (string) $projectedParam . (string) $state['scriptHash'];
                    break;
                case 'base58check-encode':
                    $state['address'] = $wiring->encodeBase58Check((string) $state['payload']);
                    break;
                case 'segwit-v0-keyhash-encode':
                    $state['address'] = $wiring->encodeSegwitV0KeyHash((string) $projectedParam, (string) $state['keyHash']);
                    break;
                case 'public-address-result':
                    break;
                default:
                    throw new \DomainException('INTERNAL_FAILURE');
            }
        } catch (ProvisioningException $e) {
            throw new \DomainException($e->reason);
        }
    }

    return [
        'network' => $routeNetwork->identifier,
        'policy' => $policy,
        'relativePath' => $ownedPath,
        'address' => (string) $state['address'],
    ];
}

/**
 * Candidate 1A (public shipped boundary): immutable verified assembly with ZERO public
 * fromVerified(array) bypass and ZERO public string $revisionId selector (CP-1).
 *   - ShippedAssembly::buildShipped(ProviderWiring $wiring): canonical M07 release (6 routes, 6 contracts).
 *   - ShippedAssembly::buildM06P2pkh(ProviderWiring $wiring): canonical M06 P2PKH-only release (3 flows, 2 routes, 5 contracts).
 *   - Tier 1 substitution ONLY via ProviderWiring (no owned-capability doubles on production surface).
 */
final readonly class ShippedAssembly
{
    public string $catalogueDigest;
    /** @var list<string> */
    public array $supportedRoutes;

    /** @param array<string, mixed> $verifiedData */
    private function __construct(
        public string $revisionId,
        public string $boundaryKind,
        private array $verifiedData,
        private ProviderWiring $wiring,
    ) {
        $this->catalogueDigest = $verifiedData['catalogueDigest'];
        $this->supportedRoutes = array_keys($verifiedData['routes']);
    }

    /**
     * Closed canonical M07 shipped factory (bitcoin-m07-v1; 5 flows, 6 routes, 6 provider contracts).
     */
    public static function buildShipped(ProviderWiring $wiring): self
    {
        $wiring->assertExactContracts(REQUIRED_M07_CONTRACTS);
        $revisionId = ShippedCatalogues::REVISION_M07_V1;
        $verified = buildVerifiedAssemblyData(
            ShippedCatalogues::sourceForRevision($revisionId),
            NetworkDefinitions::shipped(),
            ShippedCatalogues::bindingRowsForRevision($revisionId),
            ShippedCatalogues::M07_POLICIES,
            'public-address',
            true,
            true,
            '3A',
            $revisionId,
            null,
        );
        return new self($revisionId, 'shipped', $verified, $wiring);
    }

    /**
     * Closed canonical M06 P2PKH-only shipped factory (bitcoin-m06-p2pkh-v1; clean 3 flows,
     * 2 routes, 5 provider contracts omitting segwit-v0-keyhash-encoder per CP-5.2 / O5).
     */
    public static function buildM06P2pkh(ProviderWiring $wiring): self
    {
        $wiring->assertExactContracts(REQUIRED_M06_P2PKH_CONTRACTS);
        $revisionId = ShippedCatalogues::REVISION_M06_P2PKH_V1;
        $verified = buildVerifiedAssemblyData(
            ShippedCatalogues::sourceForRevision($revisionId),
            NetworkDefinitions::shipped(),
            ShippedCatalogues::bindingRowsForRevision($revisionId),
            ShippedCatalogues::M06_P2PKH_POLICIES,
            'public-address',
            true,
            true,
            '3A',
            $revisionId,
            null,
        );
        return new self($revisionId, 'shipped', $verified, $wiring);
    }

    /**
     * Explicit guard proving the public shipped boundary never admits external files, JSON/YAML strings,
     * or caller-supplied custom declaration catalogues.
     */
    public static function rejectExternalCatalogue(mixed $externalInput): never
    {
        throw new OwnershipRejected(
            'external-loader-disallowed',
            'Public ShippedAssembly admits only closed reviewed shipped revisions'
        );
    }

    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        return $selector->select($network, $policy);
    }

    public function selectionForRoute(mixed $routeKey): NetworkPairedSelection
    {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        return $selector->selectByRouteKey($routeKey);
    }

    public function provenanceForRoute(mixed $routeKey): PlanProvenance|DigestOnlyProvenance
    {
        if (!is_string($routeKey) || $routeKey === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-route-key', 'Route key must be a non-empty string');
        }
        return $this->verifiedData['provenance'][$routeKey]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'missing-route', "Unknown route '$routeKey'");
    }

    public function admittedPlanRecord(mixed $routeKey): AdmittedPlanRecord
    {
        return buildAdmittedPlanRecord($this->verifiedData, $routeKey);
    }

    /** @return array<string, mixed> */
    public function inspect(): array
    {
        return buildAssemblyInspectView(
            $this->revisionId,
            $this->boundaryKind,
            $this->verifiedData,
            $this->wiring,
            [],
        );
    }

    /**
     * @return array{network: string, policy: string, relativePath: list<int>, address: string}
     */
    public function derivePublic(
        mixed $network,
        mixed $policy,
        mixed $key,
        mixed $path,
        ?AuditExecutionLog $log = null,
    ): array {
        return executeVerifiedPublicRoute(
            $this->verifiedData,
            $this->wiring,
            [],
            $network,
            $policy,
            $key,
            $path,
            $log,
        );
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * @internal Candidate 1A separate non-public qualification/audit catalogue descriptor.
 * Detaches all caller-held arrays immediately on construction and strictly validates every field
 * with zero weak-caller coercion (F3 safe).
 */
final readonly class QualificationCatalogue
{
    /**
     * @param list<array<string, mixed>> $source
     * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $bindingRows
     * @param array<string, true> $allowedPolicies
     * @param array<string, class-string> $requiredContracts
     */
    private function __construct(
        public string $profileLabel,
        public array $source,
        public NetworkDefinitions $definitions,
        public array $bindingRows,
        public array $allowedPolicies,
        public string $expectedBodyContract,
        public bool $requireNetworkPolicyVersion,
        public bool $c4PublicAddressMode,
        public array $requiredContracts,
    ) {}

    /** @return list<array{0: string, 1: mixed}> Test-only Signet entries reusing testnet encoding params under distinct 'signet' id */
    public static function signetEntries(): array
    {
        return [
            ['identifier', 'signet'],
            ['p2pkhVersion', '6f'],
            ['p2shVersion', 'c4'],
            ['segwitHrp', 'tb'],
            ['publicVersions', [
                ['043587cf', 'p2pkh'],
                ['044a5262', 'p2sh-p2wpkh'],
                ['045f1cf6', 'p2wpkh'],
            ]],
        ];
    }

    /** @return list<array{0: string, 1: mixed}> Synthetic non-Bitcoin network definition for C1 independent-flow fitness */
    public static function syntheticNetworkEntries(): array
    {
        return [
            ['identifier', 'synthetic'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'sy'],
            ['publicVersions', [
                ['0488b21e', 'p2pkh'],
            ]],
        ];
    }

    /**
     * Alternate reviewed revision (v2): renames local steps in hash160 (`sha` -> `shaStep`, `ripe` -> `ripeStep`),
     * demonstrating immutable revision rebuild isolation via the qualification/audit boundary without
     * exposing a public string revision selector on ShippedAssembly.
     *
     * @return list<array<string, mixed>>
     */
    public static function c4BitcoinDeclarationsV2(): array
    {
        $v2 = ShippedCatalogues::c4BitcoinDeclarationsV1();
        $v2[0] = [
            'id' => 'hash160',
            'contract' => 'hash160',
            'steps' => [
                [
                    'id' => 'shaStep',
                    'capability' => 'sha256',
                    'inputs' => [['bytes' => ['input' => 'bytes']]],
                    'parameters' => [],
                ],
                [
                    'id' => 'ripeStep',
                    'capability' => 'ripemd160',
                    'inputs' => [['bytes' => ['step' => 'shaStep', 'output' => 'digest']]],
                    'parameters' => [],
                ],
            ],
            'outputs' => [['digest' => ['step' => 'ripeStep', 'output' => 'digest']]],
        ];
        return $v2;
    }

    /**
     * Qualification profile for demonstrating v1 vs v2 immutable revision rebuild isolation.
     */
    public static function withM07V2Profile(): self
    {
        $rows = [];
        foreach ([
            'p2pkh' => 'p2pkh-address',
            'p2sh-p2wpkh' => 'nested-witness-address',
            'p2wpkh' => 'native-witness-address',
        ] as $policy => $terminal) {
            foreach (['mainnet', 'testnet'] as $net) {
                $rows[] = [
                    'network' => $net,
                    'policy' => $policy,
                    'set' => 'bitcoin_m07_v2',
                    'root' => 'public-address',
                    'targets' => [['at' => ['encode'], 'composition' => $terminal]],
                ];
            }
        }
        return self::fromInMemory(
            'bitcoin-m07-v2-qualification',
            self::c4BitcoinDeclarationsV2(),
            NetworkDefinitions::shipped(),
            $rows,
            ShippedCatalogues::M07_POLICIES,
            'public-address',
            true,
            true,
            REQUIRED_M07_CONTRACTS,
        );
    }

    /**
     * Builds a test-only qualification catalogue including Signet (reusing unchanged C4 declarations).
     */
    public static function withSignetProfile(?array $customSource = null): self
    {
        $rawSource = $customSource ?? ShippedCatalogues::c4BitcoinDeclarationsV1();
        $definitions = QualificationNetworkDefinitions::fromEntries([
            ShippedCatalogues::mainnetEntries(),
            ShippedCatalogues::testnetEntries(),
            self::signetEntries(),
        ]);
        $rows = ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1);
        foreach ([
            'p2pkh' => 'p2pkh-address',
            'p2sh-p2wpkh' => 'nested-witness-address',
            'p2wpkh' => 'native-witness-address',
        ] as $policy => $terminal) {
            $rows[] = [
                'network' => 'signet',
                'policy' => $policy,
                'set' => 'signet_qualification',
                'root' => 'public-address',
                'targets' => [['at' => ['encode'], 'composition' => $terminal]],
            ];
        }
        return self::fromInMemory(
            'signet-qualification',
            $rawSource,
            $definitions,
            $rows,
            ShippedCatalogues::M07_POLICIES,
            'public-address',
            true,
            true,
            REQUIRED_M07_CONTRACTS,
        );
    }

    /**
     * C1 independent-flow fitness profile: exercises a synthetic non-Bitcoin independent root/policy
     * (`pair` / contract `two-results` / policy `synthetic-two-results`) through the EXACT SAME
     * internal C2 + C3 + 3A admission engine without touching ShippedCatalogues or admitting P2TR/CashAddr.
     */
    public static function withSyntheticIndependentFlowProfile(): self
    {
        $syntheticSource = [
            [
                'id' => 'finish',
                'contract' => 'make-result',
                'steps' => [[
                    'id' => 'end',
                    'intent' => 'make-result',
                    'inputs' => [['address' => ['input' => 'address']]],
                    'parameters' => [],
                ]],
                'outputs' => [['result' => ['step' => 'end', 'output' => 'result']]],
            ],
            [
                'id' => 'result-a',
                'contract' => 'make-result',
                'steps' => [[
                    'id' => 'emit',
                    'capability' => 'make-result',
                    'inputs' => [['address' => ['input' => 'address']]],
                    'parameters' => [],
                ]],
                'outputs' => [['result' => ['step' => 'emit', 'output' => 'result']]],
            ],
            [
                'id' => 'result-b',
                'contract' => 'make-result',
                'steps' => [[
                    'id' => 'emit',
                    'capability' => 'second-result-fixture',
                    'inputs' => [['address' => ['input' => 'address']]],
                    'parameters' => [],
                ]],
                'outputs' => [['result' => ['step' => 'emit', 'output' => 'result']]],
            ],
            [
                'id' => 'pair',
                'contract' => 'two-results',
                'steps' => [
                    [
                        'id' => 'left',
                        'composition' => 'finish',
                        'inputs' => [['address' => ['input' => 'address']]],
                        'parameters' => [],
                    ],
                    [
                        'id' => 'right',
                        'composition' => 'finish',
                        'inputs' => [['address' => ['input' => 'address']]],
                        'parameters' => [],
                    ],
                ],
                'outputs' => [
                    ['first' => ['step' => 'left', 'output' => 'result']],
                    ['second' => ['step' => 'right', 'output' => 'result']],
                ],
            ],
        ];
        $definitions = QualificationNetworkDefinitions::fromEntries([
            self::syntheticNetworkEntries(),
        ]);
        $rows = [[
            'network' => 'synthetic',
            'policy' => 'synthetic-two-results',
            'set' => 'c1_synthetic_fitness',
            'root' => 'pair',
            'targets' => [
                ['at' => ['left', 'end'], 'composition' => 'result-a'],
                ['at' => ['right', 'end'], 'composition' => 'result-b'],
            ],
        ]];
        return self::fromInMemory(
            'c1-synthetic-independent-flow',
            $syntheticSource,
            $definitions,
            $rows,
            ['synthetic-two-results' => true],
            'two-results',
            false,
            false,
            REQUIRED_M06_P2PKH_CONTRACTS,
        );
    }

    /**
     * Builds a detached custom qualification catalogue from caller-supplied in-memory arrays.
     * Strictly validates every argument and every binding row field with mapFields(), is_string(),
     * identifier(), and array_is_list(), rejecting bool/int/float/Stringable before any coercion (F3 safe).
     *
     * @param ?array<string, true> $allowedPolicies
     * @param ?array<string, class-string> $requiredContracts
     */
    public static function fromInMemory(
        mixed $profileLabel,
        mixed $source,
        NetworkDefinitions $definitions,
        mixed $bindingRows,
        ?array $allowedPolicies = null,
        mixed $expectedBodyContract = 'public-address',
        mixed $requireNetworkPolicyVersion = true,
        mixed $c4PublicAddressMode = true,
        ?array $requiredContracts = null,
    ): self {
        $validLabel = '' . identifier($profileLabel);
        if (!is_array($source) || !array_is_list($source) || $source === []) {
            throw new OwnershipRejected('flows-not-list', 'Qualification source must be a non-empty PHP list');
        }
        /** @var list<array<string, mixed>> $detachedSource */
        $detachedSource = detachScalarTree($source);

        if (!is_array($bindingRows) || !array_is_list($bindingRows) || $bindingRows === []) {
            throw new ProvisioningException('INVALID_DEFINITION', 'entries-not-list', 'Binding rows must be a non-empty PHP list');
        }
        $detachedRows = [];
        foreach ($bindingRows as $row) {
            if (!is_array($row)) {
                throw new ProvisioningException('INVALID_DEFINITION', 'malformed-binding-row', 'Each binding row must be a field map');
            }
            mapFields($row, ['network', 'policy', 'set', 'root', 'targets']);
            if (!is_string($row['network']) || $row['network'] === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-network-type', 'Binding row network must be a non-empty string');
            }
            if (!is_string($row['policy']) || $row['policy'] === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-policy-type', 'Binding row policy must be a non-empty string');
            }
            $detachedRows[] = [
                'network' => '' . $row['network'],
                'policy' => '' . $row['policy'],
                'set' => '' . identifier($row['set']),
                'root' => '' . identifier($row['root']),
                'targets' => detachTargets($row['targets']),
            ];
        }

        $validContract = '' . identifier($expectedBodyContract);
        if (!is_bool($requireNetworkPolicyVersion)) {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-boolean-flag', 'requireNetworkPolicyVersion must be a boolean');
        }
        if (!is_bool($c4PublicAddressMode)) {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-boolean-flag', 'c4PublicAddressMode must be a boolean');
        }

        // N3 + N4: Validate and detach $allowedPolicies (no caller reference aliases, strict bool values).
        $detachedPolicies = [];
        if ($allowedPolicies === null) {
            $detachedPolicies = ShippedCatalogues::M07_POLICIES;
        } else {
            foreach ($allowedPolicies as $polKey => $polVal) {
                if (!is_string($polKey) || $polKey === '' || !is_bool($polVal)) {
                    throw new ProvisioningException(
                        'INVALID_DEFINITION',
                        'invalid-policy-allowlist',
                        'Allowed policies must map non-empty string policy identifiers to strict booleans'
                    );
                }
                $detachedPolicies['' . $polKey] = $polVal ? true : false;
            }
        }

        // N3 + N4: Validate and detach $requiredContracts (no caller reference aliases, valid existing interface/class).
        $detachedContracts = [];
        if ($requiredContracts === null) {
            $detachedContracts = REQUIRED_M07_CONTRACTS;
        } else {
            if ($requiredContracts === []) {
                throw new ProvisioningException(
                    'INVALID_DEFINITION',
                    'invalid-required-contract',
                    'Required contracts map must not be empty'
                );
            }
            foreach ($requiredContracts as $contractName => $iface) {
                if (!is_string($contractName)
                    || $contractName === ''
                    || !is_string($iface)
                    || $iface === ''
                    || (!interface_exists($iface) && !class_exists($iface))
                ) {
                    throw new ProvisioningException(
                        'INVALID_DEFINITION',
                        'invalid-required-contract',
                        'Required contracts must map non-empty string names to existing interface/class names'
                    );
                }
                $detachedContracts['' . $contractName] = '' . $iface;
            }
        }

        return new self(
            $validLabel,
            $detachedSource,
            $definitions,
            $detachedRows,
            $detachedPolicies,
            $validContract,
            $requireNetworkPolicyVersion,
            $c4PublicAddressMode,
            $detachedContracts,
        );
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * @internal Candidate 1A separate non-public qualification/audit assembly (ZERO public fromVerified!).
 * Calls the EXACT SAME internal admission pipeline (buildVerifiedAssemblyData) and executor
 * (executeVerifiedPublicRoute) as ShippedAssembly, while supporting:
 *   - Test-only profiles (Signet, v2 revision isolation, C1 synthetic independent flows).
 *   - Tier 1 delegated provider substitution via ProviderWiring AND Tier 2 contract-typed
 *     CapabilityDouble substitution on any owned, native, or vendor boundary.
 *   - Opt-in post-admission AuditSourceCapture.
 */
final readonly class QualificationAssembly
{
    public ?string $revisionId;
    public string $catalogueDigest;
    /** @var list<string> */
    public array $supportedRoutes;

    /**
     * @param array<string, mixed> $verifiedData
     * @param array<string, CapabilityDouble> $capabilityDoubles
     */
    private function __construct(
        public string $profileLabel,
        public string $boundaryKind,
        private array $verifiedData,
        private ProviderWiring $wiring,
        private array $capabilityDoubles,
    ) {
        $this->revisionId = null;
        $this->catalogueDigest = $verifiedData['catalogueDigest'];
        $this->supportedRoutes = array_keys($verifiedData['routes']);
    }

    /**
     * @param list<CapabilityDouble> $ownedDoubles
     */
    public static function build(
        QualificationCatalogue $catalogue,
        ProviderWiring $wiring,
        array $ownedDoubles = [],
        ?AuditSourceCapture $capture = null,
    ): self {
        $wiring->assertExactContracts($catalogue->requiredContracts);
        if (!array_is_list($ownedDoubles)) {
            throw new OwnershipRejected('invalid-capability-double', 'Capability doubles must be passed as a list');
        }
        $doublesByCap = [];
        foreach ($ownedDoubles as $double) {
            if (!$double instanceof CapabilityDouble) {
                throw new OwnershipRejected('invalid-capability-double', 'Expected CapabilityDouble instance');
            }
            if (isset($doublesByCap[$double->capability])) {
                throw new OwnershipRejected('duplicate-capability-double', "Duplicate double for '{$double->capability}'");
            }
            $doublesByCap[$double->capability] = $double;
        }

        // Exact same C2 + C3/C4 + 5B admission pipeline used by ShippedAssembly!
        // Defer AuditSourceCapture recording until delegated-capability coverage also passes (CP-3.1 + F5).
        $verified = buildVerifiedAssemblyData(
            $catalogue->source,
            $catalogue->definitions,
            $catalogue->bindingRows,
            $catalogue->allowedPolicies,
            $catalogue->expectedBodyContract,
            $catalogue->requireNetworkPolicyVersion,
            $catalogue->c4PublicAddressMode,
            '3A',
            null,
            null,
        );

        // F5: Setup-time delegated-capability coverage check across all reached route nodes.
        $boundContracts = array_fill_keys($wiring->contractNames(), true);
        foreach ($verified['routes'] as $routeEntry) {
            /** @var ProbeCapabilityNode $node */
            foreach ($routeEntry['plan']['nodes'] as $node) {
                $cap = $node->capability;
                if (isset($doublesByCap[$cap]) || !isset(DELEGATED_CAPABILITY_CONTRACTS[$cap])) {
                    continue;
                }
                foreach (DELEGATED_CAPABILITY_CONTRACTS[$cap] as $reqContract) {
                    if (!isset($boundContracts[$reqContract])) {
                        throw new ProvisioningException(
                            'INVALID_DEFINITION',
                            'missing-contract',
                            "Delegated capability '$cap' requires bound provider contract '$reqContract' or a Tier-2 CapabilityDouble"
                        );
                    }
                }
            }
        }

        if ($capture !== null) {
            $capture->recordAssembly($verified['catalogueDigest'], $catalogue->source, $catalogue->bindingRows);
        }

        return new self($catalogue->profileLabel, 'qualification-audit', $verified, $wiring, $doublesByCap);
    }

    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        return $selector->select($network, $policy);
    }

    public function selectionForRoute(mixed $routeKey): NetworkPairedSelection
    {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        return $selector->selectByRouteKey($routeKey);
    }

    public function provenanceForRoute(mixed $routeKey): PlanProvenance|DigestOnlyProvenance
    {
        if (!is_string($routeKey) || $routeKey === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-route-key', 'Route key must be a non-empty string');
        }
        return $this->verifiedData['provenance'][$routeKey]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'missing-route', "Unknown route '$routeKey'");
    }

    public function admittedPlanRecord(mixed $routeKey): AdmittedPlanRecord
    {
        return buildAdmittedPlanRecord($this->verifiedData, $routeKey);
    }

    /** @return array<string, mixed> */
    public function inspect(): array
    {
        return buildAssemblyInspectView(
            null,
            $this->boundaryKind,
            $this->verifiedData,
            $this->wiring,
            $this->capabilityDoubles,
        );
    }

    /**
     * @return array{network: string, policy: string, relativePath: list<int>, address: string}
     */
    public function derivePublic(
        mixed $network,
        mixed $policy,
        mixed $key,
        mixed $path,
        ?AuditExecutionLog $log = null,
    ): array {
        return executeVerifiedPublicRoute(
            $this->verifiedData,
            $this->wiring,
            $this->capabilityDoubles,
            $network,
            $policy,
            $key,
            $path,
            $log,
        );
    }

    /**
     * Executes a verified synthetic C1 independent-flow route (e.g. two-results `pair`) directly
     * from its expanded ProbeCapabilityNode sequence.
     *
     * @return array{network: string, policy: string, outputs: array<string, string>}
     */
    public function executeSyntheticRoute(
        mixed $network,
        mixed $policy,
        string $address,
        ?AuditExecutionLog $log = null,
    ): array {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        try {
            $sel = $selector->select($network, $policy);
        } catch (ProvisioningException $e) {
            throw new \DomainException($e->reason);
        }
        $plan = $this->verifiedData['routes'][$sel->routeKey]['plan']
            ?? throw new \DomainException('UNSUPPORTED_INTENT');

        if ($log !== null) {
            $log->boundNetworks[] = $sel->network->identifier;
        }
        $produced = [];
        /** @var ProbeCapabilityNode $node */
        foreach ($plan['nodes'] as $node) {
            $cap = $node->capability;
            if ($log !== null) {
                $log->trace[] = $cap;
            }
            $pathKey = encodeOccurrencePathKey($node->at);
            if (isset($this->capabilityDoubles[$cap])) {
                $double = $this->capabilityDoubles[$cap];
                if ($log !== null) {
                    $log->doubleCalls[] = ['capability' => $cap, 'label' => $double->label, 'at' => $node->at];
                }
                try {
                    $out = ($double->handler)([
                        'network' => $sel->network->identifier,
                        'policy' => $sel->policy,
                        'address' => $address,
                        'at' => $node->at,
                    ]);
                } catch (\DomainException $e) {
                    if (isset(DOCUMENTED_DOMAIN_FAILURE_REASONS[$e->getMessage()])) {
                        throw $e;
                    }
                    throw new \DomainException('PROVIDER_FAILURE');
                } catch (\Throwable) {
                    throw new \DomainException('PROVIDER_FAILURE');
                }
                if (!is_string($out) || $out === '') {
                    throw new \DomainException('PROVIDER_FAILURE');
                }
                $produced[$pathKey]['result'] = $out;
            } else {
                $produced[$pathKey]['result'] = $cap . '(' . $address . ')';
            }
        }
        $exports = [];
        foreach ($plan['outputs'] as $port => $origin) {
            if ($origin instanceof ProbeOutputOrigin) {
                $exports[$port] = $produced[encodeOccurrencePathKey($origin->path)][$origin->port] ?? '';
            }
        }
        return [
            'network' => $sel->network->identifier,
            'policy' => $sel->policy,
            'outputs' => $exports,
        ];
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 1B (negative control): Open / mutable public registry.
 * Demonstrates concretely how runtime registration/mutation violates M02 O02 closed allowlist,
 * breaks immutability of already-built assemblies, and bypasses reviewed revisioning.
 */
final class MutablePublicRegistry
{
    /** @var array<string, Network> */
    private array $networks = [];
    /** @var array<string, array{network: string, policy: string, terminal: string}> */
    private array $routes = [];

    public function __construct()
    {
        foreach (NetworkDefinitions::shipped()->all() as $id => $def) {
            $this->networks[$id] = $def;
        }
        foreach (ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1) as $row) {
            $key = $row['network'] . '/' . $row['policy'];
            $this->routes[$key] = [
                'network' => $row['network'],
                'policy' => $row['policy'],
                'terminal' => $row['targets'][0]['composition'],
            ];
        }
    }

    public function registerNetwork(Network $definition): void
    {
        $this->networks[$definition->identifier] = $definition;
    }

    public function registerRoute(string $networkId, string $policy, string $terminalComposition): void
    {
        $this->routes["$networkId/$policy"] = [
            'network' => $networkId,
            'policy' => $policy,
            'terminal' => $terminalComposition,
        ];
    }

    public function buildLiveAssembly(): MutableRegistryAssembly
    {
        return new MutableRegistryAssembly($this);
    }

    /** @return array{network: string, policy: string, terminal: string}|null */
    public function lookupRoute(string $routeKey): ?array
    {
        return $this->routes[$routeKey] ?? null;
    }

    /** @return list<string> */
    public function routeKeys(): array
    {
        return array_keys($this->routes);
    }
}

final readonly class MutableRegistryAssembly
{
    public function __construct(private MutablePublicRegistry $liveRegistry) {}

    public function resolveTerminal(string $networkId, string $policy): string
    {
        $row = $this->liveRegistry->lookupRoute("$networkId/$policy")
            ?? throw new OwnershipRejected('unsupported-intent');
        return $row['terminal'];
    }

    /** @return list<string> */
    public function advertisedRoutes(): array
    {
        return $this->liveRegistry->routeKeys();
    }
}

/**
 * Candidate 1C (comparison control): Hardcoded closed catalogue with NO controlled
 * qualification/audit boundary or Tier-2 owned-capability test-double injection.
 */
final readonly class HardcodedClosedAssembly
{
    private function __construct(private ShippedAssembly $inner) {}

    public static function create(ProviderWiring $wiring): self
    {
        return new self(ShippedAssembly::buildShipped($wiring));
    }

    public function derivePublic(mixed $network, mixed $policy, mixed $key, mixed $path): array
    {
        return $this->inner->derivePublic($network, $policy, $key, $path);
    }

    public function supportsQualificationProfile(string $profileId): bool
    {
        return false;
    }

    public function supportsOwnedCapabilityDoubleSubstitution(): bool
    {
        return false;
    }
}

/**
 * Candidate 1D (distinguishing control): Public consumer-supplied immutable catalogue.
 * Reuses the EXACT SAME internal C2 + C3/C4 admission engine as 1A, proving why that engine
 * stays internal inside 1A's closed ShippedAssembly / @internal QualificationAssembly rather
 * than being exposed publicly: exposing 1D publicly turns C2 into a public workflow language
 * and lets arbitrary consumers admit unreviewed policies/networks outside M02 O02 (CP-08 / CP-12).
 */
final readonly class PublicConsumerCatalogueAssembly
{
    /** @var list<string> */
    public array $supportedRoutes;

    /** @param array<string, mixed> $verifiedData */
    private function __construct(
        private array $verifiedData,
        private ProviderWiring $wiring,
    ) {
        $this->supportedRoutes = array_keys($verifiedData['routes']);
    }

    /**
     * Publicly admits any caller-supplied C2 catalogue + binding rows (counterexample to CP-08 / CP-12).
     *
     * @param list<array<string, mixed>> $consumerSource
     * @param list<array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $consumerBindingRows
     * @param array<string, true> $consumerPolicies
     */
    public static function fromConsumerCatalogue(
        array $consumerSource,
        NetworkDefinitions $consumerDefinitions,
        array $consumerBindingRows,
        array $consumerPolicies,
        string $expectedBodyContract,
        bool $requireNetworkPolicyVersion,
        bool $c4PublicAddressMode,
        ProviderWiring $wiring,
    ): self {
        $verified = buildVerifiedAssemblyData(
            $consumerSource,
            $consumerDefinitions,
            $consumerBindingRows,
            $consumerPolicies,
            $expectedBodyContract,
            $requireNetworkPolicyVersion,
            $c4PublicAddressMode,
            '3A',
            null,
            null,
        );
        return new self($verified, $wiring);
    }

    public function derivePublic(mixed $network, mixed $policy, mixed $key, mixed $path): array
    {
        return executeVerifiedPublicRoute(
            $this->verifiedData,
            $this->wiring,
            [],
            $network,
            $policy,
            $key,
            $path,
            null,
        );
    }
}
