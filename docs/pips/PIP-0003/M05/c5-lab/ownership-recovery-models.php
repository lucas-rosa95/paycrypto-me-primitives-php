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
use function M05C2Lab\fixtureTargets;
use function M05C2Lab\identifier;
use function M05C2Lab\indexFlow;
use function M05C2Lab\mapFields;
use function M05C2Lab\resolvePlan;
use function M05C2Lab\selectedFlow;
use function M05C2Lab\selectedLinks;
use function M05C4Entry\bindAdmitNetworkParameter;
use function M05C4Entry\c4RouteCatalogue;
use function M05C4Entry\checkEntryAcyclicity;
use function M05C4Entry\coordinate;
use function M05C4Entry\extractRelativeSubTargets;
use function M05C4Entry\parseEntryStep;
use function M05C4Entry\receivingEntryDescriptor;
use function M05C4Entry\resolveDescriptorBinding;
use function M05C4Entry\subTargetsCacheKey;
use function M05C4Entry\verifyReceivingEntryDescriptor;

if (!class_exists(Network::class, false)) {
    ob_start();
    require_once __DIR__ . '/../probe-network-stability.php';
    ob_end_clean();
}
require_once __DIR__ . '/../c4-lab/prelude-receiving-checker.php';

// Offline M05/C5 laboratory models (Slice 1: Areas 1, 2, and 3).
// Non-frozen exploratory models layered directly over agreed C2, C3, and C4 machinery:
//   - Area 1: Closed catalogue ownership, revisioning & controlled audit/qualification boundary (1A vs 1B vs 1C)
//   - Area 2: Catalogue selection atomically paired with validated ImmutableNetworkDefinition (2A vs 2B vs 2C)
//   - Area 3: Auditor source recovery for shipped and dynamic declarations (3A vs 3B vs 3C)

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
    'account-key-selection' => true,
    'receiving-public-request' => true,
    'receiving-address-result' => true,
];

const ADMITTED_POLICIES = [
    'p2pkh' => true,
    'p2sh-p2wpkh' => true,
    'p2wpkh' => true,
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
 * Rejects non-string leaves (objects, closures, ints, booleans) to keep declarations pure data.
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
 * Deeply detaches normalized occurrence choice target lists.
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
        $out[] = [
            'at' => $at,
            'composition' => '' . identifier($entry['composition']),
        ];
    }
    return $out;
}

// =========================================================================
// Canonical SHA-256 Digest & Provenance Utilities (Area 3)
// =========================================================================

function encodeCanonicalSourceRef(array $source): string
{
    $kind = $source[0] ?? '';
    return match ($kind) {
        'input' => 'I:' . strlen($source[1]) . ':' . $source[1],
        'parameter' => 'P:' . strlen($source[1]) . ':' . $source[1],
        'output' => 'O:' . strlen($source[1]) . ':' . $source[1] . ':' . strlen($source[2]) . ':' . $source[2],
        'field' => 'F:' . strlen($source[2]) . ':' . $source[2] . ':(' . encodeCanonicalSourceRef($source[1]) . ')',
        default => throw new OwnershipRejected('unknown-reference-kind'),
    };
}

/**
 * Streams a binding list (inputs, parameters, or outputs) into a SHA-256 context.
 * When $normalizeEquivalentOrder is true, entries are sorted by (port, encodedSource) so
 * C2-equivalent reorderings (such as reordering composition outputs or step binding maps)
 * produce the same digest while duplicate destination ports stay distinct and never collapse.
 *
 * @param list<array{port: string, source: array<int, mixed>}> $links
 */
function hashLinkList(\HashContext $ctx, string $label, array $links, bool $normalizeEquivalentOrder): void
{
    $encoded = [];
    foreach ($links as $link) {
        $port = $link['port'];
        $encoded[] = strlen($port) . ':' . $port . '=' . encodeCanonicalSourceRef($link['source']);
    }
    if ($normalizeEquivalentOrder) {
        sort($encoded, SORT_STRING);
    }
    hash_update($ctx, $label . ':' . count($encoded) . '[');
    foreach ($encoded as $item) {
        hash_update($ctx, strlen($item) . ':' . $item . ';');
    }
    hash_update($ctx, "]\n");
}

/**
 * Computes the SHA-256 digest over already-indexed C2 flows with zero duplicate AST copy.
 *
 * C2 equivalence policy:
 *   - Catalogue entry order: normalized by unique composition id when $normalizeEquivalentOrder = true.
 *   - Composition steps order: NEVER sorted (step order IS execution order in C2).
 *   - Composition outputs / step inputs / step parameters: sorted by (port, source) when
 *     $normalizeEquivalentOrder = true (honoring C2 outputs equivalence without collapsing duplicates).
 *   - Composition id, contract, step id, kind, target, and binding sources: exact length-prefixed bytes.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 */
function canonicalCatalogueDigestFromIndexedFlows(array $indexedFlows, bool $normalizeEquivalentOrder = true): string
{
    $ctx = hash_init('sha256');
    hash_update($ctx, $normalizeEquivalentOrder
        ? "paycrypto-c5-catalogue-canonical-v1\n"
        : "paycrypto-c5-catalogue-exact-v1\n");

    $flowIds = array_keys($indexedFlows);
    if ($normalizeEquivalentOrder) {
        sort($flowIds, SORT_STRING);
    }
    hash_update($ctx, 'flows:' . count($flowIds) . "\n");
    foreach ($flowIds as $flowId) {
        $flow = $indexedFlows[$flowId];
        $id = (string) $flow['id'];
        $contract = (string) $flow['contract'];
        hash_update($ctx, 'flow:' . strlen($id) . ':' . $id . '|contract:' . strlen($contract) . ':' . $contract . "\n");

        // Steps are NEVER reordered: C2 defines step order as execution order.
        $steps = $flow['steps'];
        hash_update($ctx, 'steps:' . count($steps) . "\n");
        foreach ($steps as $step) {
            $sid = (string) $step['id'];
            $kind = (string) $step['kind'];
            $target = (string) $step['target'];
            hash_update($ctx, 'step:' . strlen($sid) . ':' . $sid . '|' . strlen($kind) . ':' . $kind . '|' . strlen($target) . ':' . $target . "\n");
            hashLinkList($ctx, 'in', $step['inputs'], $normalizeEquivalentOrder);
            hashLinkList($ctx, 'param', $step['parameters'], $normalizeEquivalentOrder);
        }
        hashLinkList($ctx, 'out', $flow['outputs'], $normalizeEquivalentOrder);
    }
    return hash_final($ctx);
}

/**
 * Validates raw C2 associative declarations via selectedFlow() + indexFlow() and returns the
 * canonical (or exact-order) SHA-256 digest.
 */
function canonicalCatalogueDigest(array $source, bool $normalizeEquivalentOrder = true): string
{
    if (!array_is_list($source)) {
        throw new \M05C2Lab\Rejected('flows-not-list');
    }
    $flows = [];
    foreach ($source as $i => $row) {
        indexFlow($flows, selectedFlow($row, $i));
    }
    return canonicalCatalogueDigestFromIndexedFlows($flows, $normalizeEquivalentOrder);
}

/**
 * Computes the canonical SHA-256 digest of a normalized binding targets list.
 * Target entry order is order-independent (each occurrence path is unique in C2),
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
        $pathEnc = '';
        foreach ($entry['at'] as $seg) {
            $pathEnc .= strlen($seg) . ':' . $seg . '/';
        }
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
        $pathStr = implode('/', $childAt);
        $childId = $step['kind'] === 'intent'
            ? ($bindingsByPath[$pathStr] ?? throw new OwnershipRejected('missing-occurrence-binding'))
            : $step['target'];
        $map[$pathStr] = $childId;
        walkOccurrenceCompositions($indexedFlows, $childId, $childAt, $bindingsByPath, $map, $stack);
    }
    unset($stack[$flowId]);
}

/**
 * Collects the compact occurrence-path -> declared-composition-ID map for every reached
 * subcomposition and intent occurrence under $root without copying any AST.
 * Because C2 identifiers forbid '/', '/'-joined occurrence paths are strictly injective.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<array{at: list<string>, composition: string}> $normalizedTargets
 * @return array<string, string>
 */
function collectOccurrenceCompositionMap(array $indexedFlows, string $root, array $normalizedTargets): array
{
    $bindingsByPath = [];
    foreach ($normalizedTargets as $entry) {
        $bindingsByPath[implode('/', $entry['at'])] = $entry['composition'];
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
// Area 3 Provenance & Recovery Records (3A vs 3B vs 3C)
// =========================================================================

/**
 * Candidate 3A compact immutable provenance retained on admitted plans/assemblies.
 * Stores NO full declaration AST copy.
 */
final readonly class PlanProvenance
{
    /**
     * @param array<string, string> $occurrenceCompositionMap
     */
    public function __construct(
        public string $catalogueDigest,
        public string $bindingSetId,
        public string $rootCompositionId,
        public string $targetsDigest,
        public array $occurrenceCompositionMap,
        public ?string $revisionId = null,
    ) {}

    /** @param list<string> $occurrencePath */
    public function compositionAt(array $occurrencePath): ?string
    {
        return $this->occurrenceCompositionMap[implode('/', $occurrencePath)] ?? null;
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
 * Lives completely outside production plans/assemblies (0 B production overhead when unused).
 */
final class AuditSourceCapture
{
    /** @var array<string, array<int, mixed>> */
    private array $snapshots = [];

    public function record(string $catalogueDigest, array $source): void
    {
        if (!isset($this->snapshots[$catalogueDigest])) {
            /** @var array<int, mixed> $detached */
            $detached = detachScalarTree($source);
            $this->snapshots[$catalogueDigest] = $detached;
        }
    }

    public function hasDigest(string $catalogueDigest): bool
    {
        return isset($this->snapshots[$catalogueDigest]);
    }

    /**
     * Returns a freshly detached copy so auditor mutations never affect stored capture or admitted plans.
     *
     * @return array<int, mixed>
     */
    public function exportForDigest(string $catalogueDigest): array
    {
        if (!isset($this->snapshots[$catalogueDigest])) {
            throw new OwnershipRejected('captured-source-not-found', "No captured source for digest '$catalogueDigest'");
        }
        /** @var array<int, mixed> $copy */
        $copy = detachScalarTree($this->snapshots[$catalogueDigest]);
        return $copy;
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
     * with 3A provenance and optional external AuditSourceCapture.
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
        $normalizedTargets = fixtureTargets(['targets' => $targets]);
        $digest = canonicalCatalogueDigestFromIndexedFlows($flows);
        if ($capture !== null) {
            $capture->record($digest, $source);
        }

        // Full C2 + C3 structural/semantic verification.
        BoundedLineageChecker::verifyCatalogueFlow($flows, $root, $normalizedTargets, $networkId, $expectedPolicy);
        $plan = resolvePlan($flows, $root, $normalizedTargets, $networkId, null, $bindingSetId, ProbeOriginBuild::WithNodeRecords);

        $provenance = new PlanProvenance(
            $digest,
            identifier($bindingSetId),
            identifier($root),
            canonicalTargetsDigest($normalizedTargets),
            collectOccurrenceCompositionMap($flows, $root, $normalizedTargets),
            null,
        );
        return new AdmittedPlanRecord($plan, $provenance, $networkId, $expectedPolicy, false);
    }

    /**
     * Recovers and verifies a shipped route source by revisionId from the closed shipped catalogue store.
     */
    public static function recoverShipped(ShippedAssembly $assembly, string $routeKey): RecoveryVerificationReport
    {
        $record = $assembly->admittedPlanRecord($routeKey);
        $revisionId = $record->provenance->revisionId;
        if ($revisionId === null) {
            throw new OwnershipRejected('non-shipped-revision', 'Admitted plan carries no shipped revisionId');
        }
        $source = ShippedCatalogues::sourceForRevision($revisionId);
        $selection = $assembly->selectionForRoute($routeKey);
        return self::verifyRecoveredSource($record, $source, $selection->targets);
    }

    /**
     * Recovers and verifies a dynamic in-memory source from an opt-in AuditSourceCapture.
     *
     * @param list<array{at: list<string>, composition: string}> $targets
     */
    public static function recoverFromCapture(
        AdmittedPlanRecord $record,
        array $targets,
        AuditSourceCapture $capture,
    ): RecoveryVerificationReport {
        $candidateSource = $capture->exportForDigest($record->provenance->catalogueDigest);
        return self::verifyRecoveredSource($record, $candidateSource, $targets);
    }

    /**
     * Verifies any candidate source array + targets against an admitted plan's 3A provenance:
     *   1) Re-indexes candidate source via C2 selectedFlow/indexFlow
     *   2) Verifies canonical SHA-256 catalogueDigest matches provenance
     *   3) Verifies targetsDigest and occurrenceCompositionMap match provenance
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

        $actualDigest = canonicalCatalogueDigestFromIndexedFlows($flows);
        if ($actualDigest !== $record->provenance->catalogueDigest) {
            throw new OwnershipRejected(
                'source-digest-mismatch',
                "Recovered source digest '$actualDigest' does not match admitted '{$record->provenance->catalogueDigest}'"
            );
        }

        $normalizedTargets = fixtureTargets(['targets' => $candidateTargets]);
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
            BoundedLineageChecker::verifyCatalogueFlow($flows, $root, $normalizedTargets, $record->networkId, $record->policy);
            $replayedPlan = resolvePlan(
                $flows,
                $root,
                $normalizedTargets,
                $record->networkId,
                null,
                $record->provenance->bindingSetId,
                ProbeOriginBuild::WithNodeRecords,
            );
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

// =========================================================================
// Area 2 — Immutable NetworkDefinitions & Paired Selection (2A vs 2B vs 2C)
// =========================================================================

/**
 * Immutable validated registry of ImmutableNetworkDefinition records.
 */
final readonly class NetworkDefinitions
{
    /** @param array<string, Network> $byId */
    private function __construct(private array $byId) {}

    /** @param mixed $definitions List of ImmutableNetworkDefinition */
    public static function fromDefinitions(mixed $definitions): self
    {
        if (!is_array($definitions) || !array_is_list($definitions) || $definitions === []) {
            throw new OwnershipRejected('invalid-definition', 'Network definitions must be a non-empty list');
        }
        $byId = [];
        foreach ($definitions as $def) {
            if (!$def instanceof Network) {
                throw new OwnershipRejected('invalid-definition', 'Expected ImmutableNetworkDefinition instance');
            }
            $id = '' . $def->identifier;
            if (isset($byId[$id])) {
                throw new OwnershipRejected('duplicate-network-definition', "Duplicate network definition '$id'");
            }
            $byId[$id] = $def;
        }
        return new self($byId);
    }

    /** @param mixed $rawEntriesList List of pair-list network definition entries */
    public static function fromRawEntries(mixed $rawEntriesList): self
    {
        if (!is_array($rawEntriesList) || !array_is_list($rawEntriesList) || $rawEntriesList === []) {
            throw new OwnershipRejected('invalid-definition', 'Raw network definition entries must be a non-empty list');
        }
        $defs = [];
        foreach ($rawEntriesList as $entries) {
            $defs[] = Network::fromEntries($entries);
        }
        return self::fromDefinitions($defs);
    }

    public function get(mixed $identifier): Network
    {
        if (!is_string($identifier) || $identifier === '') {
            throw new OwnershipRejected('invalid-definition', 'Network identifier must be a non-empty string');
        }
        return $this->byId[$identifier]
            ?? throw new OwnershipRejected('missing-network-definition', "Unknown network definition '$identifier'");
    }

    public function resolveValidated(mixed $network): Network
    {
        if (!$network instanceof Network) {
            throw new OwnershipRejected('invalid-definition', 'Expected ImmutableNetworkDefinition instance');
        }
        $bound = $this->byId[$network->identifier]
            ?? throw new OwnershipRejected('missing-network-definition', "Missing network definition '{$network->identifier}'");
        if (!$bound->semanticallyEquals($network)) {
            throw new OwnershipRejected(
                'network-definition-mismatch',
                "Supplied network definition for '{$network->identifier}' is not semantically equivalent to bound definition"
            );
        }
        return $bound;
    }

    /** @return array<string, Network> */
    public function all(): array
    {
        return $this->byId;
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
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

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 2A (recommended): Atomic paired catalogue selector over immutable NetworkDefinitions
 * and closed intent-binding table. Enforces value-based semantic equivalence (never identifier alone)
 * and feeds directly into C4's 5B derive-public-address descriptor.
 */
final readonly class PairedCatalogueSelector
{
    /**
     * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $table
     */
    private function __construct(
        private NetworkDefinitions $definitions,
        private array $table,
    ) {}

    /**
     * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $routeTable
     */
    public static function create(NetworkDefinitions $definitions, array $routeTable): self
    {
        if ($routeTable === []) {
            throw new OwnershipRejected('invalid-definition', 'Intent binding table must not be empty');
        }
        $normalized = [];
        foreach ($routeTable as $key => $row) {
            if (!is_string($key) || !is_array($row)) {
                throw new OwnershipRejected('invalid-definition', 'Malformed intent binding row');
            }
            mapFields($row, ['network', 'policy', 'set', 'root', 'targets']);
            if (!is_string($row['network']) || $row['network'] === '') {
                throw new OwnershipRejected('invalid-definition', 'Symbolic network must be a non-empty string');
            }
            if (!is_string($row['policy']) || !isset(ADMITTED_POLICIES[$row['policy']])) {
                throw new OwnershipRejected('unsupported-intent', 'Unsupported policy in intent binding table');
            }
            $net = $definitions->get($row['network']);
            if (!isset($net->versionsByPolicy()[$row['policy']])) {
                throw new OwnershipRejected('unsupported-intent', "Network '{$net->identifier}' does not support policy '{$row['policy']}'");
            }
            $expectedKey = $net->identifier . '/' . $row['policy'];
            if ($key !== $expectedKey) {
                throw new OwnershipRejected('invalid-definition', "Route key '$key' does not match '$expectedKey'");
            }
            $normalized[$expectedKey] = [
                'network' => '' . $net->identifier,
                'policy' => '' . $row['policy'],
                'set' => '' . identifier($row['set']),
                'root' => '' . identifier($row['root']),
                'targets' => detachTargets($row['targets']),
            ];
        }
        return new self($definitions, $normalized);
    }

    /**
     * Externally callable selection entry accepting a validated ImmutableNetworkDefinition + policy.
     * Enforces value-based semantic equivalence (never identifier string alone) and raw mixed ingress.
     */
    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        $bound = $this->definitions->resolveValidated($network);
        if (!is_string($policy) || $policy === '') {
            throw new OwnershipRejected('invalid-definition', 'Policy must be a non-empty string');
        }
        $key = $bound->identifier . '/' . $policy;
        $row = $this->table[$key] ?? throw new OwnershipRejected('unsupported-intent', "Unsupported intent '$key'");
        return new NetworkPairedSelection(
            $bound,
            $row['set'],
            $row['root'],
            $row['targets'],
            $row['policy'],
        );
    }

    /**
     * Resolves a symbolic network identifier + policy atomically against immutable NetworkDefinitions,
     * rejecting empty/non-string markers (F3 safe) and missing definitions.
     */
    public function selectById(mixed $networkId, mixed $policy): NetworkPairedSelection
    {
        $bound = $this->definitions->get($networkId);
        return $this->select($bound, $policy);
    }

    /**
     * Explicitly pairs a symbolic network marker + policy with a caller-supplied ImmutableNetworkDefinition.
     * Distinguishes swapped-network-definition (e.g. symbolic 'mainnet' paired with testnet definition)
     * from network-definition-mismatch (same identifier 'mainnet', tampered parameters).
     */
    public function selectWithSymbolicRow(
        mixed $symbolicNetwork,
        mixed $policy,
        mixed $suppliedDefinition,
    ): NetworkPairedSelection {
        if (!is_string($symbolicNetwork) || $symbolicNetwork === '') {
            throw new OwnershipRejected('invalid-definition', 'Symbolic network must be a non-empty string');
        }
        if (!$suppliedDefinition instanceof Network) {
            throw new OwnershipRejected('invalid-definition', 'Supplied definition must be an ImmutableNetworkDefinition');
        }
        $expectedBound = $this->definitions->get($symbolicNetwork);
        if ($suppliedDefinition->identifier !== $expectedBound->identifier) {
            throw new OwnershipRejected(
                'swapped-network-definition',
                "Symbolic network '$symbolicNetwork' cannot be paired with definition '{$suppliedDefinition->identifier}'"
            );
        }
        if (!$expectedBound->semanticallyEquals($suppliedDefinition)) {
            throw new OwnershipRejected(
                'network-definition-mismatch',
                "Definition for '$symbolicNetwork' failed value-based semantic equivalence check"
            );
        }
        return $this->select($expectedBound, $policy);
    }

    public function definitions(): NetworkDefinitions
    {
        return $this->definitions;
    }

    public function selectByRouteKey(string $routeKey): NetworkPairedSelection
    {
        $row = $this->table[$routeKey]
            ?? throw new OwnershipRejected('missing-route', "Unknown route '$routeKey'");
        return new NetworkPairedSelection(
            $this->definitions->get($row['network']),
            $row['set'],
            $row['root'],
            $row['targets'],
            $row['policy'],
        );
    }

    /** @return array<string, NetworkPairedSelection> */
    public function allSelections(): array
    {
        $out = [];
        foreach ($this->table as $key => $row) {
            $out[$key] = $this->selectById($row['network'], $row['policy']);
        }
        return $out;
    }

    /**
     * Builds the C4 5B derive-public-address inspectable descriptor directly from atomic paired selections.
     *
     * @param ?array<string, NetworkPairedSelection> $selections Optional pre-resolved selections to avoid duplicate allocation
     */
    public function toPublicEntryDescriptor(?array $selections = null): array
    {
        $routes = [];
        foreach (($selections ?? $this->allSelections()) as $key => $sel) {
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

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 2B (negative control): Split symbolic selection (C2 fixture style).
 * Returns only a symbolic network string + targets; ImmutableNetworkDefinition is resolved
 * separately (or checked by identifier string alone), leaving mainnet/testnet swaps and
 * same-identifier tampered parameters undetected at the selection boundary.
 */
final readonly class SplitSymbolicSelector
{
    /**
     * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $table
     */
    public function __construct(private array $table) {}

    /** @return array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>} */
    public function selectSymbolic(string $networkId, string $policy): array
    {
        $key = $networkId . '/' . $policy;
        return $this->table[$key] ?? throw new OwnershipRejected('unsupported-intent', "Unsupported intent '$key'");
    }

    /**
     * Demonstrates split assembly pairing: caller separately attaches any Network object
     * (either unchecked or checked by identifier string alone).
     */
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

// =========================================================================
// Unified C2 + C3 + C4 + C5 Verification Engine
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
    array $strictC4Catalogue,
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
                $strictC4Catalogue,
            );
            $verifiedSubs[$subKey] = true;
        }
    }
}

/**
 * Verifies the 5B derive-public-address descriptor parameterized by an explicit closed route table
 * and enforcing value-based ImmutableNetworkDefinition semantic equivalence (Area 2 + C4 5B).
 *
 * @param array<string, NetworkPairedSelection> $selections
 * @param array<string, array{plan: array<string, mixed>, report: \M05C3Lab\SemanticReport}> $verifiedRoutes
 * @param array<string, list<string>> $entryEdges
 */
function verifyPublicEntryDescriptorForSelections(
    array $descriptor,
    array $selections,
    array $verifiedRoutes,
    array &$entryEdges,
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
    if ($prelude['kind'] === 'entry') {
        $entryEdges[$id][] = $prelude['target'];
        throw new SemanticRejected('invalid-prelude');
    }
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
        if (!is_string($routeKey) || !isset($verifiedRoutes[$routeKey])) {
            throw new SemanticRejected('missing-route');
        }
        $checked = $verifiedRoutes[$routeKey];
        if ($checked['report']->contract !== 'public-address') {
            throw new SemanticRejected('wrong-body');
        }
        if (($checked['report']->exports['result']->terminalPolicy ?? null) !== $sel->policy) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        $planNetworkContext = $checked['report']->exports['result']->networkOrigin?->context ?? null;
        if ($planNetworkContext !== $sel->network->identifier || $routeKey !== $key) {
            throw new SemanticRejected('router-network-mismatch');
        }
        $boundRouter[$key] = [
            'network' => $sel->network->identifier,
            'policy' => $sel->policy,
            'definition' => $sel->network,
            'route' => $routeKey,
            'plan' => $checked['plan'],
        ];
    }

    return [
        'id' => $id,
        'prelude' => $prelude,
        'router' => $boundRouter,
    ];
}

/**
 * Single-pass unified C2 + C3 + C4 + C5 assembly builder used identically by shipped (1A),
 * qualification/audit (1A), and the Area 3 budget benchmark (3A / 3B / 3C).
 *
 * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $routeTable
 */
function buildVerifiedAssemblyData(
    array $source,
    NetworkDefinitions $definitions,
    array $routeTable,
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

    // 2. Streaming canonical SHA-256 over indexed flows (no duplicate AST copy).
    $catalogueDigest = canonicalCatalogueDigestFromIndexedFlows($flows);
    if ($capture !== null) {
        $capture->record($catalogueDigest, $source);
    }

    // 3. Atomic paired selection (Area 2A) over immutable NetworkDefinitions.
    $selector = PairedCatalogueSelector::create($definitions, $routeTable);
    $selections = $selector->allSelections();

    // 4. Verify all routes + reached subcompositions + C4 A1/A2 bindings in one pass.
    $strictC4Catalogue = c4RouteCatalogue(withSeparateDepth: false, requireAdmitNetwork: true);
    $verifiedSubs = [];
    $verifiedRoutes = [];
    $provenanceByRoute = [];

    foreach ($selections as $key => $sel) {
        $normalizedTargets = fixtureTargets(['targets' => $sel->targets]);
        $resolvedPlan = resolvePlan(
            $flows,
            $sel->root,
            $normalizedTargets,
            $sel->network->identifier,
            null,
            $sel->set,
            ProbeOriginBuild::WithNodeRecords,
        );
        verifyReachedSubcompositionsForRoot(
            $flows,
            $sel->root,
            $normalizedTargets,
            $sel->network->identifier,
            $sel->policy,
            $strictC4Catalogue,
            $verifiedSubs,
        );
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
            $strictC4Catalogue,
        );
        if ($report->contract !== 'public-address') {
            throw new SemanticRejected('wrong-body');
        }
        $verifiedRoutes[$key] = ['plan' => $finalPlan, 'report' => $report];

        if ($provenanceMode === '3C') {
            $provenanceByRoute[$key] = new DigestOnlyProvenance(
                $catalogueDigest,
                $sel->set,
                $sel->root,
                $revisionId,
            );
        } else {
            $provenanceByRoute[$key] = new PlanProvenance(
                $catalogueDigest,
                $sel->set,
                $sel->root,
                canonicalTargetsDigest($normalizedTargets),
                collectOccurrenceCompositionMap($flows, $sel->root, $normalizedTargets),
                $revisionId,
            );
        }
    }

    // Release route-indexing & C2/C3/C4 verification temporaries (~29 KiB) before verifying 5B
    // entry descriptors so phases do not stack on top of each other's peak heap.
    unset($flows, $verifiedSubs, $strictC4Catalogue, $normalizedTargets, $resolvedPlan, $finalPlan, $report, $sel, $key);

    // 5. Verify 5B entry descriptors (derive-public-address + derive-receiving-address) + acyclicity.
    $entryEdges = [
        'derive-public-address' => [],
        'derive-receiving-address' => [],
    ];
    $publicDesc = $selector->toPublicEntryDescriptor($selections);
    $publicEntry = verifyPublicEntryDescriptorForSelections($publicDesc, $selections, $verifiedRoutes, $entryEdges);
    unset($publicDesc, $selections);

    $boundEntries = [
        'derive-public-address' => [
            'input' => 'raw-public-request',
            'output' => 'public-address-result',
        ],
    ];
    $receivingEntry = verifyReceivingEntryDescriptor(
        receivingEntryDescriptor(true),
        $boundEntries,
        $entryEdges,
    );
    checkEntryAcyclicity($entryEdges);
    unset($boundEntries, $entryEdges);

    $assembly = [
        'revisionId' => $revisionId,
        'catalogueDigest' => $catalogueDigest,
        'provenanceMode' => $provenanceMode,
        'selector' => $selector,
        'routes' => $verifiedRoutes,
        'provenance' => $provenanceByRoute,
        'entries' => [
            'derive-public-address' => $publicEntry,
            'derive-receiving-address' => $receivingEntry,
        ],
    ];

    if ($provenanceMode === '3B') {
        // Candidate 3B: retain one shared detached catalogue snapshot on the assembly.
        $assembly['retainedSourceSnapshot'] = detachScalarTree($source);
    }

    return $assembly;
}

// =========================================================================
// Area 1 — Closed Catalogue Ownership, Versioning & Audit Boundary (1A/1B/1C)
// =========================================================================

/**
 * Closed reviewed in-memory PHP declaration catalogue (no file/JSON/YAML/external loader).
 */
final class ShippedCatalogues
{
    public const REVISION_M07_V1 = 'bitcoin-m07-v1';
    public const REVISION_M07_V2 = 'bitcoin-m07-v2';
    public const REVISION_M06_P2PKH_V1 = 'bitcoin-m06-p2pkh-v1';

    /** @return list<array{0: string, 1: mixed}> */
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

    /** @return list<array{0: string, 1: mixed}> */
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

    public static function shippedNetworkDefinitions(): NetworkDefinitions
    {
        return NetworkDefinitions::fromRawEntries([
            self::mainnetEntries(),
            self::testnetEntries(),
        ]);
    }

    /**
     * Returns a fresh in-memory PHP array of C4-aligned composition declarations for a closed revision.
     *
     * @return list<array<string, mixed>>
     */
    public static function sourceForRevision(string $revisionId): array
    {
        return match ($revisionId) {
            self::REVISION_M07_V1, self::REVISION_M06_P2PKH_V1 => self::c4BitcoinDeclarationsV1(),
            self::REVISION_M07_V2 => self::c4BitcoinDeclarationsV2(),
            default => throw new OwnershipRejected('unknown-shipped-revision', "Unknown shipped revision '$revisionId'"),
        };
    }

    /**
     * @return array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}>
     */
    public static function routeTableForRevision(string $revisionId): array
    {
        $policies = match ($revisionId) {
            self::REVISION_M07_V1, self::REVISION_M07_V2 => [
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
        $table = [];
        foreach (['mainnet', 'testnet'] as $net) {
            foreach ($policies as $policy => $terminal) {
                $table["$net/$policy"] = [
                    'network' => $net,
                    'policy' => $policy,
                    'set' => $set,
                    'root' => 'public-address',
                    'targets' => [['at' => ['encode'], 'composition' => $terminal]],
                ];
            }
        }
        return $table;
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

    /**
     * Second reviewed revision (v2): renames local steps in hash160 (`sha` -> `shaStep`, `ripe` -> `ripeStep`),
     * producing a distinct canonical digest and expanded node occurrence paths while preserving full C2+C3+C4
     * equivalence and leaving previously built v1 assemblies completely unaffected.
     *
     * @return list<array<string, mixed>>
     */
    public static function c4BitcoinDeclarationsV2(): array
    {
        $v2 = self::c4BitcoinDeclarationsV1();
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
}

/**
 * Typed contract-boundary test double allowed strictly through AuditAssemblyFactory (1A).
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
 * Optional auditor execution log passed per-invocation so ShippedAssembly remains 100% immutable.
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
 * Immutable verified assembly produced by ShippedAssemblyFactory (boundaryKind = 'shipped')
 * or AuditAssemblyFactory (boundaryKind = 'qualification-audit').
 */
final readonly class ShippedAssembly
{
    public string $catalogueDigest;
    /** @var list<string> */
    public array $supportedRoutes;

    /**
     * @param array<string, mixed> $verifiedData
     * @param array<string, CapabilityDouble> $capabilityDoubles
     */
    private function __construct(
        public ?string $revisionId,
        public string $boundaryKind,
        private array $verifiedData,
        private array $capabilityDoubles = [],
    ) {
        $this->catalogueDigest = $verifiedData['catalogueDigest'];
        $this->supportedRoutes = array_keys($verifiedData['routes']);
    }

    /**
     * @internal Constructed strictly by ShippedAssemblyFactory or AuditAssemblyFactory after full admission.
     * @param array<string, mixed> $verifiedData
     * @param array<string, CapabilityDouble> $capabilityDoubles
     */
    public static function fromVerified(
        ?string $revisionId,
        string $boundaryKind,
        array $verifiedData,
        array $capabilityDoubles = [],
    ): self {
        return new self($revisionId, $boundaryKind, $verifiedData, $capabilityDoubles);
    }

    public function select(mixed $network, mixed $policy): NetworkPairedSelection
    {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        return $selector->select($network, $policy);
    }

    public function selectionForRoute(string $routeKey): NetworkPairedSelection
    {
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        return $selector->selectByRouteKey($routeKey);
    }

    public function provenanceForRoute(string $routeKey): PlanProvenance|DigestOnlyProvenance
    {
        return $this->verifiedData['provenance'][$routeKey]
            ?? throw new OwnershipRejected('missing-route', "Unknown route '$routeKey'");
    }

    public function admittedPlanRecord(string $routeKey): AdmittedPlanRecord
    {
        $route = $this->verifiedData['routes'][$routeKey]
            ?? throw new OwnershipRejected('missing-route', "Unknown route '$routeKey'");
        $prov = $this->provenanceForRoute($routeKey);
        if (!$prov instanceof PlanProvenance) {
            throw new OwnershipRejected('provenance-unavailable', 'Assembly was built without PlanProvenance');
        }
        $sel = $this->selectionForRoute($routeKey);
        return new AdmittedPlanRecord($route['plan'], $prov, $sel->network->identifier, $sel->policy, true);
    }

    /**
     * Returns a detached inspection view; mutating the returned array never affects the assembly.
     *
     * @return array<string, mixed>
     */
    public function inspect(): array
    {
        $routeViews = [];
        foreach ($this->verifiedData['routes'] as $key => $entry) {
            $nodes = [];
            foreach ($entry['plan']['nodes'] as $node) {
                $nodes[] = [
                    'at' => [...$node->at],
                    'capability' => $node->capability,
                ];
            }
            $prov = $this->verifiedData['provenance'][$key];
            $routeViews[$key] = [
                'nodes' => $nodes,
                'occurrenceCompositionMap' => $prov instanceof PlanProvenance ? [...$prov->occurrenceCompositionMap] : null,
            ];
        }
        $doubleLabels = [];
        foreach ($this->capabilityDoubles as $cap => $double) {
            $doubleLabels[$cap] = $double->label;
        }
        return [
            'revisionId' => $this->revisionId,
            'boundaryKind' => $this->boundaryKind,
            'catalogueDigest' => $this->catalogueDigest,
            'supportedRoutes' => [...$this->supportedRoutes],
            'capabilityDoubles' => $doubleLabels,
            'routes' => $routeViews,
        ];
    }

    /**
     * Symbolic execution driven strictly from the verified 5B public entry descriptor + verified route nodes.
     *
     * @return array{network: string, policy: string, relativePath: list<int>, address: string}
     */
    public function derivePublic(
        mixed $network,
        mixed $policy,
        mixed $key,
        mixed $path,
        ?AuditExecutionLog $log = null,
    ): array {
        $entry = $this->verifiedData['entries']['derive-public-address'];
        if ($log !== null) {
            $log->trace[] = $entry['prelude']['target'];
        }

        // Prelude: raw-public-request-admission (exact types, value-based NetworkDefinition equivalence).
        if (!$network instanceof Network) {
            throw new \DomainException('MALFORMED_INPUT');
        }
        /** @var PairedCatalogueSelector $selector */
        $selector = $this->verifiedData['selector'];
        $defs = $selector->definitions();
        try {
            $boundNetwork = $defs->resolveValidated($network);
        } catch (OwnershipRejected $e) {
            throw new \DomainException($e->reason === 'missing-network-definition' ? 'UNSUPPORTED_INTENT' : 'INVALID_DEFINITION');
        }

        if (!is_array($path) || $path === [] || count($path) > 255 || !array_is_list($path)) {
            throw new \DomainException('PATH_BOUNDS');
        }
        $ownedPath = [];
        foreach ($path as $child) {
            $ownedPath[] = coordinate($child);
        }
        if (!is_string($policy)) {
            throw new \DomainException('MALFORMED_INPUT');
        }
        if (!isset(ADMITTED_POLICIES[$policy])) {
            throw new \DomainException('UNSUPPORTED_INTENT');
        }
        if (!is_string($key) || $key === '' || strlen($key) > 160) {
            throw new \DomainException('MALFORMED_INPUT');
        }

        $routeKey = $boundNetwork->identifier . '/' . $policy;
        $routerRow = $entry['router'][$routeKey] ?? throw new \DomainException('UNSUPPORTED_INTENT');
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
            'keyHash' => 'kh-' . substr(hash('sha256', $key . ':' . implode('/', $ownedPath)), 0, 12),
            'payload' => null,
            'address' => null,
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

            if (isset($this->capabilityDoubles[$cap])) {
                $double = $this->capabilityDoubles[$cap];
                if ($log !== null) {
                    $log->doubleCalls[] = ['capability' => $cap, 'label' => $double->label, 'at' => $node->at];
                }
                $out = ($double->handler)([
                    'network' => $routeNetwork->identifier,
                    'policy' => $policy,
                    'key' => $key,
                    'path' => $ownedPath,
                    'projectedParam' => $projectedParam,
                    'state' => $state,
                ]);
                if (!is_string($out) || $out === '') {
                    throw new \DomainException('PROVIDER_FAILURE');
                }
                if ($cap === 'base58check-encode' || $cap === 'segwit-v0-keyhash-encode') {
                    $state['address'] = $out;
                } elseif ($cap === 'p2pkh-payload' || $cap === 'p2sh-payload') {
                    $state['payload'] = $out;
                } elseif ($cap === 'ripemd160') {
                    $state['keyHash'] = $out;
                }
                continue;
            }

            match ($cap) {
                'extended-public-key-admission' => $state['depth'] = $key === 'fixture-key-depth-254' ? 254 : 3,
                'ckd-public-path' => count($ownedPath) > 255 - $state['depth']
                    ? throw new \DomainException('PATH_BOUNDS')
                    : null,
                'sha256', 'ripemd160', 'witness-v0-keyhash-script' => null,
                'p2pkh-payload' => $state['payload'] = bin2hex((string) $projectedParam) . ':' . $state['keyHash'],
                'p2sh-payload' => $state['payload'] = bin2hex((string) $projectedParam) . ':sh-' . $state['keyHash'],
                'base58check-encode' => $state['address'] = 'b58[' . $state['payload'] . ']',
                'segwit-v0-keyhash-encode' => $state['address'] = (string) $projectedParam . '1q[' . $state['keyHash'] . ']',
                'public-address-result' => null,
                default => throw new \DomainException('INTERNAL_FAILURE'),
            };
        }

        return [
            'network' => $routeNetwork->identifier,
            'policy' => $policy,
            'relativePath' => $ownedPath,
            'address' => (string) $state['address'],
        ];
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 1A (public shipped boundary): admits ONLY closed reviewed internal revisions.
 * Rejects signet, external files/JSON/YAML loaders, caller-supplied custom flows, and runtime mutation.
 */
final class ShippedAssemblyFactory
{
    public static function build(string $revisionId = ShippedCatalogues::REVISION_M07_V1): ShippedAssembly
    {
        $source = ShippedCatalogues::sourceForRevision($revisionId);
        $definitions = ShippedCatalogues::shippedNetworkDefinitions();
        $routeTable = ShippedCatalogues::routeTableForRevision($revisionId);
        $verified = buildVerifiedAssemblyData($source, $definitions, $routeTable, '3A', $revisionId, null);
        return ShippedAssembly::fromVerified($revisionId, 'shipped', $verified);
    }

    /**
     * Explicit guard proving the public shipped boundary never admits external files, JSON/YAML strings,
     * or caller-supplied custom declaration catalogues.
     */
    public static function rejectExternalCatalogue(mixed $externalInput): never
    {
        throw new OwnershipRejected(
            'external-loader-disallowed',
            'Public ShippedAssemblyFactory admits only closed reviewed in-memory PHP revisions'
        );
    }
}

/**
 * Candidate 1A separate non-public qualification/audit catalogue descriptor.
 * Detaches all caller-held arrays immediately on construction.
 */
final readonly class QualificationCatalogue
{
    /**
     * @param list<array<string, mixed>> $source
     * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $routeTable
     */
    private function __construct(
        public string $profileLabel,
        public array $source,
        public NetworkDefinitions $definitions,
        public array $routeTable,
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

    /**
     * Builds a test-only qualification catalogue including Signet (reusing unchanged C4 declarations).
     */
    public static function withSignetProfile(?array $customSource = null): self
    {
        $rawSource = $customSource ?? ShippedCatalogues::c4BitcoinDeclarationsV1();
        /** @var list<array<string, mixed>> $detachedSource */
        $detachedSource = detachScalarTree($rawSource);
        $definitions = NetworkDefinitions::fromRawEntries([
            ShippedCatalogues::mainnetEntries(),
            ShippedCatalogues::testnetEntries(),
            self::signetEntries(),
        ]);
        $table = ShippedCatalogues::routeTableForRevision(ShippedCatalogues::REVISION_M07_V1);
        foreach ([
            'p2pkh' => 'p2pkh-address',
            'p2sh-p2wpkh' => 'nested-witness-address',
            'p2wpkh' => 'native-witness-address',
        ] as $policy => $terminal) {
            $table["signet/$policy"] = [
                'network' => 'signet',
                'policy' => $policy,
                'set' => 'signet_qualification',
                'root' => 'public-address',
                'targets' => [['at' => ['encode'], 'composition' => $terminal]],
            ];
        }
        return new self('signet-qualification', $detachedSource, $definitions, $table);
    }

    /**
     * Builds a detached custom qualification catalogue from caller-supplied in-memory arrays.
     *
     * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $routeTable
     */
    public static function fromInMemory(
        string $profileLabel,
        array $source,
        NetworkDefinitions $definitions,
        array $routeTable,
    ): self {
        identifier($profileLabel);
        /** @var list<array<string, mixed>> $detachedSource */
        $detachedSource = detachScalarTree($source);
        $detachedTable = [];
        foreach ($routeTable as $key => $row) {
            if (!is_string($key) || !is_array($row)) {
                throw new OwnershipRejected('invalid-definition');
            }
            $detachedTable['' . $key] = [
                'network' => '' . $row['network'],
                'policy' => '' . $row['policy'],
                'set' => '' . $row['set'],
                'root' => '' . $row['root'],
                'targets' => detachTargets($row['targets']),
            ];
        }
        return new self($profileLabel, $detachedSource, $definitions, $detachedTable);
    }

    public function __serialize(): array { throw new OwnershipRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new OwnershipRejected('serialization-disabled'); }
}

/**
 * Candidate 1A separate non-public qualification/audit assembly factory.
 * Admits test-only profiles (e.g. signet) and contract-boundary test doubles strictly through
 * the EXACT SAME C2 structural validator, C3/C4 BoundedLineageChecker, and 5B entry verifier.
 */
final class AuditAssemblyFactory
{
    /**
     * @param list<CapabilityDouble> $doubles
     */
    public static function build(
        QualificationCatalogue $catalogue,
        array $doubles = [],
        ?AuditSourceCapture $capture = null,
    ): ShippedAssembly {
        if (!array_is_list($doubles)) {
            throw new OwnershipRejected('invalid-capability-double', 'Capability doubles must be passed as a list');
        }
        $doublesByCap = [];
        foreach ($doubles as $double) {
            if (!$double instanceof CapabilityDouble) {
                throw new OwnershipRejected('invalid-capability-double', 'Expected CapabilityDouble instance');
            }
            if (isset($doublesByCap[$double->capability])) {
                throw new OwnershipRejected('duplicate-capability-double', "Duplicate double for '{$double->capability}'");
            }
            $doublesByCap[$double->capability] = $double;
        }

        // Exact same C2 + C3/C4 + 5B admission pipeline used by ShippedAssemblyFactory!
        $verified = buildVerifiedAssemblyData(
            $catalogue->source,
            $catalogue->definitions,
            $catalogue->routeTable,
            '3A',
            null,
            $capture,
        );
        return ShippedAssembly::fromVerified(null, 'qualification-audit', $verified, $doublesByCap);
    }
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
        foreach (ShippedCatalogues::shippedNetworkDefinitions()->all() as $id => $def) {
            $this->networks[$id] = $def;
        }
        foreach (ShippedCatalogues::routeTableForRevision(ShippedCatalogues::REVISION_M07_V1) as $key => $row) {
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

    public function lookupNetwork(string $id): ?Network
    {
        return $this->networks[$id] ?? null;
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
 * qualification/audit boundary or contract-boundary test-double injection.
 */
final readonly class HardcodedClosedAssembly
{
    private function __construct(private ShippedAssembly $inner) {}

    public static function create(): self
    {
        return new self(ShippedAssemblyFactory::build(ShippedCatalogues::REVISION_M07_V1));
    }

    public function derivePublic(mixed $network, mixed $policy, mixed $key, mixed $path): array
    {
        return $this->inner->derivePublic($network, $policy, $key, $path);
    }

    public function supportsQualificationProfile(string $profileId): bool
    {
        return false;
    }

    public function supportsCapabilityDoubleSubstitution(): bool
    {
        return false;
    }
}
