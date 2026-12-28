<?php
declare(strict_types=1);

namespace M05C6Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeFieldProjection;
use M05C2Lab\ProbeOriginBuild;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\Rejected;
use M05C3Lab\BoundedLineageChecker;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\OwnershipRejected;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\QualificationCatalogue;
use M05C5Lab\QualificationNetworkDefinitions;
use M05C5Lab\ShippedCatalogues;
use const M05C5Lab\REQUIRED_M06_P2PKH_CONTRACTS;
use function M05C2Lab\contracts;
use function M05C2Lab\identifier;
use function M05C2Lab\indexFlow;
use function M05C2Lab\resolvePlan;
use function M05C2Lab\selectedFlow;
use function M05C2Lab\signature;
use function M05C3Lab\semanticCatalogue;
use function M05C5Lab\canonicalTargetsDigest;
use function M05C5Lab\encodeOccurrencePathKey;

require_once __DIR__ . '/runtime-dispatch-models.php';

// Offline M05/C6 laboratory models — Area 4 (Sizing, Explicit Resource Limits, Stress Fixtures & Zero-Node Dispatch Gate).

// =========================================================================
// Area 4.2 — Explicit Setup Resource Limits (F3-Safe)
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

    /**
     * F3-safe constructor: rejects non-int (Stringable, bool, float, numeric strings, null, array),
     * non-positive integers (<= 0), and $maxTotalExpandedNodes < $maxExpandedNodesPerRoute
     * with C6PrimitivesException(INVALID_DEFINITION, 'invalid-assembly-limit').
     */
    public static function fromValues(
        mixed $maxFlows,
        mixed $maxStepsPerFlow,
        mixed $maxExpandedNodesPerRoute,
        mixed $maxTotalExpandedNodes,
        mixed $maxOccurrenceDepth,
    ): self {
        foreach ([$maxFlows, $maxStepsPerFlow, $maxExpandedNodesPerRoute, $maxTotalExpandedNodes, $maxOccurrenceDepth] as $val) {
            if (!is_int($val) || $val <= 0) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-assembly-limit');
            }
        }
        if ($maxTotalExpandedNodes < $maxExpandedNodesPerRoute) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-assembly-limit');
        }
        return new self(
            $maxFlows,
            $maxStepsPerFlow,
            $maxExpandedNodesPerRoute,
            $maxTotalExpandedNodes,
            $maxOccurrenceDepth,
        );
    }

    /**
     * Default production limits: generous headroom above M07 (5 flows / 5 steps / 10 max nodes/route /
     * 46 total nodes / depth 3) while stopping exponential expansion attacks immediately.
     */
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

    /**
     * Explicit elevated limits for benchmarking the 1,024-node repeated-child and wide fixtures.
     */
    public static function generousForStressTest(): self
    {
        return new self(
            maxFlows: 64,
            maxStepsPerFlow: 256,
            maxExpandedNodesPerRoute: 2048,
            maxTotalExpandedNodes: 4096,
            maxOccurrenceDepth: 32,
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
// Bounded Expansion Enforcement (Pre-Allocation / During-Expansion Guard)
// =========================================================================

/**
 * Strictly validates a binding targets list and indexes it by injective occurrence path key.
 * Rejects non-lists, malformed target entries (missing/extra keys, zero PHP warnings),
 * invalid occurrence paths (never letting OwnershipRejected escape), empty/non-string
 * compositions, and duplicate occurrence path bindings.
 *
 * @return array<string, string>
 */
function validateAndIndexTargets(#[\SensitiveParameter] mixed $targets): array
{
    if (!is_array($targets) || !array_is_list($targets)) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-targets');
    }
    $bindingsByPath = [];
    foreach ($targets as $entry) {
        if (!is_array($entry)
            || !array_key_exists('at', $entry)
            || !array_key_exists('composition', $entry)
            || count($entry) !== 2
        ) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-target-entry');
        }
        $composition = $entry['composition'];
        if (!is_string($composition) || $composition === '') {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-target-composition');
        }
        try {
            $composition = identifier($composition);
        } catch (Rejected) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-identifier');
        }
        $at = $entry['at'];
        if (!is_array($at) || $at === [] || !array_is_list($at)) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-target-path');
        }
        foreach ($at as $segment) {
            if (!is_string($segment) || $segment === '') {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-target-path');
            }
            try {
                identifier($segment);
            } catch (Rejected) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-identifier');
            }
        }
        try {
            $pathKey = encodeOccurrencePathKey($at);
        } catch (OwnershipRejected) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-target-path');
        }
        if (isset($bindingsByPath[$pathKey])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'duplicate-occurrence-binding');
        }
        $bindingsByPath[$pathKey] = $composition;
    }
    return $bindingsByPath;
}

/**
 * Recursive pre-allocation traversal enforcing maxStepsPerFlow, maxOccurrenceDepth,
 * maxExpandedNodesPerRoute, and maxTotalExpandedNodes BEFORE any ProbeCapabilityNode is allocated.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<string> $prefix
 * @param array<string, string> $bindingsByPath
 * @param array<string, true> $stack
 */
function walkExpansionLimits(
    #[\SensitiveParameter] array $indexedFlows,
    #[\SensitiveParameter] string $flowId,
    #[\SensitiveParameter] array $prefix,
    int $depth,
    #[\SensitiveParameter] array $bindingsByPath,
    AssemblyLimits $limits,
    int &$routeNodes,
    int &$totalNodesBudgetUsed,
    #[\SensitiveParameter] array &$stack,
): void {
    if (!isset($indexedFlows[$flowId])) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-composition');
    }
    if (isset($stack[$flowId])) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'composition-cycle');
    }
    $flow = $indexedFlows[$flowId];
    if (!is_array($flow) || !isset($flow['steps']) || !is_array($flow['steps']) || !array_is_list($flow['steps'])) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-flow');
    }
    $steps = $flow['steps'];
    if (count($steps) > $limits->maxStepsPerFlow) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }

    $stack[$flowId] = true;
    $childDepth = $depth + 1;
    if ($childDepth > $limits->maxOccurrenceDepth) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }

    foreach ($steps as $step) {
        if (!is_array($step) || !isset($step['kind']) || !is_string($step['kind'])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-step');
        }
        $kind = $step['kind'];
        if ($kind === 'capability') {
            if ($routeNodes >= $limits->maxExpandedNodesPerRoute
                || $totalNodesBudgetUsed >= $limits->maxTotalExpandedNodes
            ) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
            }
            ++$routeNodes;
            ++$totalNodesBudgetUsed;
            continue;
        }
        if (!isset($step['id']) || !is_string($step['id']) || $step['id'] === '') {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-step');
        }
        $childAt = [...$prefix, $step['id']];
        if ($kind === 'intent') {
            try {
                $pathKey = encodeOccurrencePathKey($childAt);
            } catch (OwnershipRejected) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-occurrence-path');
            }
            if (!isset($bindingsByPath[$pathKey])) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'missing-occurrence-binding');
            }
            $childId = $bindingsByPath[$pathKey];
        } elseif ($kind === 'composition') {
            if (!isset($step['target']) || !is_string($step['target']) || $step['target'] === '') {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-step');
            }
            $childId = $step['target'];
        } else {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-step-kind');
        }
        walkExpansionLimits(
            $indexedFlows,
            $childId,
            $childAt,
            $childDepth,
            $bindingsByPath,
            $limits,
            $routeNodes,
            $totalNodesBudgetUsed,
            $stack,
        );
    }

    unset($stack[$flowId]);
}

/**
 * Enforces all 5 AssemblyLimits on an indexed flow catalogue + route selection BEFORE calling C2 resolvePlan().
 * Returns the exact expanded node count for the route.
 * Atomic on failure: $totalNodesBudgetUsed is only updated after full traversal succeeds.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<array{at: list<string>, composition: string}> $normalizedTargets
 */
function enforceExpansionLimits(
    #[\SensitiveParameter] array $indexedFlows,
    #[\SensitiveParameter] string $root,
    #[\SensitiveParameter] array $normalizedTargets,
    AssemblyLimits $limits,
    int &$totalNodesBudgetUsed,
): int {
    if ($totalNodesBudgetUsed < 0) {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }
    if ($totalNodesBudgetUsed > $limits->maxTotalExpandedNodes
        || count($indexedFlows) > $limits->maxFlows
    ) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }
    $bindingsByPath = validateAndIndexTargets($normalizedTargets);
    $routeNodes = 0;
    $workingBudget = $totalNodesBudgetUsed;
    $stack = [];
    walkExpansionLimits(
        $indexedFlows,
        $root,
        [],
        0,
        $bindingsByPath,
        $limits,
        $routeNodes,
        $workingBudget,
        $stack,
    );
    $totalNodesBudgetUsed = $workingBudget;
    return $routeNodes;
}

/**
 * Pure boolean shape check for a C2 normalized source tuple (never warns or throws).
 * Matches C2 resolveSource(): ['input', port], ['parameter', port], ['output', step, port],
 * and single-level ['field', innerSource, field].
 */
function isValidNormalizedSourceShape(mixed $source, bool $allowField = true): bool
{
    if (!is_array($source) || !array_is_list($source) || $source === [] || !is_string($source[0])) {
        return false;
    }
    $kind = $source[0];
    if ($kind === 'input' || $kind === 'parameter') {
        return count($source) === 2 && is_string($source[1]) && $source[1] !== '';
    }
    if ($kind === 'output') {
        return count($source) === 3
            && is_string($source[1]) && $source[1] !== ''
            && is_string($source[2]) && $source[2] !== '';
    }
    if ($allowField && $kind === 'field') {
        return count($source) === 3
            && is_array($source[1])
            && isValidNormalizedSourceShape($source[1], false)
            && is_string($source[2])
            && $source[2] !== '';
    }
    return false;
}

/**
 * Pre-validates a normalized binding list before C2 links()/resolvePlan() is reached,
 * preventing undefined-key warnings, offset TypeErrors on scalar/stdClass entries, and list TypeErrors.
 */
function assertValidNormalizedBindingList(#[\SensitiveParameter] mixed $entries): void
{
    if (!is_array($entries) || !array_is_list($entries)) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'bindings-not-list');
    }
    foreach ($entries as $entry) {
        if (!is_array($entry)
            || !array_key_exists('port', $entry)
            || !array_key_exists('source', $entry)
        ) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-binding-entry');
        }
        if (!is_string($entry['port']) || $entry['port'] === '') {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-binding-port');
        }
        if (!is_array($entry['source']) || !array_is_list($entry['source'])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'reference-not-list');
        }
        if (!isValidNormalizedSourceShape($entry['source'])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'reference-shape');
        }
    }
}

/**
 * Pre-validates a custom C2 contract signature map (inputs/parameters/outputs port maps with string keys).
 */
function assertValidCustomContractSpec(#[\SensitiveParameter] mixed $spec): void
{
    if (!is_array($spec)) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-contract-signature');
    }
    foreach (['inputs', 'parameters', 'outputs'] as $field) {
        if (!array_key_exists($field, $spec) || !is_array($spec[$field])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-contract-signature');
        }
        foreach ($spec[$field] as $port => $_type) {
            if (!is_string($port) || $port === '') {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-contract-signature');
            }
        }
    }
}

/**
 * Bounded flow expansion wrapper: enforces all 5 AssemblyLimits BEFORE allocating expanded nodes,
 * then resolves the verified C2 node plan (ProbeOriginBuild::WithNodeRecords).
 *
 * Supports both raw associative catalogues ($c2Contracts === null) and pre-normalized indexed flow
 * maps with custom C2 contracts ($c2Contracts !== null, e.g., wide-root-inputs or zero-step fixtures).
 *
 * @param array<int|string, array<string, mixed>> $source
 * @param list<array{at: list<string>, composition: string}> $targets
 * @param ?array<string, array<string, mixed>> $c2Contracts
 * @return array{nodes: list<ProbeCapabilityNode>, outputs: array<string, mixed>}
 */
function expandFlowWithLimits(
    #[\SensitiveParameter] array $source,
    #[\SensitiveParameter] string $root,
    #[\SensitiveParameter] array $targets,
    #[\SensitiveParameter] string $network,
    AssemblyLimits $limits,
    int &$totalNodesBudgetUsed = 0,
    #[\SensitiveParameter] ?array $c2Contracts = null,
    #[\SensitiveParameter] string $declaration = 'bounded',
): array {
    if ($totalNodesBudgetUsed < 0) {
        throw new C6PrimitivesException(C6FailureReason::MALFORMED_INPUT);
    }
    if ($totalNodesBudgetUsed > $limits->maxTotalExpandedNodes
        || count($source) > $limits->maxFlows
    ) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }

    $workingBudget = $totalNodesBudgetUsed;
    try {
        if ($c2Contracts === null) {
            if (!array_is_list($source)) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'flows-not-list');
            }
            $indexedFlows = [];
            foreach ($source as $i => $row) {
                $parsed = selectedFlow($row, $i);
                if (count($parsed['steps']) > $limits->maxStepsPerFlow) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                indexFlow($indexedFlows, $parsed);
            }
        } else {
            foreach ($c2Contracts as $contractKey => $contractSpec) {
                if (!is_string($contractKey) || $contractKey === '') {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-contract-signature');
                }
                assertValidCustomContractSpec($contractSpec);
            }
            $indexedFlows = [];
            foreach ($source as $flow) {
                if (!is_array($flow)
                    || !isset($flow['id'], $flow['steps'])
                    || !is_string($flow['id'])
                    || $flow['id'] === ''
                    || !is_array($flow['steps'])
                    || !array_is_list($flow['steps'])
                    || !array_key_exists('contract', $flow)
                    || !is_string($flow['contract'])
                    || $flow['contract'] === ''
                    || !array_key_exists('inputs', $flow)
                    || !is_array($flow['inputs'])
                    || !array_key_exists('parameters', $flow)
                    || !is_array($flow['parameters'])
                    || !array_key_exists('outputs', $flow)
                    || !is_array($flow['outputs'])
                    || !array_is_list($flow['outputs'])
                ) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-flow');
                }
                if (!isset($c2Contracts[$flow['contract']])) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-contract');
                }
                assertValidNormalizedBindingList($flow['outputs']);
                if (count($flow['steps']) > $limits->maxStepsPerFlow) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                foreach ($flow['steps'] as $step) {
                    if (!is_array($step)
                        || !isset($step['id'], $step['kind'], $step['target'], $step['inputs'], $step['parameters'])
                        || !is_string($step['id'])
                        || $step['id'] === ''
                        || !is_string($step['kind'])
                        || !is_string($step['target'])
                        || !is_array($step['inputs'])
                        || !is_array($step['parameters'])
                    ) {
                        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-step');
                    }
                    assertValidNormalizedBindingList($step['inputs']);
                    assertValidNormalizedBindingList($step['parameters']);
                }
                indexFlow($indexedFlows, $flow);
            }
        }

        enforceExpansionLimits($indexedFlows, $root, $targets, $limits, $workingBudget);

        $resolved = resolvePlan(
            $indexedFlows,
            $root,
            $targets,
            $network,
            $c2Contracts,
            $declaration,
            ProbeOriginBuild::WithNodeRecords,
        );
        $totalNodesBudgetUsed = $workingBudget;
        return $resolved;
    } catch (C6PrimitivesException $e) {
        throw $e;
    } catch (Rejected|OwnershipRejected $e) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
    } catch (\Throwable) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-flow');
    }
}

// =========================================================================
// Stress & Wide Fixture Builders (Area 4.2)
// =========================================================================

/**
 * Builds an acyclic repeated-child catalogue of $depth levels where each level calls the next twice:
 *   - $depth = 0  -> 1 leaf node (2^0), occurrence depth = 1
 *   - $depth = 10 -> 1,024 leaf nodes (2^10), occurrence depth = 11 (matches C2 1,024-node stress fixture)
 *   - $depth = 25 -> 33,554,432 leaf nodes (2^25), occurrence depth = 26 (exponential-expansion attack)
 * Uses contract 'make-result' and capability 'make-result' so it runs cleanly through C2 + C3 + QualificationAssemblyV6!
 *
 * @return array{source: list<array<string, mixed>>, root: string, expectedNodes: int, expectedDepth: int}
 */
function buildRepeatedChildStressCatalogue(int $depth): array
{
    if ($depth < 0) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'invalid-stress-depth');
    }
    $flows = [
        [
            'id' => 'level-0',
            'contract' => 'make-result',
            'steps' => [[
                'id' => 'emit',
                'capability' => 'make-result',
                'inputs' => [['address' => ['input' => 'address']]],
                'parameters' => [],
            ]],
            'outputs' => [['result' => ['step' => 'emit', 'output' => 'result']]],
        ],
    ];
    for ($d = 1; $d <= $depth; ++$d) {
        $child = 'level-' . ($d - 1);
        $flows[] = [
            'id' => 'level-' . $d,
            'contract' => 'make-result',
            'steps' => [
                [
                    'id' => 'left',
                    'composition' => $child,
                    'inputs' => [['address' => ['input' => 'address']]],
                    'parameters' => [],
                ],
                [
                    'id' => 'right',
                    'composition' => $child,
                    'inputs' => [['address' => ['step' => 'left', 'output' => 'result']]],
                    'parameters' => [],
                ],
            ],
            'outputs' => [['result' => ['step' => 'right', 'output' => 'result']]],
        ];
    }

    return [
        'source' => $flows,
        'root' => 'level-' . $depth,
        'expectedNodes' => 1 << $depth,
        'expectedDepth' => $depth + 1,
    ];
}

/**
 * Wraps buildRepeatedChildStressCatalogue($depth) into a QualificationCatalogue runnable on QualificationAssemblyV6.
 */
function buildRepeatedChildQualificationCatalogue(int $depth): QualificationCatalogue
{
    $fixture = buildRepeatedChildStressCatalogue($depth);
    $definitions = QualificationNetworkDefinitions::fromEntries([
        QualificationCatalogue::syntheticNetworkEntries(),
    ]);
    $rows = [[
        'network' => 'synthetic',
        'policy' => 'stress-make-result',
        'set' => 'c6_stress_depth_' . $depth,
        'root' => $fixture['root'],
        'targets' => [],
    ]];
    return QualificationCatalogue::fromInMemory(
        'c6-stress-depth-' . $depth,
        $fixture['source'],
        $definitions,
        $rows,
        ['stress-make-result' => true],
        'make-result',
        false,
        false,
        REQUIRED_M06_P2PKH_CONTRACTS,
    );
}

/**
 * Wide ignored-exports control (--exports): $ignoredCount ignored child hash160 calls + 2 live steps.
 * Total expanded nodes = ($ignoredCount * 2) + 2.
 *
 * @return array{source: list<array<string, mixed>>, root: string, expectedNodes: int}
 */
function buildWideIgnoredExportsCatalogue(int $ignoredCount = 64): array
{
    $hash160 = ShippedCatalogues::c4BitcoinDeclarationsV1()[0];
    $steps = [];
    for ($i = 0; $i < $ignoredCount; ++$i) {
        $steps[] = [
            'id' => 'child-' . $i,
            'composition' => 'hash160',
            'inputs' => [['bytes' => ['input' => 'bytes']]],
            'parameters' => [],
        ];
    }
    $steps[] = [
        'id' => 'sha',
        'capability' => 'sha256',
        'inputs' => [['bytes' => ['input' => 'bytes']]],
        'parameters' => [],
    ];
    $steps[] = [
        'id' => 'ripe',
        'capability' => 'ripemd160',
        'inputs' => [['bytes' => ['step' => 'sha', 'output' => 'digest']]],
        'parameters' => [],
    ];
    $parent = [
        'id' => 'ignores-children',
        'contract' => 'hash160',
        'steps' => $steps,
        'outputs' => [['digest' => ['step' => 'ripe', 'output' => 'digest']]],
    ];

    return [
        'source' => [$hash160, $parent],
        'root' => 'ignores-children',
        'expectedNodes' => ($ignoredCount * 2) + 2,
    ];
}

/**
 * Wide output-ports control (--wide): 128-port producer exporting all $portCount ports (up to 128).
 *
 * @return array{source: list<array<string, mixed>>, root: string, expectedNodes: int, expectedPorts: int}
 */
function buildWidePortsCatalogue(int $portCount = 128): array
{
    if ($portCount !== 128) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'wide-ports-must-be-128');
    }
    $outputs = [];
    for ($i = 0; $i < $portCount; ++$i) {
        $outputs[] = ['port-' . $i => ['step' => 'wide', 'output' => 'port-' . $i]];
    }
    $flow = [
        'id' => 'wide-ports',
        'contract' => 'wide-exports-fixture',
        'steps' => [[
            'id' => 'wide',
            'capability' => 'wide-producer-fixture',
            'inputs' => [['bytes' => ['input' => 'bytes']]],
            'parameters' => [],
        ]],
        'outputs' => $outputs,
    ];

    return [
        'source' => [$flow],
        'root' => 'wide-ports',
        'expectedNodes' => 1,
        'expectedPorts' => $portCount,
    ];
}

/**
 * Wide root-inputs control (--root-inputs): custom contract with $inputCount root inputs,
 * each consumed by a sha256 capability node and exported on its own output port.
 *
 * @return array{
 *     normalizedFlows: list<array<string, mixed>>,
 *     c2Contracts: array<string, array<string, mixed>>,
 *     root: string,
 *     expectedNodes: int,
 *     expectedInputs: int
 * }
 */
function buildWideRootInputsCatalogue(int $inputCount = 32): array
{
    $inputsSig = [];
    $outputsSig = [];
    $steps = [];
    $outputs = [];
    for ($i = 0; $i < $inputCount; ++$i) {
        $inPort = 'in-' . $i;
        $outPort = 'out-' . $i;
        $stepId = 'h-' . $i;
        $inputsSig[$inPort] = 'bytes';
        $outputsSig[$outPort] = 'digest32';
        $steps[] = [
            'id' => $stepId,
            'kind' => 'capability',
            'target' => 'sha256',
            'inputs' => [['port' => 'bytes', 'source' => ['input', $inPort]]],
            'parameters' => [],
        ];
        $outputs[] = ['port' => $outPort, 'source' => ['output', $stepId, 'digest']];
    }

    $c2Contracts = contracts();
    $c2Contracts['wide-root-inputs-fixture'] = signature($inputsSig, [], $outputsSig);

    $flow = [
        'id' => 'wide-root-inputs',
        'contract' => 'wide-root-inputs-fixture',
        'inputs' => $inputsSig,
        'parameters' => [],
        'steps' => $steps,
        'outputs' => $outputs,
    ];

    return [
        'normalizedFlows' => [$flow],
        'c2Contracts' => $c2Contracts,
        'root' => 'wide-root-inputs',
        'expectedNodes' => $inputCount,
        'expectedInputs' => $inputCount,
    ];
}

// =========================================================================
// Area 4.1 — Zero-Node Dispatch Gate (4A)
// =========================================================================

/**
 * Candidate 4A Zero-Node Dispatch Gate:
 *   - Initial scope keeps steps >= 1 enforced at C2/C3 (INVALID_DEFINITION) AND fails closed at C6 dispatch
 *     (INTERNAL_FAILURE, 0 capability calls) if a zero-node BoundRoutePlan lacks explicit opt-in.
 *   - Future opt-in reopening requires BOTH:
 *       (a) per-contract explicit opt-in (testEmptySteps + allowZeroStepExport), AND
 *       (b) C3 BoundedLineageChecker export-origin proof that the exported root input (or single-level
 *           projection) already carries the exact required semantic type and active request/network context.
 */
final class ZeroNodeDispatchGate
{
    /**
     * Builds an un-opted-in zero-node BoundRoutePlan (negative control for C6 fail-closed dispatch guard).
     * F3-safe: rejects weak-caller scalar coercions (MALFORMED_INPUT) and always seals nodes=[] / zeroNodeOptIn=false.
     */
    public static function buildUnoptedZeroNodePlanForControl(
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $outputs,
        #[\SensitiveParameter] mixed $executionMode = '1A',
    ): BoundRoutePlan {
        return BoundRoutePlan::unoptedZeroNodeControl(
            $network,
            $policy,
            $outputs,
            $executionMode,
        );
    }

    /**
     * Future opt-in reopening builder: requires BOTH per-contract opt-in AND C3 export-origin proof.
     * F3-safe: rejects weak-caller scalar coercions (MALFORMED_INPUT) and smuggling attempts (INVALID_DEFINITION).
     *
     * @param array<string, array<string, mixed>> $normalizedFlows
     * @param list<array{at: list<string>, composition: string}> $targets
     * @param array<string, array<string, mixed>> $c2Contracts
     * @param array<string, mixed> $c3Catalogue
     */
    public static function buildOptInZeroNodePlan(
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
    ): BoundRoutePlan {
        return BoundRoutePlan::fromVerifiedZeroNodeOptIn(
            $normalizedFlows,
            $root,
            $targets,
            $network,
            $policy,
            $c2Contracts,
            $c3Catalogue,
            $explicitContractOptIn,
            $executionMode,
            $limits,
        );
    }

    /**
     * Dispatches a zero-node BoundRoutePlan through the selected execution mode ('1A', '1B', or '1C')
     * with 0 capability invocations directly from the private synchronous frame.
     *
     * @param array<string, mixed> $rootInputs
     * @param array<string, mixed> $rootParams
     * @return array<string, mixed>
     */
    public static function dispatch(
        #[\SensitiveParameter] mixed $executionMode,
        #[\SensitiveParameter] BoundRoutePlan $plan,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        ?AuditExecutionLog $log = null,
    ): array {
        $mode = validateExecutionMode($executionMode);
        return dispatchBoundRoutePlan(
            $mode,
            $plan,
            $rootInputs,
            $rootParams,
            $wiring,
            [],
            null,
            $log,
            C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
        );
    }

    /**
     * Builds the canonical C3-aligned opt-in zero-node fixture suite covering:
     *   - valid direct & parent-selected root-input forwarding (route-address: left/right)
     *   - valid single-level projection forwarding (route-request-path: request.relativePath)
     *   - smuggling counterexamples: raw-untrusted-text, foreign-network-context, keyHash->scriptHash
     *
     * @return array{
     *     c2Contracts: array<string, array<string, mixed>>,
     *     c3Catalogue: array<string, mixed>,
     *     flows: array<string, array<string, mixed>>
     * }
     */
    public static function buildFixtureSuite(): array
    {
        $c2Contracts = contracts();
        $c2Contracts['route-address'] = signature(
            ['left' => 'address', 'right' => 'address', 'untrusted' => 'address', 'foreign' => 'address'],
            [],
            ['address' => 'address'],
        );
        $c2Contracts['route-address']['testEmptySteps'] = true;

        $c2Contracts['route-script-hash'] = signature(
            ['keyHash' => 'digest20', 'scriptHash' => 'digest20'],
            [],
            ['scriptHash' => 'digest20'],
        );
        $c2Contracts['route-script-hash']['testEmptySteps'] = true;

        $c2Contracts['route-projected-key'] = signature(
            ['node' => 'node'],
            [],
            ['publicKey' => 'bytes'],
        );
        $c2Contracts['route-projected-key']['testEmptySteps'] = true;

        $c3Catalogue = semanticCatalogue();
        $c3Catalogue['contracts']['route-address'] = [
            'inputs' => [
                'left' => 'admitted-address-active-context',
                'right' => 'admitted-address-active-context',
                'untrusted' => 'raw-untrusted-text',
                'foreign' => 'admitted-address-foreign-context',
            ],
            'parameters' => [],
            'outputs' => ['address' => 'admitted-address-active-context'],
            'allowZeroStepExport' => true,
        ];
        $c3Catalogue['contracts']['route-script-hash'] = [
            'inputs' => [
                'keyHash' => 'key-hash160-digest',
                'scriptHash' => 'redeem-script-hash160-digest',
            ],
            'parameters' => [],
            'outputs' => ['scriptHash' => 'redeem-script-hash160-digest'],
            'allowZeroStepExport' => true,
        ];
        $c3Catalogue['contracts']['route-projected-key'] = [
            'inputs' => [
                'node' => 'derived-public-node',
            ],
            'parameters' => [],
            'outputs' => ['publicKey' => 'derived-compressed-public-key'],
            'allowZeroStepExport' => true,
        ];

        $link = static fn (string $port, array $source): array => ['port' => $port, 'source' => $source];
        $makeZero = static fn (string $id, string $contract, string $outPort, array $source): array => [
            'id' => $id,
            'contract' => $contract,
            'inputs' => $c2Contracts[$contract]['inputs'],
            'parameters' => [],
            'steps' => [],
            'outputs' => [$link($outPort, $source)],
        ];

        $flows = [
            'left' => $makeZero('left', 'route-address', 'address', ['input', 'left']),
            'right' => $makeZero('right', 'route-address', 'address', ['input', 'right']),
            'smuggle-raw' => $makeZero('smuggle-raw', 'route-address', 'address', ['input', 'untrusted']),
            'smuggle-foreign' => $makeZero('smuggle-foreign', 'route-address', 'address', ['input', 'foreign']),
            'parent' => [
                'id' => 'parent',
                'contract' => 'route-address',
                'inputs' => $c2Contracts['route-address']['inputs'],
                'parameters' => [],
                'steps' => [[
                    'id' => 'pick',
                    'kind' => 'intent',
                    'target' => 'route-address',
                    'inputs' => [
                        $link('left', ['input', 'left']),
                        $link('right', ['input', 'right']),
                        $link('untrusted', ['input', 'untrusted']),
                        $link('foreign', ['input', 'foreign']),
                    ],
                    'parameters' => [],
                ]],
                'outputs' => [$link('address', ['output', 'pick', 'address'])],
            ],
            'valid-script-selector' => $makeZero('valid-script-selector', 'route-script-hash', 'scriptHash', ['input', 'scriptHash']),
            'smuggle-keyhash-as-scripthash' => $makeZero('smuggle-keyhash-as-scripthash', 'route-script-hash', 'scriptHash', ['input', 'keyHash']),
            'projected-pubkey' => $makeZero('projected-pubkey', 'route-projected-key', 'publicKey', ['field', ['input', 'node'], 'publicKey']),
        ];

        return [
            'c2Contracts' => $c2Contracts,
            'c3Catalogue' => $c3Catalogue,
            'flows' => $flows,
        ];
    }
}
