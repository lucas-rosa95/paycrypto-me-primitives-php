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
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\QualificationCatalogue;
use M05C5Lab\QualificationNetworkDefinitions;
use M05C5Lab\ShippedCatalogues;
use const M05C5Lab\REQUIRED_M06_P2PKH_CONTRACTS;
use function M05C2Lab\contracts;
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
 * Recursive pre-allocation traversal enforcing maxStepsPerFlow, maxOccurrenceDepth,
 * maxExpandedNodesPerRoute, and maxTotalExpandedNodes BEFORE any ProbeCapabilityNode is allocated.
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<string> $prefix
 * @param array<string, string> $bindingsByPath
 * @param array<string, true> $stack
 */
function walkExpansionLimits(
    array $indexedFlows,
    string $flowId,
    array $prefix,
    int $depth,
    array $bindingsByPath,
    AssemblyLimits $limits,
    int &$routeNodes,
    int &$totalNodesBudgetUsed,
    array &$stack,
): void {
    if (!isset($indexedFlows[$flowId])) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-composition');
    }
    if (isset($stack[$flowId])) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'composition-cycle');
    }
    $flow = $indexedFlows[$flowId];
    $steps = $flow['steps'];
    if (!is_array($steps) || count($steps) > $limits->maxStepsPerFlow) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }

    $stack[$flowId] = true;
    $childDepth = $depth + 1;
    if ($steps !== [] && $childDepth > $limits->maxOccurrenceDepth) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }

    foreach ($steps as $step) {
        $kind = $step['kind'];
        if ($kind === 'capability') {
            ++$routeNodes;
            ++$totalNodesBudgetUsed;
            if ($routeNodes > $limits->maxExpandedNodesPerRoute
                || $totalNodesBudgetUsed > $limits->maxTotalExpandedNodes
            ) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
            }
            continue;
        }
        $childAt = [...$prefix, (string) $step['id']];
        if ($kind === 'intent') {
            $pathKey = encodeOccurrencePathKey($childAt);
            if (!isset($bindingsByPath[$pathKey])) {
                throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'missing-occurrence-binding');
            }
            $childId = $bindingsByPath[$pathKey];
        } elseif ($kind === 'composition') {
            $childId = (string) $step['target'];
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
 *
 * @param array<string, array<string, mixed>> $indexedFlows
 * @param list<array{at: list<string>, composition: string}> $normalizedTargets
 */
function enforceExpansionLimits(
    array $indexedFlows,
    string $root,
    array $normalizedTargets,
    AssemblyLimits $limits,
    int &$totalNodesBudgetUsed,
): int {
    if (count($indexedFlows) > $limits->maxFlows) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }
    $bindingsByPath = [];
    foreach ($normalizedTargets as $entry) {
        $bindingsByPath[encodeOccurrencePathKey($entry['at'])] = $entry['composition'];
    }
    $routeNodes = 0;
    $stack = [];
    walkExpansionLimits(
        $indexedFlows,
        $root,
        [],
        0,
        $bindingsByPath,
        $limits,
        $routeNodes,
        $totalNodesBudgetUsed,
        $stack,
    );
    return $routeNodes;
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
    array $source,
    string $root,
    array $targets,
    string $network,
    AssemblyLimits $limits,
    int &$totalNodesBudgetUsed = 0,
    ?array $c2Contracts = null,
    string $declaration = 'bounded',
): array {
    if (count($source) > $limits->maxFlows) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
    }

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
            $indexedFlows = [];
            foreach ($source as $flow) {
                if (!isset($flow['id'], $flow['steps']) || !is_array($flow['steps'])) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'malformed-flow');
                }
                if (count($flow['steps']) > $limits->maxStepsPerFlow) {
                    throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                indexFlow($indexedFlows, $flow);
            }
        }

        enforceExpansionLimits($indexedFlows, $root, $targets, $limits, $totalNodesBudgetUsed);

        return resolvePlan(
            $indexedFlows,
            $root,
            $targets,
            $network,
            $c2Contracts,
            $declaration,
            ProbeOriginBuild::WithNodeRecords,
        );
    } catch (C6PrimitivesException $e) {
        throw $e;
    } catch (Rejected $e) {
        throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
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
     *
     * @param array<string, mixed> $outputs
     */
    public static function buildUnoptedZeroNodePlanForControl(
        Network $network,
        string $policy,
        array $outputs,
        mixed $executionMode = '1A',
    ): BoundRoutePlan {
        $prov = new PlanProvenance(
            hash('sha256', 'zero-node-unopted-control'),
            'zero_node_control',
            'zero-control',
            canonicalTargetsDigest([]),
            [],
            null,
        );
        return BoundRoutePlan::fromVerifiedComponents(
            $network->identifier . '/' . $policy,
            $network,
            $policy,
            [],
            $outputs,
            $prov,
            $executionMode,
            false,
        );
    }

    /**
     * Future opt-in reopening builder: requires BOTH per-contract opt-in AND C3 export-origin proof.
     * Rejects smuggling attempts (raw-untrusted-text, foreign-network-context, keyHash->scriptHash,
     * unproved opt-in) with C6PrimitivesException(INVALID_DEFINITION).
     *
     * @param array<string, array<string, mixed>> $normalizedFlows
     * @param list<array{at: list<string>, composition: string}> $targets
     * @param array<string, array<string, mixed>> $c2Contracts
     * @param array<string, mixed> $c3Catalogue
     */
    public static function buildOptInZeroNodePlan(
        array $normalizedFlows,
        string $root,
        array $targets,
        Network $network,
        string $policy,
        array $c2Contracts,
        array $c3Catalogue,
        bool $explicitContractOptIn,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): BoundRoutePlan {
        $mode = validateExecutionMode($executionMode);
        if (!$explicitContractOptIn) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'zero-node-opt-in-required');
        }
        if (!isset($normalizedFlows[$root])) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'unknown-root');
        }
        $contract = (string) $normalizedFlows[$root]['contract'];
        if (($c2Contracts[$contract]['testEmptySteps'] ?? false) !== true
            || ($c3Catalogue['contracts'][$contract]['allowZeroStepExport'] ?? false) !== true
        ) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, 'zero-node-contract-not-opted-in');
        }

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
        } catch (SemanticRejected $e) {
            throw new C6PrimitivesException(C6FailureReason::INVALID_DEFINITION, $e->reason);
        }

        $prov = new PlanProvenance(
            hash('sha256', 'zero-node-opt-in:' . $root . ':' . $contract),
            'zero_node_opt_in',
            $root,
            canonicalTargetsDigest($targets),
            [],
            null,
        );

        return BoundRoutePlan::fromVerifiedComponents(
            $network->identifier . '/' . $policy,
            $network,
            $policy,
            $plan['nodes'],
            $plan['outputs'],
            $prov,
            $mode,
            true,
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
        mixed $executionMode,
        BoundRoutePlan $plan,
        #[\SensitiveParameter] array $rootInputs,
        array $rootParams,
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
