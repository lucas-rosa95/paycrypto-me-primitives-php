<?php
declare(strict_types=1);

namespace M05C6Lab;

use M05C2Lab\ProbeRootInput;
use M05C3Lab\BoundedLineageChecker;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\CapabilityDouble;
use M05C5Lab\LabEnvironmentCheck;
use M05C5Lab\NetworkDefinitions;
use M05C5Lab\PairedCatalogueSelector;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\QualificationCatalogue;
use M05C5Lab\ShippedCatalogues;
use function M05C2Lab\contracts;
use function M05C2Lab\indexFlow;
use function M05C2Lab\selectedFlow;
use function M05C2Lab\signature;
use function M05C3Lab\semanticCatalogue;
use function M05C5Lab\canonicalTargetsDigest;
use function M05C5Lab\defaultM06ProviderEntries;
use function M05C5Lab\defaultProviderEntries;

require_once __DIR__ . '/c6-lab/sizing-zero-node-models.php';

// Offline M05/C6 verification probe 2 (consolidated post-agreement):
//   - Area 4.1: Zero-node dispatch gate (4A): C2/C3 empty-step rejection, C6 fail-closed unopted guard,
//               opt-in C3-proven root-input & single-level projection dispatch (0 calls), and smuggling rejections.
//   - Area 4.2: Sizing, explicit resource limits (all 5 exact boundaries + maxTotalExpandedNodes >= maxExpandedNodesPerRoute),
//               1,024-node repeated-child stress fixture (1A/1B/1C setup + runtime + stack depth),
//               depth=25 (33.5M-node) exponential attack abort, wide controls (--exports, --wide, --root-inputs),
//               and isolated enforceExpansionLimits() overhead on M07 (500 ops).
//   - Area 5: Complete F3 weak-caller (declare(strict_types=0)) replay via c6-lab/weak-caller-f3.php (zero eval()).
//   - Benchmark: 200 interleaved setup samples (-d opcache.enable_cli=0) with exact addressBudgetCrossings()
//               enforcing strict < 2 ms p95 / < 128 KiB peak on agreed 1A single-read & fair 1B-Compact control,
//               while transparently verifying expected budget crossings on 1B-naive, 1C, and 1A-per-route.

$counts = [
    'area4_zero_node' => 0,
    'area4_limits_stress' => 0,
    'area5_f3_weak_callers' => 0,
    'benchmark' => 0,
];
$passed = [];

$check = static function (string $area, string $label, bool $ok) use (&$counts, &$passed): void {
    if (!$ok) {
        throw new \LogicException("[$area] Check failed: $label");
    }
    ++$counts[$area];
    $passed[] = "$area:$label";
};

$rejectsC6 = static function (
    string $area,
    string $label,
    C6FailureReason $expectedReason,
    callable $fn,
    ?string $expectedSetupDetail = null,
) use ($check): C6PrimitivesException {
    try {
        $fn();
    } catch (C6PrimitivesException $e) {
        if ($e->reason !== $expectedReason) {
            throw new \LogicException(
                "[$area] $label expected reason '{$expectedReason->value}', got '{$e->reason->value}' (setupDetail=" . var_export($e->setupDetail, true) . ')'
            );
        }
        if ($e->getMessage() !== $expectedReason->value || $e->getCode() !== 0 || $e->getPrevious() !== null) {
            throw new \LogicException("[$area] $label violated fixed safe exception contract");
        }
        if ($expectedSetupDetail !== null && $e->setupDetail !== $expectedSetupDetail) {
            throw new \LogicException("[$area] $label expected setupDetail '$expectedSetupDetail', got " . var_export($e->setupDetail, true));
        }
        if ($expectedReason !== C6FailureReason::INVALID_DEFINITION && $e->setupDetail !== null) {
            throw new \LogicException("[$area] $label leaked non-null setupDetail on runtime failure");
        }
        $check($area, $label, true);
        return $e;
    }
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected '{$expectedReason->value}')");
};

$makeStringable = static function (string $value): \Stringable {
    return new class ($value) implements \Stringable {
        public function __construct(private readonly string $value) {}
        public function __toString(): string { return $this->value; }
    };
};

// Exact budget-crossing helper matching authoring-lab/address-assembly-cost.php (compare before display rounding).
$addressBudgetCrossings = static function (int $p95Nanoseconds, int $peakBytes): array {
    $crossings = [];
    if ($p95Nanoseconds > 2_000_000) {
        $crossings[] = 'p95';
    }
    if ($peakBytes > 128 * 1024) {
        $crossings[] = 'peak';
    }
    return $crossings;
};

foreach ([
    [1_999_999, 131_071, []],
    [2_000_000, 131_072, []],
    [2_000_001, 131_072, ['p95']],
    [2_000_000, 131_073, ['peak']],
    [2_000_001, 131_073, ['p95', 'peak']],
] as $idx => [$dur, $bytes, $expected]) {
    $check('benchmark', "budget-boundary-$idx", $addressBudgetCrossings($dur, $bytes) === $expected);
}

$shippedDefs = NetworkDefinitions::shipped();
$mainnet = $shippedDefs->get('mainnet');
$testnet = $shippedDefs->get('testnet');
$syntheticNet = Network::fromEntries(QualificationCatalogue::syntheticNetworkEntries());

$defaultM07Entries = defaultProviderEntries();
$defaultM06Entries = defaultM06ProviderEntries();
$wiringM07 = ProviderWiring::forM07($defaultM07Entries);
$wiringM06 = ProviderWiring::forM06P2pkh($defaultM06Entries);

// =========================================================================
// AREA 4.1 — Zero-Node Dispatch Gate (4A)
// =========================================================================

// 4.1a Initial scope: empty steps: [] rejected at C2/C3 setup (INVALID_DEFINITION).
$emptyStepsSource = ShippedCatalogues::c4BitcoinDeclarationsV1();
$emptyStepsSource[0]['steps'] = [];
$emptyStepsCat = QualificationCatalogue::fromInMemory(
    'empty-steps-control',
    $emptyStepsSource,
    $shippedDefs,
    ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1),
    ShippedCatalogues::M07_POLICIES,
    'public-address',
    true,
    true,
);
$rejectsC6('area4_zero_node', '4.1a-empty-steps-rejected-at-setup', C6FailureReason::INVALID_DEFINITION,
    static fn () => QualificationAssemblyV6::build($emptyStepsCat, $wiringM07),
    'steps-not-nonempty-list');

// 4.1b Fail-closed C6 dispatch guard: zero-node BoundRoutePlan without opt-in -> INTERNAL_FAILURE, 0 calls (1A/1B/1C).
foreach (['1A', '1B', '1C'] as $mode) {
    $unoptedPlan = ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl(
        $syntheticNet,
        'unopted-zero',
        ['address' => new ProbeRootInput('left')],
        $mode,
    );
    $log = new AuditExecutionLog();
    $rejectsC6('area4_zero_node', "4.1b-unopted-zero-node-fail-closed-$mode", C6FailureReason::INTERNAL_FAILURE,
        static fn () => ZeroNodeDispatchGate::dispatch($mode, $unoptedPlan, ['left' => 'bc1qvalid'], [], $wiringM06, $log));
    $check('area4_zero_node', "4.1b-unopted-zero-node-zero-calls-$mode", $log->trace === []);
}

// 4.1c Future opt-in reopening: C3-proven root input & single-level projection succeed with 0 calls across 1A, 1B, 1C!
$suite = ZeroNodeDispatchGate::buildFixtureSuite();
$validPubKey = "\x02" . str_repeat("\x55", 32);
$sampleNode = new C6ExtendedPublicNode("\x04\x88\xb2\x1e", 4, "\x01\x02\x03\x04", 7, str_repeat("\x22", 32), $validPubKey);

foreach (['1A', '1B', '1C'] as $mode) {
    foreach (['left', 'right'] as $side) {
        $directPlan = ZeroNodeDispatchGate::buildOptInZeroNodePlan(
            $suite['flows'],
            $side,
            [],
            $syntheticNet,
            "zero-direct-$side",
            $suite['c2Contracts'],
            $suite['c3Catalogue'],
            true,
            $mode,
        );
        $parentPlan = ZeroNodeDispatchGate::buildOptInZeroNodePlan(
            $suite['flows'],
            'parent',
            [['at' => ['pick'], 'composition' => $side]],
            $syntheticNet,
            "zero-parent-$side",
            $suite['c2Contracts'],
            $suite['c3Catalogue'],
            true,
            $mode,
        );
        $logD = new AuditExecutionLog();
        $logP = new AuditExecutionLog();
        $inputs = ['left' => 'ADDR-LEFT', 'right' => 'ADDR-RIGHT', 'untrusted' => 'RAW', 'foreign' => 'FOREIGN'];
        $outD = ZeroNodeDispatchGate::dispatch($mode, $directPlan, $inputs, [], $wiringM06, $logD);
        $outP = ZeroNodeDispatchGate::dispatch($mode, $parentPlan, $inputs, [], $wiringM06, $logP);
        $expectedVal = $side === 'left' ? 'ADDR-LEFT' : 'ADDR-RIGHT';
        $check('area4_zero_node', "4.1c-opt-in-direct-and-parent-$side-$mode",
            $directPlan->nodes === []
            && $parentPlan->nodes === []
            && $logD->trace === []
            && $logP->trace === []
            && $outD === ['address' => $expectedVal]
            && $outP === ['address' => $expectedVal]
        );
    }

    // Valid script-hash selector (20B digest) with 0 capability calls.
    $scriptPlan = ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'],
        'valid-script-selector',
        [],
        $syntheticNet,
        'zero-script-hash',
        $suite['c2Contracts'],
        $suite['c3Catalogue'],
        true,
        $mode,
    );
    $logS = new AuditExecutionLog();
    $outS = ZeroNodeDispatchGate::dispatch(
        $mode,
        $scriptPlan,
        ['keyHash' => str_repeat("\xaa", 20), 'scriptHash' => str_repeat("\xbb", 20)],
        [],
        $wiringM06,
        $logS,
    );
    $check('area4_zero_node', "4.1c-opt-in-script-hash-selector-$mode",
        $logS->trace === [] && $outS === ['scriptHash' => str_repeat("\xbb", 20)]
    );

    // Single-level projection zero-node plan (node.publicKey) with 0 capability calls!
    $projPlan = ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'],
        'projected-pubkey',
        [],
        $syntheticNet,
        'zero-projected-pubkey',
        $suite['c2Contracts'],
        $suite['c3Catalogue'],
        true,
        $mode,
    );
    $logProj = new AuditExecutionLog();
    $outProj = ZeroNodeDispatchGate::dispatch($mode, $projPlan, ['node' => $sampleNode], [], $wiringM06, $logProj);
    $check('area4_zero_node', "4.1c-opt-in-single-level-projection-$mode",
        $projPlan->nodes === []
        && $logProj->trace === []
        && $outProj === ['publicKey' => $validPubKey]
    );
}

// 4.1d Smuggling controls: raw-untrusted-text, foreign-network-context, keyHash->scriptHash, unproved opt-in!
$rejectsC6('area4_zero_node', '4.1d-smuggle-raw-untrusted-text-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'], 'smuggle-raw', [], $syntheticNet, 'smuggle-raw',
        $suite['c2Contracts'], $suite['c3Catalogue'], true
    ), 'incompatible-export-type');

$rejectsC6('area4_zero_node', '4.1d-smuggle-foreign-network-context-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'], 'smuggle-foreign', [], $syntheticNet, 'smuggle-foreign',
        $suite['c2Contracts'], $suite['c3Catalogue'], true
    ), 'incompatible-export-type');

$rejectsC6('area4_zero_node', '4.1d-smuggle-keyhash-as-scripthash-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'], 'smuggle-keyhash-as-scripthash', [], $syntheticNet, 'smuggle-kh',
        $suite['c2Contracts'], $suite['c3Catalogue'], true
    ), 'incompatible-export-type');

$rejectsC6('area4_zero_node', '4.1d-unproved-opt-in-flag-false-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'], 'left', [], $syntheticNet, 'unproved',
        $suite['c2Contracts'], $suite['c3Catalogue'], false
    ), 'zero-node-opt-in-required');

$nonOptC3 = $suite['c3Catalogue'];
$nonOptC3['contracts']['route-address']['allowZeroStepExport'] = false;
$rejectsC6('area4_zero_node', '4.1d-contract-without-c3-allowZeroStepExport-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $suite['flows'], 'left', [], $syntheticNet, 'no-c3-opt',
        $suite['c2Contracts'], $nonOptC3, true
    ), 'zero-node-contract-not-opted-in');

// =========================================================================
// AREA 4.2 — Sizing, Stress Fixtures & Explicit Resource Limits
// =========================================================================

// 4.2a 1,024-node repeated-child stress fixture (depth = 10 -> 2^10 = 1,024 nodes, depth = 11).
$stress1024Fixture = buildRepeatedChildStressCatalogue(10);
$stress1024Cat = buildRepeatedChildQualificationCatalogue(10);
$generousLimits = AssemblyLimits::generousForStressTest();

// Default limits (maxExpandedNodesPerRoute: 128) MUST reject 1,024-node fixture before full allocation!
$rejectsC6('area4_limits_stress', '4.2a-1024-node-rejected-under-default-limits-assembly', C6FailureReason::INVALID_DEFINITION,
    static fn () => QualificationAssemblyV6::build($stress1024Cat, $wiringM06, [], '1A', AssemblyLimits::defaultLimits()),
    'resource-limit-exceeded');
$rejectsC6('area4_limits_stress', '4.2a-1024-node-rejected-under-default-limits-expand', C6FailureReason::INVALID_DEFINITION,
    static function () use ($stress1024Fixture): void {
        $budget = 0;
        expandFlowWithLimits(
            $stress1024Fixture['source'],
            $stress1024Fixture['root'],
            [],
            'synthetic',
            AssemblyLimits::defaultLimits(),
            $budget,
        );
    },
    'resource-limit-exceeded');

// Under generousForStressTest(), expand, compile BoundRoutePlan, and execute on 1A, 1B, and 1C!
$stress1024Metrics = [];
$stressProv = new PlanProvenance(
    hash('sha256', 'c6-stress-1024'),
    'c6_stress_depth_10',
    $stress1024Fixture['root'],
    canonicalTargetsDigest([]),
    [],
    null,
);
foreach (['1A', '1B', '1C'] as $mode) {
    $maxStackDepth = 0;
    $stepCallCount = 0;
    $stressDouble = new CapabilityDouble('make-result', 'stress-1024-probe', static function (array $ctx) use (&$maxStackDepth, &$stepCallCount): string {
        ++$stepCallCount;
        if ($stepCallCount === 1 || $stepCallCount === 1024) {
            $depth = count(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS));
            if ($depth > $maxStackDepth) {
                $maxStackDepth = $depth;
            }
        }
        return 'ok:' . $stepCallCount;
    });

    // Setup memory & latency measurement (bounded expansion + BoundRoutePlan / 1A-1B-1C compilation)
    memory_reset_peak_usage();
    $baseMem = memory_get_usage(false);
    $t0 = hrtime(true);
    $budget = 0;
    $expanded = expandFlowWithLimits(
        $stress1024Fixture['source'],
        $stress1024Fixture['root'],
        [],
        'synthetic',
        $generousLimits,
        $budget,
    );
    $boundPlan = BoundRoutePlan::fromVerifiedComponents(
        'synthetic/stress-make-result',
        $syntheticNet,
        'stress-make-result',
        $expanded['nodes'],
        $expanded['outputs'],
        $stressProv,
        $mode,
        false,
    );
    unset($expanded);
    $setupNs = hrtime(true) - $t0;
    $setupRetained = memory_get_usage(false) - $baseMem;
    $setupPeak = memory_get_peak_usage(false) - $baseMem;

    // Runtime execution measurement
    $stepCallCount = 0;
    $maxStackDepth = 0;
    $rtBaseMem = memory_get_usage(false);
    $rt0 = hrtime(true);
    $out = dispatchBoundRoutePlan(
        $mode,
        $boundPlan,
        ['address' => 'SEED'],
        [],
        $wiringM06,
        ['make-result' => $stressDouble],
    );
    $rtNs = hrtime(true) - $rt0;
    $rtDelta = memory_get_usage(false) - $rtBaseMem;

    $check('area4_limits_stress', "4.2a-1024-node-executes-cleanly-$mode",
        count($boundPlan->nodes) === 1024
        && $budget === 1024
        && $stepCallCount === 1024
        && $out === ['result' => 'ok:1024']
        && ($mode !== '1A' || ($boundPlan->compiledPlan === null && $boundPlan->closurePipeline === null))
    );

    $stress1024Metrics[$mode] = [
        'nodes' => 1024,
        'setup_us' => round($setupNs / 1000, 2),
        'setup_peak_B' => $setupPeak,
        'setup_retained_B' => $setupRetained,
        'runtime_us' => round($rtNs / 1000, 2),
        'runtime_heap_delta_B' => $rtDelta,
        'max_stack_depth' => $maxStackDepth,
    ];
    unset($boundPlan);
}

// Also verify C3 BoundedLineageChecker end-to-end on a 1,024-node C3-valid sha256 chain fixture!
$c2ShaChainContracts = contracts();
$c2ShaChainContracts['stress-sha-chain'] = signature(['bytes' => 'bytes'], [], ['digest' => 'digest32']);
$c3ShaChainCatalogue = semanticCatalogue();
$c3ShaChainCatalogue['contracts']['stress-sha-chain'] = [
    'inputs' => ['bytes' => 'bytes'],
    'parameters' => [],
    'outputs' => ['digest' => 'sha256-digest'],
    'allowZeroStepExport' => false,
];
$shaChainFlows = [[
    'id' => 's-0',
    'contract' => 'stress-sha-chain',
    'inputs' => ['bytes' => 'bytes'],
    'parameters' => [],
    'steps' => [[
        'id' => 'h',
        'kind' => 'capability',
        'target' => 'sha256',
        'inputs' => [['port' => 'bytes', 'source' => ['input', 'bytes']]],
        'parameters' => [],
    ]],
    'outputs' => [['port' => 'digest', 'source' => ['output', 'h', 'digest']]],
]];
for ($d = 1; $d <= 10; ++$d) {
    $prev = 's-' . ($d - 1);
    $shaChainFlows[] = [
        'id' => 's-' . $d,
        'contract' => 'stress-sha-chain',
        'inputs' => ['bytes' => 'bytes'],
        'parameters' => [],
        'steps' => [
            ['id' => 'l', 'kind' => 'composition', 'target' => $prev, 'inputs' => [['port' => 'bytes', 'source' => ['input', 'bytes']]], 'parameters' => []],
            ['id' => 'r', 'kind' => 'composition', 'target' => $prev, 'inputs' => [['port' => 'bytes', 'source' => ['output', 'l', 'digest']]], 'parameters' => []],
        ],
        'outputs' => [['port' => 'digest', 'source' => ['output', 'r', 'digest']]],
    ];
}
$shaBudget = 0;
$sha1024Plan = expandFlowWithLimits($shaChainFlows, 's-10', [], 'synthetic', $generousLimits, $shaBudget, $c2ShaChainContracts);
$sha1024Report = BoundedLineageChecker::verify($sha1024Plan, 'stress-sha-chain', null, $c3ShaChainCatalogue);
$check('area4_limits_stress', '4.2a-1024-node-c3-bounded-lineage-verified',
    count($sha1024Plan['nodes']) === 1024
    && count($sha1024Report->visitedNodeKeys) === 1024
    && $sha1024Report->exports['digest']->type === 'sha256-digest'
);
unset($sha1024Plan, $sha1024Report, $shaChainFlows);

// 4.2b Exponential-expansion attack (depth = 25 -> 33,554,432 leaf nodes if unbounded!).
$expAttackFixture = buildRepeatedChildStressCatalogue(25);
$expAttackCat = buildRepeatedChildQualificationCatalogue(25);
$expMetrics = [];

foreach ([
    'default_limits_depth_guard' => AssemblyLimits::defaultLimits(),
    'raised_depth_node_count_guard' => AssemblyLimits::fromValues(64, 64, 128, 512, 32),
] as $guardLabel => $guardLimits) {
    memory_reset_peak_usage();
    $baseMem = memory_get_usage(false);
    $t0 = hrtime(true);
    $rejectsC6('area4_limits_stress', "4.2b-depth25-attack-aborts-$guardLabel", C6FailureReason::INVALID_DEFINITION,
        static fn () => QualificationAssemblyV6::build($expAttackCat, $wiringM06, [], '1A', $guardLimits),
        'resource-limit-exceeded');
    $abortNs = hrtime(true) - $t0;
    $abortPeak = memory_get_peak_usage(false) - $baseMem;
    $check('area4_limits_stress', "4.2b-depth25-attack-tiny-heap-and-fast-$guardLabel",
        $abortPeak < 256 * 1024 && $abortNs < 50_000_000
    );
    $expMetrics[$guardLabel] = [
        'unbounded_nodes' => $expAttackFixture['expectedNodes'],
        'abort_us' => round($abortNs / 1000, 2),
        'abort_peak_B' => $abortPeak,
    ];
}

// 4.2c Individual limit exact boundary controls (M07: 5 flows, 5 steps/flow, depth 3, 10 nodes/route, 46 total nodes)
// plus AssemblyLimits::fromValues() invariant (maxTotalExpandedNodes >= maxExpandedNodesPerRoute).
$equalTotalPerRouteLimits = AssemblyLimits::fromValues(5, 5, 10, 10, 3);
$check('area4_limits_stress', '4.2c-limits-maxTotal-equals-maxPerRoute-passes',
    $equalTotalPerRouteLimits->maxExpandedNodesPerRoute === 10
    && $equalTotalPerRouteLimits->maxTotalExpandedNodes === 10
);
$rejectsC6('area4_limits_stress', '4.2c-limits-maxTotal-less-than-maxPerRoute-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => AssemblyLimits::fromValues(5, 5, 10, 9, 3),
    'invalid-assembly-limit');

// At exact boundary: MUST pass! At boundary - 1: MUST fail with resource-limit-exceeded!
$exactM07Limits = AssemblyLimits::fromValues(5, 5, 10, 46, 3);
$exactAsm = ShippedAssemblyV6::buildShipped($wiringM07, '1A', $exactM07Limits);
$check('area4_limits_stress', '4.2c-m07-exact-boundary-limits-pass',
    count($exactAsm->supportedRoutes) === 6 && $exactAsm->executionMode === '1A'
);

foreach ([
    'maxFlows' => AssemblyLimits::fromValues(4, 5, 10, 46, 3),
    'maxStepsPerFlow' => AssemblyLimits::fromValues(5, 4, 10, 46, 3),
    'maxExpandedNodesPerRoute' => AssemblyLimits::fromValues(5, 5, 9, 46, 3),
    'maxTotalExpandedNodes' => AssemblyLimits::fromValues(5, 5, 10, 45, 3),
    'maxOccurrenceDepth' => AssemblyLimits::fromValues(5, 5, 10, 46, 2),
] as $limitName => $tightLimits) {
    $rejectsC6('area4_limits_stress', "4.2c-boundary-minus-1-rejects-$limitName", C6FailureReason::INVALID_DEFINITION,
        static fn () => ShippedAssemblyV6::buildShipped($wiringM07, '1A', $tightLimits),
        'resource-limit-exceeded');
}

// 4.2d Wide-fixture controls: --exports (64 ignored), --wide (128 ports), --root-inputs (32 root inputs).
$wideMetrics = [];

// --exports (64 ignored child calls = 66 steps, 130 expanded nodes)
$exportsFixture = buildWideIgnoredExportsCatalogue(64);
$rejectsC6('area4_limits_stress', '4.2d-wide-exports-rejected-under-default-limits', C6FailureReason::INVALID_DEFINITION,
    static function () use ($exportsFixture): void {
        $budget = 0;
        expandFlowWithLimits($exportsFixture['source'], $exportsFixture['root'], [], 'synthetic', AssemblyLimits::defaultLimits(), $budget);
    }, 'resource-limit-exceeded');
memory_reset_peak_usage();
$baseMem = memory_get_usage(false);
$t0 = hrtime(true);
$budget = 0;
$exportsPlan = expandFlowWithLimits($exportsFixture['source'], $exportsFixture['root'], [], 'synthetic', $generousLimits, $budget);
$exportsNs = hrtime(true) - $t0;
$exportsPeak = memory_get_peak_usage(false) - $baseMem;
$check('area4_limits_stress', '4.2d-wide-exports-64-ignored-passes-generous',
    count($exportsPlan['nodes']) === $exportsFixture['expectedNodes'] && $budget === 130
);
$wideMetrics['exports_64_ignored'] = ['nodes' => count($exportsPlan['nodes']), 'setup_us' => round($exportsNs / 1000, 2), 'peak_B' => $exportsPeak];
unset($exportsPlan);

// --wide (128 output ports)
$widePortsFixture = buildWidePortsCatalogue(128);
memory_reset_peak_usage();
$baseMem = memory_get_usage(false);
$t0 = hrtime(true);
$budget = 0;
$widePortsPlan = expandFlowWithLimits($widePortsFixture['source'], $widePortsFixture['root'], [], 'synthetic', AssemblyLimits::defaultLimits(), $budget);
$widePortsNs = hrtime(true) - $t0;
$widePortsPeak = memory_get_peak_usage(false) - $baseMem;
$check('area4_limits_stress', '4.2d-wide-ports-128-passes-default-limits',
    count($widePortsPlan['nodes']) === 1 && count($widePortsPlan['outputs']) === 128
);
$wideMetrics['wide_128_ports'] = ['nodes' => 1, 'ports' => 128, 'setup_us' => round($widePortsNs / 1000, 2), 'peak_B' => $widePortsPeak];
unset($widePortsPlan);

// --root-inputs (32 root inputs)
$wideInputsFixture = buildWideRootInputsCatalogue(32);
memory_reset_peak_usage();
$baseMem = memory_get_usage(false);
$t0 = hrtime(true);
$budget = 0;
$wideInputsPlan = expandFlowWithLimits(
    $wideInputsFixture['normalizedFlows'],
    $wideInputsFixture['root'],
    [],
    'synthetic',
    AssemblyLimits::defaultLimits(),
    $budget,
    $wideInputsFixture['c2Contracts'],
);
$wideInputsNs = hrtime(true) - $t0;
$wideInputsPeak = memory_get_peak_usage(false) - $baseMem;
$check('area4_limits_stress', '4.2d-wide-root-inputs-32-passes-default-limits',
    count($wideInputsPlan['nodes']) === 32 && count($wideInputsPlan['outputs']) === 32
);
$wideMetrics['root_inputs_32'] = ['nodes' => 32, 'root_inputs' => 32, 'setup_us' => round($wideInputsNs / 1000, 2), 'peak_B' => $wideInputsPeak];
unset($wideInputsPlan);

// =========================================================================
// AREA 5 — Final F3 Weak-Caller (declare(strict_types=0)) Replay
//          via c6-lab/weak-caller-f3.php (ZERO eval())
// =========================================================================

/** @var array<string, \Closure> $weak */
$weak = require __DIR__ . '/c6-lab/weak-caller-f3.php';

// 5.0 Prove weak-mode coercion is genuinely active in weak-caller-f3.php!
$check('area5_f3_weak_callers', '5.0-weak-mode-coercion-genuinely-active',
    $weak['proveWeakInt']('7') === 7
    && $weak['proveWeakInt'](true) === 1
    && $weak['proveWeakInt'](7.0) === 7
    && $weak['proveWeakStr'](true) === '1'
    && $weak['proveWeakStr']($makeStringable('mainnet')) === 'mainnet'
    && $weak['proveWeakStr'](42) === '42'
    && $weak['proveWeakBool']('0') === false
    && $weak['proveWeakBool'](1) === true
);

$shippedM07 = ShippedAssemblyV6::buildShipped($wiringM07);
$shippedM06Default = ShippedAssemblyV6::buildM06P2pkh($wiringM06);
$qualSignet = QualificationAssemblyV6::build(QualificationCatalogue::withSignetProfile(), $wiringM07);
$check('area5_f3_weak_callers', '5.0-default-execution-mode-is-1A-across-all-factories',
    $shippedM07->executionMode === '1A'
    && $shippedM06Default->executionMode === '1A'
    && $qualSignet->executionMode === '1A'
    && $weak['buildShipped']($wiringM07)->executionMode === '1A'
    && $weak['buildM06P2pkh']($wiringM06)->executionMode === '1A'
);

// Verify valid weak-caller invocation succeeds before replaying bad types!
$check('area5_f3_weak_callers', '5.0-weak-caller-valid-derivePublic-succeeds',
    $weak['shippedDerivePublic']($shippedM07, 'xpub-weak-ok', [0, 1], $mainnet, 'p2pkh') instanceof C6PublicAddressResult
    && $weak['qualDerivePublic']($qualSignet, 'xpub-weak-ok', [0, 1], $mainnet, 'p2pkh') instanceof C6PublicAddressResult
);

$strKey = $makeStringable('xpub-weak-ok');
$strP2pkh = $makeStringable('p2pkh');
$strRoute = $makeStringable('mainnet/p2pkh');
$strMode = $makeStringable('1A');
$strPubKey = $makeStringable("\x02" . str_repeat("\x11", 32));
$strNum32 = $makeStringable('32');

// Surface 1: derivePublic() — all 4 args + nested path elements + secondary $log!
foreach (['stringable' => $strKey, 'bool' => true, 'int' => 123, 'float' => 1.5, 'null' => null, 'array' => ['xpub']] as $lbl => $badKey) {
    $rejectsC6('area5_f3_weak_callers', "5.1-derivePublic-key-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedDerivePublic']($shippedM07, $badKey, [0], $mainnet, 'p2pkh'));
}
foreach ([
    'string' => '0',
    'int' => 0,
    'bool' => true,
    'null' => null,
    'sparse-array' => [1 => 0],
    'assoc-array' => ['a' => 0],
    'nested-num-str' => ['0'],
    'nested-bool-true' => [true],
    'nested-bool-false' => [false],
    'nested-float' => [0.0],
    'nested-stringable' => [$makeStringable('0')],
    'nested-null' => [null],
    'nested-negative' => [-1],
    'nested-hardened' => [2147483648],
] as $lbl => $badPath) {
    $rejectsC6('area5_f3_weak_callers', "5.1-derivePublic-path-$lbl", C6FailureReason::PATH_BOUNDS,
        static fn () => $weak['shippedDerivePublic']($shippedM07, 'xpub-ok', $badPath, $mainnet, 'p2pkh'));
}
foreach (['stringable' => $makeStringable('mainnet'), 'string' => 'mainnet', 'bool' => true, 'int' => 0, 'float' => 0.0, 'null' => null] as $lbl => $badNet) {
    $rejectsC6('area5_f3_weak_callers', "5.1-derivePublic-network-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedDerivePublic']($shippedM07, 'xpub-ok', [0], $badNet, 'p2pkh'));
}
foreach (['stringable' => $strP2pkh, 'bool' => true, 'int' => 1, 'float' => 1.0, 'null' => null] as $lbl => $badPol) {
    $rejectsC6('area5_f3_weak_callers', "5.1-derivePublic-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedDerivePublic']($shippedM07, 'xpub-ok', [0], $mainnet, $badPol));
}
foreach (['string' => 'log', 'stringable' => $makeStringable('log'), 'bool' => true, 'int' => 1, 'stdClass' => new \stdClass()] as $lbl => $badLog) {
    $rejectsC6('area5_f3_weak_callers', "5.1-derivePublic-secondary-log-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedDerivePublic']($shippedM07, 'xpub-ok', [0], $mainnet, 'p2pkh', $badLog));
}

// Surface 2: inspectRoute(), inspectRouteAsArray(), provenanceForRoute(), admittedPlanRecord() (shipped + qualification)
foreach (['stringable' => $strRoute, 'bool' => true, 'int' => 0, 'float' => 1.0, 'null' => null, 'empty' => ''] as $lbl => $badRoute) {
    $rejectsC6('area5_f3_weak_callers', "5.2-shipped-inspectRoute-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedInspectRoute']($shippedM07, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-shipped-inspectRouteAsArray-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedInspectRouteAsArray']($shippedM07, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-shipped-provenanceForRoute-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedProvenanceForRoute']($shippedM07, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-shipped-admittedPlanRecord-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['shippedAdmittedPlanRecord']($shippedM07, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-qual-inspectRoute-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['qualInspectRoute']($qualSignet, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-qual-inspectRouteAsArray-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['qualInspectRouteAsArray']($qualSignet, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-qual-provenanceForRoute-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['qualProvenanceForRoute']($qualSignet, $badRoute));
    $rejectsC6('area5_f3_weak_callers', "5.2-qual-admittedPlanRecord-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['qualAdmittedPlanRecord']($qualSignet, $badRoute));
}

// Surface 3: buildShipped(), buildM06P2pkh(), QualificationAssemblyV6::build() ($executionMode)
$signetCat = QualificationCatalogue::withSignetProfile();
foreach (['stringable' => $strMode, 'bool' => true, 'int' => 1, 'float' => 1.0, 'null' => null] as $lbl => $badMode) {
    $rejectsC6('area5_f3_weak_callers', "5.3-buildShipped-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildShipped']($wiringM07, $badMode));
    $rejectsC6('area5_f3_weak_callers', "5.3-buildM06P2pkh-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildM06P2pkh']($wiringM06, $badMode));
    $rejectsC6('area5_f3_weak_callers', "5.3-buildQualification-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildQualification']($signetCat, $wiringM07, [], $badMode));
}
$rejectsC6('area5_f3_weak_callers', '5.3-buildShipped-unknown-mode-string', C6FailureReason::INVALID_DEFINITION,
    static fn () => $weak['buildShipped']($wiringM07, '9Z'), 'invalid-execution-mode');

// Surface 4: C6PointAdditionOutcome::finite()
foreach (['stringable' => $strPubKey, 'bool' => true, 'int' => 123, 'float' => 1.5, 'null' => null, 'array' => ["\x02"]] as $lbl => $badPk) {
    $rejectsC6('area5_f3_weak_callers', "5.4-pointOutcome-finite-$lbl", C6FailureReason::PROVIDER_FAILURE,
        static fn () => $weak['pointOutcomeFinite']($badPk));
}

// Surface 5: AssemblyLimits::fromValues() (all 5 limit arguments!)
$badLimitValues = [
    'num-str' => '32',
    'stringable' => $strNum32,
    'bool-true' => true,
    'bool-false' => false,
    'float' => 32.0,
    'null' => null,
    'zero' => 0,
    'negative' => -1,
];
for ($pos = 0; $pos < 5; ++$pos) {
    foreach ($badLimitValues as $lbl => $badVal) {
        $args = [32, 64, 128, 512, 16];
        $args[$pos] = $badVal;
        $rejectsC6('area5_f3_weak_callers', "5.5-assemblyLimits-arg$pos-$lbl", C6FailureReason::INVALID_DEFINITION,
            static fn () => $weak['assemblyLimitsFromValues']($args[0], $args[1], $args[2], $args[3], $args[4]),
            'invalid-assembly-limit');
    }
}
$weakEqualLimits = $weak['assemblyLimitsFromValues'](5, 5, 10, 10, 3);
$check('area5_f3_weak_callers', '5.5-assemblyLimits-weak-maxTotal-equals-maxPerRoute-passes',
    $weakEqualLimits instanceof AssemblyLimits
    && $weakEqualLimits->maxExpandedNodesPerRoute === 10
    && $weakEqualLimits->maxTotalExpandedNodes === 10
);
$rejectsC6('area5_f3_weak_callers', '5.5-assemblyLimits-weak-maxTotal-less-than-maxPerRoute-rejected', C6FailureReason::INVALID_DEFINITION,
    static fn () => $weak['assemblyLimitsFromValues'](5, 5, 10, 9, 3),
    'invalid-assembly-limit');

// Surface 6 (NB2): Hardened secondary/helper C6 surfaces under declare(strict_types=0) weak callers!
$synthCatF3 = QualificationCatalogue::withSyntheticIndependentFlowProfile();
$synthAsmF3 = QualificationAssemblyV6::build($synthCatF3, $wiringM06);
$check('area5_f3_weak_callers', '5.6-nb2-executeSyntheticRoute-valid-weak-caller-succeeds',
    $weak['qualExecuteSyntheticRoute']($synthAsmF3, $syntheticNet, 'synthetic-two-results', 'ADDR-OK')['outputs']['first'] === 'make-result(ADDR-OK)'
);
foreach ([
    'int' => 12345,
    'stringable' => $makeStringable('ADDR-OK'),
    'bool' => true,
    'float' => 12.5,
    'null' => null,
    'empty' => '',
] as $lbl => $badAddr) {
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-executeSyntheticRoute-address-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['qualExecuteSyntheticRoute']($synthAsmF3, $syntheticNet, 'synthetic-two-results', $badAddr));
}

$optInPlanF3 = ZeroNodeDispatchGate::buildOptInZeroNodePlan(
    $suite['flows'],
    'left',
    [],
    $syntheticNet,
    'zero-direct-left',
    $suite['c2Contracts'],
    $suite['c3Catalogue'],
    true,
    '1A',
);
$check('area5_f3_weak_callers', '5.6-nb2-zeroNodeDispatch-valid-weak-caller-succeeds',
    $weak['zeroNodeDispatch']('1A', $optInPlanF3, ['left' => 'ADDR-L'], [], $wiringM06) === ['address' => 'ADDR-L']
);
foreach (['stringable' => $strMode, 'bool' => true, 'int' => 1, 'float' => 1.0, 'null' => null] as $lbl => $badMode) {
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-zeroNodeDispatch-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['zeroNodeDispatch']($badMode, $optInPlanF3, ['left' => 'ADDR-L'], [], $wiringM06));
}
$rejectsC6('area5_f3_weak_callers', '5.6-nb2-zeroNodeDispatch-unknown-mode', C6FailureReason::INVALID_DEFINITION,
    static fn () => $weak['zeroNodeDispatch']('INVALID_MODE', $optInPlanF3, ['left' => 'ADDR-L'], [], $wiringM06),
    'invalid-execution-mode');

$sampleProvF3 = $shippedM07->provenanceForRoute('mainnet/p2pkh');
$check('area5_f3_weak_callers', '5.6-nb2-boundRoutePlanFromVerified-valid-weak-caller-succeeds',
    $weak['boundRoutePlanFromVerified']('mainnet/p2pkh', $mainnet, 'p2pkh', [], [], $sampleProvF3, '1A', false) instanceof BoundRoutePlan
);
foreach (['stringable' => $strMode, 'bool' => true, 'int' => 1, 'float' => 1.0, 'null' => null] as $lbl => $badMode) {
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-boundRoutePlanFromVerified-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['boundRoutePlanFromVerified']('mainnet/p2pkh', $mainnet, 'p2pkh', [], [], $sampleProvF3, $badMode, false));
}
$rejectsC6('area5_f3_weak_callers', '5.6-nb2-boundRoutePlanFromVerified-invalid-mode', C6FailureReason::INVALID_DEFINITION,
    static fn () => $weak['boundRoutePlanFromVerified']('mainnet/p2pkh', $mainnet, 'p2pkh', [], [], $sampleProvF3, 'INVALID_MODE', false),
    'invalid-execution-mode');

$check('area5_f3_weak_callers', '5.6-nb2-value-object-constructors-valid-weak-callers-succeed',
    $weak['newPublicAddressResult']('b58:00aa', 'mainnet', 'p2pkh', [0, 7]) instanceof C6PublicAddressResult
    && $weak['newAdmittedPublicRequest']('mainnet', 'p2pkh', 'xpub-valid', [0, 7]) instanceof C6AdmittedPublicRequest
);
$badWeakStrs = ['int' => 123, 'stringable' => $makeStringable('mainnet'), 'bool' => true, 'float' => 2.0, 'null' => null, 'empty' => ''];
foreach ($badWeakStrs as $lbl => $badVal) {
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-result-address-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newPublicAddressResult']($badVal, 'mainnet', 'p2pkh', [0]));
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-result-network-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newPublicAddressResult']('b58:00aa', $badVal, 'p2pkh', [0]));
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-result-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newPublicAddressResult']('b58:00aa', 'mainnet', $badVal, [0]));
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-request-networkId-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newAdmittedPublicRequest']($badVal, 'p2pkh', 'xpub-ok', [0]));
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-request-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newAdmittedPublicRequest']('mainnet', $badVal, 'xpub-ok', [0]));
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-request-extendedPublicKey-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newAdmittedPublicRequest']('mainnet', 'p2pkh', $badVal, [0]));
}
foreach ([
    'num-str-elem' => ['7'],
    'bool-elem' => [true],
    'float-elem' => [2.0],
    'stringable-elem' => [$makeStringable('7')],
    'null-elem' => [null],
    'negative-elem' => [-1],
    'hardened-elem' => [2147483648],
    'empty-list' => [],
    'assoc-list' => [1 => 0],
    'non-array-int' => 123,
    'non-array-string' => '7',
] as $lbl => $badPath) {
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-result-path-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newPublicAddressResult']('b58:00aa', 'mainnet', 'p2pkh', $badPath));
    $rejectsC6('area5_f3_weak_callers', "5.6-nb2-request-path-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newAdmittedPublicRequest']('mainnet', 'p2pkh', 'xpub-ok', $badPath));
}

// =========================================================================
// ISOLATED enforceExpansionLimits() OVERHEAD ON M07 (500 Ops)
// =========================================================================

$m07IndexedFlows = [];
foreach (ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V1) as $i => $row) {
    indexFlow($m07IndexedFlows, selectedFlow($row, $i));
}
$m07Selector = PairedCatalogueSelector::fromBindingRows(
    $shippedDefs,
    ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1),
    ShippedCatalogues::M07_POLICIES,
    true,
);
$m07Selections = $m07Selector->allSelections();
$defaultLimitsForBench = AssemblyLimits::defaultLimits();

// Warmup once before memory/time measurement
$warmBudget = 0;
foreach ($m07Selections as $sel) {
    enforceExpansionLimits($m07IndexedFlows, $sel->root, $sel->targets, $defaultLimitsForBench, $warmBudget);
}
memory_reset_peak_usage();
$limBaseMem = memory_get_usage(false);
$limSingleBudget = 0;
foreach ($m07Selections as $sel) {
    enforceExpansionLimits($m07IndexedFlows, $sel->root, $sel->targets, $defaultLimitsForBench, $limSingleBudget);
}
$limPeak = memory_get_peak_usage(false) - $limBaseMem;

$limOps = 500;
$limLastBudget = 0;
$limStart = hrtime(true);
for ($i = 0; $i < $limOps; ++$i) {
    $limLastBudget = 0;
    foreach ($m07Selections as $sel) {
        enforceExpansionLimits($m07IndexedFlows, $sel->root, $sel->targets, $defaultLimitsForBench, $limLastBudget);
    }
}
$limElapsedNs = hrtime(true) - $limStart;
$check('benchmark', 'enforce-expansion-limits-m07-500-ops',
    $warmBudget === 46 && $limSingleBudget === 46 && $limLastBudget === 46 && $limElapsedNs > 0
);
$limitsOverheadMetrics = [
    'ops' => $limOps,
    'routes_per_op' => count($m07Selections),
    'nodes_per_op' => $limLastBudget,
    'total_us' => round($limElapsedNs / 1000, 2),
    'us_per_op' => round($limElapsedNs / ($limOps * 1000), 2),
    'single_call_peak_B' => $limPeak,
];
unset($m07IndexedFlows, $m07Selector, $m07Selections);

// =========================================================================
// FULL SETUP BUDGET BENCHMARK (200 Interleaved Samples, opcache.enable_cli=0)
// Strict < 2 ms p95 / < 128 KiB peak on agreed 1A single-read & fair 1B-Compact
// =========================================================================

$benchEnv = new LabEnvironmentCheck();

// Verify fair deduplicated 1B-Compact produces exactly 3 structural tuple plans across 6 M07 routes.
$compactVerify = CompactSlotLoweringControl::buildDeduplicatedShippedM07(
    ProviderWiring::forM07($defaultM07Entries, $benchEnv),
);
$check('benchmark', 'c6-m07-1b-compact-deduplicates-to-3-tuple-plans-across-6-routes',
    count($compactVerify['tuplePlans']) === 3 && count($compactVerify['routeToTupleKey']) === 6
);
unset($compactVerify);

$benchModes = [
    'c6-m07-1a-once' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($defaultM07Entries, $benchEnv),
    ),
    'c6-m07-1b-compact' => static fn (): array => CompactSlotLoweringControl::buildDeduplicatedShippedM07(
        ProviderWiring::forM07($defaultM07Entries, $benchEnv),
    ),
    'c6-m07-1b-naive-once' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($defaultM07Entries, $benchEnv),
        '1B',
    ),
    'c6-m07-1c-once' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($defaultM07Entries, $benchEnv),
        '1C',
    ),
    'c6-m07-1a-per-route' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildShippedWithIndexingMode(
        ProviderWiring::forM07($defaultM07Entries, $benchEnv),
        '1A',
        false,
    ),
    'c6-m06-1a-once' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildM06P2pkh(
        ProviderWiring::forM06P2pkh($defaultM06Entries, $benchEnv),
    ),
    'c6-m06-1b-naive-once' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildM06P2pkh(
        ProviderWiring::forM06P2pkh($defaultM06Entries, $benchEnv),
        '1B',
    ),
];

$setupStats = [];
$setupTimes = [];
foreach ($benchModes as $name => $build) {
    // Warmup once before memory peak measurement
    $warm = $build();
    unset($warm);

    memory_reset_peak_usage();
    $base = memory_get_usage(false);
    $built = $build();
    $retained = memory_get_usage(false) - $base;
    $peak = memory_get_peak_usage(false) - $base;
    unset($built);

    $setupStats[$name] = [
        'peak_B' => $peak,
        'retained_B' => $retained,
    ];
    $setupTimes[$name] = [];
}

$modeNames = array_keys($benchModes);
$modeCount = count($modeNames);
for ($i = 0; $i < 200; ++$i) {
    $order = ($i % ($modeCount * 2) < $modeCount) ? $modeNames : array_reverse($modeNames);
    for ($j = 0; $j < $modeCount; ++$j) {
        $name = $order[($i + $j) % $modeCount];
        $start = hrtime(true);
        $built = $benchModes[$name]();
        $elapsed = hrtime(true) - $start;
        unset($built);
        $setupTimes[$name][] = $elapsed;
    }
}

foreach ($setupTimes as $name => $samples) {
    sort($samples);
    $p95Ns = (int) $samples[189];
    $crossings = $addressBudgetCrossings($p95Ns, $setupStats[$name]['peak_B']);
    $setupStats[$name] += [
        'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
        'p95_us' => round($p95Ns / 1000, 2),
        'p95_ns' => $p95Ns,
        'crossings' => $crossings,
    ];
}

// Enforce strict < 2 ms p95 / < 128 KiB peak on agreed single-read 1A modes AND on the fair 1B-Compact control;
// assert explicitly that rejected comparative controls (1B-naive, 1C, 1A-per-route) DO cross budgets as expected!
foreach (['c6-m07-1a-once', 'c6-m06-1a-once', 'c6-m07-1b-compact'] as $strictMode) {
    $check('benchmark', "$strictMode-within-strict-2ms-128KiB", $setupStats[$strictMode]['crossings'] === []);
}
foreach (['c6-m07-1b-naive-once', 'c6-m07-1c-once', 'c6-m07-1a-per-route'] as $expectedCrossingMode) {
    $check('benchmark', "$expectedCrossingMode-crosses-budget-as-expected", $setupStats[$expectedCrossingMode]['crossings'] !== []);
}
$check('benchmark', 'c6-m06-1b-naive-once-recorded', isset($setupStats['c6-m06-1b-naive-once']['p95_ns']));

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'zend_exception_ignore_args' => (bool) ini_get('zend.exception_ignore_args'),
    'probe' => 'c6-limits-zero-node-f3-budget',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'stress_1024_nodes' => $stress1024Metrics,
    'exponential_depth25_attack' => $expMetrics,
    'wide_fixtures' => $wideMetrics,
    'enforce_expansion_limits_m07_500_ops' => $limitsOverheadMetrics,
    'setup_200_samples' => $setupStats,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
