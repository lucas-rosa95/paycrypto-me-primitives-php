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

// Under generousForStressTest(), build a 100% C2+C3-verified 1,024-node sha256 repeated-child chain
// through sealed BoundRoutePlan::fromVerifiedCustomRoute(), and execute on 1A, 1B, and 1C!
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

$stress1024Metrics = [];
foreach (['1A', '1B', '1C'] as $mode) {
    $maxStackDepth = 0;
    $stepCallCount = 0;
    $stressDouble = new CapabilityDouble('sha256', 'stress-1024-probe', static function (array $ctx) use (&$maxStackDepth, &$stepCallCount): string {
        ++$stepCallCount;
        if ($stepCallCount === 1 || $stepCallCount === 1024) {
            $depth = count(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS));
            if ($depth > $maxStackDepth) {
                $maxStackDepth = $depth;
            }
        }
        return str_pad('ok:' . $stepCallCount, 32, "\x00");
    });

    // Setup memory & latency measurement (bounded expansion + C3 verification + BoundRoutePlan / 1A-1B-1C compilation)
    memory_reset_peak_usage();
    $baseMem = memory_get_usage(false);
    $t0 = hrtime(true);
    $boundPlan = BoundRoutePlan::fromVerifiedCustomRoute(
        $shaChainFlows,
        's-10',
        [],
        $syntheticNet,
        'stress-sha-chain',
        $c2ShaChainContracts,
        $c3ShaChainCatalogue,
        $mode,
        $generousLimits,
    );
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
        ['bytes' => 'SEED'],
        [],
        $wiringM06,
        ['sha256' => $stressDouble],
    );
    $rtNs = hrtime(true) - $rt0;
    $rtDelta = memory_get_usage(false) - $rtBaseMem;

    $check('area4_limits_stress', "4.2a-1024-node-executes-cleanly-$mode",
        count($boundPlan->nodes) === 1024
        && !$boundPlan->zeroNodeOptIn
        && $stepCallCount === 1024
        && $out === ['digest' => str_pad('ok:1024', 32, "\x00")]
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

// Also verify C3 BoundedLineageChecker report directly on the 1,024-node sha256 chain fixture!
$shaBudget = 0;
$sha1024Plan = expandFlowWithLimits($shaChainFlows, 's-10', [], 'synthetic', $generousLimits, $shaBudget, $c2ShaChainContracts);
$sha1024Report = BoundedLineageChecker::verify($sha1024Plan, 'stress-sha-chain', null, $c3ShaChainCatalogue);
$check('area4_limits_stress', '4.2a-1024-node-c3-bounded-lineage-verified',
    count($sha1024Plan['nodes']) === 1024
    && $shaBudget === 1024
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

// 4.2e Issue #70 regressions (#1, #2, #3, #4) — strict $targets validation, budget atomicity/overflow,
//      unconditional zero-step depth guard, and duplicate-target fail-fast!

// Issue #70 (#1): Malformed $targets across all 3 factories + enforceExpansionLimits() with ZERO PHP warnings!
$custom1StepC2 = contracts();
$custom1StepC2['issue70-custom'] = signature(['bytes' => 'bytes'], [], ['digest' => 'digest32']);
$custom1StepC3 = semanticCatalogue();
$custom1StepC3['contracts']['issue70-custom'] = [
    'inputs' => ['bytes' => 'bytes'],
    'parameters' => [],
    'outputs' => ['digest' => 'sha256-digest'],
    'allowZeroStepExport' => false,
];
$custom1StepFlows = [[
    'id' => 'c1',
    'contract' => 'issue70-custom',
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
$custom1StepIndexed = ['c1' => $custom1StepFlows[0]];

$issue70Warnings = [];
set_error_handler(static function (int $errno, string $errstr) use (&$issue70Warnings): bool {
    $issue70Warnings[] = "$errno:$errstr";
    return true;
});
try {
    $badTargetCases = [
        'non-array-entry' => ['bad'],
        'empty-at' => [['at' => [], 'composition' => 'left']],
        'object-in-at' => [['at' => [new \stdClass()], 'composition' => 'left']],
        'missing-composition' => [['at' => ['pick']]],
        'missing-at' => [['composition' => 'left']],
        'extra-key' => [['at' => ['pick'], 'composition' => 'left', 'extra' => 1]],
        'assoc-targets' => ['x' => ['at' => ['pick'], 'composition' => 'left']],
        'empty-composition' => [['at' => ['pick'], 'composition' => '']],
        'slash-in-at' => [['at' => ['a/b'], 'composition' => 'left']],
    ];
    foreach ($badTargetCases as $tLabel => $badTargets) {
        $rejectsC6('area4_limits_stress', "4.2e-issue70-1-fromVerifiedZeroNodeOptIn-$tLabel", C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedZeroNodeOptIn(
                $suite['flows'], 'parent', $badTargets, $syntheticNet, 'issue70-z', $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
            ));
        $rejectsC6('area4_limits_stress', "4.2e-issue70-1-buildOptInZeroNodePlan-$tLabel", C6FailureReason::INVALID_DEFINITION,
            static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
                $suite['flows'], 'parent', $badTargets, $syntheticNet, 'issue70-g', $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
            ));
        $rejectsC6('area4_limits_stress', "4.2e-issue70-1-fromVerifiedCustomRoute-$tLabel", C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedCustomRoute(
                $custom1StepFlows, 'c1', $badTargets, $syntheticNet, 'issue70-c', $custom1StepC2, $custom1StepC3, '1A'
            ));
        $rejectsC6('area4_limits_stress', "4.2e-issue70-1-enforceExpansionLimits-$tLabel", C6FailureReason::INVALID_DEFINITION,
            static function () use ($custom1StepIndexed, $badTargets): void {
                $b = 0;
                enforceExpansionLimits($custom1StepIndexed, 'c1', $badTargets, AssemblyLimits::defaultLimits(), $b);
            });
    }
} finally {
    restore_error_handler();
}
$check('area4_limits_stress', '4.2e-issue70-1-malformed-targets-zero-php-warnings', $issue70Warnings === []);

// Issue #70 (#2): Negative budget rejection, atomic rollback on failure, and zero PHP_INT_MAX overflow!
$threeNodeFlow = [
    'three' => [
        'id' => 'three',
        'steps' => [
            ['id' => 'a', 'kind' => 'capability', 'target' => 'sha256'],
            ['id' => 'b', 'kind' => 'capability', 'target' => 'sha256'],
            ['id' => 'c', 'kind' => 'capability', 'target' => 'sha256'],
        ],
    ],
];
$negBudget = -100;
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-enforceExpansionLimits-negative-budget-malformed', C6FailureReason::MALFORMED_INPUT,
    static function () use ($threeNodeFlow, &$negBudget): void {
        enforceExpansionLimits($threeNodeFlow, 'three', [], AssemblyLimits::defaultLimits(), $negBudget);
    });
$check('area4_limits_stress', '4.2e-issue70-2-negative-budget-unchanged', $negBudget === -100);

$negExpandBudget = -100;
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-expandFlowWithLimits-negative-budget-malformed', C6FailureReason::MALFORMED_INPUT,
    static function () use ($custom1StepFlows, $custom1StepC2, &$negExpandBudget): void {
        expandFlowWithLimits($custom1StepFlows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $negExpandBudget, $custom1StepC2);
    });
$check('area4_limits_stress', '4.2e-issue70-2-expandFlowWithLimits-negative-budget-unchanged', $negExpandBudget === -100);

// Atomic rollback: 0 -> 3 -> 6 -> throw (stays 6, NOT 7!)
$rollbackLimits = AssemblyLimits::fromValues(10, 10, 5, 7, 10);
$rbBudget = 0;
$r1 = enforceExpansionLimits($threeNodeFlow, 'three', [], $rollbackLimits, $rbBudget);
$r2 = enforceExpansionLimits($threeNodeFlow, 'three', [], $rollbackLimits, $rbBudget);
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-enforceExpansionLimits-third-call-exceeds-total', C6FailureReason::INVALID_DEFINITION,
    static function () use ($threeNodeFlow, $rollbackLimits, &$rbBudget): void {
        enforceExpansionLimits($threeNodeFlow, 'three', [], $rollbackLimits, $rbBudget);
    }, 'resource-limit-exceeded');
$check('area4_limits_stress', '4.2e-issue70-2-enforceExpansionLimits-atomic-rollback-stays-6',
    $r1 === 3 && $r2 === 3 && $rbBudget === 6
);

// Atomic rollback in expandFlowWithLimits when resolvePlan() fails after enforceExpansionLimits() succeeded!
$badResolveFlow = [[
    'id' => 'bad-resolve',
    'contract' => 'issue70-custom',
    'inputs' => ['bytes' => 'bytes'],
    'parameters' => [],
    'steps' => [[
        'id' => 'h',
        'kind' => 'capability',
        'target' => 'sha256',
        'inputs' => [['port' => 'bytes', 'source' => ['input', 'bytes']]],
        'parameters' => [],
    ]],
    'outputs' => [['port' => 'digest', 'source' => ['output', 'missing-step', 'digest']]],
]];
$rbExpandBudget = 2;
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-expandFlowWithLimits-resolve-failure-rolls-back', C6FailureReason::INVALID_DEFINITION,
    static function () use ($badResolveFlow, $custom1StepC2, &$rbExpandBudget): void {
        expandFlowWithLimits($badResolveFlow, 'bad-resolve', [], 'synthetic', AssemblyLimits::defaultLimits(), $rbExpandBudget, $custom1StepC2);
    });
$check('area4_limits_stress', '4.2e-issue70-2-expandFlowWithLimits-budget-stays-2', $rbExpandBudget === 2);

// Zero PHP_INT_MAX -> float overflow: both 1st and 2nd calls throw INVALID_DEFINITION (never TypeError), $budget stays int PHP_INT_MAX!
$maxBudget = PHP_INT_MAX;
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-php-int-max-first-call-invalid-definition', C6FailureReason::INVALID_DEFINITION,
    static function () use ($threeNodeFlow, &$maxBudget): void {
        enforceExpansionLimits($threeNodeFlow, 'three', [], AssemblyLimits::defaultLimits(), $maxBudget);
    }, 'resource-limit-exceeded');
$check('area4_limits_stress', '4.2e-issue70-2-php-int-max-stays-int-after-first-call',
    is_int($maxBudget) && $maxBudget === PHP_INT_MAX
);
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-php-int-max-second-call-invalid-definition-no-typeerror', C6FailureReason::INVALID_DEFINITION,
    static function () use ($threeNodeFlow, &$maxBudget): void {
        enforceExpansionLimits($threeNodeFlow, 'three', [], AssemblyLimits::defaultLimits(), $maxBudget);
    }, 'resource-limit-exceeded');
$maxLimitBoundary = AssemblyLimits::fromValues(10, 10, 10, PHP_INT_MAX, 10);
$rejectsC6('area4_limits_stress', '4.2e-issue70-2-php-int-max-against-php-int-max-limit-no-float-overflow', C6FailureReason::INVALID_DEFINITION,
    static function () use ($threeNodeFlow, $maxLimitBoundary, &$maxBudget): void {
        enforceExpansionLimits($threeNodeFlow, 'three', [], $maxLimitBoundary, $maxBudget);
    }, 'resource-limit-exceeded');
$check('area4_limits_stress', '4.2e-issue70-2-php-int-max-remains-exact-int',
    is_int($maxBudget) && $maxBudget === PHP_INT_MAX
);

// Issue #70 (#3): Unconditional maxOccurrenceDepth guard including zero-step leaves!
$depthChainCap = [
    'root' => ['id' => 'root', 'steps' => [['id' => 'm', 'kind' => 'composition', 'target' => 'mid']]],
    'mid' => ['id' => 'mid', 'steps' => [['id' => 'z', 'kind' => 'composition', 'target' => 'leafcv']]],
    'leafcv' => ['id' => 'leafcv', 'steps' => [['id' => 'k', 'kind' => 'capability', 'target' => 'sha256']]],
];
$depthChainZero = [
    'root' => ['id' => 'root', 'steps' => [['id' => 'm', 'kind' => 'composition', 'target' => 'mid']]],
    'mid' => ['id' => 'mid', 'steps' => [['id' => 'z', 'kind' => 'composition', 'target' => 'leafzero']]],
    'leafzero' => ['id' => 'leafzero', 'steps' => []],
];
$depthLimit2 = AssemblyLimits::fromValues(10, 10, 10, 10, 2);
$depthLimit3 = AssemblyLimits::fromValues(10, 10, 10, 10, 3);
$rejectsC6('area4_limits_stress', '4.2e-issue70-3-depth2-rejects-capability-leaf', C6FailureReason::INVALID_DEFINITION,
    static function () use ($depthChainCap, $depthLimit2): void {
        $b = 0;
        enforceExpansionLimits($depthChainCap, 'root', [], $depthLimit2, $b);
    }, 'resource-limit-exceeded');
$rejectsC6('area4_limits_stress', '4.2e-issue70-3-depth2-rejects-zero-step-leaf', C6FailureReason::INVALID_DEFINITION,
    static function () use ($depthChainZero, $depthLimit2): void {
        $b = 0;
        enforceExpansionLimits($depthChainZero, 'root', [], $depthLimit2, $b);
    }, 'resource-limit-exceeded');
$bDepth3Cap = 0;
$nDepth3Cap = enforceExpansionLimits($depthChainCap, 'root', [], $depthLimit3, $bDepth3Cap);
$bDepth3Zero = 0;
$nDepth3Zero = enforceExpansionLimits($depthChainZero, 'root', [], $depthLimit3, $bDepth3Zero);
$check('area4_limits_stress', '4.2e-issue70-3-depth3-accepts-both-capability-and-zero-step-leaves',
    $nDepth3Cap === 1 && $bDepth3Cap === 1 && $nDepth3Zero === 0 && $bDepth3Zero === 0
);

// Issue #70 (#4): Duplicate occurrence targets (cyclic-first and ok-first) both fail fast!
$dupTargetFlows = [
    'root' => ['id' => 'root', 'steps' => [['id' => 'pick', 'kind' => 'intent', 'target' => 'any']]],
    'ok' => ['id' => 'ok', 'steps' => [['id' => 'h', 'kind' => 'capability', 'target' => 'sha256']]],
    'cyclic' => ['id' => 'cyclic', 'steps' => [['id' => 'self', 'kind' => 'composition', 'target' => 'cyclic']]],
];
foreach ([
    'cyclic-first' => [
        ['at' => ['pick'], 'composition' => 'cyclic'],
        ['at' => ['pick'], 'composition' => 'ok'],
    ],
    'ok-first' => [
        ['at' => ['pick'], 'composition' => 'ok'],
        ['at' => ['pick'], 'composition' => 'cyclic'],
    ],
] as $dupLabel => $dupTargets) {
    $dupBudget = 4;
    $rejectsC6('area4_limits_stress', "4.2e-issue70-4-duplicate-targets-enforceExpansionLimits-$dupLabel", C6FailureReason::INVALID_DEFINITION,
        static function () use ($dupTargetFlows, $dupTargets, &$dupBudget): void {
            enforceExpansionLimits($dupTargetFlows, 'root', $dupTargets, AssemblyLimits::defaultLimits(), $dupBudget);
        }, 'duplicate-occurrence-binding');
    $check('area4_limits_stress', "4.2e-issue70-4-duplicate-targets-budget-unchanged-$dupLabel", $dupBudget === 4);
    $zeroDupTargets = $dupLabel === 'cyclic-first'
        ? [['at' => ['pick'], 'composition' => 'left'], ['at' => ['pick'], 'composition' => 'right']]
        : [['at' => ['pick'], 'composition' => 'right'], ['at' => ['pick'], 'composition' => 'left']];
    $rejectsC6('area4_limits_stress', "4.2e-issue70-4-duplicate-targets-zeroNodeOptIn-$dupLabel", C6FailureReason::INVALID_DEFINITION,
        static fn () => BoundRoutePlan::fromVerifiedZeroNodeOptIn(
            $suite['flows'],
            'parent',
            $zeroDupTargets,
            $syntheticNet,
            'dup-zero',
            $suite['c2Contracts'],
            $suite['c3Catalogue'],
            true,
            '1A',
        ), 'duplicate-occurrence-binding');
}

// PR #72 blind-review NB #1: C2 identifier() validation inside validateAndIndexTargets() / enforceExpansionLimits()!
foreach ([
    'space-in-at' => [['at' => ['a b'], 'composition' => 'left']],
    'slash-in-composition' => [['at' => ['pick'], 'composition' => 'bad/comp']],
    'invalid-utf8-in-at' => [['at' => ["\xff"], 'composition' => 'left']],
    'invalid-utf8-in-composition' => [['at' => ['pick'], 'composition' => "\xff"]],
    'nul-in-composition' => [['at' => ['pick'], 'composition' => "bad\0comp"]],
] as $idLbl => $badIdTargets) {
    $rejectsC6('area4_limits_stress', "4.2e-pr72-nb1-enforceExpansionLimits-identifier-$idLbl", C6FailureReason::INVALID_DEFINITION,
        static function () use ($custom1StepIndexed, $badIdTargets): void {
            $b = 0;
            enforceExpansionLimits($custom1StepIndexed, 'c1', $badIdTargets, AssemblyLimits::defaultLimits(), $b);
        }, 'invalid-identifier');
}

// PR #72 blind-review NB #2: Malformed step missing/non-array inputs or parameters in expandFlowWithLimits() / fromVerifiedCustomRoute()!
$nb2Warnings = [];
set_error_handler(static function (int $errno, string $errstr) use (&$nb2Warnings): bool {
    $nb2Warnings[] = "$errno:$errstr";
    return true;
});
try {
    foreach ([
        'missing-inputs' => ['id' => 'h', 'kind' => 'capability', 'target' => 'sha256', 'parameters' => []],
        'missing-parameters' => ['id' => 'h', 'kind' => 'capability', 'target' => 'sha256', 'inputs' => [['port' => 'bytes', 'source' => ['input', 'bytes']]]],
        'non-array-inputs' => ['id' => 'h', 'kind' => 'capability', 'target' => 'sha256', 'inputs' => 'not-array', 'parameters' => []],
        'non-array-parameters' => ['id' => 'h', 'kind' => 'capability', 'target' => 'sha256', 'inputs' => [['port' => 'bytes', 'source' => ['input', 'bytes']]], 'parameters' => 'not-array'],
    ] as $stepLbl => $badStep) {
        $badStepFlows = [[
            'id' => 'c1',
            'contract' => 'issue70-custom',
            'inputs' => ['bytes' => 'bytes'],
            'parameters' => [],
            'steps' => [$badStep],
            'outputs' => [['port' => 'digest', 'source' => ['output', 'h', 'digest']]],
        ]];
        $rejectsC6('area4_limits_stress', "4.2e-pr72-nb2-expandFlowWithLimits-$stepLbl", C6FailureReason::INVALID_DEFINITION,
            static function () use ($badStepFlows, $custom1StepC2): void {
                $b = 0;
                expandFlowWithLimits($badStepFlows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $b, $custom1StepC2);
            }, 'invalid-step');
        $rejectsC6('area4_limits_stress', "4.2e-pr72-nb2-fromVerifiedCustomRoute-$stepLbl", C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedCustomRoute(
                $badStepFlows, 'c1', [], $syntheticNet, 'nb2-bad-step', $custom1StepC2, $custom1StepC3, '1A'
            ), 'invalid-step');
    }
} finally {
    restore_error_handler();
}
$check('area4_limits_stress', '4.2e-pr72-nb2-malformed-steps-zero-php-warnings', $nb2Warnings === []);
// PR #72 Round 2 NB #3: up-front flow `contract` / `inputs` / `parameters` / `outputs` and binding entry
// validation in expandFlowWithLimits() (and fromVerifiedCustomRoute / zero-opt-in factories reaching it).
// Every malformed shape must fail with owned INVALID_DEFINITION + safe-kebab setupDetail, ZERO PHP warnings,
// ZERO TypeError/Error escapes, ZERO trace canary leaks, and unchanged $totalNodesBudgetUsed.
$r2NeedleInTraceArgs = static function (mixed $node, array $needles, array &$visited) use (&$r2NeedleInTraceArgs): bool {
    if ($node instanceof \SensitiveParameterValue) {
        return false;
    }
    if (is_string($node)) {
        foreach ($needles as $n) {
            if ($n !== '' && str_contains($node, $n)) {
                return true;
            }
        }
        return false;
    }
    if (is_array($node)) {
        foreach ($node as $k => $v) {
            if ($r2NeedleInTraceArgs($k, $needles, $visited) || $r2NeedleInTraceArgs($v, $needles, $visited)) {
                return true;
            }
        }
        return false;
    }
    if (is_object($node)) {
        $oid = spl_object_id($node);
        if (isset($visited[$oid])) {
            return false;
        }
        $visited[$oid] = true;
        foreach ((array) $node as $k => $v) {
            if ($r2NeedleInTraceArgs((string) $k, $needles, $visited) || $r2NeedleInTraceArgs($v, $needles, $visited)) {
                return true;
            }
        }
    }
    return false;
};

$assertR2LimitsRejection = static function (
    string $area,
    string $label,
    C6FailureReason $expectedReason,
    callable $fn,
    #[\SensitiveParameter] array $needles = [],
    ?string $expectedSetupDetail = null,
    ?callable $budgetAfter = null,
    ?int $expectedBudget = null,
    bool $requireKebabDetail = false,
) use ($rejectsC6, $check, $r2NeedleInTraceArgs): C6PrimitivesException {
    $warnings = [];
    set_error_handler(static function (int $errno, string $errstr) use (&$warnings): bool {
        $warnings[] = "$errno:$errstr";
        return true;
    });
    try {
        $e = $rejectsC6($area, $label, $expectedReason, $fn, $expectedSetupDetail);
    } finally {
        restore_error_handler();
    }

    $clean = $warnings === [] && !str_contains($e->getTraceAsString(), 'CANARY');
    $json = json_encode($e->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
    if (!is_string($json) || str_contains($json, 'CANARY')) {
        $clean = false;
    }
    $allNeedles = array_merge(['CANARY'], $needles);
    foreach ($allNeedles as $n) {
        if ($n !== '' && (str_contains($e->getMessage(), $n) || str_contains($e->getTraceAsString(), $n) || str_contains((string) $json, $n))) {
            $clean = false;
            break;
        }
    }
    $visited = [];
    if ($r2NeedleInTraceArgs(array_map(static fn (array $f): array => $f['args'] ?? [], $e->getTrace()), $allNeedles, $visited)) {
        $clean = false;
    }
    if ($requireKebabDetail
        && ($e->setupDetail === null || preg_match('/\A[a-z0-9]+(?:-[a-z0-9]+)*\z/', $e->setupDetail) !== 1)
    ) {
        $clean = false;
    }
    if ($budgetAfter !== null && $budgetAfter() !== $expectedBudget) {
        $clean = false;
    }
    $check($area, $label . '-zero-warn-no-canary-atomic-budget-kebab-detail', $clean);
    return $e;
};

(static function (
    callable $assertR2LimitsRejection,
    array $custom1StepFlows,
    array $custom1StepC2,
    array $custom1StepC3,
    array $suite,
    Network $syntheticNet,
    callable $check,
): void {
    $r2FlowCanary = 'CANARY_R2_NB3_FLOW_SECRET_3z4a5b';
    $r2PolicyCanary = 'CANARY_R2_NB3_POLICY_SECRET_6c7d8e';

    $flowMutators = [
        'flow-missing-contract' => static function (array $f): array { unset($f[0]['contract']); return $f; },
        'flow-array-contract' => static function (array $f): array { $f[0]['contract'] = ['x']; return $f; },
        'flow-stdclass-contract' => static function (array $f): array { $f[0]['contract'] = new \stdClass(); return $f; },
        'flow-int-contract' => static function (array $f): array { $f[0]['contract'] = 123; return $f; },
        'flow-null-contract' => static function (array $f): array { $f[0]['contract'] = null; return $f; },
        'flow-empty-contract' => static function (array $f): array { $f[0]['contract'] = ''; return $f; },
        'flow-missing-inputs' => static function (array $f): array { unset($f[0]['inputs']); return $f; },
        'flow-missing-parameters' => static function (array $f): array { unset($f[0]['parameters']); return $f; },
        'flow-string-inputs' => static function (array $f): array { $f[0]['inputs'] = 'bad'; return $f; },
        'flow-missing-outputs' => static function (array $f): array { unset($f[0]['outputs']); return $f; },
        'flow-string-outputs' => static function (array $f): array { $f[0]['outputs'] = 'bad'; return $f; },
        'flow-int-outputs' => static function (array $f): array { $f[0]['outputs'] = 123; return $f; },
        'flow-null-outputs' => static function (array $f): array { $f[0]['outputs'] = null; return $f; },
        'flow-assoc-outputs' => static function (array $f): array { $f[0]['outputs'] = ['digest' => ['port' => 'digest', 'source' => ['output', 'h', 'digest']]]; return $f; },
        'out-string-entry' => static function (array $f): array { $f[0]['outputs'] = ['bad']; return $f; },
        'out-stdclass-entry' => static function (array $f): array { $f[0]['outputs'] = [new \stdClass()]; return $f; },
        'out-int-entry' => static function (array $f): array { $f[0]['outputs'] = [123]; return $f; },
        'out-missing-port' => static function (array $f): array { $f[0]['outputs'] = [['source' => ['output', 'h', 'digest']]]; return $f; },
        'out-nonstring-port-array' => static function (array $f): array { $f[0]['outputs'] = [['port' => [], 'source' => ['output', 'h', 'digest']]]; return $f; },
        'out-nonstring-port-int' => static function (array $f): array { $f[0]['outputs'] = [['port' => 7, 'source' => ['output', 'h', 'digest']]]; return $f; },
        'out-empty-port' => static function (array $f): array { $f[0]['outputs'] = [['port' => '', 'source' => ['output', 'h', 'digest']]]; return $f; },
        'out-missing-source' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest']]; return $f; },
        'out-source-string' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest', 'source' => 'bad']]; return $f; },
        'out-source-nonlist' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest', 'source' => ['kind' => 'input', 'x' => 'bytes']]]; return $f; },
        'out-source-empty' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest', 'source' => []]]; return $f; },
        'out-source-bad-arity' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest', 'source' => ['input']]]; return $f; },
        'out-source-field-inner-scalar' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest', 'source' => ['field', 'not-array', 'publicKey']]]; return $f; },
        'out-source-nested-field' => static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest', 'source' => ['field', ['field', ['input', 'bytes'], 'publicKey'], 'publicKey']]]; return $f; },
        'in-string-entry' => static function (array $f): array { $f[0]['steps'][0]['inputs'] = ['bad']; return $f; },
        'in-stdclass-entry' => static function (array $f): array { $f[0]['steps'][0]['inputs'] = [new \stdClass()]; return $f; },
        'in-missing-port' => static function (array $f): array { $f[0]['steps'][0]['inputs'] = [['source' => ['input', 'bytes']]]; return $f; },
        'in-nonstring-port' => static function (array $f): array { $f[0]['steps'][0]['inputs'] = [['port' => 99, 'source' => ['input', 'bytes']]]; return $f; },
        'in-missing-source' => static function (array $f): array { $f[0]['steps'][0]['inputs'] = [['port' => 'bytes']]; return $f; },
        'in-source-malformed-tuple' => static function (array $f): array { $f[0]['steps'][0]['inputs'] = [['port' => 'bytes', 'source' => ['input', ['bad']]]]; return $f; },
        'param-string-entry' => static function (array $f): array { $f[0]['steps'][0]['parameters'] = ['bad']; return $f; },
        'param-stdclass-entry' => static function (array $f): array { $f[0]['steps'][0]['parameters'] = [new \stdClass()]; return $f; },
        'param-missing-source' => static function (array $f): array { $f[0]['steps'][0]['parameters'] = [['port' => 'x']]; return $f; },
    ];

    foreach ($flowMutators as $mLabel => $mut) {
        $flows = $mut($custom1StepFlows);
        $flows[0]['r2CanaryTag'] = $r2FlowCanary;
        $box = new \stdClass();
        $box->b = 4;
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-expand-$mLabel",
            C6FailureReason::INVALID_DEFINITION,
            static function () use ($flows, $custom1StepC2, $box): void {
                expandFlowWithLimits($flows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $box->b, $custom1StepC2);
            },
            [$r2FlowCanary],
            null,
            static fn (): int => $box->b,
            4,
            true,
        );
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-customRoute-$mLabel",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedCustomRoute(
                $flows, 'c1', [], $syntheticNet, $r2PolicyCanary, $custom1StepC2, $custom1StepC3, '1A'
            ),
            [$r2FlowCanary, $r2PolicyCanary],
            null,
            null,
            null,
            true,
        );
    }

    // Custom C2 contract signature missing inputs/parameters/outputs or non-array spec
    $c2Mutators = [
        'c2-missing-inputs' => static function (array $c): array { unset($c['issue70-custom']['inputs']); return $c; },
        'c2-missing-parameters' => static function (array $c): array { unset($c['issue70-custom']['parameters']); return $c; },
        'c2-missing-outputs' => static function (array $c): array { unset($c['issue70-custom']['outputs']); return $c; },
        'c2-string-spec' => static function (array $c): array { $c['issue70-custom'] = 'bad-spec'; return $c; },
        'c2-stdclass-spec' => static function (array $c): array { $c['issue70-custom'] = new \stdClass(); return $c; },
        'c2-int-spec' => static function (array $c): array { $c['issue70-custom'] = 123; return $c; },
        'c2-inputs-list-numeric-port-key' => static function (array $c): array { $c['issue70-custom']['inputs'] = ['bytes']; return $c; },
    ];
    foreach ($c2Mutators as $mLabel => $mutC) {
        $c2m = $mutC($custom1StepC2);
        $flows = $custom1StepFlows;
        $flows[0]['r2CanaryTag'] = $r2FlowCanary;
        $box = new \stdClass();
        $box->b = 4;
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-expand-$mLabel",
            C6FailureReason::INVALID_DEFINITION,
            static function () use ($flows, $c2m, $box): void {
                expandFlowWithLimits($flows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $box->b, $c2m);
            },
            [$r2FlowCanary],
            null,
            static fn (): int => $box->b,
            4,
            true,
        );
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-customRoute-$mLabel",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedCustomRoute(
                $flows, 'c1', [], $syntheticNet, $r2PolicyCanary, $c2m, $custom1StepC3, '1A'
            ),
            [$r2FlowCanary, $r2PolicyCanary],
            null,
            null,
            null,
            true,
        );
    }

    // Zero-node opt-in paths: non-root child flow fields and root step bindings
    $optTargets = [['at' => ['pick'], 'composition' => 'left']];
    $optMutators = [
        'child-missing-contract' => static function (array $f): array { unset($f['left']['contract']); return $f; },
        'child-array-contract' => static function (array $f): array { $f['left']['contract'] = []; return $f; },
        'child-missing-inputs' => static function (array $f): array { unset($f['left']['inputs']); return $f; },
        'child-missing-parameters' => static function (array $f): array { unset($f['left']['parameters']); return $f; },
        'child-missing-outputs' => static function (array $f): array { unset($f['left']['outputs']); return $f; },
        'child-string-outputs' => static function (array $f): array { $f['left']['outputs'] = 'bad'; return $f; },
        'child-out-string-entry' => static function (array $f): array { $f['left']['outputs'] = ['bad']; return $f; },
        'child-out-stdclass-entry' => static function (array $f): array { $f['left']['outputs'] = [new \stdClass()]; return $f; },
        'child-out-missing-port' => static function (array $f): array { $f['left']['outputs'] = [['source' => ['input', 'left']]]; return $f; },
        'child-out-missing-source' => static function (array $f): array { $f['left']['outputs'] = [['port' => 'address']]; return $f; },
        'root-step-input-stdclass' => static function (array $f): array { $f['parent']['steps'][0]['inputs'] = [new \stdClass()]; return $f; },
        'root-step-input-missing-port' => static function (array $f): array { $f['parent']['steps'][0]['inputs'] = [['source' => ['input', 'left']]]; return $f; },
        'root-step-input-missing-source' => static function (array $f): array { $f['parent']['steps'][0]['inputs'] = [['port' => 'left']]; return $f; },
        'root-step-param-string-entry' => static function (array $f): array { $f['parent']['steps'][0]['parameters'] = ['bad']; return $f; },
    ];
    foreach ($optMutators as $mLabel => $mutO) {
        $of = $mutO($suite['flows']);
        $of['parent']['r2CanaryTag'] = $r2FlowCanary;
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-optIn-fromVerified-$mLabel",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedZeroNodeOptIn(
                $of, 'parent', $optTargets, $syntheticNet, $r2PolicyCanary, $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
            ),
            [$r2FlowCanary, $r2PolicyCanary],
            null,
            null,
            null,
            true,
        );
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-optIn-gate-$mLabel",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
                $of, 'parent', $optTargets, $syntheticNet, $r2PolicyCanary, $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
            ),
            [$r2FlowCanary, $r2PolicyCanary],
            null,
            null,
            null,
            true,
        );
    }

    foreach (['inputs', 'parameters', 'outputs'] as $c2Field) {
        $c2z = $suite['c2Contracts'];
        unset($c2z['route-address'][$c2Field]);
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-optIn-fromVerified-missing-c2-$c2Field",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedZeroNodeOptIn(
                $suite['flows'], 'parent', $optTargets, $syntheticNet, 'opt-c2', $c2z, $suite['c3Catalogue'], true, '1A'
            ),
            [],
            null,
            null,
            null,
            true,
        );
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2f-r2-optIn-gate-missing-c2-$c2Field",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
                $suite['flows'], 'parent', $optTargets, $syntheticNet, 'opt-c2-g', $c2z, $suite['c3Catalogue'], true, '1A'
            ),
            [],
            null,
            null,
            null,
            true,
        );
    }

    // Positive control: valid parameter & single-level field source tuples still pass cleanly
    $posC2 = contracts();
    $posC2['r2-pos-sources'] = signature(['node' => 'node'], ['p' => 'bytes'], ['a' => 'digest32', 'b' => 'digest32']);
    $posFlows = [[
        'id' => 'pos',
        'contract' => 'r2-pos-sources',
        'inputs' => ['node' => 'node'],
        'parameters' => ['p' => 'bytes'],
        'steps' => [
            ['id' => 'h1', 'kind' => 'capability', 'target' => 'sha256', 'inputs' => [['port' => 'bytes', 'source' => ['parameter', 'p']]], 'parameters' => []],
            ['id' => 'h2', 'kind' => 'capability', 'target' => 'sha256', 'inputs' => [['port' => 'bytes', 'source' => ['field', ['input', 'node'], 'publicKey']]], 'parameters' => []],
        ],
        'outputs' => [
            ['port' => 'a', 'source' => ['output', 'h1', 'digest']],
            ['port' => 'b', 'source' => ['output', 'h2', 'digest']],
        ],
    ]];
    $posBox = new \stdClass();
    $posBox->b = 0;
    $posResolved = expandFlowWithLimits($posFlows, 'pos', [], 'synthetic', AssemblyLimits::defaultLimits(), $posBox->b, $posC2);
    $check('area4_limits_stress', '4.2f-r2-valid-parameter-and-field-source-tuples-still-pass',
        count($posResolved['nodes']) === 2 && $posBox->b === 2
    );
})($assertR2LimitsRejection, $custom1StepFlows, $custom1StepC2, $custom1StepC3, $suite, $syntheticNet, $check);

// PR #72 R3 cross-model review (GLM 5.4) B1 + NB-1: canary INSIDE $entries / $spec arguments of the R2 helpers,
// plus non-root unreferenced flow with associative `steps`. Zero-arg IIFE so caller frame has empty `args`.
(static function () use ($assertR2LimitsRejection, $custom1StepFlows, $custom1StepC2, $custom1StepC3, $suite, $syntheticNet, $check): void {
    $canary = 'CANARY_R3_B1_HELPER_SECRET_9x8y7z';
    $weakWrappers = require __DIR__ . '/c6-lab/weak-caller-f3.php';

    $entryVariants = [
        'string-entry-in-outputs' => static function (array $flows) use ($canary): array {
            $flows[0]['outputs'] = [$canary];
            return $flows;
        },
        'source-shape-canary-in-outputs' => static function (array $flows) use ($canary): array {
            $flows[0]['outputs'] = [['port' => 'digest', 'source' => [$canary, new \stdClass()]]];
            return $flows;
        },
        'non-list-source-with-port-canary-in-outputs' => static function (array $flows) use ($canary): array {
            $flows[0]['outputs'] = [['port' => $canary, 'source' => 'not-a-list']];
            return $flows;
        },
        'step-parameters-entry-canary' => static function (array $flows) use ($canary): array {
            $flows[0]['steps'][0]['parameters'] = [['port' => $canary, 'source' => 'bad-source']];
            return $flows;
        },
    ];
    foreach ($entryVariants as $vLabel => $mutateFlows) {
        $flows = $mutateFlows($custom1StepFlows);
        $box = new \stdClass();
        $box->b = 0;
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2g-r3-b1-entries-canary-expand-$vLabel",
            C6FailureReason::INVALID_DEFINITION,
            static function () use ($flows, $custom1StepC2, $box): void {
                expandFlowWithLimits($flows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $box->b, $custom1StepC2);
            },
            [$canary],
            null,
            static fn () => $box->b,
            0,
            true,
        );
        $boxWeak = new \stdClass();
        $boxWeak->b = 0;
        $assertR2LimitsRejection(
            'area5_f3_weak_callers',
            "5.8-r3-b1-weak-entries-canary-$vLabel",
            C6FailureReason::INVALID_DEFINITION,
            static function () use ($flows, $custom1StepC2, $boxWeak, $weakWrappers): void {
                $weakWrappers['expandFlowWithLimits']($flows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $boxWeak->b, $custom1StepC2);
            },
            [$canary],
            null,
            static fn () => $boxWeak->b,
            0,
            true,
        );
    }

    // fromVerifiedCustomRoute public factory reaches assertValidNormalizedBindingList on flow outputs
    $flowsFactoryEntry = $custom1StepFlows;
    $flowsFactoryEntry[0]['outputs'] = [$canary];
    $assertR2LimitsRejection(
        'area4_limits_stress',
        '4.2g-r3-b1-customRoute-entries-canary',
        C6FailureReason::INVALID_DEFINITION,
        static fn () => BoundRoutePlan::fromVerifiedCustomRoute(
            $flowsFactoryEntry, 'c1', [], $syntheticNet, 'r3-b1-policy', $custom1StepC2, $custom1StepC3, '1A'
        ),
        [$canary],
    );

    $specVariants = [
        'spec-is-string-canary' => ['c1' => $canary],
        'spec-parameters-bad-with-canary-in-outputs' => [
            'c1' => ['inputs' => ['bytes' => 'bytes'], 'parameters' => 'bad', 'outputs' => ['digest' => $canary]],
        ],
        'spec-empty-port-with-canary-key' => [
            'c1' => ['inputs' => ['bytes' => 'bytes', '' => 'x'], 'parameters' => [], 'outputs' => [$canary => 'bytes']],
        ],
    ];
    foreach ($specVariants as $sLabel => $badC2) {
        $flows = $custom1StepFlows;
        $box = new \stdClass();
        $box->b = 0;
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2g-r3-b1-spec-canary-expand-$sLabel",
            C6FailureReason::INVALID_DEFINITION,
            static function () use ($flows, $badC2, $box): void {
                expandFlowWithLimits($flows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $box->b, $badC2);
            },
            [$canary],
            'invalid-contract-signature',
            static fn () => $box->b,
            0,
            true,
        );
        $boxWeak = new \stdClass();
        $boxWeak->b = 0;
        $assertR2LimitsRejection(
            'area5_f3_weak_callers',
            "5.8-r3-b1-weak-spec-canary-$sLabel",
            C6FailureReason::INVALID_DEFINITION,
            static function () use ($flows, $badC2, $boxWeak, $weakWrappers): void {
                $weakWrappers['expandFlowWithLimits']($flows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $boxWeak->b, $badC2);
            },
            [$canary],
            'invalid-contract-signature',
            static fn () => $boxWeak->b,
            0,
            true,
        );
    }

    // NB-1: non-root unreferenced flow with associative `steps` must be rejected up front with zero warnings
    $validStep = $custom1StepFlows[0]['steps'][0];
    $assocFlows = $custom1StepFlows;
    $assocFlows[] = [
        'id' => 'unreferenced-assoc-steps',
        'contract' => $custom1StepFlows[0]['contract'],
        'inputs' => $custom1StepFlows[0]['inputs'],
        'parameters' => $custom1StepFlows[0]['parameters'],
        'steps' => ['assoc-key' => $validStep],
        'outputs' => [],
    ];
    $boxAssoc = new \stdClass();
    $boxAssoc->b = 0;
    $assertR2LimitsRejection(
        'area4_limits_stress',
        '4.2g-r3-nb1-nonroot-assoc-steps-rejected',
        C6FailureReason::INVALID_DEFINITION,
        static function () use ($assocFlows, $custom1StepC2, $boxAssoc): void {
            expandFlowWithLimits($assocFlows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $boxAssoc->b, $custom1StepC2);
        },
        [],
        null,
        static fn () => $boxAssoc->b,
        0,
        true,
    );

    $rEntriesParam = (new \ReflectionFunction(__NAMESPACE__ . '\\assertValidNormalizedBindingList'))->getParameters()[0];
    $rSpecParam = (new \ReflectionFunction(__NAMESPACE__ . '\\assertValidCustomContractSpec'))->getParameters()[0];
    $check('area4_limits_stress', '4.2g-r3-b1-helpers-sensitive-parameter-reflection',
        count($rEntriesParam->getAttributes(\SensitiveParameter::class)) === 1
        && count($rSpecParam->getAttributes(\SensitiveParameter::class)) === 1
    );

    // Issue #74 M-1: up-front $c3Catalogue structural pre-validation (0 E_WARNINGs, 0 canary leaks,
    // C6FailureReason::INVALID_DEFINITION with setupDetail 'invalid-semantic-catalogue') on BOTH
    // BoundRoutePlan::fromVerifiedZeroNodeOptIn() and BoundRoutePlan::fromVerifiedCustomRoute()!
    $m1Canary = 'CANARY_ISSUE74_M1_C3_CATALOGUE_778899';
    $m1PolicyCanary = 'CANARY_ISSUE74_M1_POLICY_112233';
    $baseZeroC3 = $suite['c3Catalogue'];
    $baseCustomC3 = $custom1StepC3;
    $optTargetsM1 = [['at' => ['pick'], 'composition' => 'left']];

    $buildBadC3Variants = static function (array $base, string $contractKey) use ($m1Canary): array {
        $mut = static function (array $c, callable $fn): array {
            $fn($c);
            return $c;
        };
        return [
            'empty-catalogue' => [],
            'missing-contracts' => $mut($base, static function (array &$c) use ($m1Canary): void {
                unset($c['contracts']);
                $c['canary'] = $m1Canary;
            }),
            'missing-projections' => $mut($base, static function (array &$c) use ($m1Canary): void {
                unset($c['projections']);
                $c['canary'] = $m1Canary;
            }),
            'missing-capabilities' => $mut($base, static function (array &$c) use ($m1Canary): void {
                unset($c['capabilities']);
                $c['canary'] = $m1Canary;
            }),
            'non-array-contracts' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['contracts'] = $m1Canary;
            }),
            'non-array-projections' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['projections'] = $m1Canary;
            }),
            'non-array-capabilities' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['capabilities'] = $m1Canary;
            }),
            'contract-spec-string' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                $c['contracts'][$contractKey] = $m1Canary;
            }),
            'contract-missing-outputs' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                unset($c['contracts'][$contractKey]['outputs']);
                $c['contracts'][$contractKey]['canary'] = $m1Canary;
            }),
            'contract-outputs-string' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                $c['contracts'][$contractKey]['outputs'] = $m1Canary;
            }),
            'contract-inputs-int-key' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                $c['contracts'][$contractKey]['inputs'] = [0 => $m1Canary];
            }),
            'contract-parameters-non-string-val' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                $c['contracts'][$contractKey]['parameters'] = ['p' => [$m1Canary]];
            }),
            'contract-inputSubjects-non-array' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                $c['contracts'][$contractKey]['inputSubjects'] = $m1Canary;
            }),
            'contract-allowZeroStepExport-non-bool' => $mut($base, static function (array &$c) use ($contractKey, $m1Canary): void {
                $c['contracts'][$contractKey]['allowZeroStepExport'] = $m1Canary;
            }),
            'projections-entry-non-array' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['projections']['bad-src'] = $m1Canary;
            }),
            'projections-field-non-string-val' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['projections']['derived-public-node'] = ['publicKey' => [$m1Canary]];
            }),
            'capability-spec-non-array' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['capabilities']['sha256'] = $m1Canary;
            }),
            'capability-missing-inputs' => $mut($base, static function (array &$c) use ($m1Canary): void {
                unset($c['capabilities']['sha256']['inputs']);
                $c['capabilities']['sha256']['canary'] = $m1Canary;
            }),
            'capability-allowedMap-non-array' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['capabilities']['sha256']['inputs'] = ['bytes' => $m1Canary];
            }),
            'capability-outputs-non-string-val' => $mut($base, static function (array &$c) use ($m1Canary): void {
                $c['capabilities']['sha256']['outputs'] = ['digest' => [$m1Canary]];
            }),
        ];
    };

    foreach ($buildBadC3Variants($baseZeroC3, 'route-address') as $vLabel => $badZeroC3) {
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2h-issue74-m1-zeroOptIn-c3-$vLabel",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedZeroNodeOptIn(
                $suite['flows'], 'parent', $optTargetsM1, $syntheticNet, $m1PolicyCanary, $suite['c2Contracts'], $badZeroC3, true, '1A'
            ),
            [$m1Canary, $m1PolicyCanary],
            'invalid-semantic-catalogue',
            null,
            null,
            true,
        );
    }

    foreach ($buildBadC3Variants($baseCustomC3, 'issue70-custom') as $vLabel => $badCustomC3) {
        $assertR2LimitsRejection(
            'area4_limits_stress',
            "4.2h-issue74-m1-customRoute-c3-$vLabel",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => BoundRoutePlan::fromVerifiedCustomRoute(
                $custom1StepFlows, 'c1', [], $syntheticNet, $m1PolicyCanary, $custom1StepC2, $badCustomC3, '1A'
            ),
            [$m1Canary, $m1PolicyCanary],
            'invalid-semantic-catalogue',
            null,
            null,
            true,
        );
    }

    // Weak-caller M-1 replay (empty [] and missing projections) on both factories
    foreach (['empty-catalogue' => [], 'missing-projections' => ['contracts' => $baseZeroC3['contracts'], 'capabilities' => $baseZeroC3['capabilities'], 'canary' => $m1Canary]] as $wLbl => $badWeakZeroC3) {
        $assertR2LimitsRejection(
            'area5_f3_weak_callers',
            "5.8-issue74-m1-weak-zeroOptIn-c3-$wLbl",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => $weakWrappers['buildOptInZeroNodePlan'](
                $suite['flows'], 'parent', $optTargetsM1, $syntheticNet, $m1PolicyCanary, $suite['c2Contracts'], $badWeakZeroC3, true, '1A'
            ),
            [$m1Canary, $m1PolicyCanary],
            'invalid-semantic-catalogue',
            null,
            null,
            true,
        );
    }
    foreach (['empty-catalogue' => [], 'missing-capabilities' => ['contracts' => $baseCustomC3['contracts'], 'projections' => $baseCustomC3['projections'], 'canary' => $m1Canary]] as $wLbl => $badWeakCustomC3) {
        $assertR2LimitsRejection(
            'area5_f3_weak_callers',
            "5.8-issue74-m1-weak-customRoute-c3-$wLbl",
            C6FailureReason::INVALID_DEFINITION,
            static fn () => $weakWrappers['boundRoutePlanFromCustomRoute'](
                $custom1StepFlows, 'c1', [], $syntheticNet, $m1PolicyCanary, $custom1StepC2, $badWeakCustomC3, '1A'
            ),
            [$m1Canary, $m1PolicyCanary],
            'invalid-semantic-catalogue',
            null,
            null,
            true,
        );
    }

    // Issue #74 M-4: direct enforceExpansionLimits() / walkExpansionLimits() MUST reject associative
    // $flow['steps'] on BOTH root and nested child flows with INVALID_DEFINITION ('malformed-flow')
    // while keeping $totalNodesBudgetUsed atomically unchanged (0 warnings, 0 canary leaks)!
    $m4Canary = 'CANARY_ISSUE74_M4_ASSOC_STEPS_554433';
    $m4RootAssocIndexed = [
        'root-assoc' => [
            'id' => 'root-assoc',
            'steps' => ['k0' => ['id' => 'h', 'kind' => 'capability', 'target' => 'sha256']],
            'tag' => $m4Canary,
        ],
    ];
    $m4BoxRoot = new \stdClass();
    $m4BoxRoot->b = 7;
    $assertR2LimitsRejection(
        'area4_limits_stress',
        '4.2h-issue74-m4-direct-enforceExpansionLimits-root-assoc-steps',
        C6FailureReason::INVALID_DEFINITION,
        static function () use ($m4RootAssocIndexed, $m4BoxRoot): void {
            enforceExpansionLimits($m4RootAssocIndexed, 'root-assoc', [], AssemblyLimits::defaultLimits(), $m4BoxRoot->b);
        },
        [$m4Canary],
        'malformed-flow',
        static fn (): int => $m4BoxRoot->b,
        7,
        true,
    );

    $m4ChildAssocIndexed = [
        'root-parent' => [
            'id' => 'root-parent',
            'steps' => [
                ['id' => 's1', 'kind' => 'capability', 'target' => 'sha256'],
                ['id' => 'sub', 'kind' => 'composition', 'target' => 'child-assoc'],
            ],
            'tag' => $m4Canary,
        ],
        'child-assoc' => [
            'id' => 'child-assoc',
            'steps' => ['assoc-step' => ['id' => 's2', 'kind' => 'capability', 'target' => 'ripemd160']],
        ],
    ];
    $m4BoxChild = new \stdClass();
    $m4BoxChild->b = 11;
    $assertR2LimitsRejection(
        'area4_limits_stress',
        '4.2h-issue74-m4-direct-enforceExpansionLimits-child-assoc-steps-atomic-budget',
        C6FailureReason::INVALID_DEFINITION,
        static function () use ($m4ChildAssocIndexed, $m4BoxChild): void {
            enforceExpansionLimits($m4ChildAssocIndexed, 'root-parent', [], AssemblyLimits::defaultLimits(), $m4BoxChild->b);
        },
        [$m4Canary],
        'malformed-flow',
        static fn (): int => $m4BoxChild->b,
        11,
        true,
    );
})();

unset($custom1StepC2, $custom1StepC3, $custom1StepFlows, $custom1StepIndexed, $threeNodeFlow, $badResolveFlow, $depthChainCap, $depthChainZero, $dupTargetFlows, $badStepFlows, $nb2Warnings);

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

// PR #72 R4 cross-model review (GLM 5.4) B2: CP-4 key/path canaries through C6ExtendedPublicNode fields & weak wrappers.
(static function () use ($weak, $shippedM07, $qualSignet, $mainnet, $wiringM07, $assertR2LimitsRejection, $check): void {
    $c = 'CANARY_R4_KEYPATH_SECRET_7h6g5f';
    $validVer = "\x04\x88\xb2\x1e";
    $validChain = str_repeat("\x11", 32);
    $validPub = "\x02" . str_repeat("\x22", 32);

    $nodeCases = [
        'version-string' => static fn () => new C6ExtendedPublicNode($c, 0, "\x00\x00\x00\x00", 0, $validChain, $validPub),
        'depth-in-array' => static fn () => new C6ExtendedPublicNode($validVer, [$c], "\x00\x00\x00\x00", 0, $validChain, $validPub),
        'parentFingerprint-string' => static fn () => new C6ExtendedPublicNode($validVer, 0, $c, 0, $validChain, $validPub),
        'childNumber-in-array' => static fn () => new C6ExtendedPublicNode($validVer, 0, "\x00\x00\x00\x00", [$c], $validChain, $validPub),
    ];
    foreach ($nodeCases as $lbl => $fn) {
        $assertR2LimitsRejection('area4_limits_stress', "4.2h-r4-extnode-$lbl", C6FailureReason::MALFORMED_INPUT, $fn, [$c]);
    }

    $wrapCases = [
        'shippedDerivePublic-key-and-path' => static fn () => $weak['shippedDerivePublic']($shippedM07, $c, [$c], $mainnet, 'p2pkh'),
        'qualDerivePublic-key-and-path' => static fn () => $weak['qualDerivePublic']($qualSignet, $c, [$c], $mainnet, 'p2pkh'),
        'newAdmittedPublicRequest-key-and-path' => static fn () => $weak['newAdmittedPublicRequest']('mainnet', 'p2pkh', $c, [$c]),
        'newPublicAddressResult-address-and-path' => static fn () => $weak['newPublicAddressResult']($c, 'mainnet', 'p2pkh', [$c]),
        'newExtendedPublicNode-all-fields' => static fn () => $weak['newExtendedPublicNode']($validVer, 0, $c, 0, $c, $c),
        'pointOutcomeFinite-pubkey' => static fn () => $weak['pointOutcomeFinite']($c),
        'executeRawPlan-expectedPath' => static fn () => $weak['executeRawPlan']([], [], true, [], [], $wiringM07, [], $mainnet, ['bad-policy'], [$c]),
    ];
    foreach ($wrapCases as $lbl => $fn) {
        // Reason depends on inner model rejection; assert C6PrimitivesException with zero canary/warnings via custom closure
        $warnings = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$warnings): bool {
            $warnings[] = "$errno:$errstr";
            return true;
        });
        try {
            $thrown = null;
            try {
                $fn();
            } catch (C6PrimitivesException $e) {
                $thrown = $e;
            } catch (\Throwable $other) {
                $warnings[] = 'foreign:' . get_class($other);
            }
        } finally {
            restore_error_handler();
        }
        $clean = $thrown instanceof C6PrimitivesException && $warnings === [];
        if ($thrown instanceof C6PrimitivesException) {
            $json = json_encode($thrown->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
            if (str_contains($thrown->getTraceAsString(), $c) || str_contains($thrown->getMessage(), $c)
                || !is_string($json) || str_contains($json, $c)) {
                $clean = false;
            }
        }
        $check('area5_f3_weak_callers', "5.1r-r4-weak-cp4-canary-$lbl", $clean);
    }

    $allWrapperParamsMarked = true;
    foreach ($weak as $wKey => $wClosure) {
        if (str_starts_with((string) $wKey, 'proveWeak')) {
            continue;
        }
        foreach ((new \ReflectionFunction($wClosure))->getParameters() as $rp) {
            $t = $rp->getType();
            $tName = $t instanceof \ReflectionNamedType ? $t->getName() : 'mixed';
            if ($tName === 'mixed' || $tName === 'array' || $tName === 'string' || $tName === 'int' || $tName === 'bool') {
                if (count($rp->getAttributes(\SensitiveParameter::class)) !== 1) {
                    $allWrapperParamsMarked = false;
                }
            }
        }
    }
    $check('area5_f3_weak_callers', '5.1r-r4-all-weak-wrappers-scalar-array-params-marked', $allWrapperParamsMarked);
})();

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

// B3 sealing proof: BoundRoutePlan has NO public unverified fromVerifiedComponents() factory!
$check('area5_f3_weak_callers', '5.6-b3-boundRoutePlan-fromVerifiedComponents-removed',
    !method_exists(BoundRoutePlan::class, 'fromVerifiedComponents')
);
$rejectsC6('area5_f3_weak_callers', '5.6-b3-fromVerifiedCustomRoute-rejects-zero-step-flow', C6FailureReason::INVALID_DEFINITION,
    static fn () => $weak['boundRoutePlanFromCustomRoute'](
        $suite['flows'], 'left', [], $syntheticNet, 'zero-custom', $suite['c2Contracts'], $suite['c3Catalogue'], '1A'
    ), 'zero-step-not-permitted');

// Surface 6 (B2): ZeroNodeDispatchGate::buildOptInZeroNodePlan() & buildUnoptedZeroNodePlanForControl() under weak callers!
$check('area5_f3_weak_callers', '5.6-b2-buildOptInZeroNodePlan-valid-weak-caller-succeeds',
    $weak['buildOptInZeroNodePlan'](
        $suite['flows'], 'left', [], $syntheticNet, 'zero-weak-ok', $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
    ) instanceof BoundRoutePlan
);
foreach ([
    'str-false' => 'false',
    'str-1' => '1',
    'int-1' => 1,
    'int-0' => 0,
    'null' => null,
    'stringable' => $makeStringable('true'),
] as $lbl => $badOptIn) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildOptInZeroNodePlan-optIn-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildOptInZeroNodePlan'](
            $suite['flows'], 'left', [], $syntheticNet, 'zero-weak', $suite['c2Contracts'], $suite['c3Catalogue'], $badOptIn, '1A'
        ));
}
foreach (['int' => 123, 'bool' => true, 'stringable' => $makeStringable('left'), 'null' => null, 'empty' => ''] as $lbl => $badStr) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildOptInZeroNodePlan-root-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildOptInZeroNodePlan'](
            $suite['flows'], $badStr, [], $syntheticNet, 'zero-weak', $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
        ));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildOptInZeroNodePlan-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildOptInZeroNodePlan'](
            $suite['flows'], 'left', [], $syntheticNet, $badStr, $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
        ));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildUnoptedZeroNodePlanForControl-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, $badStr, [], '1A'));
}
foreach (['stringable' => $strMode, 'bool' => true, 'int' => 1, 'null' => null] as $lbl => $badMode) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildOptInZeroNodePlan-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildOptInZeroNodePlan'](
            $suite['flows'], 'left', [], $syntheticNet, 'zero-weak', $suite['c2Contracts'], $suite['c3Catalogue'], true, $badMode
        ));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildUnoptedZeroNodePlanForControl-mode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'unopted-weak', [], $badMode));
}
$rejectsC6('area5_f3_weak_callers', '5.6-b2-buildUnoptedZeroNodePlanForControl-outputs-non-array', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'unopted-weak', 'not-array', '1A'));
$check('area5_f3_weak_callers', '5.6-b2-buildUnoptedZeroNodePlanForControl-valid-weak-caller-succeeds',
    $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'unopted-weak', [], '1A') instanceof BoundRoutePlan
);

// Surface 6 (B2): ShippedAssemblyV6::buildShippedWithIndexingMode() under weak callers!
$check('area5_f3_weak_callers', '5.6-b2-buildShippedWithIndexingMode-valid-weak-caller-succeeds',
    $weak['buildShippedWithIndexingMode']($wiringM07, '1A', true) instanceof ShippedAssemblyV6
);
foreach (['str-0' => '0', 'int-0' => 0, 'int-1' => 1, 'str-1' => '1', 'null' => null, 'stringable' => $makeStringable('1')] as $lbl => $badIdxOnce) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-buildShippedWithIndexingMode-indexOnce-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildShippedWithIndexingMode']($wiringM07, '1A', $badIdxOnce));
}

// Surface 6 (B2): DirectNodeFrameExecutor::executeRawPlan() & CompactSlotLoweringControl::executeTuplePlan() under weak callers!
foreach (['str-false' => 'false', 'int-1' => 1, 'int-0' => 0, 'null' => null, 'stringable' => $makeStringable('true')] as $lbl => $badZeroOpt) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-executeRawPlan-zeroNodeOptIn-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['executeRawPlan']([], [], $badZeroOpt, [], [], $wiringM06, [], $syntheticNet, 'p2pkh'));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-executeTuplePlan-zeroNodeOptIn-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['executeTuplePlan'](['steps' => [], 'exports' => [], 'exportSlot' => null], $badZeroOpt, [], [], $wiringM06, $syntheticNet, 'p2pkh'));
}
foreach (['int' => 123, 'bool' => true, 'null' => null, 'empty' => '', 'stringable' => $makeStringable('p2pkh')] as $lbl => $badPol) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-executeRawPlan-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['executeRawPlan']([], [], true, [], [], $wiringM06, [], $syntheticNet, $badPol));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-executeTuplePlan-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['executeTuplePlan'](['steps' => [], 'exports' => [], 'exportSlot' => null], true, [], [], $wiringM06, $syntheticNet, $badPol));
}

// Surface 6 (B2): C6ExtendedPublicNode::__construct() under weak callers!
$validVer4 = "\x04\x88\xb2\x1e";
$validFp4 = "\x00\x00\x00\x00";
$validCc32 = str_repeat("\x11", 32);
$validPk33 = "\x02" . str_repeat("\x22", 32);
$check('area5_f3_weak_callers', '5.6-b2-extendedPublicNode-valid-weak-caller-succeeds',
    $weak['newExtendedPublicNode']($validVer4, 3, $validFp4, 0, $validCc32, $validPk33) instanceof C6ExtendedPublicNode
);
foreach (['int-1234' => 1234, 'stringable' => $makeStringable($validVer4), 'bool' => true, 'null' => null] as $lbl => $badVer) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-extendedPublicNode-version-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newExtendedPublicNode']($badVer, 3, $validFp4, 0, $validCc32, $validPk33));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-extendedPublicNode-parentFp-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newExtendedPublicNode']($validVer4, 3, $badVer, 0, $validCc32, $validPk33));
}
foreach (['str-3' => '3', 'bool' => true, 'float' => 3.0, 'stringable' => $makeStringable('3'), 'neg' => -1, 'over-255' => 256] as $lbl => $badDepth) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-extendedPublicNode-depth-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newExtendedPublicNode']($validVer4, $badDepth, $validFp4, 0, $validCc32, $validPk33));
}
foreach (['str-0' => '0', 'bool' => false, 'float' => 0.0, 'stringable' => $makeStringable('0'), 'neg' => -1, 'over-u32' => 4294967296] as $lbl => $badChild) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-extendedPublicNode-childNumber-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newExtendedPublicNode']($validVer4, 3, $validFp4, $badChild, $validCc32, $validPk33));
}
$rejectsC6('area5_f3_weak_callers', '5.6-b2-extendedPublicNode-chainCode-stringable', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newExtendedPublicNode']($validVer4, 3, $validFp4, 0, $makeStringable($validCc32), $validPk33));
$rejectsC6('area5_f3_weak_callers', '5.6-b2-extendedPublicNode-publicKey-stringable', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newExtendedPublicNode']($validVer4, 3, $validFp4, 0, $validCc32, $makeStringable($validPk33)));

// Surface 6 (B2): StepInspectionView, RouteInspectionView, AssemblyInspectionView constructors under weak callers!
$validStepDto = $weak['newStepInspectionView'](
    0, ['admit'], 'extended-public-key-admission', 'owned', null, null, ['base58check'], ['base58check' => 'b58#1'], null,
    ['request' => ['kind' => 'root-input', 'port' => 'request']], []
);
$validRouteDto = $weak['newRouteInspectionView'](
    'mainnet/p2pkh', 'mainnet', 'p2pkh', 'root-flow', 'set-1', 'digest-1', ['keyhash' => 'hash160'], [$validStepDto],
    ['result' => ['kind' => 'step-output', 'path' => ['result'], 'port' => 'result']]
);
$validAsmDto = $weak['newAssemblyInspectionView'](
    'rev-1', 'shipped', '1A', 'cat-digest', 'raw-public-request-admission', ['mainnet/p2pkh'],
    ['sha256' => 'sha#1'], [], ['mainnet/p2pkh' => $validRouteDto]
);
$check('area5_f3_weak_callers', '5.6-b2-inspection-dtos-valid-weak-callers-succeed',
    $validStepDto instanceof StepInspectionView
    && $validRouteDto instanceof RouteInspectionView
    && $validAsmDto instanceof AssemblyInspectionView
);
foreach (['str-0' => '0', 'bool' => false, 'float' => 0.0, 'stringable' => $makeStringable('0'), 'neg' => -1] as $lbl => $badIdx) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-stepDto-index-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newStepInspectionView'](
            $badIdx, ['admit'], 'sha256', 'delegated', 'sha256', 'sha#1', ['sha256'], ['sha256' => 'sha#1'], null, [], []
        ));
}
foreach (['int' => 123, 'bool' => true, 'stringable' => $makeStringable('sha256')] as $lbl => $badScalar) {
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-stepDto-capability-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newStepInspectionView'](0, ['s'], $badScalar, 'owned', null, null, [], [], null, [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-stepDto-ownership-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', $badScalar, null, null, [], [], null, [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-stepDto-providerContract-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', 'delegated', $badScalar, null, [], [], null, [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-stepDto-tier2DoubleLabel-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', 'owned', null, null, [], [], $badScalar, [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-routeDto-routeKey-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newRouteInspectionView']($badScalar, 'mainnet', 'p2pkh', 'r', 's', 'd', [], [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-routeDto-policy-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newRouteInspectionView']('mainnet/p2pkh', 'mainnet', $badScalar, 'r', 's', 'd', [], [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-asmDto-revisionId-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newAssemblyInspectionView']($badScalar, 'shipped', '1A', 'd', null, [], [], [], []));
    $rejectsC6('area5_f3_weak_callers', "5.6-b2-asmDto-executionMode-$lbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['newAssemblyInspectionView'](null, 'shipped', $badScalar, 'd', null, [], [], [], []));
}
$rejectsC6('area5_f3_weak_callers', '5.6-b2-stepDto-bad-ownership-value', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', 'external', null, null, [], [], null, [], []));
$rejectsC6('area5_f3_weak_callers', '5.6-b2-routeDto-non-step-element', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newRouteInspectionView']('mainnet/p2pkh', 'mainnet', 'p2pkh', 'r', 's', 'd', [], ['not-a-step'], []));
$rejectsC6('area5_f3_weak_callers', '5.6-b2-asmDto-non-route-element', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newAssemblyInspectionView'](null, 'shipped', '1A', 'd', null, [], [], [], ['mainnet/p2pkh' => 'not-a-route']));

// Surface 6 (Issue #70 #7): Weak-caller rejection of mutable objects inside inspection DTOs & unoptedZeroNodeControl!
$rejectsC6('area5_f3_weak_callers', '5.6-issue70-7-weak-stepDto-inputs-stdClass-rejected', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', 'owned', null, null, [], [], null, ['bytes' => ['obj' => new \stdClass()]], []));
$rejectsC6('area5_f3_weak_callers', '5.6-issue70-7-weak-stepDto-params-stdClass-rejected', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', 'owned', null, null, [], [], null, [], ['ver' => ['obj' => new \stdClass()]]));
$rejectsC6('area5_f3_weak_callers', '5.6-issue70-7-weak-routeDto-exports-stdClass-rejected', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['newRouteInspectionView']('mainnet/p2pkh', 'mainnet', 'p2pkh', 'r', 's', 'd', [], [], ['result' => ['obj' => new \stdClass()]]));
$rejectsC6('area5_f3_weak_callers', '5.6-issue70-7-weak-unoptedZeroNodeControl-stdClass-rejected', C6FailureReason::MALFORMED_INPUT,
    static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'unopted-weak', ['address' => new \stdClass()], '1A'));

// Surface 6 (B4): Deep `&`-alias detachment proof on StepInspectionView, RouteInspectionView,
// AssemblyInspectionView, AND BoundRoutePlan::unoptedZeroNodeControl()!
$b4PathSeg = 'admit';
$b4Contract = 'base58check';
$b4ProvLbl = 'b58#orig';
$b4NestedPort = 'request';
$b4NestedArr = ['kind' => 'root-input', 'port' => &$b4NestedPort];
$b4Step = new StepInspectionView(
    0,
    [&$b4PathSeg],
    'extended-public-key-admission',
    'owned',
    null,
    null,
    [&$b4Contract],
    ['base58check' => &$b4ProvLbl],
    null,
    ['request' => &$b4NestedArr],
    ['network' => &$b4NestedArr],
);
$b4OccComp = 'hash160';
$b4ExportPort = 'result';
$b4ExportArr = ['kind' => 'step-output', 'port' => &$b4ExportPort];
$b4StepRef = $b4Step;
$b4Route = new RouteInspectionView(
    'mainnet/p2pkh',
    'mainnet',
    'p2pkh',
    'root',
    'set',
    'digest',
    ['keyhash' => &$b4OccComp],
    [&$b4StepRef],
    ['result' => &$b4ExportArr],
);
$b4RouteKeyRef = 'mainnet/p2pkh';
$b4BindingRef = 'sha#orig';
$b4DoubleRef = 'dbl#orig';
$b4RouteObjRef = $b4Route;
$b4Asm = new AssemblyInspectionView(
    'rev-1',
    'shipped',
    '1A',
    'digest',
    'prelude',
    [&$b4RouteKeyRef],
    ['sha256' => &$b4BindingRef],
    ['sha256' => &$b4DoubleRef],
    ['mainnet/p2pkh' => &$b4RouteObjRef],
);
$b4OutOrigin = new ProbeRootInput('left');
$b4Outputs = ['address' => &$b4OutOrigin];
$b4Plan = ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl($syntheticNet, 'b4-control', $b4Outputs, '1A');

// Now mutate EVERY caller `&`-referenced slot AFTER construction!
$b4PathSeg = 'TAMPERED';
$b4Contract = 'TAMPERED';
$b4ProvLbl = 'TAMPERED';
$b4NestedPort = 'TAMPERED';
$b4NestedArr = ['kind' => 'TAMPERED'];
$b4OccComp = 'TAMPERED';
$b4ExportPort = 'TAMPERED';
$b4ExportArr = ['kind' => 'TAMPERED'];
$b4StepRef = 'TAMPERED';
$b4RouteKeyRef = 'TAMPERED';
$b4BindingRef = 'TAMPERED';
$b4DoubleRef = 'TAMPERED';
$b4RouteObjRef = 'TAMPERED';
$b4OutOrigin = new ProbeRootInput('TAMPERED');

$check('area5_f3_weak_callers', '5.6-b4-deep-ref-alias-detachment-on-dtos-and-bound-plan',
    $b4Step->occurrencePath === ['admit']
    && $b4Step->providerContracts === ['base58check']
    && $b4Step->providerLabels === ['base58check' => 'b58#orig']
    && $b4Step->inputs['request'] === ['kind' => 'root-input', 'port' => 'request']
    && $b4Step->parameters['network'] === ['kind' => 'root-input', 'port' => 'request']
    && $b4Route->occurrenceCompositionMap === ['keyhash' => 'hash160']
    && $b4Route->steps[0] === $b4Step
    && $b4Route->exports['result'] === ['kind' => 'step-output', 'port' => 'result']
    && $b4Asm->supportedRoutes === ['mainnet/p2pkh']
    && $b4Asm->providerBindings === ['sha256' => 'sha#orig']
    && $b4Asm->capabilityDoubles === ['sha256' => 'dbl#orig']
    && $b4Asm->routes['mainnet/p2pkh'] === $b4Route
    && $b4Plan->outputs['address'] instanceof ProbeRootInput
    && $b4Plan->outputs['address']->port === 'left'
);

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

// 5.7 PR #72 Round 2: weak-caller (declare(strict_types=0)) coverage through weak-caller-f3.php wrappers
// for transitive trace redaction (wrapper closure frames included) and NB #3 malformed flow/binding shapes.
(static function (
    array $weak,
    callable $assertR2LimitsRejection,
    callable $check,
    array $suite,
    Network $syntheticNet,
    ProviderWiring $wiringM06,
): void {
    $s = 'CANARY_R2_WEAK_SECRET_7f8g9h0j';
    $custom1StepC2 = contracts();
    $custom1StepC2['issue70-custom'] = signature(['bytes' => 'bytes'], [], ['digest' => 'digest32']);
    $custom1StepC3 = semanticCatalogue();
    $custom1StepC3['contracts']['issue70-custom'] = [
        'inputs' => ['bytes' => 'bytes'],
        'parameters' => [],
        'outputs' => ['digest' => 'sha256-digest'],
        'allowZeroStepExport' => false,
    ];
    $custom1StepFlows = [[
        'id' => 'c1',
        'contract' => 'issue70-custom',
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
    $dtoWeakVectors = [
        'step-occurrencePath' => static fn () => $weak['newStepInspectionView'](0, [$s], '', 'owned', null, null, [], [], null, [], []),
        'step-providerContracts' => static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', 'owned', null, null, [$s, 123], [], null, [], []),
        'step-providerLabels' => static fn () => $weak['newStepInspectionView'](0, ['s'], 'sha256', '', null, null, [], ['sha256' => $s], null, [], []),
        'route-targetsDigest' => static fn () => $weak['newRouteInspectionView']('', 'mainnet', 'p2pkh', 'r', 's', $s, [], [], []),
        'route-occurrenceCompositionMap' => static fn () => $weak['newRouteInspectionView']('rk', 'mainnet', '', 'r', 's', 'd', ['k' => $s], [], []),
        'route-steps' => static fn () => $weak['newRouteInspectionView']('rk', 'mainnet', 'p2pkh', 'r', 's', 'd', [], [$s], []),
        'asm-providerBindings' => static fn () => $weak['newAssemblyInspectionView'](null, '', '1A', 'd', null, [], ['sha256' => $s], [], []),
        'asm-capabilityDoubles' => static fn () => $weak['newAssemblyInspectionView'](null, 'b', '', 'd', null, [], [], ['sha256' => $s], []),
        'asm-supportedRoutes' => static fn () => $weak['newAssemblyInspectionView'](null, 'b', '1A', '', null, [$s], [], [], []),
    ];
    foreach ($dtoWeakVectors as $wLabel => $wFn) {
        $assertR2LimitsRejection('area5_f3_weak_callers', "5.7-r2-weak-dto-$wLabel", C6FailureReason::MALFORMED_INPUT, $wFn, [$s]);
    }

    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-r2-weak-buildUnopted-outputs-policy-canary', C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, $s, ['keep' => $s, 'bad' => new \stdClass()], '1A'),
        [$s]);
    // Issue #74 M-2: bare scalar outputs rejected uniformly with MALFORMED_INPUT on 1B too;
    // unbound ProbeOutputOrigin still rejected with INTERNAL_FAILURE on 1B with zero canary leaks!
    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-r2-weak-buildUnopted-1B-scalar-output-compile', C6FailureReason::MALFORMED_INPUT,
        static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'pol', ['address' => $s], '1B'),
        [$s]);
    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-issue74-m2-weak-buildUnopted-1B-unbound-origin-compile', C6FailureReason::INTERNAL_FAILURE,
        static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'pol', ['address' => new \M05C2Lab\ProbeOutputOrigin(['s'], $s)], '1B'),
        [$s]);
    foreach (['1A', '1B', '1C'] as $m2WeakMode) {
        $assertR2LimitsRejection('area5_f3_weak_callers', "5.7-issue74-m2-weak-buildUnopted-$m2WeakMode-int-key-rejected", C6FailureReason::MALFORMED_INPUT,
            static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, $s, [0 => new ProbeRootInput($s)], $m2WeakMode),
            [$s]);
        $assertR2LimitsRejection('area5_f3_weak_callers', "5.7-issue74-m2-weak-buildUnopted-$m2WeakMode-nested-projection-rejected", C6FailureReason::MALFORMED_INPUT,
            static fn () => $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, $s, ['p' => new \M05C2Lab\ProbeFieldProjection(new \M05C2Lab\ProbeFieldProjection(new ProbeRootInput($s), 'a'), 'b')], $m2WeakMode),
            [$s]);
    }
    $badWeakTargets = [['at' => ['pick'], 'composition' => $s . ' invalid']];
    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-r2-weak-buildOptIn-targets-policy-canary', C6FailureReason::INVALID_DEFINITION,
        static fn () => $weak['buildOptInZeroNodePlan']($suite['flows'], 'parent', $badWeakTargets, $syntheticNet, $s, $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'),
        [$s]);
    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-r2-weak-fromCustomRoute-targets-policy-canary', C6FailureReason::INVALID_DEFINITION,
        static fn () => $weak['boundRoutePlanFromCustomRoute']($custom1StepFlows, 'c1', $badWeakTargets, $syntheticNet, $s, $custom1StepC2, $custom1StepC3, '1A'),
        [$s]);

    $unoptedWeakPlan = $weak['buildUnoptedZeroNodePlanForControl']($syntheticNet, 'pol', ['address' => new ProbeRootInput($s)], '1A');
    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-r2-weak-zeroNodeDispatch-plan-canary', C6FailureReason::INTERNAL_FAILURE,
        static fn () => $weak['zeroNodeDispatch']('1A', $unoptedWeakPlan, [], [], $wiringM06),
        [$s]);
    $assertR2LimitsRejection('area5_f3_weak_callers', '5.7-r2-weak-executeRawPlan-nodes-policy-canary', C6FailureReason::INTERNAL_FAILURE,
        static fn () => $weak['executeRawPlan'](
            [new \M05C2Lab\ProbeCapabilityNode(['p'], 'sha256', ['bytes' => new ProbeRootInput($s)], [])],
            [], false, [], [], $wiringM06, [], $syntheticNet, $s
        ),
        [$s]);

    // NB #3 malformed vectors replayed from genuine weak-typing call sites (zero eval)
    $weakFlowVectors = [
        'missing-contract' => [static function (array $f): array { unset($f[0]['contract']); return $f; }, null],
        'array-contract' => [static function (array $f): array { $f[0]['contract'] = []; return $f; }, null],
        'stdclass-contract' => [static function (array $f): array { $f[0]['contract'] = new \stdClass(); return $f; }, null],
        'missing-inputs' => [static function (array $f): array { unset($f[0]['inputs']); return $f; }, null],
        'missing-parameters' => [static function (array $f): array { unset($f[0]['parameters']); return $f; }, null],
        'missing-outputs' => [static function (array $f): array { unset($f[0]['outputs']); return $f; }, null],
        'string-outputs' => [static function (array $f): array { $f[0]['outputs'] = 'bad'; return $f; }, null],
        'int-outputs' => [static function (array $f): array { $f[0]['outputs'] = 5; return $f; }, null],
        'out-string-entry' => [static function (array $f): array { $f[0]['outputs'] = ['bad']; return $f; }, null],
        'out-stdclass-entry' => [static function (array $f): array { $f[0]['outputs'] = [new \stdClass()]; return $f; }, null],
        'out-missing-port' => [static function (array $f): array { $f[0]['outputs'] = [['source' => ['output', 'h', 'digest']]]; return $f; }, null],
        'out-missing-source' => [static function (array $f): array { $f[0]['outputs'] = [['port' => 'digest']]; return $f; }, null],
        'in-string-entry' => [static function (array $f): array { $f[0]['steps'][0]['inputs'] = ['bad']; return $f; }, null],
        'in-stdclass-entry' => [static function (array $f): array { $f[0]['steps'][0]['inputs'] = [new \stdClass()]; return $f; }, null],
        'in-missing-source' => [static function (array $f): array { $f[0]['steps'][0]['inputs'] = [['port' => 'bytes']]; return $f; }, null],
        'param-string-entry' => [static function (array $f): array { $f[0]['steps'][0]['parameters'] = ['bad']; return $f; }, null],
        'c2-missing-inputs' => [null, static function (array $c): array { unset($c['issue70-custom']['inputs']); return $c; }],
        'c2-missing-parameters' => [null, static function (array $c): array { unset($c['issue70-custom']['parameters']); return $c; }],
        'c2-missing-outputs' => [null, static function (array $c): array { unset($c['issue70-custom']['outputs']); return $c; }],
    ];
    foreach ($weakFlowVectors as $wvLabel => [$fMut, $cMut]) {
        $wf = $fMut !== null ? $fMut($custom1StepFlows) : $custom1StepFlows;
        $wc = $cMut !== null ? $cMut($custom1StepC2) : $custom1StepC2;
        $wf[0]['r2CanaryTag'] = $s;
        $box = new \stdClass();
        $box->b = 4;
        $assertR2LimitsRejection('area5_f3_weak_callers', "5.7-r2-weak-expand-$wvLabel", C6FailureReason::INVALID_DEFINITION,
            static function () use ($weak, $wf, $wc, $box): void {
                $weak['expandFlowWithLimits']($wf, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $box->b, $wc);
            },
            [$s],
            null,
            static fn (): int => $box->b,
            4,
            true,
        );
        $assertR2LimitsRejection('area5_f3_weak_callers', "5.7-r2-weak-customRoute-$wvLabel", C6FailureReason::INVALID_DEFINITION,
            static fn () => $weak['boundRoutePlanFromCustomRoute']($wf, 'c1', [], $syntheticNet, $s, $wc, $custom1StepC3, '1A'),
            [$s],
            null,
            null,
            null,
            true,
        );
    }

    $weakOptTargets = [['at' => ['pick'], 'composition' => 'left']];
    $weakOptVectors = [
        'child-missing-inputs' => static function (array $f): array { unset($f['left']['inputs']); return $f; },
        'child-missing-outputs' => static function (array $f): array { unset($f['left']['outputs']); return $f; },
        'child-out-string-entry' => static function (array $f): array { $f['left']['outputs'] = ['bad']; return $f; },
        'child-out-stdclass' => static function (array $f): array { $f['left']['outputs'] = [new \stdClass()]; return $f; },
        'root-step-input-missing-port' => static function (array $f): array { $f['parent']['steps'][0]['inputs'] = [['source' => ['input', 'left']]]; return $f; },
        'root-step-param-missing-source' => static function (array $f): array { $f['parent']['steps'][0]['parameters'] = [['port' => 'p']]; return $f; },
    ];
    foreach ($weakOptVectors as $woLabel => $woMut) {
        $of = $woMut($suite['flows']);
        $of['parent']['r2CanaryTag'] = $s;
        $assertR2LimitsRejection('area5_f3_weak_callers', "5.7-r2-weak-buildOptIn-$woLabel", C6FailureReason::INVALID_DEFINITION,
            static fn () => $weak['buildOptInZeroNodePlan'](
                $of, 'parent', $weakOptTargets, $syntheticNet, $s, $suite['c2Contracts'], $suite['c3Catalogue'], true, '1A'
            ),
            [$s],
            null,
            null,
            null,
            true,
        );
    }

    $okBox = new \stdClass();
    $okBox->b = 0;
    $okWeakExpand = $weak['expandFlowWithLimits']($custom1StepFlows, 'c1', [], 'synthetic', AssemblyLimits::defaultLimits(), $okBox->b, $custom1StepC2);
    $check('area5_f3_weak_callers', '5.7-r2-weak-expandFlowWithLimits-valid-flow-succeeds',
        count($okWeakExpand['nodes']) === 1 && $okBox->b === 1
    );
    unset($unoptedWeakPlan, $okWeakExpand, $okBox);
})($weak, $assertR2LimitsRejection, $check, $suite, $syntheticNet, $wiringM06);
unset($assertR2LimitsRejection, $r2NeedleInTraceArgs);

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
