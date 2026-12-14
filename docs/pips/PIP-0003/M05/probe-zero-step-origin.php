<?php
declare(strict_types=1);

namespace M05C3Lab;

use M05C2Lab\ProbeOriginBuild;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\Rejected;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
require_once __DIR__ . '/c3-lab/semantic-checker.php';

// Area 4 laboratory probe: Zero-step export origin obligation (fitness note + minimal counterexamples).
// Initial scope keeps steps >= 1 (rejected at C2 source admission).
// Demonstrates the exact C3 export-origin/lineage proof required if a future requirement
// ever reopens steps: [] (carry-forward from probe-empty-composition.php).

$c3Checks = [];
$check = static function (string $name, callable $test) use (&$c3Checks): void {
    if ($test() !== true) {
        throw new \RuntimeException('Area 4 control failed: ' . $name);
    }
    $c3Checks[] = $name;
};
$rejectsSemantic = static function (string $name, string $expectedReason, callable $test) use ($check): void {
    $check($name, static function () use ($expectedReason, $test): bool {
        try {
            $test();
        } catch (SemanticRejected $error) {
            return $error->reason === $expectedReason;
        }
        return false;
    });
};
$rejectsStructural = static function (string $name, string $expectedReason, callable $test) use ($check): void {
    $check($name, static function () use ($expectedReason, $test): bool {
        try {
            $test();
        } catch (Rejected $error) {
            return $error->reason === $expectedReason;
        }
        return false;
    });
};

$selected = require __DIR__ . '/authoring-lab/selected.php';
$byId = array_flip(array_column($selected, 'id'));

// =========================================================================
// 1. Initial scope invariant: steps: [] stays rejected at C2 source admission
//    AND independently rejected by C3 BoundedLineageChecker.
// =========================================================================

foreach (['hash160', 'p2pkh-address', 'nested-witness-address', 'native-witness-address', 'public-address'] as $flowId) {
    $draft = $selected;
    $draft[$byId[$flowId]]['steps'] = [];
    $rejectsStructural("initial-scope-c2-rejects-empty-steps-$flowId", 'steps-not-nonempty-list', static fn () =>
        \M05C2Lab\admitSelected($draft, 'hash160', ['targets' => []], 'mainnet', 'zero-step'));
}

// Even if a synthetic zero-node plan reached C3 on ANY initial contract, C3 rejects it directly.
foreach ([
    ['hash160', ['digest' => new ProbeRootInput('bytes')], null],
    ['public-address', ['result' => new ProbeRootInput('request')], 'p2pkh'],
    ['key-hash-address', ['address' => new ProbeRootInput('keyHash')], 'p2pkh'],
    ['make-result', ['result' => new ProbeRootInput('address')], null],
    ['two-results', ['first' => new ProbeRootInput('address'), 'second' => new ProbeRootInput('address')], null],
] as [$initialContract, $syntheticOutputs, $expectedPolicy]) {
    $rejectsSemantic("initial-scope-c3-rejects-zero-node-$initialContract", 'zero-step-not-permitted', static fn () =>
        BoundedLineageChecker::verify(['nodes' => [], 'outputs' => $syntheticOutputs], $initialContract, $expectedPolicy));
}

// =========================================================================
// 2. Counterexample 1: Blanket relaxation on hash160 vs. C3 export-origin proof
//    (replays probe-empty-composition.php's broad-false-hash & nonempty-ignored-work).
// =========================================================================

$link = static fn (string $port, array $source): array => ['port' => $port, 'source' => $source];
$normalizedSelected = array_map(
    static fn ($flow, $idx) => \M05C2Lab\selectedFlow($flow, $idx),
    $selected,
    array_keys($selected)
);
$hashFlow = \M05C2Lab\indexedFlows($normalizedSelected)['hash160'];

// 2a. Non-empty ignored-work: steps [sha, ripe] exist, but output bypasses them to input.bytes.
$ignoredWorkFlow = $hashFlow;
$ignoredWorkFlow['outputs'] = [$link('digest', ['input', 'bytes'])];
$ignoredWorkPlan = \M05C2Lab\resolvePlan(
    ['hash160' => $ignoredWorkFlow],
    'hash160',
    [],
    'mainnet',
    null,
    'zero-step-ignored',
    ProbeOriginBuild::WithNodeRecords
);
$check('c2-structural-admits-nonempty-ignored-work-hash160', static fn (): bool =>
    count($ignoredWorkPlan['nodes']) === 2 && $ignoredWorkPlan['outputs']['digest'] instanceof ProbeRootInput);
$rejectsSemantic('c3-rejects-nonempty-ignored-work-hash160', 'invalid-hash160-lineage', static fn () =>
    BoundedLineageChecker::verify($ignoredWorkPlan, 'hash160'));

// 2b. Zero-step false hash160: even if BOTH C2 testEmptySteps AND C3 allowZeroStepExport
// were mistakenly relaxed on hash160, C3's export-origin proof STILL rejects input.bytes as hash160-digest!
$relaxedC2Contracts = \M05C2Lab\contracts();
$relaxedC2Contracts['hash160']['testEmptySteps'] = true;
$zeroHashFlow = $ignoredWorkFlow;
$zeroHashFlow['steps'] = [];
$zeroHashPlan = \M05C2Lab\resolvePlan(
    ['hash160' => $zeroHashFlow],
    'hash160',
    [],
    'mainnet',
    $relaxedC2Contracts,
    'zero-step-false-hash',
    ProbeOriginBuild::WithNodeRecords
);
$check('c2-relaxed-structural-admits-zero-step-false-hash160', static fn (): bool =>
    $zeroHashPlan['nodes'] === [] && $zeroHashPlan['outputs']['digest'] instanceof ProbeRootInput);

$relaxedC3Catalogue = semanticCatalogue();
$relaxedC3Catalogue['contracts']['hash160']['allowZeroStepExport'] = true;
$rejectsSemantic('c3-export-origin-still-rejects-zero-step-false-hash160', 'invalid-hash160-lineage', static fn () =>
    BoundedLineageChecker::verify($zeroHashPlan, 'hash160', null, $relaxedC3Catalogue));

// =========================================================================
// 3. Counterexample 2: Future opt-in zero-step selector (route-address) and
//    distinguishing smuggling counterexamples (raw-text, foreign-context, keyHash->scriptHash).
// =========================================================================

$futureC2Contracts = \M05C2Lab\contracts();
$futureC2Contracts['route-address'] = \M05C2Lab\signature(
    ['left' => 'address', 'right' => 'address', 'untrusted' => 'address', 'foreign' => 'address'],
    [],
    ['address' => 'address']
);
$futureC2Contracts['route-address']['testEmptySteps'] = true;
$futureC2Contracts['route-script-hash'] = \M05C2Lab\signature(
    ['keyHash' => 'digest20', 'scriptHash' => 'digest20'],
    [],
    ['scriptHash' => 'digest20']
);
$futureC2Contracts['route-script-hash']['testEmptySteps'] = true;

$futureC3Catalogue = semanticCatalogue();
$futureC3Catalogue['contracts']['route-address'] = [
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
$futureC3Catalogue['contracts']['route-script-hash'] = [
    'inputs' => [
        'keyHash' => 'key-hash160-digest',
        'scriptHash' => 'redeem-script-hash160-digest',
    ],
    'parameters' => [],
    'outputs' => ['scriptHash' => 'redeem-script-hash160-digest'],
    'allowZeroStepExport' => true,
];

$makeZeroStepFlow = static fn (string $id, string $contract, string $exportPort, string $inputPort): array => [
    'id' => $id,
    'contract' => $contract,
    'inputs' => $futureC2Contracts[$contract]['inputs'],
    'parameters' => [],
    'steps' => [],
    'outputs' => [$link($exportPort, ['input', $inputPort])],
];

$futureFlows = [
    'left' => $makeZeroStepFlow('left', 'route-address', 'address', 'left'),
    'right' => $makeZeroStepFlow('right', 'route-address', 'address', 'right'),
    'smuggle-raw' => $makeZeroStepFlow('smuggle-raw', 'route-address', 'address', 'untrusted'),
    'smuggle-foreign' => $makeZeroStepFlow('smuggle-foreign', 'route-address', 'address', 'foreign'),
    'parent' => [
        'id' => 'parent',
        'contract' => 'route-address',
        'inputs' => $futureC2Contracts['route-address']['inputs'],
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
    'valid-script-selector' => $makeZeroStepFlow('valid-script-selector', 'route-script-hash', 'scriptHash', 'scriptHash'),
    'smuggle-keyhash-as-scripthash' => $makeZeroStepFlow('smuggle-keyhash-as-scripthash', 'route-script-hash', 'scriptHash', 'keyHash'),
];

$resolveFuture = static fn (string $root, array $targets = []): array => \M05C2Lab\resolvePlan(
    $futureFlows,
    $root,
    $targets,
    'synthetic',
    $futureC2Contracts,
    'zero-step-fitness',
    ProbeOriginBuild::WithNodeRecords
);

// 3a. Valid opt-in zero-step selectors (direct and via parent intent) pass C3 export-origin proof.
foreach (['left', 'right'] as $side) {
    $directPlan = $resolveFuture($side);
    $parentPlan = $resolveFuture('parent', [['at' => ['pick'], 'composition' => $side]]);
    $check("future-opt-in-direct-$side-admitted-by-c3-export-origin", static function () use ($directPlan, $side, $futureC3Catalogue): bool {
        $report = BoundedLineageChecker::verify($directPlan, 'route-address', null, $futureC3Catalogue);
        return $directPlan['nodes'] === []
            && $directPlan['outputs']['address'] instanceof ProbeRootInput
            && $directPlan['outputs']['address']->port === $side
            && $report->exports['address']->type === 'admitted-address-active-context';
    });
    $check("future-opt-in-selected-$side-admitted-by-c3-export-origin", static function () use ($parentPlan, $side, $futureC3Catalogue): bool {
        $report = BoundedLineageChecker::verify($parentPlan, 'route-address', null, $futureC3Catalogue);
        return $parentPlan['nodes'] === []
            && $parentPlan['outputs']['address'] instanceof ProbeRootInput
            && $parentPlan['outputs']['address']->port === $side
            && $report->exports['address']->type === 'admitted-address-active-context';
    });
}

// 3b. Distinguishing smuggling counterexamples: C2 relaxed structural ADMITS all 3, C3 REJECTS all 3!
foreach ([
    'smuggle-raw' => ['route-address', 'smuggle-raw', [['at' => ['pick'], 'composition' => 'smuggle-raw']]],
    'smuggle-foreign' => ['route-address', 'smuggle-foreign', [['at' => ['pick'], 'composition' => 'smuggle-foreign']]],
] as $label => [$contract, $targetFlow, $targets]) {
    $directPlan = $resolveFuture($targetFlow);
    $selectedPlan = $resolveFuture('parent', $targets);
    $check("c2-relaxed-admits-$label", static fn (): bool =>
        $directPlan['nodes'] === [] && $selectedPlan['nodes'] === []);
    $rejectsSemantic("c3-export-origin-rejects-direct-$label", 'incompatible-export-type', static fn () =>
        BoundedLineageChecker::verify($directPlan, $contract, null, $futureC3Catalogue));
    $rejectsSemantic("c3-export-origin-rejects-selected-$label", 'incompatible-export-type', static fn () =>
        BoundedLineageChecker::verify($selectedPlan, $contract, null, $futureC3Catalogue));
}

// 3c. Same-width 20-byte digest smuggling through zero-step selector.
$validScriptPlan = $resolveFuture('valid-script-selector');
$smuggledScriptPlan = $resolveFuture('smuggle-keyhash-as-scripthash');
$check('future-opt-in-valid-script-selector-admitted', static fn (): bool =>
    BoundedLineageChecker::verify($validScriptPlan, 'route-script-hash', null, $futureC3Catalogue)
        ->exports['scriptHash']->type === 'redeem-script-hash160-digest');
$check('c2-relaxed-admits-zero-step-keyhash-as-scripthash', static fn (): bool =>
    $smuggledScriptPlan['nodes'] === [] && $smuggledScriptPlan['outputs']['scriptHash'] instanceof ProbeRootInput);
$rejectsSemantic('c3-export-origin-rejects-zero-step-keyhash-as-scripthash', 'incompatible-export-type', static fn () =>
    BoundedLineageChecker::verify($smuggledScriptPlan, 'route-script-hash', null, $futureC3Catalogue));

echo json_encode([
    'php' => PHP_VERSION,
    'probe' => 'c3-area4-zero-step-origin',
    'checks_passed' => count($c3Checks),
    'passed' => $c3Checks,
    'initial_scope_policy' => 'Keep steps >= 1 enforced at C2 source admission and C3 setup.',
    'reopening_obligations_if_ever_needed' => [
        'C2_contract_opt_in' => 'Per-contract explicit opt-in only (never global blanket relaxation).',
        'C3_export_origin_proof' => 'Exported ProbeRootInput (or single-level projection) must already carry the exact required export semantic type AND active request/network context lineage; transformation contracts (e.g. hash160) can never satisfy export lineage from raw inputs.',
        'C6_zero_node_dispatch' => 'Runtime dispatcher must explicitly define zero-node export forwarding from root input frame without invoking any capability.',
    ],
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
