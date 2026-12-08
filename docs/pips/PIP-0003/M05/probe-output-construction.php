<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();

// Project object plans back to the historical inspection view. Also prove that
// all retained uses of an occurrence/port share one object within this admission.
function inspectOriginPlan(array $tree, array &$seen): array
{
    $view = [];
    foreach ($tree as $key => $value) {
        if ($value instanceof ProbeRootInput) {
            $value = ['input', $value->port];
        }
        if ($value instanceof ProbeFieldProjection) {
            $value = ['field', $value->from, $value->field];
        }
        if ($value instanceof ProbeOutputOrigin) {
            $path = pathKey($value->path);
            $seen[$path][$value->port] ??= $value;
            demand($seen[$path][$value->port] === $value, 'origin-was-reconstructed');
            $value = ['output', $value->path, $value->port];
        } elseif (is_array($value)) {
            demand(($value[0] ?? null) !== 'output' || !is_array($value[1] ?? null), 'unconverted-output-tuple');
            $value = inspectOriginPlan($value, $seen);
        }
        $view[$key] = $value;
    }
    return $view;
}

$builds = [ProbeOriginBuild::AtProducer, ProbeOriginBuild::AtProducerWithProjections, ProbeOriginBuild::WithRootInputRecords, ProbeOriginBuild::FirstUse, ProbeOriginBuild::FirstUseIndexed, ProbeOriginBuild::RetainedUse];
// Each workload carries a literal catalogue, selected root, choices and network.
$workloads = [];
foreach ($cases as $i => [$root, $choices, $network]) {
    $workloads["reference-$i"] = [$selected, $root, ['targets' => $choices], $network];
}

// Same 64 two-output producers in both fixtures. One wires a chain and the
// other wires every input to the root. Only the last digest is exported.
foreach (['chain', 'sparse'] as $shape) {
    $flow = $selected[0];
    $flow['steps'] = [];
    for ($i = 0; $i < 64; ++$i) {
        $step = $selected[0]['steps'][0];
        $step['id'] = 'hash-' . $i;
        $step['capability'] = 'two-digests-fixture';
        if ($shape === 'chain' && $i > 0) {
            $step['inputs'] = [['bytes' => ['step' => 'hash-' . ($i - 1), 'output' => 'digest']]];
        }
        $flow['steps'][] = $step;
    }
    $flow['outputs'] = [['digest' => ['step' => 'hash-63', 'output' => 'digest']]];
    $workloads[$shape] = [[$flow], 'hash160', ['targets' => []], 'synthetic'];
}

// Keep the producer fixed. The last two controls also keep the number and
// order of export bindings fixed, varying only the number of distinct sources.
$wideCases = ['wide-single' => [1, 1], 'wide-repeated' => [128, 1], 'wide-all' => [128, 128]];
foreach ($wideCases as $name => [$exports, $distinctPorts]) {
    $flow = $selected[0];
    $flow['id'] = 'wide';
    $flow['contract'] = $exports === 1 ? 'hash160' : 'wide-exports-fixture';
    $flow['steps'] = [$flow['steps'][0]];
    $flow['steps'][0]['capability'] = 'wide-producer-fixture';
    $flow['outputs'] = [];
    for ($i = 0; $i < $exports; ++$i) {
        $destination = $exports === 1 ? 'digest' : 'port-' . $i;
        $source = $distinctPorts === 1 ? 'port-127' : 'port-' . $i;
        $flow['outputs'][] = [$destination => ['step' => 'sha', 'output' => $source]];
    }
    $workloads[$name] = [[$flow], 'wide', ['targets' => []], 'synthetic'];
}

// The parent ignores an entire child. Its declared export still needs resolving.
$parent = $selected[0];
$parent['id'] = 'ignores-child';
array_unshift($parent['steps'], [
    'id' => 'unused', 'composition' => 'hash160',
    'inputs' => [['bytes' => ['input' => 'bytes']]], 'parameters' => [],
]);
$workloads['unused-child-export'] = [[$selected[0], $parent], 'ignores-child', ['targets' => []], 'synthetic'];

$consumes = $parent;
$consumes['steps'][1]['inputs'][0]['bytes'] = ['step' => 'unused', 'output' => 'digest'];
$workloads['consumed-child-export'] = [[$selected[0], $consumes], $parent['id'], ['targets' => []], 'synthetic'];

$many = $parent;
$many['steps'] = [];
for ($i = 0; $i < 64; ++$i) {
    $child = $parent['steps'][0];
    $child['id'] = 'child-' . $i;
    $many['steps'][] = $child;
}
array_push($many['steps'], ...$selected[0]['steps']);
$workloads['64-unused-child-exports'] = [[$selected[0], $many], $parent['id'], ['targets' => []], 'synthetic'];

foreach ($workloads as $name => [$catalogue, $root, $choices, $network]) {
    $baseline = admitSelected($catalogue, $root, $choices, $network, 'construction');
    $declared = 0;
    foreach ($baseline['nodes'] as $node) {
        $declared += count(capabilities()[$node['capability']]['outputs']);
    }
    foreach ($builds as $build) {
        $plan = admitSelected($catalogue, $root, $choices, $network, 'construction', $build);
        $seen = [];
        demand(inspectOriginPlan($plan, $seen) === $baseline, 'different-inspection-view');
        $usedPorts = array_sum(array_map('count', $seen));
        if (in_array($name, ['unused-child-export', 'consumed-child-export', '64-unused-child-exports'], true)) {
            $expected = ['unused-child-export' => 3, 'consumed-child-export' => 4, '64-unused-child-exports' => 66];
            demand($usedPorts === $expected[$name], 'wrong-retained-origins');
            demand(count($plan['nodes']) === $declared, 'child-node-dropped');
        }
        if (isset($wideCases[$name])) {
            [$exports, $distinctPorts] = $wideCases[$name];
            demand(count($plan['nodes']) === 1 && $declared === 128, 'wide-producer-count');
            demand(count($plan['outputs']) === $exports && $usedPorts === $distinctPorts, 'wide-port-coverage');
            foreach ($plan['outputs'] as $destination => $origin) {
                $expectedPort = $distinctPorts === 1 ? 'port-127' : $destination;
                demand($origin->path === ['sha'] && $origin->port === $expectedPort, 'wrong-wide-origin');
            }
        }
        if ($name === 'reference-1') {
            $depth = $plan['nodes'][1]['inputs']['node'];
            $derive = $plan['nodes'][2]['inputs']['parent'];
            demand($depth instanceof ProbeOutputOrigin && $depth === $derive, 'fanout-not-identical');
            $fresh = admitSelected($catalogue, $root, $choices, $network, 'construction', $build);
            demand($fresh['nodes'][1]['inputs']['node'] !== $depth, 'cross-admission-sharing');
        }
        if ($name === 'reference-7') {
            demand($plan['outputs']['first'] !== $plan['outputs']['second'], 'siblings-shared');
        }
        if ($name === 'chain' || $name === 'sparse') {
            demand($declared === 128 && $usedPorts === ($name === 'chain' ? 64 : 1), 'synthetic-coverage');
        }
    }
    printf("%s declared=%d retained=%d\n", $name, $declared, $usedPorts);
}

// Two ports from the same occurrence must also resolve independently. A nested
// composition exports one of them for two uses in its parent.
$flow = $selected[0];
$flow['steps'][0]['capability'] = 'two-digests-fixture';
$flow['steps'][1]['inputs'][0]['bytes']['output'] = 'other';
$flow['outputs'][0]['digest'] = ['step' => 'sha', 'output' => 'digest'];
$wrapper = $selected[0];
$wrapper['id'] = 'outer';
$wrapper['steps'] = [
    ['id' => 'inner', 'composition' => 'hash160', 'inputs' => [['bytes' => ['input' => 'bytes']]], 'parameters' => []],
    $selected[0]['steps'][1],
];
$wrapper['steps'][1]['inputs'][0]['bytes'] = ['step' => 'inner', 'output' => 'digest'];
$wrapper['outputs'][0]['digest'] = ['step' => 'inner', 'output' => 'digest'];
foreach ($builds as $build) {
    $admit = static fn ($draft) => admitSelected($draft, 'outer', ['targets' => []], 'synthetic', 'nested', $build);
    $plan = $admit([$flow, $wrapper]);
    $other = $plan['nodes'][1]['inputs']['bytes'];
    $digest = $plan['nodes'][2]['inputs']['bytes'];
    demand($other->path === ['inner', 'sha'] && $other->path === $digest->path, 'wrong-nested-producer');
    demand($other !== $digest && $other->port === 'other' && $digest->port === 'digest', 'ports-shared');
    demand($digest === $plan['outputs']['digest'], 'nested-export-rewrapped');
    $unusedBad = $selected[0];
    $unusedBad['outputs'][0]['digest']['output'] = 'typo';
    rejects('unused-child-export-' . $build->name, 'unknown-or-future-output', static fn () =>
        admitSelected([$unusedBad, $parent], 'ignores-child', ['targets' => []], 'synthetic', 'unused', $build));
    // A later failure distinguishes checking the ignored child at its own boundary
    // from delaying that check until a parent consumes the result.
    $laterFault = $parent;
    $laterFault['steps'][1]['capability'] = 'unknown-later';
    rejects('child-export-checked-before-later-step-' . $build->name, 'unknown-or-future-output', static fn () =>
        admitSelected([$unusedBad, $laterFault], $parent['id'], ['targets' => []], 'synthetic', 'unused', $build));
    rejects('later-step-reached-with-valid-child-' . $build->name, 'unknown-capability', static fn () =>
        admitSelected([$selected[0], $laterFault], $parent['id'], ['targets' => []], 'synthetic', 'unused', $build));
    $invalidProjection = $selected[0];
    $invalidProjection['outputs'][0]['digest'] = ['from' => ['step' => 'ripe', 'output' => 'digest'], 'field' => 'typo'];
    rejects('unused-child-projection-' . $build->name, 'unknown-field-projection', static fn () =>
        admitSelected([$invalidProjection, $parent], $parent['id'], ['targets' => []], 'synthetic', 'unused', $build));
    $bad = $flow;
    $bad['steps'][1]['inputs'][0]['bytes']['output'] = 'typo';
    rejects('unknown-output-' . $build->name, 'unknown-or-future-output', static fn () => $admit([$bad, $wrapper]));
    $bad = $flow;
    $bad['steps'][0]['inputs'][0]['bytes'] = ['step' => 'ripe', 'output' => 'digest'];
    rejects('future-output-' . $build->name, 'unknown-or-future-output', static fn () => $admit([$bad, $wrapper]));
}
echo PHP_VERSION, ": identity, isolation and rejection controls passed\n";
