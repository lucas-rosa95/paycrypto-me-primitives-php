<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-integrated-admission.php';
ob_end_clean();

// Only the six-route workload has an agreed review threshold. Compare before display rounding.
function addressBudgetCrossings(int $p95Nanoseconds, int $peakBytes): array
{
    $crossings = [];
    if ($p95Nanoseconds > 2_000_000) {
        $crossings[] = 'p95';
    }
    if ($peakBytes > 128 * 1024) {
        $crossings[] = 'peak';
    }
    return $crossings;
}

// Strict edges and independent signals, including a crossing smaller than the printed precision.
foreach ([
    [1_999_999, 131_071, []],
    [2_000_000, 131_072, []],
    [2_000_001, 131_072, ['p95']],
    [2_000_000, 131_073, ['peak']],
    [2_000_001, 131_073, ['p95', 'peak']],
] as [$duration, $bytes, $expectedSignals]) {
    demand(addressBudgetCrossings($duration, $bytes) === $expectedSignals, 'budget-boundary');
}

// Keep the advertised routes alive together. Fixture generation is outside the timer.
function assembleAddressSet(array $source, array $routes, ProbeOriginBuild $build, bool $indexOnce): array
{
    $flows = [];
    if ($indexOnce) {
        foreach ($source as $index => $entry) {
            indexFlow($flows, selectedFlow($entry, $index));
        }
    }
    $plans = [];
    foreach ($routes as $key => [$root, $choices, $network]) {
        $declaration = ['targets' => $choices];
        $plans[$key] = $indexOnce
            ? resolvePlan($flows, $root, fixtureTargets($declaration), $network, declaration: identifier($key), originBuild: $build)
            : admitSelected($source, $root, $declaration, $network, $key, $build);
    }
    return $plans;
}

foreach (['one-policy', 'three-policies'] as $scope) {
    $routes = [];
    $ids = ['hash160', 'public-address'];
    foreach ($cases as [$root, $choices, $network]) {
        if ($root !== 'public-address') {
            continue;
        }
        $target = $choices[0]['composition'];
        if ($scope === 'one-policy' && $target !== 'p2pkh-address') {
            continue;
        }
        $ids[] = $target;
        $routes["$network-$target"] = [$root, $choices, $network];
    }
    $source = array_values(array_filter($selected, static fn ($flow) => in_array($flow['id'], $ids, true)));
    $full = $scope === 'three-policies';
    demand(count($source) === ($full ? 5 : 3) && count($routes) === ($full ? 6 : 2), 'address-workload-coverage');

    $operations = [];
    $expected = [];
    foreach ($routes as $key => [$root, $choices, $network]) {
        $expected[$key] = admitSelected($selected, $root, ['targets' => $choices], $network, $key,
            ProbeOriginBuild::WithRootParameterRecords);
    }
    $nodeCount = array_sum(array_map(static fn ($plan) => count($plan['nodes']), $expected));
    $maxDepth = 0;
    foreach ($expected as $plan) {
        foreach ($plan['nodes'] as $node) {
            $maxDepth = max($maxDepth, count($node['at']));
        }
    }
    foreach ([false, true] as $indexOnce) {
        foreach (['array' => ProbeOriginBuild::WithRootParameterRecords, 'record' => ProbeOriginBuild::WithNodeRecords] as $layout => $build) {
            $name = ($indexOnce ? 'once-' : 'per-route-') . $layout;
            $operation = static fn () => assembleAddressSet($source, $routes, $build, $indexOnce);
            $plans = $operation();
            foreach ($plans as $key => $plan) {
                if ($layout === 'record') {
                    $plan['nodes'] = array_map(static fn (ProbeCapabilityNode $node) => get_object_vars($node), $plan['nodes']);
                }
                demand($plan == $expected[$key], 'address-plan-drift');
            }
            demand(array_keys($plans) === array_keys($expected), 'wrong-route-set');
            $operations[$name] = $operation;
        }
    }
    unset($plans, $plan, $expected);
    $names = array_keys($operations);
    $times = $memory = [];
    foreach ($operations as $name => $operation) {
        $operation();
        memory_reset_peak_usage();
        $base = memory_get_usage(false);
        $plans = $operation();
        $retained = memory_get_usage(false) - $base;
        $peak = memory_get_peak_usage(false) - $base;
        unset($plans);
        $memory[$name] = ['peak_B' => $peak, 'retained_B' => $retained];
    }
    // Rotate starting positions and direction. Time one complete group per sample.
    for ($i = 0; $i < 200; ++$i) {
        $order = $i % 8 < 4 ? $names : array_reverse($names);
        for ($j = 0; $j < 4; ++$j) {
            $name = $order[($i + $j) % 4];
            $start = hrtime(true);
            $plans = $operations[$name]();
            $elapsed = hrtime(true) - $start;
            unset($plans);
            $times[$name][] = $elapsed;
        }
    }
    foreach ($times as $name => $samples) {
        sort($samples);
        $review = $full ? ['crossings' => addressBudgetCrossings($samples[189], $memory[$name]['peak_B'])] : [];
        echo json_encode(['scope' => $scope, 'routes' => count($routes), 'nodes' => $nodeCount, 'depth' => $maxDepth,
            'mode' => $name, 'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
            'p95_us' => round($samples[189] / 1000, 2)] + $memory[$name] + $review, JSON_THROW_ON_ERROR), PHP_EOL;
    }
}

// Independent sensitivity control after all ordinary samples. Keep an identical
// payload live through each six-route assembly and measure the actual PHP peak.
if (in_array('--budget-fitness', $argv, true)) {
    foreach ($operations as $name => $operation) {
        memory_reset_peak_usage();
        $base = memory_get_usage(false);
        $payload = str_repeat('x', 24 * 1024);
        $plans = $operation();
        $peak = memory_get_peak_usage(false) - $base;
        unset($plans, $payload);
        $p95 = $times[$name];
        sort($p95);
        echo json_encode(['control' => 'retained-24-KiB', 'mode' => $name, 'peak_B' => $peak,
            'crossings' => addressBudgetCrossings($p95[189], $peak)], JSON_THROW_ON_ERROR), PHP_EOL;
    }
}

// Challenge the shared index at the last advertised route after five valid ones.
$last = array_key_last($routes);
$routes[$last][1] = [];
foreach ([false, true] as $indexOnce) {
    foreach ([ProbeOriginBuild::WithRootParameterRecords, ProbeOriginBuild::WithNodeRecords] as $build) {
        rejects('group-missing-last-choice-' . (int) $indexOnce . '-' . $build->name, 'missing-occurrence-binding',
            static fn () => assembleAddressSet($source, $routes, $build, $indexOnce), $last);
    }
}

// Both indexing strategies must reject the same malformed declaration identity.
foreach ([false, true] as $indexOnce) {
    rejects('invalid-route-identity-' . (int) $indexOnce, 'invalid-identifier',
        static fn () => assembleAddressSet($source, ['invalid/set' => $cases[1]],
            ProbeOriginBuild::WithNodeRecords, $indexOnce));
}
