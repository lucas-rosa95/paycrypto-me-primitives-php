<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-integrated-admission.php';
ob_end_clean();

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
            ? resolvePlan($flows, $root, fixtureTargets($declaration), $network, declaration: $key, originBuild: $build)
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
        $routes["$network/$target"] = [$root, $choices, $network];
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
            $times[$name][] = $elapsed / 1000;
        }
    }
    foreach ($times as $name => $samples) {
        sort($samples);
        echo json_encode(['scope' => $scope, 'routes' => count($routes), 'nodes' => $nodeCount, 'depth' => $maxDepth,
            'mode' => $name, 'median_us' => round(($samples[99] + $samples[100]) / 2, 2),
            'p95_us' => round($samples[189], 2)] + $memory[$name], JSON_THROW_ON_ERROR), PHP_EOL;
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
