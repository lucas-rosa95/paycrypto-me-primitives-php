<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-output-construction.php';
ob_end_clean();

function batchMicros(callable $operation, int $repeats): float
{
    $start = hrtime(true);
    for ($i = 0; $i < $repeats; ++$i) {
        $operation();
    }
    return (hrtime(true) - $start) / ($repeats * 1000);
}

function compareConstruction(array $operations, int $repeats = 100): array
{
    foreach ($operations as $operation) {
        $operation();
    }
    $samples = [];
    for ($batch = 0; $batch < 12; ++$batch) {
        $names = array_keys($operations);
        if ($batch % 2 === 1) {
            $names = array_reverse($names);
        }
        foreach ($names as $index => $_name) {
            $name = $names[($index + intdiv($batch, 2)) % count($names)];
            $samples[$name][] = batchMicros($operations[$name], $repeats);
        }
    }
    foreach ($operations as $name => $operation) {
        $times = $samples[$name];
        sort($times);
        memory_reset_peak_usage();
        $start = memory_get_usage(false);
        $plan = $operation();
        $peak = memory_get_peak_usage(false) - $start;
        unset($plan);
        $samples[$name] = [
            'median_us' => round(($times[5] + $times[6]) / 2, 2),
            'range_us' => [round($times[0], 2), round($times[11], 2)],
            'extra_peak_bytes' => $peak,
        ];
    }
    return $samples;
}

$exportComparison = in_array('--exports', $argv, true);
$names = $exportComparison
    ? ['reference-1', 'unused-child-export', 'consumed-child-export', '64-unused-child-exports']
    : ['reference-1', 'chain', 'sparse'];
if (in_array('--wide', $argv, true)) {
    $names = ['wide-single', 'wide-repeated', 'wide-all'];
}
$builds = $exportComparison
    ? [ProbeOriginBuild::AtProducer, ProbeOriginBuild::FirstUseIndexed, ProbeOriginBuild::RetainedUse]
    : [ProbeOriginBuild::AtProducer, ProbeOriginBuild::FirstUse, ProbeOriginBuild::FirstUseIndexed];
if (in_array('--projections', $argv, true)) {
    $names = ['reference-0', 'reference-1', 'reference-2', 'reference-3'];
    $builds = [ProbeOriginBuild::AtProducer, ProbeOriginBuild::AtProducerWithProjections];
}
if (in_array('--root-inputs', $argv, true)) {
    $names = ['reference-0', 'reference-1'];
    $builds = [ProbeOriginBuild::AtProducerWithProjections, ProbeOriginBuild::WithRootInputRecords];
}
$nodeComparison = in_array('--nodes', $argv, true);
if ($nodeComparison) {
    // Hold already resolved fields constant to isolate building and releasing the node list.
    $sample = admitSelected($selected, 'public-address', ['targets' => $cases[1][1]], 'mainnet',
        'isolated-node', ProbeOriginBuild::WithRootParameterRecords)['nodes'][0];
    ['at' => $at, 'capability' => $capability, 'inputs' => $inputs, 'parameters' => $parameters] = $sample;
    $isolated = [
        'Array' => static function () use ($at, $capability, $inputs, $parameters) {
            $nodes = [];
            for ($i = 0; $i < 1024; ++$i) {
                $nodes[] = ['at' => $at, 'capability' => $capability, 'inputs' => $inputs, 'parameters' => $parameters];
            }
            return $nodes;
        },
        'Record' => static function () use ($at, $capability, $inputs, $parameters) {
            $nodes = [];
            for ($i = 0; $i < 1024; ++$i) {
                $nodes[] = new ProbeCapabilityNode($at, $capability, $inputs, $parameters);
            }
            return $nodes;
        },
    ];
    printf("%s isolated-1024 %s\n", PHP_VERSION, json_encode(compareConstruction($isolated), JSON_THROW_ON_ERROR));

    // Compare a single change of layout with a second-pass conversion control.
    $names = ['reference-0', 'reference-1', '64-unused-child-exports', '512-child-calls'];
    $builds = [ProbeOriginBuild::WithRootParameterRecords, ProbeOriginBuild::WithNodeRecords];
    $parent = $selected[0];
    $parent['id'] = 'many-children';
    $parent['steps'] = [];
    for ($i = 0; $i < 512; ++$i) {
        $parent['steps'][] = ['id' => 'child-' . $i, 'composition' => 'hash160',
            'inputs' => [['bytes' => ['input' => 'bytes']]], 'parameters' => []];
    }
    $parent['outputs'] = [['digest' => ['step' => 'child-511', 'output' => 'digest']]];
    $workloads['512-child-calls'] = [[$selected[0], $parent], 'many-children', ['targets' => []], 'synthetic'];
}
foreach ($names as $name) {
    [$catalogue, $root, $choices, $network] = $workloads[$name];
    $flows = [];
    foreach ($catalogue as $index => $entry) {
        indexFlow($flows, selectedFlow($entry, $index));
    }
    $targets = fixtureTargets($choices);
    $resolve = $admission = [];
    foreach ($builds as $build) {
        $resolve[$build->name] = static fn () =>
            resolvePlan($flows, $root, $targets, $network, declaration: 'cost', originBuild: $build);
        $admission[$build->name] = static fn () =>
            admitSelected($catalogue, $root, $choices, $network, 'cost', $build);
    }
    $repeats = 100;
    if ($nodeComparison) {
        $convert = static function (array $plan): array {
            foreach ($plan['nodes'] as $i => $node) {
                $plan['nodes'][$i] = new ProbeCapabilityNode($node['at'], $node['capability'], $node['inputs'], $node['parameters']);
            }
            return $plan;
        };
        $arrayResolve = $resolve['WithRootParameterRecords'];
        $arrayAdmission = $admission['WithRootParameterRecords'];
        $resolve['SecondPass'] = static fn () => $convert($arrayResolve());
        $admission['SecondPass'] = static fn () => $convert($arrayAdmission());
        $direct = $admission['WithNodeRecords']();
        demand($direct == $admission['SecondPass'](), 'node-conversion-differs');
        $count = count($direct['nodes']);
        if ($name === '512-child-calls') {
            demand($count === 1024, 'expected-expanded-size');
        }
        $repeats = min(100, max(4, intdiv(4096, $count)));
        printf("nodes=%d repeats=%d\n", $count, $repeats);
        unset($direct);
    }
    foreach (['resolve' => $resolve, 'admission' => $admission] as $scope => $operations) {
        printf("%s %s %s %s\n", PHP_VERSION, $name, $scope, json_encode(compareConstruction($operations, $repeats), JSON_THROW_ON_ERROR));
    }
}
