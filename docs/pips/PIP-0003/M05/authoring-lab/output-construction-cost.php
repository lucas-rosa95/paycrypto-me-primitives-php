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

function compareConstruction(array $operations): array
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
            $samples[$name][] = batchMicros($operations[$name], 100);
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
    foreach (['resolve' => $resolve, 'admission' => $admission] as $scope => $operations) {
        printf("%s %s %s %s\n", PHP_VERSION, $name, $scope, json_encode(compareConstruction($operations), JSON_THROW_ON_ERROR));
    }
}
