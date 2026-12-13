<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();

// Compare only the final operation, after links() verified exact port coverage.
function rebuildOrder(array $found, array $required): array
{
    $ordered = [];
    foreach ($required as $port => $_type) {
        $ordered[$port] = $found[$port];
    }
    return $ordered;
}

function replaceInOrder(array $found, array $required): array
{
    return array_replace($required, $found);
}

$cases = [];
$widths = [];
foreach ($associative as $flow) {
    $collections = [$flow['outputs'] ?? []];
    foreach ($flow['steps'] as $step) {
        $collections[] = $step['inputs'] ?? [];
        $collections[] = $step['parameters'] ?? [];
    }
    foreach ($collections as $entries) {
        $found = array_column(namedLinks($entries), 'source', 'port');
        $required = array_fill_keys(array_keys($found), 'fixture-type');
        $cases[] = [$found, $required];
        $n = count($found);
        $widths[$n] = ($widths[$n] ?? 0) + 1;
    }
}

$variants = [
    'rebuild' => rebuildOrder(...),
    'replace' => replaceInOrder(...),
    'reuse-or-replace' => orderValidatedBindings(...),
];
$controls = $cases;
$controls[] = [['second' => ['input', 'b'], 'first' => ['input', 'a']], ['first' => 'text', 'second' => 'text']];
$controls[] = [[1 => ['input', 'b'], 0 => ['input', 'a']], [0 => 'text', 1 => 'text']];
foreach ($controls as [$found, $required]) {
    foreach ($variants as $variant) {
        demand($variant($found, $required) === rebuildOrder($found, $required), 'order-mismatch');
    }
}

// Each sample times the 49 prebuilt fixture collections together. Rotate order.
function timeOrder(callable $variant, array $cases): float
{
    $start = hrtime(true);
    for ($repeat = 0; $repeat < 2000; ++$repeat) {
        foreach ($cases as [$found, $required]) {
            $variant($found, $required);
        }
    }
    return (hrtime(true) - $start) / 2000 / 1000;
}
foreach ($variants as $variant) {
    timeOrder($variant, $cases);
}
$names = array_keys($variants);
$times = [];
for ($round = 0; $round < 15; ++$round) {
    foreach ($names as $name) {
        $times[$name][] = timeOrder($variants[$name], $cases);
    }
    $names[] = array_shift($names);
}
ksort($widths);
echo PHP_VERSION, ' collections by width: ', json_encode($widths), PHP_EOL;
foreach ($times as $name => $samples) {
    sort($samples);
    printf("%s median %.3f us/set (%.3f..%.3f)\n", $name, $samples[7], min($samples), max($samples));
}
