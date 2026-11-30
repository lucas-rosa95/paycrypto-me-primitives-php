<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-binding-entry.php';
ob_end_clean();

function projectionOrigin(array $ref): array
{
    if (array_key_exists('step', $ref) || array_key_exists('output', $ref)) {
        return outputSource($ref);
    }
    return simpleSource($ref);
}

function flatProjection(array $ref): array
{
    $field = textField($ref['field'] ?? null);
    unset($ref['field']);
    return ['field', projectionOrigin($ref), $field];
}

function groupedProjection(array $ref): array
{
    $field = textField($ref['field'] ?? null);
    demand(count($ref) === 2 && is_array($ref['from'] ?? null), 'projection-shape');
    return ['field', projectionOrigin($ref['from']), $field];
}

// First four rows mirror the address fixtures. The fifth exercises an input origin.
$cases = [
    [['step' => 'derive', 'output' => 'node'], ['output', 'derive', 'node'], 'publicKey'],
    [['parameter' => 'network'], ['parameter', 'network'], 'p2pkhVersion'],
    [['parameter' => 'network'], ['parameter', 'network'], 'p2shVersion'],
    [['parameter' => 'network'], ['parameter', 'network'], 'segwitHrp'],
    [['input' => 'network'], ['input', 'network'], 'segwitHrp'],
];
$inputs = ['network' => ['input-value']];
$parameters = ['network' => ['parameter-value']];
$earlier = ['derive' => ['node' => ['derived-node']]];
$variants = ['flat' => flatProjection(...), 'grouped' => groupedProjection(...)];
foreach ($variants as $name => $adapt) {
    $wrap = $name === 'flat'
        ? static fn ($origin, $field) => $origin + ['field' => $field]
        : static fn ($origin, $field) => ['from' => $origin, 'field' => $field];
    foreach ($cases as $index => [$origin, $expected, $field]) {
        $row = $wrap($origin, $field);
        $ref = $adapt($row);
        demand($ref === ['field', $expected, $field], 'different-reference');
        $value = source($expected, $inputs, $parameters, $earlier);
        demand(source($ref, $inputs, $parameters, $earlier) === ['field', $value, $field], 'different-origin');
        if ($index < 4) {
            $fixtures[$name][] = $row;
        }
    }
    rejects("$name-ambiguous", 'single-source-required', static fn () =>
        $adapt($wrap(['input' => 'network', 'parameter' => 'network'], 'segwitHrp')));
    rejects("$name-incomplete-output", 'missing-map-field', static fn () =>
        $adapt($wrap(['step' => 'derive'], 'publicKey')));
    $invalid = $wrap(['parameter' => 'network'], 'segwitHrp');
    unset($invalid['field']);
    rejects("$name-missing-field", 'non-text-field', static fn () => $adapt($invalid));
    rejects("$name-unknown-field", 'unknown-field-projection', static fn () =>
        source($adapt($wrap(['parameter' => 'network'], 'unknown')), $inputs, $parameters, $earlier));
}

function timeProjections(callable $adapt, array $rows): float
{
    $start = hrtime(true);
    for ($iteration = 0; $iteration < 10000; ++$iteration) {
        foreach ($rows as $row) {
            $adapt($row);
        }
    }
    return (hrtime(true) - $start) / 10000 / 1000;
}
foreach ($variants as $name => $adapt) {
    timeProjections($adapt, $fixtures[$name]);
}
for ($round = 0; $round < 16; ++$round) {
    foreach ($variants as $name => $adapt) {
        $times[$name][] = timeProjections($adapt, $fixtures[$name]);
    }
    $variants = array_reverse($variants, true);
}
foreach ($times as $name => $samples) {
    sort($samples);
    printf("%s %s median %.3f us/4 projections (%.3f..%.3f)\n",
        PHP_VERSION, $name, ($samples[7] + $samples[8]) / 2, min($samples), max($samples));
}
