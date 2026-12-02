<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$before = count($checks);

// Experimental entries only. Both hand the same explicit values to the resolver.
function choiceListPlan(array $source, string $root, string $network, string $set, array $choices): array
{
    demand(array_is_list($choices), 'target-list-required');
    return integratedPlan($source, $root, $choices, $network, $set, selectedFlow(...));
}

function choiceRowPlan(array $source, array $row): array
{
    mapFields($row, ['root', 'network', 'set', 'targets']);
    return choiceListPlan($source, $row['root'], $row['network'], $row['set'],
        $row['targets']);
}

foreach ($cases as $i => [$root, $targets, $network]) {
    $row = ['root' => $root, 'network' => $network, 'set' => 'ordinary', 'targets' => $targets];
    check("two-entries-$i", static fn () => choiceRowPlan($selected, $row) === $plans[$i]
        && choiceListPlan($selected, $root, $network, 'ordinary', $targets) === $plans[$i]);
}
$base = ['root' => 'hash160', 'network' => 'mainnet', 'set' => 'hash'];
rejects('row-absent-choices', 'missing-map-field', static fn () => choiceRowPlan($selected, $base));
check('list-argument-required', static function () use ($selected): bool {
    try {
        choiceListPlan($selected, 'hash160', 'mainnet', 'hash');
    } catch (\ArgumentCountError) {
        return true;
    }
    return false;
});
foreach (['hash160', 'pair'] as $root) {
    $row = ['root' => $root, 'network' => 'synthetic', 'set' => 'typo', 'tragets' => $pairTargets];
    rejects("row-typo-$root", 'unknown-map-field', static fn () => choiceRowPlan($selected, $row));
    rejects("list-typo-$root", 'target-list-required', static fn () =>
        choiceListPlan($selected, $root, 'synthetic', 'typo', ['tragets' => $pairTargets]));
}

$second = $pairTargets;
[$second[0]['composition'], $second[1]['composition']] = [$second[1]['composition'], $second[0]['composition']];
$rows = [];
foreach (['first' => $pairTargets, 'second' => $second] as $set => $targets) {
    $rows[$set] = ['set' => $set, 'root' => 'pair', 'network' => 'synthetic', 'targets' => $targets];
}
$secondPlan = choiceRowPlan($selected, $rows['second']);
check('different-valid-selections', static fn () => $secondPlan !== choiceRowPlan($selected, $rows['first']));
check('separate-lookups-can-cross-sets', static fn () =>
    choiceListPlan($selected, 'pair', 'synthetic', 'first', $rows['second']['targets']) === $secondPlan);
check('row-shape-cannot-detect-misassigned-choices', static fn () =>
    choiceRowPlan($selected, array_replace($rows['first'], ['targets' => $second])) === $secondPlan);
check('same-choices-different-network-context', static fn () =>
    $cases[1][1] === $cases[4][1] && $plans[1] !== $plans[4]);
printf("PHP %s: %d choice-boundary controls passed.\n", PHP_VERSION, count($checks) - $before);
