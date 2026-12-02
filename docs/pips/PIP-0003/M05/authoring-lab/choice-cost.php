<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-choice-boundary.php';
ob_end_clean();

// Replace only integratedPlan with a cheap observation of all four arguments.
function observeList(string $root, string $network, string $set, array $targets): array
{
    demand(array_is_list($targets), 'target-list-required');
    return [$root, $network, $set, $targets];
}

function observeRow(array $row): array
{
    mapFields($row, ['root', 'network', 'set', 'targets']);
    return observeList($row['root'], $row['network'], $row['set'], $row['targets']);
}

$row = $rows['second'];
['root' => $root, 'network' => $network, 'set' => $set, 'targets' => $targets] = $row;
$groups = [
    'boundary' => [
        'direct' => static fn () => observeList($root, $network, $set, $targets),
        'existing' => static fn () => observeRow($row),
        'assembled' => static fn () => observeRow(['root' => $root, 'network' => $network, 'set' => $set, 'targets' => $targets]),
    ],
    'admission' => [
        'direct' => static fn () => choiceListPlan($selected, $root, $network, $set, $targets),
        'existing' => static fn () => choiceRowPlan($selected, $row),
        'assembled' => static fn () => choiceRowPlan($selected, ['root' => $root, 'network' => $network, 'set' => $set, 'targets' => $targets]),
    ],
];

foreach ($groups as $group => $runners) {
    $expected = $group === 'boundary' ? [$root, $network, $set, $targets] : $secondPlan;
    foreach ($runners as $run) {
        demand($run() === $expected, 'benchmark-result-mismatch');
    }
    $iterations = $group === 'boundary' ? 50000 : 500;
    $names = array_keys($runners);
    $samples = [];
    for ($round = 0; $round <= 9; ++$round) {
        foreach ($names as $name) {
            $run = $runners[$name];
            $start = hrtime(true);
            for ($i = 0; $i < $iterations; ++$i) {
                $run();
            }
            $elapsed = hrtime(true) - $start;
            if ($round > 0) {
                $samples[$name][] = $elapsed / $iterations;
            }
        }
        $names[] = array_shift($names);
    }
    foreach ($samples as $name => $values) {
        sort($values);
        printf("%s %s %s %.0f ns median [%.0f, %.0f]\n", PHP_VERSION, $group, $name, $values[4], $values[0], $values[8]);
    }
}
