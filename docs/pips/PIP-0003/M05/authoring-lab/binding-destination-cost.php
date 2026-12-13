<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-choice-boundary.php';
ob_end_clean();

// Both candidates check the same authored data before assigning to a map.
function readDestinations(mixed $entries, string $flow, string $field, ?string $step, string $mode): array
{
    checkBindingList($entries, $flow, $field, $step);
    $seen = $result = [];
    foreach ($entries as $entry) {
        demand(is_array($entry) && count($entry) === 1, 'one-port-required');
        $port = identifier(array_key_first($entry));
        if ($mode === 'map') {
            demand(!isset($result[$port]), 'duplicate-binding');
            $result[$port] = selectedSource($entry[$port]);
        } else {
            if ($mode === 'set') {
                demand(!isset($seen[$port]), 'duplicate-binding');
                $seen[$port] = true;
            }
            $result[] = ['port' => $port, 'source' => selectedSource($entry[$port])];
        }
    }
    return $result;
}

// Accepts only the map produced above. Every value is a validated reference shape.
// Each occurrence still resolves the reference in its own scope.
function matchDestinations(array $map, array $required): array
{
    foreach ($map as $port => $_) {
        demand(array_key_exists($port, $required), 'unknown-binding-port');
    }
    demand(count($map) === count($required), 'missing-binding');
    return orderValidatedBindings($map, $required);
}

$operations = $readers = [];
foreach (['current', 'loop', 'set', 'map'] as $mode) {
    $read = selectedFlow(...);
    $match = links(...);
    if ($mode !== 'current') {
        $readLinks = static fn ($entries, $flow, $field, $step = null) =>
            readDestinations($entries, $flow, $field, $step, $mode);
        $read = static fn ($entry, $index) => associativeFlow($entry,
            static fn ($step, $flow, $i) => keyedTargetStep($step, $readLinks, $flow, $i, $index),
            $readLinks, $index);
        if ($mode === 'map') {
            $match = matchDestinations(...);
        }
    }
    $readers[$mode] = $read;
    $operations[$mode] = static function (array $source, array $row, ProbeOriginBuild $build = ProbeOriginBuild::Tuple)
        use ($read, $match): array {
        checkChoiceRowFields($row);
        demand(array_is_list($row['targets']), 'target-list-required');
        return integratedPlan($source, $row['root'], $row['targets'], $row['network'], $row['set'], $read, $build, $match);
    };
}

$routes = [];
foreach ($cases as $i => [$root, $targets, $network]) {
    $routes[$i] = compact('root', 'targets', 'network') + ['set' => 'ordinary'];
}

foreach ($operations as $mode => $admit) {
    foreach ($routes as $i => $row) {
        demand($admit($selected, $row) === $plans[$i], 'reference-plan');
    }
    foreach (['inputs', 'parameters', 'outputs'] as $field) {
        foreach ([false, true] as $differentSource) {
            $draft = $selected;
            $reached = $field === 'parameters' ? 1 : 0;
            if ($field === 'outputs') {
                $list =& $draft[0]['outputs'];
            } elseif ($field === 'parameters') {
                $list =& $draft[1]['steps'][4]['parameters'];
            } else {
                $list =& $draft[0]['steps'][0]['inputs'];
            }
            $port = array_key_first($list[0]);
            $list[] = $differentSource ? [$port => ['input' => 'other']] : $list[0];
            unset($list);
            foreach ([$reached, 7] as $i) {
                if (in_array($mode, ['current', 'loop'], true) && $i === 7) {
                    demand($admit($draft, $routes[7]) === $plans[7], 'baseline-unreached');
                } else {
                    rejects("$mode-$field-$i-" . (int) $differentSource, 'duplicate-binding',
                        static fn () => $admit($draft, $routes[$i]));
                }
            }
        }
    }

    // Equal cardinality with a different key challenges a count-only matcher.
    $draft = $selected;
    $draft[0]['steps'][0]['inputs'] = [['other' => ['input' => 'bytes']]];
    rejects("$mode-membership", 'unknown-binding-port', static fn () => $admit($draft, $routes[0]));
    demand($admit($draft, $routes[7]) === $plans[7], 'unreached-contract-membership');
    $draft[0]['steps'][0]['inputs'] = [];
    rejects("$mode-coverage", 'missing-binding', static fn () => $admit($draft, $routes[0]));
    $draft = $selected;
    $draft[1]['steps'][1]['inputs'] = array_reverse($draft[1]['steps'][1]['inputs']);
    demand($admit($draft, $routes[1]) === $plans[1], 'contract-order');
    $draft[0]['steps'][0]['inputs'][0]['bytes'] = ['step' => 'ripe', 'output' => 'digest'];
    rejects("$mode-forward", 'unknown-or-future-output', static fn () => $admit($draft, $routes[0]));
}

// Negative control: assigning before testing uniqueness can hide a changed export.
$pairIndex = array_search('pair', array_column($selected, 'id'), true);
demand($pairIndex !== false, 'missing-pair');
$draft = $selected;
[$left, $right] = $draft[$pairIndex]['outputs'];
$leftPort = array_key_first($left);
$rightPort = array_key_first($right);
$draft[$pairIndex]['outputs'][] = [$leftPort => $right[$rightPort]];
rejects('map-rejects-shadowed-export', 'duplicate-binding',
    static fn () => $operations['map']($draft, $routes[7]));
$unchecked = [];
foreach ($draft[$pairIndex]['outputs'] as $binding) {
    $port = array_key_first($binding);
    $unchecked[$port] = $binding;
}
$draft[$pairIndex]['outputs'] = array_values($unchecked);
$wrong = $operations['map']($draft, $routes[7]);
demand($wrong['outputs'][$leftPort] === $plans[7]['outputs'][$rightPort]
    && $wrong['outputs'][$leftPort] !== $plans[7]['outputs'][$leftPort], 'unchecked-overwrite');

// Fixed source/row fixtures are outside the timer. Keep each group alive until measured.
$addressRows = array_slice($routes, 1, 6);
$addressSource = array_slice($selected, 0, 5);
$large = $selected;
for ($i = 0; $i < 128; ++$i) {
    $extra = $selected[0];
    $extra['id'] = "extra-$i";
    $large[] = $extra;
}
foreach ([
    'read-only' => [$selected, [], 180],
    'pair' => [$selected, [$routes[7]], 180],
    'six-routes' => [$addressSource, $addressRows, 180],
    '128-unreached' => [$large, [$routes[7]], 60],
] as $workload => [$source, $rows, $samples]) {
    $operationsByMode = $times = $peaks = [];
    foreach ($operations as $name => $admit) {
        $call = static function () use ($source, $rows, $admit): array {
            $group = [];
            foreach ($rows as $row) {
                $group[] = $admit($source, $row, ProbeOriginBuild::WithNodeRecords);
            }
            return $group;
        };
        if ($workload === 'read-only') {
            $reader = $readers[$name];
            $call = static function () use ($source, $reader): array {
                $flows = [];
                foreach ($source as $index => $flow) {
                    indexFlow($flows, $reader($flow, $index));
                }
                return $flows;
            };
        }
        $operationsByMode[$name] = $call;
        $group = $call();
        if ($name === 'current') {
            $reference = $group;
        } elseif ($workload !== 'read-only') {
            demand($group == $reference, 'group-drift');
        }
        unset($group);
        memory_reset_peak_usage();
        $before = memory_get_usage(false);
        $group = $call();
        $peaks[$name] = memory_get_peak_usage(false) - $before;
        unset($group);
    }
    $order = array_keys($operations);
    for ($i = 0; $i < $samples; ++$i) {
        foreach ($order as $name) {
            $start = hrtime(true);
            $group = $operationsByMode[$name]();
            $times[$name][] = hrtime(true) - $start;
            unset($group);
        }
        $order[] = array_shift($order);
    }
    foreach ($times as $name => $observations) {
        sort($observations);
        printf("%s %s %s median_us=%.2f p95_us=%.2f peak_B=%d\n", PHP_VERSION, $workload, $name,
            $observations[intdiv($samples, 2)] / 1000, $observations[(int) ceil($samples * .95) - 1] / 1000, $peaks[$name]);
    }
}
