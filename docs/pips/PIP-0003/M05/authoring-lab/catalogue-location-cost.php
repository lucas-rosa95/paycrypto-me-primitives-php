<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-binding-location.php';
ob_end_clean();

// Compare one catch around catalogue reading with one catch per declaration.
// This candidate models only the selected associative reader and tuple plan.
function locateAtCatalogue(array $source, string $root, array $choices, string $network, string $set): array
{
    identifier($set);
    demand(array_is_list($source), 'flows-not-list');
    $flows = [];
    try {
        foreach ($source as $index => $entry) {
            $flow = originalLocationReader($entry, $index);
            indexFlow($flows, $flow);
        }
    } catch (Rejected $failure) {
        if ($failure->reason !== 'missing-map-field') {
            throw $failure;
        }
        throw new Rejected($failure->reason, $failure->getMessage() . ' (catalogue entry ' . ($index + 1) . ')');
    }
    return resolvePlan($flows, $root, $choices, $network, declaration: $set);
}

$operations = ['catalogue-catch' => locateAtCatalogue(...)];
foreach ($locations as $mode => $reader) {
    $operations[$mode] = static fn ($source, $root, $choices, $network, $set) =>
        integratedPlan($source, $root, $choices, $network, $set, $reader);
}
foreach ($operations as $run) {
    foreach ($cases as $i => [$root, $choices, $network]) {
        demand($run($selected, $root, $choices, $network, 'scope') === $plans[$i], 'control-plan');
    }
}

// A broad catch also observes missing fields that already have the outer ordinal.
$missingExport = $selected;
unset($missingExport[0]['outputs']);
foreach ($operations as $mode => $run) {
    try {
        $run($missingExport, 'hash160', [], 'mainnet', 'scope');
        throw new \LogicException('Expected missing outputs');
    } catch (Rejected $failure) {
        $expected = 'Missing field: outputs in composition entry 1';
        if ($mode === 'wrapped' || $mode === 'catalogue-catch') {
            $expected .= ' (catalogue entry 1)';
        }
        demand($failure->reason === 'missing-map-field' && $failure->getMessage() === $expected, 'wrong-export-location');
    }
}

// Same 512 added steps. Vary declaration count independently from step count.
$many = $selected;
for ($i = 0; $i < 256; ++$i) {
    $many[] = ['id' => "fixture-$i"] + $selected[0];
}
$wide = $selected;
$entry = $selected[0];
$entry['id'] = 'wide-fixture';
for ($i = 2; $i < 512; ++$i) {
    $entry['steps'][] = ['id' => "step-$i"] + $selected[0]['steps'][0];
}
$wide[] = $entry;

foreach (['many' => $many, 'wide' => $wide] as $shape => $source) {
    $last = array_key_last($source);
    $step = array_key_last($source[$last]['steps']);
    // Install an earlier twin without changing which root is selected.
    $twins = $source;
    array_splice($twins, 1, 0, [$source[$last]]);
    $lastTwin = array_key_last($twins);
    foreach ([1, $lastTwin] as $broken) {
        $draft = $twins;
        unset($draft[$broken]['steps'][$step]['parameters']);
        foreach (['direct', 'wrapped', 'catalogue-catch'] as $mode) {
            $run = $operations[$mode];
            try {
                $run($draft, 'hash160', [], 'mainnet', 'scope');
                throw new \LogicException('Expected an incomplete step');
            } catch (Rejected $failure) {
                demand($failure->reason === 'missing-map-field', 'wrong-reason');
                // Parse only to verify that the displayed coordinates locate the fault.
                // Message syntax is not a public interface.
                demand(preg_match("/step (\\d+) \\(catalogue entry (\\d+)\\)$/D", $failure->getMessage(), $match) === 1, 'no-location');
                $at = (int) $match[2] - 1;
                $local = (int) $match[1] - 1;
                demand($at === $broken && $local === $step && !array_key_exists('parameters', $draft[$at]['steps'][$local]), 'wrong-location');
                $repaired = $draft;
                $repaired[$at]['steps'][$local]['parameters'] = $twins[$at]['steps'][$local]['parameters'];
                rejects("repair-$shape-$mode-$broken", 'duplicate-flow',
                    static fn () => $run($repaired, 'hash160', [], 'mainnet', 'scope'), 'entries 2 and ' . ($lastTwin + 1));
                $repaired[1]['id'] = 'renamed-twin';
                demand($run($repaired, 'hash160', [], 'mainnet', 'scope') === $plans[0], 'repair-plan-drift');
            }
        }
    }

    $late = $source;
    unset($late[$last]['steps'][$step]['parameters']);
    foreach (['valid' => $source, 'late' => $late] as $case => $data) {
        $samples = [];
        for ($round = 0; $round <= 8; ++$round) {
            foreach ($operations as $mode => $run) {
                $start = hrtime(true);
                for ($n = 0; $n < 5; ++$n) {
                    try {
                        $plan = $run($data, 'hash160', [], 'mainnet', 'scope');
                        demand($case === 'valid' && $plan === $plans[0], 'unexpected-plan');
                    } catch (Rejected $failure) {
                        demand($case === 'late' && $failure->reason === 'missing-map-field', 'unexpected-rejection');
                    }
                }
                if ($round > 0) {
                    $samples[$mode][] = (hrtime(true) - $start) / 5000;
                }
            }
            $first = array_key_first($operations);
            $operations = array_slice($operations, 1, null, true) + [$first => $operations[$first]];
        }
        foreach ($samples as $mode => $values) {
            sort($values);
            printf("%s %s %s %.2f us [%.2f, %.2f]\n", $shape, $case, $mode, ($values[3] + $values[4]) / 2, $values[0], $values[7]);
        }
    }
}
