<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();

// Retain the comparison readers and check the selected entry against the same fixtures.
function locationMessage(string $field, ?string $step, string $flow): string
{
    $owner = $step === null ? "composition '$flow'" : "composition '$flow', step '$step'";
    return "Expected a binding list in $owner, field '$field'.";
}

// Both candidates reuse keyedLinks and its original shape check. The forward candidate
// has the validated flow id at the failure site. The unwind candidate adds it upstream.
function locationLinks(mixed $value, string $field, ?string $step, ?string $flow): array
{
    try {
        return selectedLinks($value);
    } catch (Rejected $failure) {
        if ($failure->reason !== 'binding-list-required') {
            throw $failure;
        }
        if ($flow !== null) {
            throw new Rejected($failure->reason, locationMessage($field, $step, $flow));
        }
        throw new UnlocatedCollection($field, $step);
    }
}

final class UnlocatedCollection extends \RuntimeException
{
    public function __construct(public readonly string $field, public readonly ?string $step)
    {
        parent::__construct();
    }
}

function locationStep(mixed $entry, ?string $flow): array
{
    // keyedTargetStep validates the step id before it calls its link reader.
    // Pass the field explicitly rather than inferring it from callback order.
    $step = mapFields($entry, ['id', 'inputs', 'parameters'], ['capability', 'composition', 'intent']);
    $kind = null;
    foreach (['capability', 'composition', 'intent'] as $candidate) {
        if (array_key_exists($candidate, $step)) {
            demand($kind === null, 'multiple-target-kinds');
            $kind = $candidate;
        }
    }
    demand($kind !== null, 'missing-target-kind');
    $id = identifier($step['id']);
    return [
        'id' => $id, 'kind' => $kind, 'target' => identifier($step[$kind]),
        'inputs' => locationLinks($step['inputs'], 'inputs', $id, $flow),
        'parameters' => locationLinks($step['parameters'], 'parameters', $id, $flow),
    ];
}

function locationFlow(mixed $entry, bool $forward): array
{
    $flow = mapFields($entry, ['id', 'contract', 'steps', 'outputs']);
    $id = identifier($flow['id']);
    $contract = identifier($flow['contract']);
    $catalogue = contracts();
    demand(isset($catalogue[$contract]), 'unknown-contract');
    demand(is_array($flow['steps']) && array_is_list($flow['steps']), 'step-list-required');
    demand($flow['steps'] !== [], 'steps-not-nonempty-list');
    $owner = $forward ? $id : null;
    try {
        return [
            'id' => $id, 'contract' => $contract,
            'inputs' => $catalogue[$contract]['inputs'], 'parameters' => $catalogue[$contract]['parameters'],
            'steps' => array_map(static fn ($step) => locationStep($step, $owner), $flow['steps']),
            'outputs' => locationLinks($flow['outputs'], 'outputs', null, $owner),
        ];
    } catch (UnlocatedCollection $failure) {
        throw new Rejected('binding-list-required', locationMessage($failure->field, $failure->step, $id));
    }
}

$readers = [
    'baseline' => static fn ($entry) => associativeFlow(
        $entry, static fn ($step) => keyedTargetStep($step, static fn ($value) => selectedLinks($value)),
        static fn ($value) => selectedLinks($value)
    ),
    'selected' => selectedFlow(...),
    'forward' => static fn ($flow) => locationFlow($flow, true),
    'unwind' => static fn ($flow) => locationFlow($flow, false),
];
$before = count($checks);
foreach ($readers as $mode => $reader) {
    foreach ($cases as $i => [$root, $targets, $network]) {
        check("$mode-plan-$i", static fn () =>
            integratedPlan($selected, $root, $targets, $network, 'comparison', $reader) === $plans[$i]);
    }
    foreach ([
        ['hash160', 'sha', 'inputs'], ['hash160', 'sha', 'parameters'], ['hash160', null, 'outputs'],
        ['p2pkh-address', 'encode', 'inputs'], ['native-witness-address', 'encode', 'inputs'],
    ] as [$owner, $step, $field]) {
        foreach ([null, ['bad' => 1]] as $malformed) {
            $draft = $selected;
            $i = array_search($owner, array_column($draft, 'id'), true);
            if ($step === null) {
                $draft[$i][$field] = $malformed;
            } else {
                $j = array_search($step, array_column($draft[$i]['steps'], 'id'), true);
                $draft[$i]['steps'][$j][$field] = $malformed;
            }
            $expected = $mode === 'baseline' ? 'binding-list-required' :
                "Expected a binding list in composition '$owner'" .
                ($step === null ? '' : ", step '$step'") . ", field '$field'" .
                ($mode === 'selected' ? ' (catalogue entry ' . ($i + 1) . ')' : '') . '.';
            check("$mode-$owner-$field-" . get_debug_type($malformed), static function () use ($draft, $reader, $pairTargets, $expected) {
                try {
                    integratedPlan($draft, 'pair', $pairTargets, 'synthetic', 'siblings', $reader);
                } catch (Rejected $failure) {
                    return $failure->reason === 'binding-list-required' && $failure->getMessage() === $expected;
                }
                return false;
            });
        }
    }
    $draft = $selected;
    $draft[0]['steps'][0]['inputs'] = [null];
    rejects("$mode-inner-entry", 'one-port-required', static fn () =>
        integratedPlan($draft, 'pair', $pairTargets, 'synthetic', 'siblings', $reader));
}
// The old reader knew the step position but did not pass the catalogue position to it.
function originalLocationReader(array $entry, int $index): array
{
    return associativeFlow($entry,
        static fn ($step, $flow, $position) => keyedTargetStep($step, selectedLinks(...), $flow, $position),
        selectedLinks(...), $index);
}

function wrappedLocationReader(array $entry, int $index): array
{
    try {
        return originalLocationReader($entry, $index);
    } catch (Rejected $failure) {
        if ($failure->reason !== 'missing-map-field') {
            throw $failure;
        }
        throw new Rejected($failure->reason, $failure->getMessage() . ' (catalogue entry ' . ($index + 1) . ')');
    }
}

$locations = ['original' => originalLocationReader(...), 'wrapped' => wrappedLocationReader(...), 'direct' => selectedFlow(...)];
$twins = $selected;
array_splice($twins, 1, 0, [$selected[0]]);
foreach ($locations as $mode => $reader) {
    $admit = static fn (array $source) => integratedPlan($source, 'pair', $pairTargets, 'synthetic', 'siblings', $reader);
    check("$mode-valid-plan", static fn () => $admit($selected) === $plans[7]);
    rejects("$mode-duplicate-only", 'duplicate-flow', static fn () => $admit($twins), 'entries 1 and 2');
    $badId = $selected;
    $badId[0]['steps'][1]['id'] = 42;
    rejects("$mode-invalid-step-id-only", 'non-text-field', static fn () => $admit($badId));
    foreach ([0, 1] as $faultIndex) {
        foreach (['inputs', 'parameters'] as $field) {
            foreach (['ripe', 42] as $stepId) {
                $draft = $twins;
                unset($draft[$faultIndex]['steps'][1][$field]);
                $draft[$faultIndex]['steps'][1]['id'] = $stepId;
                $expected = "Missing field: $field in composition 'hash160', step 2";
                if ($mode !== 'original') {
                    $expected .= ' (catalogue entry ' . ($faultIndex + 1) . ')';
                }
                check("compound-$mode-$field-$faultIndex-$stepId", static function () use ($admit, $draft, $expected): bool {
                    try {
                        $admit($draft);
                    } catch (Rejected $failure) {
                        return $failure->reason === 'missing-map-field' && $failure->getMessage() === $expected;
                    }
                    return false;
                });
            }
        }
    }
}
printf("PHP %s: %d location controls passed.\n", PHP_VERSION, count($checks) - $before);

if (in_array('--timing', $argv, true)) {
    $modes = array_keys($readers);
    $samples = [];
    for ($round = 0; $round <= 9; ++$round) {
        foreach ($modes as $mode) {
            $reader = $readers[$mode];
            $start = hrtime(true);
            for ($i = 0; $i < 500; ++$i) {
                integratedPlan($selected, 'pair', $pairTargets, 'synthetic', 'siblings', $reader);
            }
            if ($round > 0) {
                $samples[$mode][] = (hrtime(true) - $start) / 500000;
            }
        }
        $modes[] = array_shift($modes);
    }
    foreach ($samples as $mode => $values) {
        sort($values);
        printf("%s %.1f µs [%.1f, %.1f]\n", $mode, $values[4], $values[0], $values[8]);
    }
}

if (in_array('--catalogue-position-cost', $argv, true)) {
    $early = $selected;
    unset($early[0]['steps'][1]['inputs']);
    $late = $selected;
    unset($late[array_key_last($late)]['steps'][1]['inputs']);
    foreach (['valid' => $selected, 'early' => $early, 'late' => $late] as $case => $source) {
        $samples = [];
        for ($round = 0; $round <= 9; ++$round) {
            foreach ($locations as $mode => $reader) {
                $start = hrtime(true);
                for ($i = 0; $i < 300; ++$i) {
                    try {
                        integratedPlan($source, 'pair', $pairTargets, 'synthetic', 'siblings', $reader);
                        demand($case === 'valid', 'expected-failure');
                    } catch (Rejected $failure) {
                        demand($case !== 'valid' && $failure->reason === 'missing-map-field', 'unexpected-failure');
                    }
                }
                if ($round > 0) {
                    $samples[$mode][] = (hrtime(true) - $start) / 300000;
                }
            }
            $first = array_key_first($locations);
            $locations = array_slice($locations, 1, null, true) + [$first => $locations[$first]];
        }
        foreach ($samples as $mode => $values) {
            sort($values);
            printf("%s %s %.2f µs [%.2f, %.2f]\n", $case, $mode, $values[4], $values[0], $values[8]);
        }
    }
}
