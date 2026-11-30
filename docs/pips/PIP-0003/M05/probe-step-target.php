<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();

function keyedTargetStep(array $entry): array
{
    $step = mapFields($entry, ['id'], ['capability', 'composition', 'intent', 'inputs', 'parameters']);
    $kind = null;
    foreach (['capability', 'composition', 'intent'] as $candidate) {
        if (array_key_exists($candidate, $step)) {
            demand($kind === null, 'multiple-target-kinds');
            $kind = $candidate;
        }
    }
    demand($kind !== null, 'missing-target-kind');
    return [
        'id' => textField($step['id']), 'kind' => $kind, 'target' => textField($step[$kind]),
        'inputs' => namedLinks(array_key_exists('inputs', $step) ? $step['inputs'] : []),
        'parameters' => namedLinks(array_key_exists('parameters', $step) ? $step['parameters'] : []),
    ];
}

$count = 0;
foreach ($associative as $i => $flow) {
    foreach ($flow['steps'] as $j => $step) {
        $step[$step['kind']] = $step['target'];
        unset($step['kind'], $step['target']);
        demand(keyedTargetStep($step) === $normalized[$i]['steps'][$j], 'different-normalized-step');
        ++$count;
    }
}
foreach ([
    [[], 'missing-target-kind'],
    [['intent' => 'make-result', 'capability' => 'make-result'], 'multiple-target-kinds'],
    [['capabilty' => 'sha256'], 'unknown-map-field'],
    [['capability' => null], 'non-text-field'],
    [['capability' => 123], 'non-text-field'],
] as [$fields, $reason]) {
    rejects($reason, $reason, static fn () => keyedTargetStep(['id' => 'x'] + $fields));
}
echo PHP_VERSION, ": ", $count, " equivalent steps and 5 rejection controls passed\n";
