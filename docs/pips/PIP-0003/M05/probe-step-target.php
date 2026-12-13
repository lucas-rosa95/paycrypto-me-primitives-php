<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();

require_once __DIR__ . '/authoring-lab/selected-fields.php';

$count = 0;
foreach ($associative as $i => $flow) {
    foreach ($flow['steps'] as $j => $step) {
        // The comparison source predates explicit empty collections.
        $step += ['inputs' => [], 'parameters' => []];
        $step[$step['kind']] = $step['target'];
        unset($step['kind'], $step['target']);
        demand(keyedTargetStep($step, namedLinks(...)) === $normalized[$i]['steps'][$j], 'different-normalized-step');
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
    rejects($reason, $reason, static fn () => keyedTargetStep(['id' => 'x', 'inputs' => [], 'parameters' => []] + $fields, namedLinks(...)));
}
echo PHP_VERSION, ": ", $count, " equivalent steps and 5 rejection controls passed\n";
