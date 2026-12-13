<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-choice-boundary.php';
ob_end_clean();
$before = count($checks);
$admit = static fn (array $source) => choiceRowPlan($source, $rows['first']);

// Apply the current requirements independently at every authored position,
// including declarations that the selected pair will never expand.
foreach ($selected as $i => $flow) {
    foreach (['id', 'contract', 'steps', 'outputs'] as $field) {
        $draft = $selected;
        unset($draft[$i][$field]);
        rejects("flow-$i-absent-$field", 'missing-map-field', static fn () => $admit($draft),
            "Missing field: $field in composition entry " . ($i + 1));
    }
    $draft = $selected;
    $draft[$i]['unknown'] = [];
    rejects("flow-$i-unknown", 'unknown-map-field', static fn () => $admit($draft));
    foreach ($flow['steps'] as $j => $step) {
        $prefix = "flow-$i-step-$j";
        foreach (['id', 'inputs', 'parameters'] as $field) {
            $draft = $selected;
            unset($draft[$i]['steps'][$j][$field]);
            rejects("$prefix-absent-$field", 'missing-map-field', static fn () => $admit($draft),
                "Missing field: $field in composition '{$flow['id']}', step " . ($j + 1) . ' (catalogue entry ' . ($i + 1) . ')');
        }
        foreach (['inputs', 'parameters'] as $field) {
            $draft = $selected;
            $draft[$i]['steps'][$j][$field] = null;
            rejects("$prefix-null-$field", 'binding-list-required', static fn () => $admit($draft),
                "composition '{$flow['id']}', step '{$step['id']}', field '$field'");
        }
        $draft = $selected;
        $draft[$i]['steps'][$j]['unknown'] = [];
        rejects("$prefix-unknown", 'unknown-map-field', static fn () => $admit($draft));
        $draft = $selected;
        $target = array_intersect(['capability', 'composition', 'intent'], array_keys($step));
        demand(count($target) === 1, 'invalid-positive-target');
        unset($draft[$i]['steps'][$j][reset($target)]);
        rejects("$prefix-missing-target", 'missing-target-kind', static fn () => $admit($draft));
    }
    // Replace every actual source reference, including exports, independently.
    foreach ($flow['outputs'] as $k => $binding) {
        $draft = $selected;
        $draft[$i]['outputs'][$k][array_key_first($binding)] = null;
        rejects("flow-$i-export-$k-source", 'reference-map-required', static fn () => $admit($draft));
    }
    foreach ($flow['steps'] as $j => $step) {
        foreach (['inputs', 'parameters'] as $field) {
            foreach ($step[$field] as $k => $binding) {
                $draft = $selected;
                $draft[$i]['steps'][$j][$field][$k][array_key_first($binding)] = null;
                rejects("flow-$i-step-$j-$field-$k-source", 'reference-map-required', static fn () => $admit($draft));
            }
        }
    }
    $draft = $selected;
    $draft[$i]['outputs'] = null;
    rejects("flow-$i-null-outputs", 'binding-list-required', static fn () => $admit($draft),
        "composition '{$flow['id']}', field 'outputs'");
}
// Vary only the malformed projection. Even selecting the unrelated pair reads its fields.
foreach ([
    [['from' => ['input' => 'bytes']], 'missing-map-field', 'Missing field: field'],
    [['from' => ['input' => 'bytes'], 'field' => 'publicKey', 'typo' => 'x'], 'unknown-map-field', 'Unknown field: typo'],
    [['frmo' => ['input' => 'bytes'], 'field' => 'publicKey'], 'unknown-map-field', 'Unknown field: frmo'],
] as [$projection, $reason, $message]) {
    $draft = $selected;
    $draft[1]['steps'][3]['inputs'][0]['bytes'] = $projection;
    rejects("projection-$message", $reason, static fn () => $admit($draft), $message);
}

$twins = $selected;
array_splice($twins, 1, 0, [$selected[0]]);
foreach ([0, 1] as $i) {
    $location = ' (catalogue entry ' . ($i + 1) . ')';
    foreach (['inputs', 'parameters', 'outputs'] as $field) {
        $draft = $twins;
        if ($field === 'outputs') {
            $draft[$i]['outputs'] = null;
        } else {
            $draft[$i]['steps'][0][$field] = null;
        }
        rejects("twins-$i-null-$field", 'binding-list-required', static fn () => $admit($draft), "field '$field'$location");
    }
    $draft = $twins;
    $draft[$i]['steps'][1]['id'] = 'sha';
    rejects("twins-$i-sibling", 'duplicate-step', static fn () => $admit($draft), "step 2$location");
}
printf("PHP %s: %d catalogue mutation controls passed.\n", PHP_VERSION, count($checks) - $before);
