<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();
require_once __DIR__ . '/authoring-lab/selected-fields.php';
$prerequisites = count($checks);

// Validate the same normalized leaf domain as scalarSnapshot without rebuilding arrays.
function checkLeaves(array $values): void
{
    foreach ($values as $value) {
        if (is_array($value)) {
            checkLeaves($value);
        } else {
            demand(is_string($value), 'non-data-leaf');
        }
    }
}

function integratedPlan(
    array $source, string $root, array $targets, string $network,
    string $declaration = 'standalone', ?callable $readFlow = null,
    ProbeOriginBuild $originBuild = ProbeOriginBuild::Tuple,
    ?callable $matchBindings = null,
): array
{
    identifier($declaration);
    demand(array_is_list($source), 'flows-not-list');
    $flows = [];
    foreach ($source as $entryIndex => $flow) {
        if ($readFlow === null) {
            checkLeaves($flow);
        } else {
            $flow = $readFlow($flow, $entryIndex);
        }
        indexFlow($flows, $flow);
    }
    return resolvePlan($flows, $root, $targets, $network, declaration: $declaration, originBuild: $originBuild, matchBindings: $matchBindings);
}

foreach (['associative' => fromAssociative($associative), 'named' => fromNamedRecords($named)] as $form => $flows) {
    foreach ($cases as $index => [$root, $targets, $network]) {
        $expected = Snapshot::admit($flows, $root, $targets, $network)->view();
        check("$form-case-$index", static fn () => integratedPlan($flows, $root, $targets, $network) === $expected);
    }
}

// Inject aliases *after* normalization so the adapters cannot mask an alias leak.
$flows = fromAssociative($associative);
$ids = array_column($flows, 'id');
$pairIndex = array_search('pair', $ids, true);
$target = 'sha256';
$id = 'sha';
$ref = ['input', 'bytes'];
$flows[0]['steps'][0]['target'] =& $target;
$flows[0]['steps'][0]['id'] =& $id;
$flows[0]['steps'][0]['inputs'][0]['source'] =& $ref;
$expected = Snapshot::admit($flows, 'hash160', [])->view();
$actual = integratedPlan($flows, 'hash160', [], 'mainnet');
$target = $id = 'changed';
$ref[1] = 'changed';
check('resolved-values-detached', static fn () => $actual === $expected);
$edited = $actual;
$edited['nodes'][0]['at'][0] = 'changed';
check('view-edit-isolated', static fn () => $actual === $expected);

$flows = fromAssociative($associative);
foreach ([0, $pairIndex] as $index) {
    $bad = $flows;
    $bad[$index]['steps'][0]['inputs'][0]['source'][1] = new \stdClass();
    rejects("snapshot-invalid-leaf-$index", 'non-data-leaf', static fn () => Snapshot::admit($bad, 'hash160', []));
    rejects("integrated-invalid-leaf-$index", 'non-data-leaf', static fn () => integratedPlan($bad, 'hash160', [], 'mainnet'));
}
// Skipping the check would silently accept the invalid leaf outside the selected root.
check('unchecked-index-misses-unused-invalid-leaf', static fn () =>
    resolvePlan(indexedFlows($bad), 'hash160', [], 'mainnet') === $expected);

// Combining validation and indexing changes which of two faults is reported first.
$bad[1]['id'] = $bad[0]['id'];
rejects('snapshot-multiple-faults', 'non-data-leaf', static fn () => Snapshot::admit($bad, 'hash160', []));
rejects('integrated-multiple-faults', 'duplicate-flow', static fn () => integratedPlan($bad, 'hash160', [], 'mainnet'));

function selectedSource(mixed $source): array
{
    demand(is_array($source), 'reference-map-required');
    if (array_key_exists('from', $source) || array_key_exists('field', $source)) {
        return groupedProjection($source);
    }
    return projectionOrigin($source);
}

function selectedLinks(
    mixed $entries, ?string $flow = null, ?string $field = null, ?string $step = null,
    ?int $catalogueIndex = null,
): array {
    return keyedLinks($entries, selectedSource(...), $flow, $field, $step, $catalogueIndex);
}

function selectedFlow(mixed $entry, ?int $entryIndex = null): array
{
    return associativeFlow(
        $entry,
        static fn ($step, $flow, $index) => keyedTargetStep($step, selectedLinks(...), $flow, $index, $entryIndex),
        selectedLinks(...),
        $entryIndex
    );
}

function admitSelected(
    array $source, string $root, array $choices, string $network, string $set,
    ProbeOriginBuild $originBuild = ProbeOriginBuild::Tuple,
): array {
    return integratedPlan($source, $root, fixtureTargets($choices), $network, $set, selectedFlow(...), $originBuild);
}

$selected = require __DIR__ . '/authoring-lab/selected.php';
foreach ($cases as $index => [$root, $targets, $network]) {
    $plan = admitSelected($selected, $root, ['targets' => $targets], $network, 'comparison');
    check("selected-case-$index", static fn () => $plan === $plans[$index]);
}
$hash = admitSelected($selected, 'hash160', ['targets' => []], 'mainnet', 'hash');
check('ripe-consumes-sha-and-exports-digest', static fn () =>
    $hash['nodes'][1]['inputs']['bytes'] === ['output', ['sha'], 'digest']
    && $hash['outputs']['digest'] === ['output', ['ripe'], 'digest']);
$address = admitSelected($selected, 'public-address', ['targets' => $cases[1][1]], 'mainnet', 'address');
$shaIndex = array_search(['keyhash', 'sha'], array_column($address['nodes'], 'at'), true);
check('hash-consumes-projected-public-key', static fn () => $shaIndex !== false
    && $address['nodes'][$shaIndex]['inputs']['bytes'] === ['field', ['output', ['derive'], 'node'], 'publicKey']);
$admitPair = static fn ($choices, $set) => admitSelected($selected, 'pair', ['targets' => $choices], 'synthetic', $set);
$pair = $admitPair($pairTargets, 'siblings');
check('independent-terminal-selections', static fn () =>
    array_column($pair['nodes'], 'at') === [['left', 'end', 'emit'], ['right', 'end', 'emit']]
    && array_column($pair['nodes'], 'capability') === ['make-result', 'second-result-fixture']);
checkBindingLocations($pairTargets, $admitPair);
foreach (['at', 'composition'] as $field) {
    $badChoices = $pairTargets;
    unset($badChoices[1][$field]);
    rejects("missing-choice-$field", 'missing-map-field', static fn () => $admitPair($badChoices, 'siblings'));
}
$badChoices = $pairTargets;
$badChoices[1]['compositon'] = 'result-a';
rejects('unknown-choice-field', 'unknown-map-field', static fn () => $admitPair($badChoices, 'siblings'));
$badChoices = $pairTargets;
$badChoices[1]['at'][1] = chr(255);
rejects('fixture-unencodable-path', 'invalid-identifier', static fn () => $admitPair($badChoices, 'siblings'));

foreach (['p2pkh-address', 'nested-witness-address'] as $owner) {
    $draft = $selected;
    $index = array_search($owner, array_column($draft, 'id'), true);
    demand($index !== false && $draft[$index]['contract'] === 'key-hash-address', 'expected-shared-contract');
    unset($draft[$index]['id']);
    rejects("missing-composition-id-$owner", 'missing-map-field',
        static fn () => admitSelected($draft, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings'),
        'Missing field: id in composition entry ' . ($index + 1));
}
foreach ([0, 1] as $index) {
    $draft = $selected;
    unset($draft[0]['steps'][$index]['id']);
    rejects(
        "missing-step-id-$index",
        'missing-map-field',
        static fn () => admitSelected($draft, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings'),
        "Missing field: id in composition 'hash160', step " . ($index + 1)
    );
}

// The same sibling ID collision blocks both roots before either is expanded.
$draft = $selected;
$draft[0]['steps'][1]['id'] = 'sha';
foreach ([['hash160', [], 'mainnet'], ['pair', $pairTargets, 'synthetic']] as [$root, $choices, $network]) {
    rejects("duplicate-sibling-step-$root", 'duplicate-step', static fn () =>
        admitSelected($draft, $root, ['targets' => $choices], $network, 'siblings'),
        "Duplicate step id 'sha' in composition 'hash160', step 2 (catalogue entry 1).");
}

// Shape errors in HASH160 fail even when admission selects an unrelated root.
$admitOtherRoot = static fn ($source) => admitSelected($source, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings');
foreach (['inputs', 'parameters', 'outputs'] as $field) {
    $bad = $selected;
    if ($field === 'outputs') {
        $record =& $bad[0];
    } else {
        $record =& $bad[0]['steps'][0];
    }
    $original = $record[$field];
    unset($record[$field]);
    $location = $field === 'outputs' ? 'composition entry 1' : "composition 'hash160', step 1";
    rejects("absent-$field", 'missing-map-field', static fn () => $admitOtherRoot($bad), "Missing field: $field in $location");
    $record[$field . 'x'] = $original;
    rejects("misspelled-$field", 'unknown-map-field', static fn () => $admitOtherRoot($bad));
    $record[$field] = [];
    rejects("extra-field-alongside-$field", 'unknown-map-field', static fn () => $admitOtherRoot($bad));
    unset($record[$field . 'x']);
    $record[$field] = null;
    $owner = $field === 'outputs' ? "composition 'hash160'" : "composition 'hash160', step 'sha'";
    rejects("null-$field", 'binding-list-required', static fn () => $admitOtherRoot($bad), "$owner, field '$field'");
    unset($record);
}
foreach (['inputs', 'parameters'] as $field) {
    $draft = $selected;
    unset($draft[0]['steps'][1][$field]);
    $expected = "Missing field: $field in composition 'hash160', step 2";
    rejects("absent-$field-ripe", 'missing-map-field', static fn () => $admitOtherRoot($draft), $expected);
    $draft[0]['steps'][1]['id'] = 42;
    rejects("absent-$field-invalid-step-id", 'missing-map-field', static fn () => $admitOtherRoot($draft), $expected);
}
$draft = $selected;
unset($draft[1]['outputs']);
$draft[1]['id'] = 42;
rejects('absent-outputs-invalid-composition-id', 'missing-map-field', static fn () => $admitOtherRoot($draft),
    'Missing field: outputs in composition entry 2');
foreach (['hash160', 'pair'] as $root) {
    foreach ([
        'absent' => [[], 'missing-map-field'],
        'misspelled' => [['tragets' => $pairTargets], 'unknown-map-field'],
        'extra' => [['targets' => [], 'tragets' => $pairTargets], 'unknown-map-field'],
        'null' => [['targets' => null], 'target-list-required'],
    ] as $label => [$row, $reason]) {
        rejects(
            "choices-$label-$root",
            $reason,
            static fn () => admitSelected($selected, $root, $row, 'synthetic', 'choices'),
            array_key_exists('tragets', $row) ? 'tragets' : null
        );
    }
}
foreach (['inputs', 'outputs', 'parameters'] as $field) {
    $draft = $selected;
    if ($field === 'outputs') {
        $draft[0]['outputs'] = [];
    } elseif ($field === 'inputs') {
        $draft[0]['steps'][0]['inputs'] = [];
    } else {
        $draft[1]['steps'][4]['parameters'] = [];
    }
    [$root, $targets, $network] = $cases[$field === 'parameters' ? 1 : 0];
    rejects("required-port-empty-$field", 'missing-binding', static fn () =>
        admitSelected($draft, $root, ['targets' => $targets], $network, 'choices'));
}
rejects('required-choices-empty', 'missing-occurrence-binding', static fn () => $admitPair([], 'siblings'));

// Shape admission indexes all flows. Resource resolution visits the selected closure.
$badSource = $selected;
$badSource[0]['steps'][0]['capability'] = 'unknown-capability-fixture';
check('unreached-unknown-capability', static fn () =>
    admitSelected($badSource, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings') === $pair);
rejects('reached-unknown-capability', 'unknown-capability', static fn () =>
    admitSelected($badSource, 'hash160', ['targets' => []], 'mainnet', 'hash'));

function extraPeak(callable $admit): int
{
    memory_reset_peak_usage();
    $start = memory_get_usage(false);
    $plan = $admit();
    return memory_get_peak_usage(false) - $start;
}

echo json_encode([
    'php' => PHP_VERSION, 'prerequisites' => $prerequisites,
    'passed' => array_slice($checks, $prerequisites),
    'historical_adapter_included_extra_peak_bytes' => [
        'snapshot' => extraPeak(static fn () => Snapshot::admit(fromAssociative($associative), 'hash160', [])->view()),
        'integrated' => extraPeak(static fn () => integratedPlan(fromAssociative($associative), 'hash160', [], 'mainnet')),
    ],
    'hash160_extra_peak_php_heap_bytes' => [
        'snapshot' => extraPeak(static fn () => Snapshot::admit($flows, 'hash160', [])->view()),
        'integrated' => extraPeak(static fn () => integratedPlan($flows, 'hash160', [], 'mainnet')),
    ],
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . PHP_EOL;
