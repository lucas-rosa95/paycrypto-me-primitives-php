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
): array
{
    demand(array_is_list($source), 'flows-not-list');
    $flows = [];
    foreach ($source as $flow) {
        if ($readFlow === null) {
            checkLeaves($flow);
        } else {
            $flow = $readFlow($flow);
        }
        indexFlow($flows, $flow);
    }
    return resolvePlan($flows, $root, $targets, $network, declaration: $declaration);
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

function selectedLinks(mixed $entries): array
{
    return keyedLinks($entries, selectedSource(...));
}

function selectedFlow(mixed $entry): array
{
    return associativeFlow($entry, static fn ($step) => keyedTargetStep($step, selectedLinks(...)), selectedLinks(...));
}

function admitSelected(array $source, string $root, array $choices, string $network, string $set): array
{
    return integratedPlan($source, $root, fixtureTargets($choices), $network, $set, selectedFlow(...));
}

$selected = require __DIR__ . '/authoring-lab/selected.php';
foreach ($cases as $index => [$root, $targets, $network]) {
    $plan = admitSelected($selected, $root, ['targets' => $targets], $network, 'comparison');
    check("selected-case-$index", static fn () => $plan === $plans[$index]);
}
$hash = admitSelected($selected, 'hash160', [], 'mainnet', 'hash');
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
rejects('fixture-unencodable-path', 'invalid-occurrence-path', static fn () => $admitPair($badChoices, 'siblings'));

// Shape admission indexes all flows. Resource resolution visits the selected closure.
$badSource = $selected;
$badSource[0]['steps'][0]['capability'] = 'unknown-capability-fixture';
check('unreached-unknown-capability', static fn () =>
    admitSelected($badSource, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings') === $pair);
rejects('reached-unknown-capability', 'unknown-capability', static fn () =>
    admitSelected($badSource, 'hash160', [], 'mainnet', 'hash'));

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
