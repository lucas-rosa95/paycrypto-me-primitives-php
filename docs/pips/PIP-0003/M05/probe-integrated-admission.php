<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();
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

function integratedPlan(array $source, string $root, array $targets, string $network): array
{
    demand(array_is_list($source), 'flows-not-list');
    $flows = [];
    foreach ($source as $flow) {
        checkLeaves($flow);
        demand(is_string($flow['id']) && $flow['id'] !== '', 'invalid-id');
        demand(!isset($flows[$flow['id']]), 'duplicate-flow');
        $flows[$flow['id']] = $flow;
    }
    return resolvePlan($flows, $root, $targets, $network);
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
    'hash160_extra_peak_php_heap_bytes' => [
        'snapshot' => extraPeak(static fn () => Snapshot::admit($flows, 'hash160', [])->view()),
        'integrated' => extraPeak(static fn () => integratedPlan($flows, 'hash160', [], 'mainnet')),
    ],
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . PHP_EOL;
