<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();
$before = count($checks);

// Both inputs stand for already-admitted addresses in the same context.
// The synthetic contract allows either origin; no provider action is required.
$strict = contracts();
$strict['route-address'] = signature(['left' => 'address', 'right' => 'address'], [], ['address' => 'address']);
$limited = $strict;
$limited['route-address']['testEmptySteps'] = true;
$any = $limited;
foreach (array_keys($any) as $id) {
    $any[$id]['testEmptySteps'] = true;
}
$run = static fn ($flows, $root, $targets, $catalogue) =>
    resolvePlan(indexedFlows($flows), $root, $targets, 'synthetic', $catalogue);
$link = static fn ($port, $source) => ['port' => $port, 'source' => $source];
$flows = [];
foreach (['left', 'right'] as $side) {
    $flows[] = [
        'id' => $side, 'contract' => 'route-address', 'inputs' => $strict['route-address']['inputs'],
        'parameters' => [], 'steps' => [], 'outputs' => [$link('address', ['input', $side])],
    ];
}
$parent = $flows[0];
$parent['id'] = 'parent';
$parent['steps'] = [[
    'id' => 'pick', 'kind' => 'intent', 'target' => 'route-address',
    'inputs' => [$link('left', ['input', 'left']), $link('right', ['input', 'right'])], 'parameters' => [],
]];
$parent['outputs'] = [$link('address', ['output', 'pick', 'address'])];
$flows[] = $parent;
rejects('strict-empty', 'steps-not-nonempty-list', static fn () => $run($flows, 'left', [], $strict));
foreach (['left', 'right'] as $side) {
    $expected = ['nodes' => [], 'outputs' => ['address' => ['input', $side]]];
    check("direct-$side", static fn () => $run($flows, $side, [], $limited) === $expected);
    $choice = [['at' => ['pick'], 'composition' => $side]];
    check("selected-$side", static fn () => $run($flows, 'parent', $choice, $limited) === $expected);
}
rejects('missing-selection', 'missing-occurrence-binding', static fn () => $run($flows, 'parent', [], $limited));
rejects('cyclic-selection', 'composition-cycle', static fn () =>
    $run($flows, 'parent', [['at' => ['pick'], 'composition' => 'parent']], $limited));
foreach ([
    'missing-binding' => [],
    'unknown-source-port' => [$link('address', ['input', 'other'])],
    'unknown-or-future-output' => [$link('address', ['output', 'missing', 'address'])],
] as $reason => $exports) {
    $invalid = $flows;
    $invalid[0]['outputs'] = $exports;
    rejects($reason, $reason, static fn () => $run($invalid, 'left', [], $limited));
}

// The structural resolver does not establish HASH160 lineage, even with real steps present.
$hash = fromAssociative([$associative[0]]);
$hash[0]['outputs'] = [$link('digest', ['input', 'bytes'])];
check('nonempty-ignored-work', static function () use ($run, $hash, $strict): bool {
    $plan = $run($hash, 'hash160', [], $strict);
    return count($plan['nodes']) === 2 && $plan['outputs']['digest'] === ['input', 'bytes'];
});
$hash[0]['steps'] = [];
rejects('limited-false-hash', 'steps-not-nonempty-list', static fn () => $run($hash, 'hash160', [], $limited));
check('broad-false-hash', static fn () =>
    $run($hash, 'hash160', [], $any) === ['nodes' => [], 'outputs' => ['digest' => ['input', 'bytes']]]);
$draft = $associative[0];
$draft['steps'] = [];
rejects('empty-steps-at-source-admission', 'steps-not-nonempty-list', static fn () => fromAssociative([$draft]));
unset($draft['steps']);
rejects('omission-distinct-from-empty', 'missing-map-field', static fn () => fromAssociative([$draft]));
echo PHP_VERSION, ': ', count($checks) - $before, " zero-step controls passed\n";
