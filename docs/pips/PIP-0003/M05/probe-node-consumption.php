<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-capability-node.php';
ob_end_clean();
$previousChecks = count($checks);

// Four symbolic operations only. A result is observable through the declared export.
function nodeFixtureRead(ProbeRootInput|ProbeOutputOrigin $source, array $arguments, array $outputs): string
{
    return $source instanceof ProbeRootInput
        ? $arguments[$source->port]
        : $outputs[pathKey($source->path)][$source->port];
}

function nodeFixtureCall(string $capability, array $inputs, array $arguments, array $outputs): array
{
    if ($capability === 'make-result' || $capability === 'second-result-fixture') {
        return ['result' => readResultTarget($capability) . '(' . nodeFixtureRead($inputs['address'], $arguments, $outputs) . ')'];
    }
    demand(in_array($capability, ['sha256', 'ripemd160'], true), 'unexpected-fixture-operation');
    return ['digest' => $capability . '(' . nodeFixtureRead($inputs['bytes'], $arguments, $outputs) . ')'];
}

// Candidate internal dispatch boundary. Invocation data is separate from wiring.
function callAdmittedNode(ProbeCapabilityNode $node, array $arguments, array $outputs): array
{
    return nodeFixtureCall($node->capability, $node->inputs, $arguments, $outputs);
}

function nodeFixtureResult(array $plan, array $arguments): array
{
    $outputs = [];
    foreach ($plan['nodes'] as $node) {
        if ($node instanceof ProbeCapabilityNode) {
            $outputs[pathKey($node->at)] = callAdmittedNode($node, $arguments, $outputs);
        } else {
            $outputs[pathKey($node['at'])] = nodeFixtureCall($node['capability'], $node['inputs'], $arguments, $outputs);
        }
    }
    return array_map(static fn ($origin) => nodeFixtureRead($origin, $arguments, $outputs), $plan['outputs']);
}

$swapped = $pairTargets;
[$swapped[0]['composition'], $swapped[1]['composition']] = [$swapped[1]['composition'], $swapped[0]['composition']];
$same = $pairTargets;
$same[1]['composition'] = $same[0]['composition'];
$ab = ['first' => 'first-result(A)', 'second' => 'second-result(A)'];
$ba = ['first' => $ab['second'], 'second' => $ab['first']];
foreach ([ProbeOriginBuild::WithRootParameterRecords, ProbeOriginBuild::WithNodeRecords] as $mode) {
    $admitPair = static fn (array $choices) =>
        admitSelected($selected, 'pair', ['targets' => $choices], 'synthetic', 'sibling-test', $mode);
    foreach ([
        'original' => [$pairTargets, $ab],
        'reordered' => [array_reverse($pairTargets), $ab],
        'swapped' => [$swapped, $ba],
        'same' => [$same, ['first' => $ab['first'], 'second' => $ab['first']]],
    ] as $name => [$choices, $expected]) {
        $plan = $admitPair($choices);
        check("$mode->name-$name-export-paths-and-values", static fn () =>
            $plan['outputs']['first']->path === ['left', 'end', 'emit']
            && $plan['outputs']['second']->path === ['right', 'end', 'emit']
            && nodeFixtureResult($plan, ['address' => 'A']) === $expected);
    }
    rejects("$mode->name-missing-sibling", 'missing-occurrence-binding', static fn () => $admitPair([$pairTargets[0]]));
    $pair = $admitPair($pairTargets);
    $bound = static fn (string $address) => nodeFixtureResult($pair, ['address' => $address]);
    if ($mode === ProbeOriginBuild::WithRootParameterRecords) {
        $copy = $pair;
        $copy['nodes'][0]['capability'] = $copy['nodes'][1]['capability'];
        check('edited-array-reader-can-change-export-bound-reader-still-original', static fn () =>
            nodeFixtureResult($copy, ['address' => 'A']) === ['first' => $ab['second'], 'second' => $ab['second']]
            && $bound('A') === $ab);
    }
}

$plan = admitSelected($selected, 'hash160', ['targets' => []], 'synthetic', 'copy-test', ProbeOriginBuild::WithNodeRecords);
$invoke = static fn (string $bytes) => nodeFixtureResult($plan, ['bytes' => $bytes])['digest'];
[$sha, $ripe] = $plan['nodes'];
$inputs = $ripe->inputs;
$inputs['bytes'] = $sha->inputs['bytes'];
check('editing-an-extracted-map-cannot-change-bound-invocation', static fn () =>
    $invoke('A') === 'ripemd160(sha256(A))' && $invoke('B') === 'ripemd160(sha256(B))');

// Model an internal reader explicitly handing its edited copy to the consuming operation.
$arguments = ['bytes' => 'A'];
$frame = [pathKey($sha->at) => nodeFixtureCall($sha->capability, $sha->inputs, $arguments, [])];
check('typed-node-reader-rejects-loose-map-at-call', static function () use ($inputs, $arguments, $frame): bool {
    try {
        callAdmittedNode($inputs, $arguments, $frame);
    } catch (\TypeError $error) {
        return str_contains($error->getMessage(), 'callAdmittedNode(): Argument #1');
    }
    return false;
});
$frame[pathKey($ripe->at)] = nodeFixtureCall($ripe->capability, $inputs, $arguments, $frame);
check('internal-reader-feeding-copy-redirects-export', static fn () =>
    nodeFixtureRead($plan['outputs']['digest'], $arguments, $frame) === 'ripemd160(A)'
    && $invoke('A') === 'ripemd160(sha256(A))');

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
