<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$previousChecks = count($checks);

function readInputPort(string $port, array $arguments): string
{
    demand(array_key_exists($port, $arguments), 'missing-frame-input');
    return $arguments[$port];
}

function readInputTuple(array $source, array $arguments): string
{
    demand($source[0] === 'input', 'expected-root-input');
    return readInputPort($source[1], $arguments);
}

function readInputRecord(ProbeRootInput $source, array $arguments): string
{
    return readInputPort($source->port, $arguments);
}

$tuples = ProbeOriginBuild::AtProducerWithProjections;
$records = ProbeOriginBuild::WithRootInputRecords;
$admit = static fn (array $draft, ProbeOriginBuild $build) =>
    admitSelected($draft, 'public-address', ['targets' => $cases[1][1]], 'mainnet', 'root-input', $build);
$tuplePlan = $admit($selected, $tuples);
$recordPlan = $admit($selected, $records);
$inputs = [];
foreach ($recordPlan['nodes'] as $node) {
    if (isset($node['inputs']['request'])) {
        $inputs[pathKey($node['at'])] = $node['inputs']['request'];
    }
}
$request = $inputs['["admit"]'];
check('one-request-origin-at-three-consumers', static fn () =>
    array_keys($inputs) === ['["admit"]', '["depth"]', '["result"]']
    && $request instanceof ProbeRootInput && $request->port === 'request'
    && $inputs['["depth"]'] === $request && $inputs['["result"]'] === $request);
$tuple = $tuplePlan['nodes'][0]['inputs']['request'];
foreach (['first-request', 'second-request'] as $value) {
    $arguments = ['request' => $value];
    check('reads-' . $value, static fn () =>
        readInputTuple($tuple, $arguments) === $value && readInputRecord($request, $arguments) === $value);
}

$bad = $selected;
$bad[1]['steps'][0]['inputs'][0]['request']['input'] = 'typo';
foreach ([$tuples, $records] as $build) {
    rejects('authored-typo-' . $build->name, 'unknown-source-port', static fn () => $admit($bad, $build));
}

$edited = $tuple;
$edited[1] = 'typo';
rejects('local-tuple-typo-fails-at-lookup', 'missing-frame-input', static fn () => readInputTuple($edited, $arguments));
check('local-tuple-edit-leaves-plan-intact', static fn () => $tuplePlan['nodes'][0]['inputs']['request'] === ['input', 'request']);
check('record-typo-fails-at-write', static function () use ($request): bool {
    try {
        $request->port = 'typo';
    } catch (\Error $error) {
        return str_contains($error->getMessage(), 'readonly property ' . ProbeRootInput::class . '::$port');
    }
    return false;
});

// The actual network parameter is another kind of resolved source.
$payload = array_search(['encode', 'payload'], array_column($recordPlan['nodes'], 'at'), true);
demand($payload !== false, 'missing-payload');
$parameter = $recordPlan['nodes'][$payload]['parameters']['version']->from;
rejects('tuple-reader-checks-kind', 'expected-root-input', static fn () => readInputTuple($parameter, $arguments));
check('typed-reader-rejects-parameter-at-call', static function () use ($parameter, $arguments): bool {
    try {
        readInputRecord($parameter, $arguments);
    } catch (\TypeError $error) {
        return str_contains($error->getMessage(), 'readInputRecord(): Argument #1');
    }
    return false;
});

// Resolver-only fitness: a second root input of the same fixture type.
$hash = selectedFlow($selected[0]);
$hash['inputs']['other'] = 'bytes';
$catalogue = contracts();
$catalogue['hash160']['inputs'] = $hash['inputs'];
$resolve = static fn (array $flow, ProbeOriginBuild $build) =>
    resolvePlan(['hash160' => $flow], 'hash160', [], 'synthetic', $catalogue, originBuild: $build);
$frame = ['bytes' => 'first-bytes', 'other' => 'other-bytes'];
$source = $resolve($hash, $tuples)['nodes'][0]['inputs']['bytes'];
$source[1] = 'other';
check('synthetic-local-redirect-succeeds', static fn () => readInputTuple($source, $frame) === 'other-bytes');
$hash['steps'][0]['inputs'][0]['source'] = ['input', 'other'];
check('both-preserve-existing-input-chosen-before-resolution', static fn () =>
    readInputTuple($resolve($hash, $tuples)['nodes'][0]['inputs']['bytes'], $frame) === 'other-bytes'
    && readInputRecord($resolve($hash, $records)['nodes'][0]['inputs']['bytes'], $frame) === 'other-bytes');

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
