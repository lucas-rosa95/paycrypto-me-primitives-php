<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();

function simpleSource(array $ref): array
{
    demand(count($ref) === 1, 'single-source-required');
    $scope = array_key_first($ref);
    demand(in_array($scope, ['input', 'parameter'], true), 'unknown-simple-source');
    $name = textField($ref[$scope]);
    demand(preg_match('/^[A-Za-z]/', $name) === 1, 'invalid-port-initial');
    return [$scope, $name];
}

function outputSource(array $ref): array
{
    $fields = mapFields($ref, ['step', 'output']);
    $port = textField($fields['output']);
    demand(preg_match('/^[A-Za-z]/', $port) === 1, 'invalid-port-initial');
    return ['output', textField($fields['step']), $port];
}

function keyedLinks(mixed $entries): array
{
    demand(is_array($entries) && array_is_list($entries), 'binding-list-required');
    return array_map(static function ($entry): array {
        demand(is_array($entry) && count($entry) === 1, 'one-port-required');
        $port = textField(array_key_first($entry));
        demand(preg_match('/^[A-Za-z]/', $port) === 1, 'invalid-port-initial');
        return ['port' => $port, 'source' => namedSource($entry[$port])];
    }, $entries);
}

$count = 0;
foreach ($associative as $flow) {
    $collections = [$flow['outputs'] ?? []];
    foreach ($flow['steps'] as $step) {
        $collections[] = $step['inputs'] ?? [];
        $collections[] = $step['parameters'] ?? [];
    }
    foreach ($collections as $entries) {
        $keyed = array_map(static fn ($e) => [$e['port'] => $e['source']], $entries);
        demand(keyedLinks($keyed) === namedLinks($entries), 'different-bindings');
        $count += count($entries);
    }
}

$sha = ['kind' => 'output', 'step' => 'sha', 'port' => 'digest'];
foreach ([$sha, ['kind' => 'input', 'name' => 'bytes']] as $second) {
    $explicit = [['port' => 'bytes', 'source' => $sha], ['port' => 'bytes', 'source' => $second]];
    $keyed = [['bytes' => $sha], ['bytes' => $second]];
    foreach ([namedLinks($explicit), keyedLinks($keyed)] as $normalized) {
        rejects('duplicate-destination', 'duplicate-binding', static fn () => links($normalized, ['bytes' => 'bytes']));
    }
    $flat = ['bytes' => $sha, 'bytes' => $second];
    demand(count($flat) === 1 && $flat['bytes'] === $second, 'flat-map-control');
}
foreach ([[], ['a' => $sha, 'b' => $sha]] as $invalid) {
    rejects('single-port-entry', 'one-port-required', static fn () => keyedLinks([$invalid]));
}

// A text value and a PHP array key have different representable domains.
demand(namedLinks([['port' => '0', 'source' => $sha]])[0]['port'] === '0', 'text-port');
rejects('integer-key', 'non-text-field', static fn () => keyedLinks([['0' => $sha]]));
foreach (['0port', '_bytes', 'éclair'] as $invalidPort) {
    rejects('invalid-port-initial', 'invalid-port-initial', static fn () => keyedLinks([[$invalidPort => $sha]]));
}
// Both scopes expose the same name. Only the authored category selects its value.
$inputs = ['network' => ['input-value']];
$parameters = ['network' => ['parameter-value']];
foreach (['input', 'parameter'] as $scope) {
    $ref = simpleSource([$scope => 'network']);
    demand($ref === namedSource(['kind' => $scope, 'name' => 'network']), 'different-reference');
    demand(source($ref, $inputs, $parameters, []) === [$scope . '-value'], 'wrong-scope');
}
rejects('ambiguous-scopes', 'single-source-required',
    static fn () => simpleSource(['input' => 'network', 'parameter' => 'network']));
$earlier = ['prior' => ['first' => ['A'], 'second' => ['B']]];
foreach ($earlier['prior'] as $port => $expected) {
    $ref = outputSource(['step' => 'prior', 'output' => $port]);
    demand($ref === namedSource(['kind' => 'output', 'step' => 'prior', 'port' => $port]), 'different-output');
    demand(source($ref, [], [], $earlier) === $expected, 'wrong-output');
}
rejects('missing-output', 'missing-map-field', static fn () => outputSource(['step' => 'prior']));
rejects('missing-step', 'missing-map-field', static fn () => outputSource(['output' => 'first']));
rejects('integer-step', 'non-text-field', static fn () => outputSource(['step' => 123, 'output' => 'first']));
rejects('unknown-output', 'unknown-or-future-output',
    static fn () => source(outputSource(['step' => 'prior', 'output' => 'third']), [], [], $earlier));
echo PHP_VERSION, ": ", $count, " fixture bindings and all controls passed\n";
