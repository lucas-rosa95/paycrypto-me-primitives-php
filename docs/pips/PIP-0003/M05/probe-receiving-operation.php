<?php
declare(strict_types=1);

namespace ReceivingOperationFitness;

// Two alternative owners of the same fixed receiving workflow. Trusted symbolic data.
const GENERIC = 'derive-public-address';
const RECEIVING = 'derive-receiving-address';

function check(bool $ok, string $label): void
{
    if (!$ok) {
        throw new \LogicException($label);
    }
}

final readonly class PublicEntry
{
    public function __construct(public string $id, public \Closure $invoke) {}
}

// One candidate at a time owns this sequence. Only the public-call row differs.
function receivingRows(array $call): array
{
    return [
        'select.key' => ['local' => 'select', 'inputs' => ['request']],
        'request.generic' => ['local' => 'prepare', 'inputs' => ['request', 'select.key']],
        'generic.result' => $call,
        'result' => ['local' => 'finish', 'inputs' => ['request', 'generic.result']],
    ];
}

function declaredBody(array $entries): array
{
    $rows = receivingRows(['operation' => GENERIC, 'inputs' => ['request.generic']]);
    $row = &$rows['generic.result'];
    // Explore only the receiving -> generic public dependency.
    check($row['operation'] === GENERIC, 'restricted target');
    $row['entry'] = $entries[$row['operation']];
    unset($row['operation']);
    return $rows;
}

function assembledBody(array $entries): array
{
    // Assembly constructs the complete ordered body as data, including its wiring.
    return receivingRows(['entry' => $entries[GENERIC], 'inputs' => ['request.generic']]);
}

function inspectBody(array $rows): array
{
    $view = [];
    foreach ($rows as $output => $row) {
        $view[$output] = [$row['inputs'], isset($row['entry']) ? $row['entry']->id : $row['local']];
    }
    return $view;
}

function checkCycles(string $id, array $bodies, array $ancestors = []): void
{
    if (isset($ancestors[$id])) {
        throw new \DomainException('operation-cycle');
    }
    $ancestors[$id] = true;
    foreach ($bodies[$id] as $row) {
        if (isset($row['entry'])) {
            checkCycles($row['entry']->id, $bodies, $ancestors);
        }
    }
}

function runReceiving(array $rows, array $request, array $accounts, array &$trace): array
{
    $values = ['request' => $request];
    foreach ($rows as $output => $row) {
        $inputs = array_map(static fn ($name) => $values[$name], $row['inputs']);
        if (isset($row['entry'])) {
            $values[$output] = ($row['entry']->invoke)(...$inputs);
            continue;
        }
        $trace[] = $row['local'];
        $r = $inputs[0];
        $values[$output] = match ($row['local']) {
            'select' => $accounts[$r['network']][$r['policy']][$r['account']],
            'prepare' => ['key' => $inputs[1], 'path' => [0, $r['index']], 'network' => $r['network'], 'policy' => $r['policy']],
            'finish' => ['address' => $inputs[1], 'coordinates' => [$r['account'], 0, $r['index']]],
        };
    }
    return $values['result'];
}

$request = ['account' => 2, 'index' => 7, 'network' => 'testnet', 'policy' => 'p2pkh'];
$failure = new \DomainException('invalid-selected-key');
$trace = [];
$entry = new PublicEntry(GENERIC, static function (array $raw) use (&$trace, $failure): string {
    $trace[] = 'generic.raw';
    check($raw['network'] === 'testnet' && $raw['policy'] === 'p2pkh' && $raw['path'] === [0, 7], 'wrong arguments');
    if ($raw['key'] !== 'accepted-fixture-key') {
        throw $failure;
    }
    $trace[] = 'generic.body';
    return 'fixture-address';
});
$entries = [GENERIC => $entry];
foreach (['declared' => declaredBody($entries), 'assembly' => assembledBody($entries)] as $name => $body) {
    $view = inspectBody($body);
    check($view['generic.result'] === [['request.generic'], GENERIC]
        && $view['result'] === [['request', 'generic.result'], 'finish']
        && $view['request.generic'] === [['request', 'select.key'], 'prepare'], 'incomplete inspection');
    checkCycles(RECEIVING, [RECEIVING => $body, GENERIC => []]);
    foreach (['accepted-fixture-key', 'invalid-fixture-key'] as $key) {
        $trace = [];
        try {
            $result = runReceiving($body, $request, ['testnet' => ['p2pkh' => [2 => $key]]], $trace);
            check($key === 'accepted-fixture-key' && $result === ['address' => 'fixture-address', 'coordinates' => [2, 0, 7]]
                && $trace === ['select', 'prepare', 'generic.raw', 'generic.body', 'finish'], 'success route');
        } catch (\DomainException $error) {
            check($key === 'invalid-fixture-key' && $error === $failure
                && $trace === ['select', 'prepare', 'generic.raw'], 'failure propagation');
        }
    }
    // Change one connection only. Inspection and invocation must observe the same edit.
    $miswired = $body;
    $miswired['request.generic']['inputs'][1] = 'request';
    check(inspectBody($miswired)['request.generic'][0] === ['request', 'request'], 'stale inspection');
    $trace = [];
    try {
        runReceiving($miswired, $request, ['testnet' => ['p2pkh' => [2 => 'accepted-fixture-key']]], $trace);
        throw new \LogicException('execution ignored edited connection');
    } catch (\DomainException $error) {
        check($error === $failure && $trace === ['select', 'prepare', 'generic.raw'], 'miswired route');
    }
    // A reverse dependency is a negative control. Production generic has no such call.
    $reverse = new PublicEntry(RECEIVING, static fn () => throw new \LogicException('cycle executed'));
    try {
        checkCycles(RECEIVING, [RECEIVING => $body, GENERIC => [['entry' => $reverse]]]);
        throw new \LogicException('cycle accepted');
    } catch (\DomainException $error) {
        check($error->getMessage() === 'operation-cycle', 'unexpected setup failure');
    }
    echo "$name: inspection, success, abort, rewiring and cycle controls passed\n";
}
