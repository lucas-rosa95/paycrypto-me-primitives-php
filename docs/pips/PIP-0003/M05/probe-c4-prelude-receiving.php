<?php
// Deliberately weak call site. All admission code lives in the strict module.
declare(strict_types=0);

namespace M05C4Entry;

use M05C2Lab\ProbeRootInput;
use M05C3Lab\{ImmutableNetworkDefinition as Network, SemanticFact, SemanticRejected};

ob_start();
require __DIR__ . '/probe-network-stability.php';
ob_end_clean();
require_once __DIR__ . '/c4-lab/prelude-receiving-checker.php';

$passed = [];
function expect(bool $ok, string $label): void
{
    global $passed;
    if (!$ok) {
        throw new \LogicException($label);
    }
    $passed[] = $label;
}

function fails(string $reason, callable $operation): bool
{
    try {
        $operation();
    } catch (\DomainException $failure) {
        return $failure->getMessage() === $reason;
    }
    return false;
}

$source = array_values(array_filter(require __DIR__ . '/authoring-lab/selected.php',
    static fn ($row) => in_array($row['contract'], ['hash160', 'public-address', 'key-hash-address'], true)));
$policies = ['p2pkh-address' => 'p2pkh', 'nested-witness-address' => 'p2sh-p2wpkh', 'native-witness-address' => 'p2wpkh'];
$routes = [];
foreach (array_slice($cases, 1, 6) as [$root, $targets, $network]) {
    $routes[] = [$root, $targets, $network, $policies[$targets[0]['composition']]];
}
$networks = ['mainnet' => Network::fromEntries($mainnetEntries), 'testnet' => Network::fromEntries($testnetEntries)];
$testnet = $networks['testnet'];
$public = entry('public');
$receive = entry('receiving');
$split = receiving(true);
$invocations = 0;
function reject(string $name, string $reason, callable $setup): void
{
    global $invocations;
    try {
        $setup();
        ++$invocations;
    } catch (SemanticRejected $error) {
        if ($error->reason !== $reason) {
            throw new \LogicException("$name expected $reason got $error->reason");
        }
        expect($invocations === 0, "$name $reason");
        return;
    }
    throw new \LogicException("Accepted $name");
}

$setup = static fn ($p, $r, $b) => assemble($source, $routes, [$p, $r, $b], []);
$raw = ['input' => 'request'];
$bad = $public;
$bad['steps'][1]['inputs'][0]['request'] = $raw;
reject('raw-to-body', 'expected-admitted-public-request', fn () => $setup($bad, $receive, $split));
reject('assembly-raw-to-body', 'expected-admitted-public-request',
    fn () => assemble($source, $routes, [$split], [$bad, $receive]));
$bad['steps'][1] = step('admit', 'extended-public-key-admission', [['request' => $raw]]);
reject('raw-to-admission', 'expected-admitted-public-request', fn () => $setup($bad, $receive, $split));
foreach (['account-key-selection', 'receiving-public-request'] as $target) {
    $bad = $receive;
    $inputs = [['request' => $raw]];
    if ($target === 'receiving-public-request') {
        $bad['steps'][] = $split['steps'][0];
        $bad['steps'][2]['inputs'][0]['request'] = ['step' => 'prelude', 'output' => 'request'];
        $inputs[] = ['key' => ['step' => 'select', 'output' => 'key']];
    }
    $bad['steps'][] = step('bypass', $target, $inputs);
    reject("raw-to-$target", 'expected-admitted-receiving-request', fn () => $setup($public, $bad, $split));
}
$bad = $split;
$bad['steps'][2]['composition'] = 'public-address';
reject('direct-body', 'expected-admitted-public-request', fn () => $setup($public, $receive, $bad));
$bad['steps'][2]['inputs'][0]['request'] = ['step' => 'local', 'output' => 'request'];
array_splice($bad['steps'], 2, 0, [step('local', 'raw-public-request-admission', [
    ['request' => ['step' => 'request', 'output' => 'generic']],
])]);
reject('local-prelude-is-not-bound-entry', 'generic-entry-required', fn () => $setup($public, $receive, $bad));
$bad = $split;
array_shift($bad['steps']);
reject('missing-select', 'unknown-output', fn () => $setup($public, $receive, $bad));
$bad = $split;
$bad['steps'][] = $split['steps'][0];
reject('duplicate', 'duplicate-step', fn () => $setup($public, $receive, $bad));
$bad['steps'][4]['id'] = 'spare';
reject('dead', 'unused-step', fn () => $setup($public, $receive, $bad));

// Inject additional well-typed roots into the isolated checker only. A foreign
// origin has the SAME port spelling; comparing names or types would miss it.
$foreign = new ProbeRootInput('request');
$extra = static fn ($type) => ['other' => new SemanticFact($type, $foreign, requestOrigin: $foreign)];
$calls = ['public-address-entry' => [['request' => 'raw-public-request'], 'result', 'public-address-result'],
    'public-address' => [['request' => 'admitted-public-request'], 'result', 'public-address-result']];
foreach ([
    ['key', 1, 1, 'key', 'caller-key-text', 'expected-selected-account-key'],
    ['foreign-selection', 1, 1, 'key', 'selected-account-key', 'foreign-request'],
    ['node-shortcut', 2, 0, 'request', 'admitted-public-node', 'expected-admitted-public-request'],
    ['foreign-result', 3, 1, 'generic', 'public-address-result', 'foreign-request'],
    ['foreign-request', 3, 0, 'request', 'admitted-receiving-request', 'foreign-request'],
] as [$label, $i, $j, $port, $type, $reason]) {
    $bad = $split;
    $bad['steps'][$i]['inputs'][$j][$port] = ['input' => 'other'];
    if ($label === 'node-shortcut') {
        $bad['steps'][$i]['composition'] = 'public-address';
    }
    reject($label, $reason, fn () => verifyFlow($bad, $calls, $extra($type)));
}
$rejections = count($passed);

$modes = ['public-only' => fn () => publicPlans($source, $routes)];
$tuple = ['testnet', 'p2pkh', 2];
$rows = [[$tuple, 'fixture-key']];
$ordinary = ['network' => $testnet, 'policy' => 'p2pkh', 'key' => 'fixture-key', 'path' => [0, 7]];
$weak = static fn (int $n): int => $n;
expect($weak('7') === 7 && $weak(true) === 1 && $weak(7.0) === 7, 'weak-call-site');
$stringable = new class implements \Stringable {
    public function __toString(): string { throw new \LogicException('unexpected conversion'); }
};
foreach (['catalogue', 'assembly'] as $owner) {
    foreach ([true, false] as $separate) {
        $name = $owner . ($separate ? '-four' : '-three');
        $body = receiving($separate);
        $catalogue = $owner === 'catalogue' ? [$public, $body, $receive] : [$body];
        $assembly = $owner === 'assembly' ? [$public, $receive] : [];
        $modes[$name] = fn () => assemble($source, $routes, $catalogue, $assembly);
        $checked = $modes[$name]();
        $visible = array_merge(...array_map(static fn ($row) => array_column($row['steps'], 'capability'), $catalogue));
        expect(in_array('raw-public-request-admission', $visible, true) === ($owner === 'catalogue')
            && in_array('raw-receiving-request-admission', $visible, true) === ($owner === 'catalogue')
            && $checked['entries']['public-address-entry']['steps'][0]['target'] === 'raw-public-request-admission'
            && $checked['entries']['receiving-address-entry']['steps'][0]['target'] === 'raw-receiving-request-admission',
            "$name authored vs assembled inspection");
        $steps = $checked['entries']['receiving-address']['steps'];
        $targets = array_column($steps, 'target');
        $prefix = $separate ? ['account-key-selection', 'receiving-public-request'] : ['select-and-prepare'];
        expect($targets === [...$prefix, 'public-address-entry', 'receiving-address-result']
            && (!$separate || $steps[1]['inputs'][1]['source'] === ['output', 'select', 'key'])
            && $steps[count($prefix)]['inputs'][0]['source'] === ['output', 'request', 'generic'], "$name inspection");
        foreach ($routes as [,, $network, $policy]) {
            $definition = $networks[$network];
            $selector = [$network, $policy, 2];
            foreach ([0, 7, 2147483647] as $index) {
                $runtime = new Runtime($checked, $networks, [[$selector, 'fixture-key']]);
                $received = $runtime->receive($definition, 2, $index, $policy);
                $rawGeneric = ['network' => $definition, 'policy' => $policy, 'key' => 'fixture-key', 'path' => [0, $index]];
                $direct = (new Runtime($checked, $networks, []))->run('public-address-entry', $rawGeneric);
                expect($runtime->lookups === [$selector] && $runtime->genericInputs === [$rawGeneric]
                    && $runtime->trace === ['raw-receiving-request-admission', 'receiving-address', ...$prefix,
                        'public-address-entry', 'raw-public-request-admission', 'public-address',
                        'extended-public-key-admission', 'public-address-result', 'receiving-address-result']
                    && $direct === ['network' => $network, 'policy' => $policy, 'relativePath' => [0, $index],
                        'address' => "fixture-0-$index"]
                    && $received === ['address' => $direct['address'], 'network' => $network, 'policy' => $policy,
                        'account' => 2, 'branch' => 0, 'index' => $index], "$name $network $policy $index");
            }
        }
        foreach ([['mainnet', 'p2pkh', 2], ['testnet', 'p2wpkh', 2], ['testnet', 'p2pkh', 3]] as $other) {
            foreach ([7, 8] as $index) {
                $runtime = new Runtime($checked, $networks, [[$other, 'fixture-key']]);
                expect(fails('MISSING_ACCOUNT_MAPPING', fn () => $runtime->receive($testnet, 2, $index, 'p2pkh'))
                    && $runtime->lookups === [$tuple] && !$runtime->genericInputs
                    && end($runtime->trace) === $prefix[0], "$name missing " . implode('/', $other) . " $index");
            }
        }
        $request = ['network' => $testnet, 'account' => 2, 'index' => 7, 'policy' => 'p2pkh'];
        $healthy = new Runtime($checked, $networks, $rows);
        $expected = $healthy->receive(...$request);
        expect($healthy->shortcut($request) === $expected, "$name cached node ordinary");
        $down = new Runtime($checked, $networks, $rows, providerDown: true);
        expect(fails('PROVIDER_FAILURE', fn () => $down->receive(...$request))
            && fails('PROVIDER_FAILURE', fn () => $down->run('public-address-entry', $ordinary))
            && $down->shortcut($request) === $expected, "$name cached node misses admission failure");

        // Fault injection after eager provisioning. A cached accepted node
        // would return the ordinary address even when re-admission must abort.
        foreach (['' => 'raw-public-request-admission', 'rejected-key' => 'extended-public-key-admission'] as $key => $last) {
            $runtime = new Runtime($checked, $networks, [[$tuple, $key]]);
            $direct = new Runtime($checked, $networks, []);
            $rawKey = array_replace($ordinary, ['key' => $key]);
            expect(fails('MALFORMED_INPUT', fn () => $runtime->receive($testnet, 2, 7, 'p2pkh'))
                && fails('MALFORMED_INPUT', fn () => $direct->run('public-address-entry', $rawKey))
                && $runtime->genericInputs === [$rawKey] && end($runtime->trace) === $last && end($direct->trace) === $last
                && !in_array('receiving-address-result', $runtime->trace, true), "$name abort $last");
        }
        foreach (['7', true, 7.0, $stringable, -1, 2147483648] as $i => $value) {
            foreach (['account', 'index'] as $field) {
                $runtime = new Runtime($checked, $networks, $rows);
                expect(fails('PATH_BOUNDS', fn () => $runtime->receive($testnet, $field === 'account' ? $value : 2,
                    $field === 'index' ? $value : 7, 'p2pkh')) && !$runtime->lookups
                    && $runtime->trace === ['raw-receiving-request-admission'], "$name weak $field $i");
            }
            $runtime = new Runtime($checked, $networks, []);
            expect(fails('PATH_BOUNDS', fn () => $runtime->run('public-address-entry', ['path' => [0, $value]] + $ordinary))
                && $runtime->trace === ['raw-public-request-admission'], "$name path $i");
        }
        foreach (['network' => 'mainnet', 'policy' => 'p2wpkh', 'relativePath' => [1, 7], 'index' => [0, 8]] as $field => $fault) {
            $runtime = new Runtime($checked, $networks, $rows, [$field === 'index' ? 'relativePath' : $field => $fault]);
            expect(fails('INTERNAL_FAILURE', fn () => $runtime->receive($testnet, 2, 7, 'p2pkh'))
                && end($runtime->trace) === 'receiving-address-result', "$name mismatch $field");
        }
        $conflict = $testnetEntries;
        $conflict[3][1] = 'bc';
        foreach ([
            [['network' => Network::fromEntries($conflict), 'path' => []], 'INVALID_DEFINITION'],
            [['path' => array_fill(0, 256, 0), 'policy' => false], 'PATH_BOUNDS'],
            [['path' => [1 => 7]], 'PATH_BOUNDS'],
            [['policy' => $stringable], 'MALFORMED_INPUT'],
            [['policy' => 'P2PKH', 'key' => ''], 'UNSUPPORTED_INTENT'],
            [['key' => $stringable], 'MALFORMED_INPUT'],
            [['key' => str_repeat('x', 161)], 'MALFORMED_INPUT'],
        ] as $i => [$change, $reason]) {
            $runtime = new Runtime($checked, $networks, []);
            expect(fails($reason, fn () => $runtime->run('public-address-entry', $change + $ordinary))
                && $runtime->trace === ['raw-public-request-admission'], "$name public order $i");
        }
    }
}

// C3 single-read catalogue protocol. Prepared declarations and immutable
// network/source fixtures are outside setup. Retain six plans and one shared
// set of entry plans. No per-request provider or dispatch work is timed.
$stats = $times = [];
foreach ($modes as $name => $build) {
    $build();
    memory_reset_peak_usage();
    $base = memory_get_usage(false);
    $result = $build();
    $retained = memory_get_usage(false) - $base;
    $peak = memory_get_peak_usage(false) - $base;
    unset($result);
    $stats[$name] = ['peak_B' => $peak, 'retained_B' => $retained];
}
$names = array_keys($modes);
for ($i = 0; $i < 200; ++$i) {
    $order = $i % 10 < 5 ? $names : array_reverse($names);
    for ($j = 0; $j < count($names); ++$j) {
        $name = $order[($i + $j) % count($names)];
        $start = hrtime(true);
        $result = $modes[$name]();
        $elapsed = hrtime(true) - $start;
        unset($result);
        $times[$name][] = $elapsed;
    }
}
foreach ($times as $name => $samples) {
    sort($samples);
    $stats[$name] += [
        'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
        'p95_us' => round($samples[189] / 1000, 2),
        'over_2ms' => $samples[189] > 2000000,
        'over_128KiB' => $stats[$name]['peak_B'] > 131072,
    ];
}
echo json_encode([
    'php' => PHP_VERSION, 'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'checks_passed' => count($passed), 'setup_rejections' => $rejections,
    'invocations_after_rejected_setup' => $invocations, 'setup_200_samples' => $stats,
    'passed' => $passed,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
