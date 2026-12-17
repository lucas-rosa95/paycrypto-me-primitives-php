<?php
// Deliberately weak call site. All admission and verification code lives in strict modules.
declare(strict_types=0);

namespace M05C4Entry;

use M05C2Lab\{ProbeCapabilityNode, ProbeFieldProjection, ProbeRootInput, ProbeRootParameter};
use M05C3Lab\{BoundedLineageChecker, ImmutableNetworkDefinition as Network, SemanticFact, SemanticRejected};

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

Runtime::$globalInvocations = 0;
function reject(string $name, string $reason, callable $setup): void
{
    $before = Runtime::$globalInvocations;
    try {
        $setup();
    } catch (SemanticRejected|\M05C2Lab\Rejected $error) {
        if ($error->reason !== $reason) {
            throw new \LogicException("$name expected $reason got $error->reason");
        }
        expect(Runtime::$globalInvocations === $before, "$name $reason");
        return;
    }
    throw new \LogicException("Accepted $name");
}

$baseSource = array_values(array_filter(
    require __DIR__ . '/authoring-lab/selected.php',
    static fn ($row) => in_array($row['contract'], ['hash160', 'public-address', 'key-hash-address'], true),
));
$c4Source = c4PublicAddressSource($baseSource);
$policies = [
    'p2pkh-address' => 'p2pkh',
    'nested-witness-address' => 'p2sh-p2wpkh',
    'native-witness-address' => 'p2wpkh',
];
$routes = [];
foreach (array_slice($cases, 1, 6) as [$root, $targets, $network]) {
    $routes[] = [$root, $targets, $network, $policies[$targets[0]['composition']]];
}
$networks = [
    'mainnet' => Network::fromEntries($mainnetEntries),
    'testnet' => Network::fromEntries($testnetEntries),
];
$testnet = $networks['testnet'];
$mainnet = $networks['mainnet'];

$publicDesc = publicEntryDescriptor($networks);
$receivingFour = receivingEntryDescriptor(true);
$receivingThree = receivingEntryDescriptor(false);

// 1. Verify agreed C4 2C node count (46 expanded nodes across 6 routes vs 52 in C3 2A).
$c3Routes = verifyPublicRoutes($baseSource, $routes, withSeparateDepth: true, bindAdmitNetwork: false);
$c4Routes = verifyPublicRoutes($c4Source, $routes, withSeparateDepth: false, bindAdmitNetwork: true);
$c3NodeCount = array_sum(array_map(static fn ($r) => count($r['plan']['nodes']), $c3Routes));
$c4NodeCount = array_sum(array_map(static fn ($r) => count($r['plan']['nodes']), $c4Routes));
expect($c3NodeCount === 52 && $c4NodeCount === 46, '2C reduces 6-route expanded nodes 52 -> 46');

// 1b. F4 regression controls:
// - verifyPublicRoutes() with withSeparateDepth: false, bindAdmitNetwork: false still projects relativePath.
$c4NoAdmitNet = verifyPublicRoutes($c4Source, $routes, withSeparateDepth: false, bindAdmitNetwork: false);
expect(count($c4NoAdmitNet) === 6, 'F4b 2C without admit @network still projects relativePath');

// - verifyPublicRoutes() preserves depth >= 2 relative intent targets during subcomposition verification.
$nestedSource = $c4Source;
$nestedSource[] = [
    'id' => 'p2pkh-wrapper',
    'contract' => 'key-hash-address',
    'steps' => [
        [
            'id' => 'inner', 'intent' => 'key-hash-address',
            'inputs' => [['keyHash' => ['input' => 'keyHash']]],
            'parameters' => [['network' => ['parameter' => 'network']]],
        ],
    ],
    'outputs' => [['address' => ['step' => 'inner', 'output' => 'address']]],
];
$nestedRoutes = $routes;
$nestedRoutes[0] = [
    'public-address',
    [
        ['at' => ['encode'], 'composition' => 'p2pkh-wrapper'],
        ['at' => ['encode', 'inner'], 'composition' => 'p2pkh-address'],
    ],
    'mainnet',
    'p2pkh',
];
$nestedChecked = verifyPublicRoutes($nestedSource, $nestedRoutes, withSeparateDepth: false, bindAdmitNetwork: true);
expect(count($nestedChecked) === 6, 'F4a depth-2 nested intent subcomposition verified');

// 2. Adversarial A1 controls: admit(@network) and encode(@network) with distinct network origins
// MUST fail in BoundedLineageChecker across all 3 policies with 0 invocations.
$strictC4Catalogue = c4RouteCatalogue(withSeparateDepth: false, requireAdmitNetwork: true);
$foreignNetParam = new ProbeRootParameter('network', 'foreign-net');
foreach (['mainnet/p2pkh' => 'p2pkh', 'mainnet/p2sh-p2wpkh' => 'p2sh-p2wpkh', 'mainnet/p2wpkh' => 'p2wpkh'] as $key => $policy) {
    $mismatchedPlan = bindAdmitNetworkParameter($c4Routes[$key]['plan'], $foreignNetParam);
    reject("a1-admit-encode-network-mismatch-$policy", 'mismatched-network-context',
        fn () => BoundedLineageChecker::verify($mismatchedPlan, 'public-address', $policy, $strictC4Catalogue));
}

// 3. Adversarial A2 (2C) control: ckd-public-path parent from request A + path projected from
// foreign request B MUST fail with mismatched-request-context at setup (0 invocations).
$foreignReq = new ProbeRootInput('request');
$bad2cNodes = [];
foreach ($c4Routes['mainnet/p2pkh']['plan']['nodes'] as $node) {
    if ($node->capability === 'ckd-public-path') {
        $bad2cNodes[] = new ProbeCapabilityNode(
            $node->at,
            $node->capability,
            [
                'parent' => $node->inputs['parent'],
                'path' => new ProbeFieldProjection($foreignReq, 'relativePath'),
            ],
            $node->parameters,
        );
    } else {
        $bad2cNodes[] = $node;
    }
}
$bad2cPlan = ['nodes' => $bad2cNodes, 'outputs' => $c4Routes['mainnet/p2pkh']['plan']['outputs']];
reject('a2-2c-foreign-request-path', 'mismatched-request-context',
    fn () => BoundedLineageChecker::verify($bad2cPlan, 'public-address', 'p2pkh', $strictC4Catalogue));

// 4. Adversarial 5B unified setup rejections (public entry router + receiving entry + acyclicity).
$setup = static fn ($pDesc, $rDesc) => verifyCompleteAssembly($c4Source, $routes, $pDesc, $rDesc);

// 4a. Public entry prelude bypasses & router faults
$bad = $publicDesc;
$bad['router']['input'] = ['input' => 'request'];
reject('raw-to-router', 'expected-admitted-public-request', fn () => $setup($bad, $receivingFour));

$bad = $publicDesc;
unset($bad['router']['routes']['testnet/p2wpkh']);
reject('missing-router-route', 'missing-route', fn () => $setup($bad, $receivingFour));

$bad = $publicDesc;
$bad['router']['routes']['mainnet/p2pkh']['definition'] = $testnet;
reject('swapped-network-definition-in-router', 'router-network-mismatch', fn () => $setup($bad, $receivingFour));

$bad = $publicDesc;
$bad['router']['routes']['mainnet/p2pkh']['route'] = 'mainnet/p2wpkh';
reject('router-policy-route-mismatch', 'router-policy-mismatch', fn () => $setup($bad, $receivingFour));

$bad = $publicDesc;
$bad['router']['routes']['mainnet/p2pkh']['bindNetworkParameter'] = false;
reject('router-missing-network-binding', 'missing-network-binding', fn () => $setup($bad, $receivingFour));

// F1 regression controls: same-policy cross-network route substitution rejected across all 3 policies.
foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
    $bad = $publicDesc;
    $bad['router']['routes']["mainnet/$policy"]['route'] = "testnet/$policy";
    reject("f1-cross-network-same-policy-$policy", 'router-network-mismatch', fn () => $setup($bad, $receivingFour));
}

// F3 regression controls: undeclared router 'entry' field rejected, plus unknown-entry & cycle checks in checkEntryAcyclicity().
$bad = $publicDesc;
$bad['router']['routes']['mainnet/p2pkh']['entry'] = 'unknown-entry';
reject('f3-router-unknown-entry-field', 'unknown-map-field', fn () => $setup($bad, $receivingFour));

reject('f3-acyclic-unknown-entry-target', 'unknown-entry', fn () => checkEntryAcyclicity([
    'derive-public-address' => ['unknown-entry'],
    'derive-receiving-address' => ['derive-public-address'],
]));

reject('entry-cycle-public-to-receiving', 'entry-cycle', fn () => checkEntryAcyclicity([
    'derive-public-address' => ['derive-receiving-address'],
    'derive-receiving-address' => ['derive-public-address'],
]));

// 4b. Receiving entry prelude bypasses, F2 workflow capability restrictions, direct-body shortcuts & structural faults
$raw = ['input' => 'request'];
foreach (['account-key-selection', 'receiving-public-request'] as $target) {
    $bad = $receivingFour;
    $inputs = [['request' => $raw]];
    if ($target === 'receiving-public-request') {
        $inputs[] = ['key' => ['step' => 'select', 'output' => 'key']];
        $bad['steps'][1] = step('request', $target, $inputs);
    } else {
        $bad['steps'][0] = step('select', $target, $inputs);
    }
    reject("raw-to-$target", 'expected-admitted-receiving-request', fn () => $setup($publicDesc, $bad));
}

// F2 regression controls: prelude capabilities disallowed inside workflow steps, and 4B select-and-prepare disallowed in default 4A mode.
$bad = $receivingFour;
array_unshift($bad['steps'], step('again', 'raw-receiving-request-admission', [['request' => $raw]]));
$bad['steps'][1]['inputs'][0]['request'] = ['step' => 'again', 'output' => 'request'];
reject('f2-duplicate-receiving-prelude-in-steps', 'prelude-not-allowed-in-steps', fn () => $setup($publicDesc, $bad));

$bad = $receivingFour;
$bad['steps'][2] = [
    'id' => 'generic',
    'composition' => 'public-address',
    'inputs' => [['request' => ['step' => 'request', 'output' => 'generic']]],
    'parameters' => [],
];
reject('direct-body-without-prelude', 'expected-admitted-public-request', fn () => $setup($publicDesc, $bad));

array_splice($bad['steps'], 2, 0, [step('local', 'raw-public-request-admission', [
    ['request' => ['step' => 'request', 'output' => 'generic']],
])]);
$bad['steps'][3]['inputs'][0]['request'] = ['step' => 'local', 'output' => 'request'];
reject('f2-local-public-prelude-in-steps', 'prelude-not-allowed-in-steps', fn () => $setup($publicDesc, $bad));

reject('f2-merged-4b-disallowed-in-4a-default', 'disallowed-workflow-capability', fn () => $setup($publicDesc, $receivingThree));

// Direct composition public-address given an admitted-public-request still rejects with generic-entry-required.
$admittedPublicRoot = new ProbeRootInput('request');
$badDirectAdmitted = $receivingFour;
$badDirectAdmitted['steps'][2] = [
    'id' => 'generic',
    'composition' => 'public-address',
    'inputs' => [['request' => ['input' => 'admittedPub']]],
    'parameters' => [],
];
$edgesDirect = [];
reject('direct-admitted-body-requires-bound-entry', 'generic-entry-required', fn () => verifyReceivingEntryDescriptor(
    $badDirectAdmitted,
    ['derive-public-address' => ['input' => 'raw-public-request', 'output' => 'public-address-result']],
    $edgesDirect,
    ['admittedPub' => new SemanticFact('admitted-public-request', $admittedPublicRoot, requestOrigin: $admittedPublicRoot)],
));

$bad = $receivingFour;
array_shift($bad['steps']);
reject('missing-select', 'unknown-output', fn () => $setup($publicDesc, $bad));

$bad = $receivingFour;
$bad['steps'][] = $receivingFour['steps'][0];
reject('duplicate-step', 'duplicate-step', fn () => $setup($publicDesc, $bad));

$bad['steps'][4]['id'] = 'spare';
reject('unused-step', 'unused-step', fn () => $setup($publicDesc, $bad));

// 4c. Multi-root lineage isolation controls (same port spelling, foreign origin object)
$foreign = new ProbeRootInput('request');
$extra = static fn (string $type): array => [
    'other' => new SemanticFact($type, $foreign, requestOrigin: $foreign),
];
$boundEntries = ['derive-public-address' => ['input' => 'raw-public-request', 'output' => 'public-address-result']];
foreach ([
    ['caller-key-text', 1, 1, 'key', 'caller-key-text', 'expected-selected-account-key', false],
    ['foreign-selection', 1, 1, 'key', 'selected-account-key', 'foreign-request', false],
    ['node-shortcut', 2, 0, 'request', 'admitted-public-node', 'expected-admitted-public-request', true],
    ['foreign-result', 3, 1, 'generic', 'public-address-result', 'foreign-request', false],
    ['foreign-request', 3, 0, 'request', 'admitted-receiving-request', 'foreign-request', false],
] as [$label, $stepIdx, $inputIdx, $port, $type, $reason, $asComposition]) {
    $bad = $receivingFour;
    $bad['steps'][$stepIdx]['inputs'][$inputIdx][$port] = ['input' => 'other'];
    if ($asComposition) {
        unset($bad['steps'][$stepIdx]['entry']);
        $bad['steps'][$stepIdx]['composition'] = 'public-address';
    }
    $edges = [];
    reject($label, $reason, fn () => verifyReceivingEntryDescriptor($bad, $boundEntries, $edges, $extra($type)));
}
$rejections = count($passed) - 3; // exclude node-count + F4a/F4b positive controls
$runtimeInvocationsDuringSetup = Runtime::$globalInvocations;
expect($runtimeInvocationsDuringSetup === 0, 'F5 zero runtime invocations during setup rejections');

// 5. Prove weak-caller coercion is active at this call site (declare(strict_types=0)).
$weak = static fn (int $n): int => $n;
expect($weak('7') === 7 && $weak(true) === 1 && $weak(7.0) === 7, 'weak-call-site');
$stringable = new class implements \Stringable {
    public function __toString(): string { throw new \LogicException('unexpected conversion'); }
};

// 6. Behavioral parity, weak-caller, negative-control shortcut & C1 anti-optimization controls
// comparing agreed 4A (4-step) vs 4B (3-step) under unified 5B assembly.
$tuple = ['testnet', 'p2pkh', 2];
$rows = [[$tuple, 'fixture-key']];
$ordinary = ['network' => $testnet, 'policy' => 'p2pkh', 'key' => 'fixture-key', 'path' => [0, 7]];

$modes = [
    'c3-2a-routes-only' => fn () => verifyPublicRoutes($baseSource, $routes, withSeparateDepth: true, bindAdmitNetwork: false),
    'c4-2c-routes-only' => fn () => verifyPublicRoutes($c4Source, $routes, withSeparateDepth: false, bindAdmitNetwork: true),
    'c4-agreed-2c-4a-5b' => fn () => verifyCompleteAssembly($c4Source, $routes, $publicDesc, $receivingFour, false, true),
    'c4-alt-2c-4b-5b' => fn () => verifyCompleteAssembly($c4Source, $routes, $publicDesc, $receivingThree, false, true, allowMergedComparison: true),
    'c4-alt-2a-4a-5b' => fn () => verifyCompleteAssembly($baseSource, $routes, $publicDesc, $receivingFour, true, true),
];

foreach ([
    'c4-agreed-2c-4a-5b' => true,
    'c4-alt-2c-4b-5b' => false,
] as $modeName => $fourStep) {
    $assembly = $modes[$modeName]();
    $pubEntry = $assembly['entries']['derive-public-address'];
    $recEntry = $assembly['entries']['derive-receiving-address'];
    $prefix = $fourStep ? ['account-key-selection', 'receiving-public-request'] : ['select-and-prepare'];

    // Inspectability check: single source of truth exposes prelude, 6 router routes + @network, and receiving steps.
    expect(
        $pubEntry['prelude']['target'] === 'raw-public-request-admission'
        && count($pubEntry['router']) === 6
        && $recEntry['prelude']['target'] === 'raw-receiving-request-admission'
        && array_column($recEntry['steps'], 'target') === [...$prefix, 'derive-public-address', 'receiving-address-result']
        && (!$fourStep || $recEntry['steps'][1]['inputs'][1]['source'] === ['output', 'select', 'key']),
        "$modeName single-source inspection"
    );

    // Full 6-route x 3-index parity with direct generic derive-public-address
    foreach ($routes as [,, $network, $policy]) {
        $definition = $networks[$network];
        $selector = [$network, $policy, 2];
        foreach ([0, 7, 2147483647] as $index) {
            $runtime = new Runtime($assembly, $networks, [[$selector, 'fixture-key']]);
            $received = $runtime->receive($definition, 2, $index, $policy);
            $rawGeneric = ['network' => $definition, 'policy' => $policy, 'key' => 'fixture-key', 'path' => [0, $index]];
            $directRuntime = new Runtime($assembly, $networks, []);
            $direct = $directRuntime->derivePublic($definition, $policy, 'fixture-key', [0, $index]);
            expect(
                $runtime->lookups === [$selector]
                && $runtime->genericInputs === [$rawGeneric]
                && $runtime->boundRouteNetworks === [$network]
                && $runtime->trace === [
                    'raw-receiving-request-admission', ...$prefix, 'derive-public-address',
                    'raw-public-request-admission', 'public-address', 'extended-public-key-admission',
                    'ckd-public-path', 'public-address-result', 'receiving-address-result',
                ]
                && $direct === [
                    'network' => $network, 'policy' => $policy, 'relativePath' => [0, $index],
                    'address' => "fixture-0-$index",
                ]
                && $received === [
                    'address' => $direct['address'], 'network' => $network, 'policy' => $policy,
                    'account' => 2, 'branch' => 0, 'index' => $index,
                ],
                "$modeName $network $policy $index"
            );
        }
    }

    // Missing account mapping is independent of index
    foreach ([['mainnet', 'p2pkh', 2], ['testnet', 'p2wpkh', 2], ['testnet', 'p2pkh', 3]] as $other) {
        foreach ([7, 8] as $index) {
            $runtime = new Runtime($assembly, $networks, [[$other, 'fixture-key']]);
            expect(
                fails('MISSING_ACCOUNT_MAPPING', fn () => $runtime->receive($testnet, 2, $index, 'p2pkh'))
                && $runtime->lookups === [$tuple]
                && $runtime->genericInputs === []
                && end($runtime->trace) === $prefix[0],
                "$modeName missing " . implode('/', $other) . " $index"
            );
        }
    }

    // Rejected anti-optimization C1: depth=254 key stays admitted in provisioning,
    // failing at request time with PATH_BOUNDS in exact parity with direct generic [0, index].
    $depth254Rows = [[$tuple, 'fixture-key-depth-254']];
    $recDepth = new Runtime($assembly, $networks, $depth254Rows);
    $genDepth = new Runtime($assembly, $networks, []);
    expect(
        fails('PATH_BOUNDS', fn () => $recDepth->receive($testnet, 2, 7, 'p2pkh'))
        && fails('PATH_BOUNDS', fn () => $genDepth->derivePublic($testnet, 'p2pkh', 'fixture-key-depth-254', [0, 7]))
        && end($recDepth->trace) === 'ckd-public-path'
        && end($genDepth->trace) === 'ckd-public-path'
        && !in_array('receiving-address-result', $recDepth->trace, true),
        "$modeName anti-opt C1 depth-254 request-time parity"
    );

    // Negative control: prevalidated-node shortcut breaks PIP00010 parity under provider fault
    $request = ['network' => $testnet, 'account' => 2, 'index' => 7, 'policy' => 'p2pkh'];
    $healthy = new Runtime($assembly, $networks, $rows);
    $expected = $healthy->receive(...$request);
    expect($healthy->shortcut($request) === $expected, "$modeName cached node ordinary");
    $down = new Runtime($assembly, $networks, $rows, providerDown: true);
    expect(
        fails('PROVIDER_FAILURE', fn () => $down->receive(...$request))
        && fails('PROVIDER_FAILURE', fn () => $down->derivePublic($testnet, 'p2pkh', 'fixture-key', [0, 7]))
        && $down->shortcut($request) === $expected,
        "$modeName cached node misses admission failure"
    );

    // Fault propagation parity: raw admission and key admission both abort before receiving-address-result
    foreach (['' => 'raw-public-request-admission', 'rejected-key' => 'extended-public-key-admission'] as $key => $last) {
        $runtime = new Runtime($assembly, $networks, [[$tuple, $key]]);
        $direct = new Runtime($assembly, $networks, []);
        $rawKey = array_replace($ordinary, ['key' => $key]);
        expect(
            fails('MALFORMED_INPUT', fn () => $runtime->receive($testnet, 2, 7, 'p2pkh'))
            && fails('MALFORMED_INPUT', fn () => $direct->derivePublic($testnet, 'p2pkh', $key, [0, 7]))
            && $runtime->genericInputs === [$rawKey]
            && end($runtime->trace) === $last
            && end($direct->trace) === $last
            && !in_array('receiving-address-result', $runtime->trace, true),
            "$modeName abort $last"
        );
    }

    // Weak-caller non-int rejection before lookup / derivation
    foreach (['7', true, 7.0, $stringable, -1, 2147483648] as $i => $value) {
        foreach (['account', 'index'] as $field) {
            $runtime = new Runtime($assembly, $networks, $rows);
            expect(
                fails('PATH_BOUNDS', fn () => $runtime->receive(
                    $testnet,
                    $field === 'account' ? $value : 2,
                    $field === 'index' ? $value : 7,
                    'p2pkh',
                ))
                && $runtime->lookups === []
                && $runtime->trace === ['raw-receiving-request-admission'],
                "$modeName weak $field $i"
            );
        }
        $runtime = new Runtime($assembly, $networks, []);
        expect(
            fails('PATH_BOUNDS', fn () => $runtime->derivePublic($testnet, 'p2pkh', 'fixture-key', [0, $value]))
            && $runtime->trace === ['raw-public-request-admission'],
            "$modeName path $i"
        );
    }

    // Defensive context-agreement check in receiving-address-result (provisional C6 INTERNAL_FAILURE)
    foreach (['network' => 'mainnet', 'policy' => 'p2wpkh', 'relativePath' => [1, 7], 'index' => [0, 8]] as $field => $fault) {
        $runtime = new Runtime($assembly, $networks, $rows, [$field === 'index' ? 'relativePath' : $field => $fault]);
        expect(
            fails('INTERNAL_FAILURE', fn () => $runtime->receive($testnet, 2, 7, 'p2pkh'))
            && end($runtime->trace) === 'receiving-address-result',
            "$modeName mismatch $field"
        );
    }

    // Raw public prelude validation precedence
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
        $args = $change + $ordinary;
        $runtime = new Runtime($assembly, $networks, []);
        expect(
            fails($reason, fn () => $runtime->derivePublic($args['network'], $args['policy'], $args['key'], $args['path']))
            && $runtime->trace === ['raw-public-request-admission'],
            "$modeName public order $i"
        );
    }
}

// 7. Setup budget benchmark (200 interleaved samples, CLI OPcache disabled).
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
    // F6: enforce strict < 2 ms and < 128 KiB thresholds (equality counts as a violation).
    $over2ms = $samples[189] >= 2000000;
    $over128KiB = $stats[$name]['peak_B'] >= 131072;
    $stats[$name] += [
        'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
        'p95_us' => round($samples[189] / 1000, 2),
        'over_2ms' => $over2ms,
        'over_128KiB' => $over128KiB,
    ];
    expect(!$over2ms && !$over128KiB, "F6 setup budget within strict < 2ms and < 128KiB for $name");
}

expect(Runtime::$globalInvocations > 0, 'F5 runtime instrumentation active');

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'checks_passed' => count($passed),
    'setup_rejections' => $rejections,
    'runtime_invocations_during_setup' => $runtimeInvocationsDuringSetup,
    'total_runtime_invocations' => Runtime::$globalInvocations,
    'route_nodes' => ['c3_2a' => $c3NodeCount, 'c4_2c' => $c4NodeCount],
    'setup_200_samples' => $stats,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
