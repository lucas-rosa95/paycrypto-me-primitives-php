<?php
declare(strict_types=1);

namespace M05C4Lab;

require_once __DIR__ . '/c4-lab/boundary-models.php';

// Issue #55, slice 1. Assertions stay active with zend.assertions=-1.
$checks = 0;
function check(bool $ok, string $case): void
{
    global $checks;
    if (!$ok) {
        throw new \RuntimeException("Failed: $case");
    }
    ++$checks;
}

// Return full success or the first domain failure. Unexpected exceptions escape.
function observe(callable $call): Node|string
{
    try {
        return $call();
    } catch (Failure $failure) {
        return $failure->getMessage();
    }
}

function section(string $label): void
{
    global $checks;
    static $previous = 0;
    printf("%s: %d passed\n", $label, $checks - $previous);
    $previous = $checks;
}

// Same material, only step ordering changes. Ordinary success alone cannot
// distinguish any of the complete but precedence-blind permutations.
$root = new Node();
$fixture = new Envelope($root);
$intent = INTENTS['xpub'];
$orders = ['A' => ORDER, 'B' => ORDER];
foreach (['point-first' => 2, 'intent-first' => 3, 'version-first' => 1] as $name => $i) {
    $steps = ORDER;
    [$steps[$i], $steps[$i + 1]] = [$steps[$i + 1], $steps[$i]];
    $orders[$name] = $steps;
}
$cases = [
    'ordinary' => [$fixture, $root, 5],
    'length' => [new Envelope($root, 77), 'MALFORMED_INPUT', 2],
    'root fingerprint' => [new Envelope(new Node(parentFingerprint: 'abcd')), 'MALFORMED_INPUT', 2],
    'root child' => [new Envelope(new Node(childNumber: 1)), 'MALFORMED_INPUT', 2],
    'root plus version' => [new Envelope(new Node('unknown', childNumber: 1)), 'MALFORMED_INPUT', 2,
        'version-first', 'UNSUPPORTED_VERSION'],
    'version plus point' => [new Envelope(new Node('unknown', publicKey: 'off-curve')), 'UNSUPPORTED_VERSION', 3,
        'point-first', 'MALFORMED_INPUT'],
    'point plus intent' => [new Envelope(new Node('vpub', publicKey: 'off-curve')), 'MALFORMED_INPUT', 4,
        'intent-first', 'INCOMPATIBLE_INTENT'],
    'intent' => [new Envelope(new Node('vpub')), 'INCOMPATIBLE_INTENT', 5],
];
foreach ($cases as $case => $row) {
    [$input, $expected, $stop] = $row;
    foreach ($orders as $option => $order) {
        $io = new Doubles();
        $actual = observe(fn() => $option === 'A'
            ? admit($io, 'checked', $input, $intent)
            : composedAdmission($io, $order, 'checked', $input, $intent));
        $flip = ($row[3] ?? null) === $option;
        check($actual === ($flip ? $row[4] : $expected), "$case $option outcome");
        if ($option === 'A' || $option === 'B' || $flip) {
            check($io->stages === array_slice($order, 0, $stop), "$case $option first failure");
        }
    }
}
foreach (['A', 'B'] as $option) {
    $io = new Doubles();
    $bad = observe(fn() => $option === 'A'
        ? admit($io, 'bad-checksum', $fixture, $intent)
        : composedAdmission($io, ORDER, 'bad-checksum', $fixture, $intent));
    check($bad === 'MALFORMED_INPUT' && $io->stages === ['base58check-decode'], "$option decode abort");
}
// 1B-Staged counter-proof: staged semantic types block reordering, but require 4 intermediate
// single-consumer types that have no independent semantic consumer outside admission.
check(checkStagedAdmission(ORDER) === 4, '1B-Staged requires 4 intermediate types');
foreach (['point-first', 'intent-first', 'version-first'] as $reordered) {
    check(observe(fn() => checkStagedAdmission($orders[$reordered]) ? $root : $root) === 'INVALID_DEFINITION',
        "1B-Staged rejects $reordered");
}
section('Admission');

$deep = new Envelope(new Node(depth: 254));
foreach (['A' => ['depth', 'derive'], 'B' => ['admit', 'derive'], 'C' => ['derive']] as $option => $guards) {
    $io = new Doubles();
    $ordinary = deriveRequest($option, $io, $deep, [0]);
    check($ordinary == new Node('xpub', 255, 'first4(ripe(sha(K)))', 0, 'chain/0', 'K+t0'), "$option exact fit");
    check($io->guards === $guards && $io->attempts === [['chain', 'K', 0]], "$option guard placement");

    $io = new Doubles();
    check(observe(fn() => deriveRequest($option, $io, $deep, [0, 1])) === 'PATH_BOUNDS', "$option overflow");
    check($io->pointAdmissions === 1 && $io->guards === [$guards[0]], "$option admitted before capacity");
    check($io->hmacCalls === 0 && $io->eccCalls === 0 && !$io->hash160Inputs, "$option no edge work");
    check(observe(fn() => deriveRequest($option, new Doubles(), new Envelope(new Node('vpub', 254)), [0, 1]))
        === 'INCOMPATIBLE_INTENT', "$option intent before capacity");

    try {
        $key = provision($option === 'B' ? admitWithDepth(...) : admit(...), new Doubles(), $deep);
        check($option !== 'B' && $key === $deep->fields, "$option path-free provisioning");
    } catch (\ArgumentCountError $error) {
        check($option === 'B' && str_contains($error->getMessage(), 'admitWithDepth'), 'B requires path');
    }
}
foreach ([[0, 1], [], [0, -1], [0, 0x80000000], ['0'], [1 => 0], null] as $path) {
    $io = new Doubles();
    check(observe(fn() => derive($io, $deep->fields, $path)) === 'PATH_BOUNDS'
        && !$io->hmacCalls && !$io->eccCalls, 'standalone guard');
}

// Equal values from distinct occurrences still differ at setup. C checks
// request co-reference and guards its actual parent, with no separate depth fact.
$origin = [['admit'], 'node'];
foreach (['A' => $origin, 'C' => null] as $option => $checked) {
    $cases = ['same', 'foreign-request', 'other-occurrence'];
    if ($option === 'A') {
        $cases[] = 'missing-proof';
        $cases[] = 'other-port';
    }
    foreach ($cases as $case) {
        $parent = match ($case) {
            'other-occurrence' => [['second-admit'], 'node'],
            'other-port' => [['admit'], 'other'],
            default => $origin,
        };
        $outcome = observe(function () use ($option, $case, $parent, $checked, $root) {
            checkOrigins($option, 'request', $case === 'foreign-request' ? 'foreign' : 'request',
                $parent, $case === 'missing-proof' ? null : $checked);
            return $root;
        });
        $reject = $case === 'foreign-request' || ($option === 'A' && $case !== 'same');
        check($outcome === ($reject ? 'INVALID_DEFINITION' : $root), "$option origin comparison $case");
    }
}
section('Remaining depth');

$short = edgePlan(1);
$long = edgePlan(3);
check(count($short) === 5 && count($long) === 15 && count(edgePlan(255)) === 1275, 'expanded node counts');
check(count(singleEdgePlan(1)) === 1 && count(singleEdgePlan(3)) === 3 && count(singleEdgePlan(255)) === 255,
    '3C single-edge plan counts');
foreach ([[[0], $long], [[0, 7, 2], $short]] as [$path, $wrong]) {
    $io = new Doubles();
    check(observe(fn() => runPlan($io, $root, $path, $wrong)) === 'INVALID_DEFINITION'
        && !$io->attempts, 'fixed plan requires matching arity');
}
foreach ([[[0], singleEdgePlan(3)], [[0, 7, 2], singleEdgePlan(1)]] as [$path, $wrong]) {
    $io = new Doubles();
    check(observe(fn() => runSingleEdgePlan($io, $root, $path, $wrong)) === 'INVALID_DEFINITION'
        && !$io->attempts, '3C single-edge plan still requires matching arity');
}

$attempts = [['chain', 'K', 0], ['chain/0', 'K+t0', 7], ['chain/0/7', 'K+t0+t7', 2]];
foreach ([
    'A' => derive(...),
    'B' => fn($io, $node, $path) => runPlan($io, $node, $path, edgePlan(count($path))),
    'C' => fn($io, $node, $path) => runSingleEdgePlan($io, $node, $path, singleEdgePlan(count($path))),
] as $option => $run) {
    foreach ([
        [[0], new Node('xpub', 1, 'first4(ripe(sha(K)))', 0, 'chain/0', 'K+t0')],
        [[0, 7, 2], new Node('xpub', 3, 'first4(ripe(sha(K+t0+t7)))', 2, 'chain/0/7/2', 'K+t0+t7+t2')],
    ] as [$path, $expected]) {
        $io = new Doubles();
        check($run($io, $root, $path) == $expected, "$option complete child");
        check($io->attempts === array_slice($attempts, 0, count($path)), "$option exact path");
        check($io->hash160Inputs === array_column($io->attempts, 1), "$option immediate parents");
        // Single-parse optimization (B): exactly 1 curve parse per edge, no double decompression.
        check($io->pointParses === count($path) && $io->eccCalls === count($path), "$option single parse per edge");
    }
    $io = new Doubles([7 => 'zero']);
    check($run($io, new Node('vpub'), [0, 7]) == new Node('vpub', 2, 'first4(ripe(sha(K+t0)))',
        7, 'chain/0/7', 'K+t0'), "$option zero identity with new metadata");
    check($io->pointParses === 2 && $io->eccCalls === 1, "$option zero tweak parses once with 0 curve add");

    foreach (['out-of-range', 'cancels'] as $fault) {
        foreach ([0, 7, 2] as $offset => $index) {
            $io = new Doubles([$index => $fault]);
            check(observe(fn() => $run($io, $root, [0, 7, 2])) === 'INVALID_CHILD', "$option $fault at $index");
            check($io->attempts === array_slice($attempts, 0, $offset + 1), "$option no retry or continuation");
            check($io->eccCalls === $offset + (int) ($fault === 'cancels')
                && count($io->hash160Inputs) === $offset, "$option abort before child assembly");
        }
    }
}
// M06 optimization (B) safety control: off-curve + zero tweak still rejects before returning identity.
$io = new Doubles();
check(observe(fn() => $io->addScalar('off-curve', 'zero') ? $root : $root) === 'MALFORMED_INPUT'
    && $io->pointParses === 1 && $io->eccCalls === 0, 'single-parse off-curve zero tweak rejected');
section('Public path derivation');

// Same dependency instances, two distinct objectives. No address keyhash.
$io = new Doubles();
$derived = derive($io, $root, [0, 7]);
check($derived->parentFingerprint === 'first4(ripe(sha(K+t0)))' && $io->eccCalls === 2, 'CKD alone');
$output = taprootOutputKey($io, $derived->publicKey);
check($output === 'internal(K+t0+t7)+sha(tagged(K+t0+t7))' && $io->eccCalls === 3, 'separate output key');
check($io->shaInputs === ['K', 'K+t0', 'tagged(K+t0+t7)'], 'shared SHA-256');
check($io->hash160Inputs === ['K', 'K+t0'], 'parent fingerprints only');
section('Taproot fitness only');
if ($checks !== 196) {
    throw new \RuntimeException("Unexpected check count: $checks");
}
printf("PHP %s: %d/%d passed\n", PHP_VERSION, $checks, $checks);
