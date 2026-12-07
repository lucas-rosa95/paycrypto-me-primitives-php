<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();

// The selected reader and a hypothetical consumer of its array have different boundaries.
$original = admitSelected($selected, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings');
$edited = $original;
$edited['outputs']['first'] = $original['outputs']['second'];
$edited['outputs']['second'] = $original['outputs']['first'];
demand($edited !== $original, 'expected-distinct-occurrences');

// Resubmitting a declaration exercises admission again, including required fields.
$admitHash = static fn (array $catalogue): array =>
    admitSelected($catalogue, 'hash160', ['targets' => []], 'mainnet', 'hash');
demand($admitHash($selected) === $hash, 'readmission-changed-hash160');
$missingInputs = $selected;
unset($missingInputs[0]['steps'][0]['inputs']);
rejects('readmission-checks-required-inputs', 'missing-map-field', static fn () => $admitHash($missingInputs),
    'inputs');

// An independent author can legitimately ask for exactly this second wiring.
$draft = $selected;
$index = array_search('pair', array_column($draft, 'id'), true);
demand($index !== false, 'missing-pair-fixture');
$draft[$index]['outputs'][0]['first']['step'] = 'right';
$draft[$index]['outputs'][1]['second']['step'] = 'left';
$readmitted = admitSelected($draft, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings');
demand($readmitted === $edited && $original === $pair, 'expected-same-data-different-history');
rejects('view-is-not-source', 'flows-not-list', static fn () =>
    admitSelected($edited, 'pair', ['targets' => $pairTargets], 'synthetic', 'siblings'));

// A separate historical runner takes its own trusted fixture format.
// Run its unedited plan, then redirect one export to an existing producer.
ob_start();
require __DIR__ . '/probe-bitcoin-policy-divergence.php';
ob_end_clean();
$compiled = $baseline['mainnet/p2pkh'];
$expected = \fitnessRun($compiled);
$redirected = $compiled;
$address = array_search('p2pkh-terminal', array_column($compiled['steps'], 'capability'), true);
demand($address !== false, 'expected-p2pkh-terminal');
$redirected['outputs']['result']['origin'] = $compiled['steps'][$address]['outputs']['address']['origin'];
$actual = \fitnessRun($redirected);
demand($actual['trace'] === $expected['trace'], 'expected-same-trace');
demand($expected['values']['result']['capability'] === 'make-result'
    && $actual['values']['result']['capability'] === 'p2pkh-terminal', 'expected-changed-producer');
demand(\fitnessRun($compiled) === $expected, 'original-changed');
// Model binding an operation to the compiled scalar fixture at assembly.
// Its invocation takes no replacement plan. Both closures capture by value.
$inspect = static fn (): array => $compiled;
$invoke = static fn (): array => \fitnessRun($compiled);
$inspection = $inspect();
$inspection['outputs']['result'] = $redirected['outputs']['result'];
demand($inspection === $redirected, 'expected-redirected-inspection');
demand($invoke() === $expected && $inspect() === $compiled, 'bound-invocation-changed');
echo PHP_VERSION, ": plan view controls passed\n";
