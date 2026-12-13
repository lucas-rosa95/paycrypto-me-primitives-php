<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$before = count($checks);

// Experimental entries only. Both hand the same explicit values to the resolver.
function choiceListPlan(array $source, string $root, string $network, string $set, array $choices): array
{
    demand(array_is_list($choices), 'target-list-required');
    return integratedPlan($source, $root, $choices, $network, $set, selectedFlow(...));
}

function checkChoiceRowFields(array $row): void
{
    mapFields($row, ['root', 'network', 'set', 'targets']);
    foreach (['root', 'network', 'set'] as $field) {
        demand(is_string($row[$field]), 'non-text-field');
    }
    demand(is_array($row['targets']), 'target-list-required');
}

function choiceRowPlan(array $source, array $row): array
{
    checkChoiceRowFields($row);
    return choiceListPlan($source, $row['root'], $row['network'], $row['set'],
        $row['targets']);
}

foreach ($cases as $i => [$root, $targets, $network]) {
    $row = ['root' => $root, 'network' => $network, 'set' => 'ordinary', 'targets' => $targets];
    check("two-entries-$i", static fn () => choiceRowPlan($selected, $row) === $plans[$i]
        && choiceListPlan($selected, $root, $network, 'ordinary', $targets) === $plans[$i]);
}
$base = ['root' => 'hash160', 'network' => 'mainnet', 'set' => 'hash'];
rejects('row-absent-choices', 'missing-map-field', static fn () => choiceRowPlan($selected, $base));
check('list-argument-required', static function () use ($selected): bool {
    try {
        choiceListPlan($selected, 'hash160', 'mainnet', 'hash');
    } catch (\ArgumentCountError) {
        return true;
    }
    return false;
});
foreach (['hash160', 'pair'] as $root) {
    $row = ['root' => $root, 'network' => 'synthetic', 'set' => 'typo', 'tragets' => $pairTargets];
    rejects("row-typo-$root", 'unknown-map-field', static fn () => choiceRowPlan($selected, $row));
    rejects("list-typo-$root", 'target-list-required', static fn () =>
        choiceListPlan($selected, $root, 'synthetic', 'typo', ['tragets' => $pairTargets]));
}

$second = $pairTargets;
[$second[0]['composition'], $second[1]['composition']] = [$second[1]['composition'], $second[0]['composition']];
$rows = [];
foreach (['first' => $pairTargets, 'second' => $second] as $set => $targets) {
    $rows[$set] = ['set' => $set, 'root' => 'pair', 'network' => 'synthetic', 'targets' => $targets];
}
$secondPlan = choiceRowPlan($selected, $rows['second']);
check('different-valid-selections', static fn () => $secondPlan !== choiceRowPlan($selected, $rows['first']));
check('separate-lookups-can-cross-sets', static fn () =>
    choiceListPlan($selected, 'pair', 'synthetic', 'first', $rows['second']['targets']) === $secondPlan);
check('row-shape-cannot-detect-misassigned-choices', static fn () =>
    choiceRowPlan($selected, array_replace($rows['first'], ['targets' => $second])) === $secondPlan);
check('same-choices-different-network-context', static fn () =>
    $cases[1][1] === $cases[4][1] && $plans[1] !== $plans[4]);
// A selected declaration supplies the identity used in occurrence diagnostics.
$row = $rows['first'];
foreach (['' => 'non-text-field', 'bad set' => 'invalid-identifier'] as $id => $reason) {
    $row['set'] = $id;
    rejects("invalid-selected-set-$reason", $reason, static fn () => choiceRowPlan($selected, $row));
}
$row['set'] = 'revisão';
check('valid-selected-set-resolves', static fn () => choiceRowPlan($selected, $row) === $plans[7]);
$row['targets'] = [$pairTargets[0]];
rejects('selected-set-locates-missing-sibling', 'missing-occurrence-binding',
    static fn () => choiceRowPlan($selected, $row), 'declaration revisão, root pair, occurrence ["right","end"]');
$row['set'] = '';
rejects('missing-identity-with-incomplete-choices', 'non-text-field', static fn () => choiceRowPlan($selected, $row));
foreach (['hash160' => [], 'pair' => $pairTargets] as $root => $choices) {
    foreach (['' => 'non-text-field', 'bad set' => 'invalid-identifier'] as $id => $reason) {
        rejects("split-set-$root-$reason", $reason, static fn () =>
            admitSelected($selected, $root, ['targets' => $choices], 'synthetic', $id));
        rejects("list-set-$root-$reason", $reason, static fn () =>
            choiceListPlan($selected, $root, 'synthetic', $id, $choices));
    }
}
foreach ([null, 'choices', ['named' => []]] as $badList) {
    rejects('row-malformed-list-' . get_debug_type($badList), 'target-list-required',
        static fn () => choiceRowPlan($selected, array_replace($rows['first'], ['targets' => $badList])));
}
foreach (['set', 'network', 'root'] as $field) {
    rejects("row-numeric-$field", 'non-text-field', static fn () =>
        choiceRowPlan($selected, array_replace($rows['first'], [$field => 42])));
}
// Compile the call in weak mode, as in probe-step-identifier.php.
$weakRow = eval(<<<'PHP'
    declare(strict_types=0);
    namespace M05C2Lab;
    return static fn (array $source, array $row) => choiceRowPlan($source, $row);
    PHP);
$textObject = new class implements \Stringable {
    public function __toString(): string { return 'hash160'; }
};
$hashRow = ['root' => 'hash160', 'network' => 'mainnet', 'set' => 'review', 'targets' => []];
check('weak-row-valid', static fn () => $weakRow($selected, $hashRow) === $plans[0]);
foreach (['root' => $textObject, 'set' => $textObject, 'network' => true] as $key => $raw) {
    rejects("weak-row-original-$key", 'non-text-field', static fn () =>
        $weakRow($selected, array_replace($hashRow, [$key => $raw])));
}
$targetsByName = ['first' => ['at' => ['encode'], 'composition' => 'p2pkh-address']];
rejects('internal-resolver-requires-target-list', 'target-list-required', static fn () =>
    integratedPlan($selected, 'public-address', $targetsByName, 'mainnet', 'review', selectedFlow(...)));
foreach ([[[], 'empty-occurrence-path'], [['k' => 'encode'], 'occurrence-path-list-required']] as [$path, $reason]) {
    $choice = [['at' => $path, 'composition' => 'p2pkh-address']];
    rejects("selected-$reason", $reason, static fn () => choiceRowPlan($selected, [
        'root' => 'public-address', 'set' => 'review', 'network' => 'mainnet', 'targets' => $choice,
    ]));
}
printf("PHP %s: %d choice-boundary controls passed.\n", PHP_VERSION, count($checks) - $before);
