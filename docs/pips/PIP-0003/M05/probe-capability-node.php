<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$previousChecks = count($checks);

function readHashInput(ProbeRootInput|ProbeOutputOrigin $origin): string
{
    if ($origin instanceof ProbeRootInput && $origin->port === 'bytes') {
        return 'request-bytes';
    }
    demand($origin instanceof ProbeOutputOrigin && $origin->path === ['sha'] && $origin->port === 'digest', 'unexpected-source');
    return 'sha-digest';
}

function readResultTarget(string $capability): string
{
    return match ($capability) {
        'make-result' => 'first-result',
        'second-result-fixture' => 'second-result',
    };
}

function nodeWriteFails(callable $write, string $property): bool
{
    try {
        $write();
    } catch (\Error $error) {
        return str_contains($error->getMessage(), 'readonly property ' . ProbeCapabilityNode::class . '::$' . $property);
    }
    return false;
}

foreach ($cases as $index => [$root, $choices, $network]) {
    $admit = static fn (ProbeOriginBuild $build) =>
        admitSelected($selected, $root, ['targets' => $choices], $network, 'node-case', $build);
    $arrays = $admit(ProbeOriginBuild::WithRootParameterRecords);
    $records = $admit(ProbeOriginBuild::WithNodeRecords);
    // Compare values across admissions; their origin objects have separate identities.
    $view = array_map(static fn (ProbeCapabilityNode $node) => get_object_vars($node), $records['nodes']);
    check("ordinary-plan-$index", static fn () => $view == $arrays['nodes'] && $records['outputs'] == $arrays['outputs']);

    if ($root === 'hash160') {
        [$sha, $ripe] = $arrays['nodes'];
        [$shaRecord, $ripeRecord] = $records['nodes'];
        check('both-read-producer-digest', static fn () =>
            readHashInput($ripe['inputs']['bytes']) === 'sha-digest'
            && readHashInput($ripeRecord->inputs['bytes']) === 'sha-digest');
        // Both origins are already resolved and immutable. Replace only the binding.
        $ripe['inputs']['bytes'] = $sha['inputs']['bytes'];
        check('local-binding-edit-reads-root-bytes', static fn () =>
            readHashInput($ripe['inputs']['bytes']) === 'request-bytes'
            && readHashInput($arrays['nodes'][1]['inputs']['bytes']) === 'sha-digest');
        check('record-blocks-binding-edit-at-write', static fn () =>
            nodeWriteFails(static fn () => $ripeRecord->inputs['bytes'] = $shaRecord->inputs['bytes'], 'inputs')
            && readHashInput($ripeRecord->inputs['bytes']) === 'sha-digest');
        // A reader can still make and use a separate working map.
        $workingInputs = $ripeRecord->inputs;
        $workingInputs['bytes'] = $shaRecord->inputs['bytes'];
        check('separate-working-map-can-redirect-its-own-read', static fn () =>
            readHashInput($workingInputs['bytes']) === 'request-bytes'
            && readHashInput($ripeRecord->inputs['bytes']) === 'sha-digest');
    }
    if ($root === 'pair') {
        [$left, $right] = $arrays['nodes'];
        [$leftRecord, $rightRecord] = $records['nodes'];
        check('sibling-targets-differ', static fn () =>
            $leftRecord->at === ['left', 'end', 'emit'] && $rightRecord->at === ['right', 'end', 'emit']
            && readResultTarget($leftRecord->capability) === 'first-result'
            && readResultTarget($rightRecord->capability) === 'second-result');
        $left['capability'] = $right['capability'];
        check('local-target-edit-selects-sibling-operation', static fn () =>
            readResultTarget($left['capability']) === 'second-result'
            && readResultTarget($arrays['nodes'][0]['capability']) === 'first-result');
        check('record-blocks-target-edit-at-write', static fn () =>
            nodeWriteFails(static fn () => $leftRecord->capability = $rightRecord->capability, 'capability'));
    }
}

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
