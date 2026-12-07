<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$previousChecks = count($checks);

function symbolicMember(ProbeOutputOrigin|array $from, string $field): string
{
    if ($from instanceof ProbeOutputOrigin) {
        $members = ['["derive"]' => ['node' => ['publicKey' => 'derived-key']],
                    '["admit"]' => ['node' => ['publicKey' => 'imported-key']]];
        return $members[pathKey($from->path)][$from->port][$field];
    }
    demand($from === ['parameter', 'network', 'mainnet'], 'unexpected-parameter');
    return ['p2pkhVersion' => 'p2pkh-version', 'p2shVersion' => 'p2sh-version'][$field];
}

function blockedProjectionWrite(callable $write, string $property): bool
{
    try {
        $write();
    } catch (\Error $error) {
        return str_contains($error->getMessage(), 'readonly property ' . ProbeFieldProjection::class . '::$' . $property);
    }
    return false;
}

$admit = static fn (array $draft, ProbeOriginBuild $build = ProbeOriginBuild::AtProducer) => admitSelected($draft, 'public-address', ['targets' => $cases[1][1]],
    'mainnet', 'projection', $build);
$plan = $admit($selected);
$paths = array_column($plan['nodes'], 'at');
$payload = array_search(['encode', 'payload'], $paths, true);
$derive = array_search(['derive'], $paths, true);
demand($payload !== false && $derive !== false && $paths[$shaIndex] === ['keyhash', 'sha'], 'missing-fixture-node');
$key = $plan['nodes'][$shaIndex]['inputs']['bytes'];
$version = $plan['nodes'][$payload]['parameters']['version'];
$recordPlan = $admit($selected, ProbeOriginBuild::AtProducerWithProjections);
$keyRecord = $recordPlan['nodes'][$shaIndex]['inputs']['bytes'];
$versionRecord = $recordPlan['nodes'][$payload]['parameters']['version'];
$imported = $plan['nodes'][$derive]['inputs']['parent'];

check('ordinary-key-and-version', static fn () =>
    symbolicMember($key[1], $key[2]) === 'derived-key'
    && symbolicMember($keyRecord->from, $keyRecord->field) === 'derived-key'
    && symbolicMember($version[1], $version[2]) === 'p2pkh-version'
    && symbolicMember($versionRecord->from, $versionRecord->field) === 'p2pkh-version');

// Both replacements exist. A lookup failure would hide the difference under test.
$key[1] = $imported;
$version[2] = 'p2shVersion';
check('local-tuple-edits-redirect-both-reads', static fn () =>
    symbolicMember($key[1], $key[2]) === 'imported-key' && symbolicMember($version[1], $version[2]) === 'p2sh-version');
check('original-plan-still-selects-both-members', static fn () =>
    $plan['nodes'][$shaIndex]['inputs']['bytes'][1]->path === ['derive']
    && $plan['nodes'][$payload]['parameters']['version'][2] === 'p2pkhVersion');
check('readonly-rejects-source-replacement', static fn () =>
    blockedProjectionWrite(static fn () => $keyRecord->from = $imported, 'from')
    && symbolicMember($keyRecord->from, $keyRecord->field) === 'derived-key');
check('readonly-rejects-field-replacement', static fn () =>
    blockedProjectionWrite(static fn () => $versionRecord->field = 'p2shVersion', 'field')
    && symbolicMember($versionRecord->from, $versionRecord->field) === 'p2pkh-version');

// A valid but inappropriate source can be chosen before either layout exists.
$wrong = $selected;
$wrong[1]['steps'][3]['inputs'][0]['bytes']['from']['step'] = 'admit';
$wrongKey = $admit($wrong)['nodes'][$shaIndex]['inputs']['bytes'];
$wrongRecord = $admit($wrong, ProbeOriginBuild::AtProducerWithProjections)['nodes'][$shaIndex]['inputs']['bytes'];
check('both-retain-wrong-initial-source', static fn () =>
    symbolicMember($wrongKey[1], $wrongKey[2]) === 'imported-key'
    && symbolicMember($wrongRecord->from, $wrongRecord->field) === 'imported-key');
$wrong[1]['steps'][3]['inputs'][0]['bytes']['field'] = 'typo';
rejects('unknown-authored-field-still-fails', 'unknown-field-projection', static fn () => $admit($wrong));

rejects('unknown-field-before-record-construction', 'unknown-field-projection', static fn () =>
    $admit($wrong, ProbeOriginBuild::AtProducerWithProjections));

$wrongVersion = $selected;
$wrongVersion[2]['steps'][0]['parameters'][0]['version']['field'] = 'p2shVersion';
$resolvedVersion = $admit($wrongVersion, ProbeOriginBuild::AtProducerWithProjections)['nodes'][$payload]['parameters']['version'];
check('structural-admission-preserves-initial-wrong-role', static fn () =>
    symbolicMember($resolvedVersion->from, $resolvedVersion->field) === 'p2sh-version');

// Structural fan-out control. Both child steps consume the same projected input.
// Expose the underlying output separately to verify object identity in one admission.
$fanout = $selected;
$fanout[0]['steps'][1]['inputs'] = $fanout[0]['steps'][0]['inputs'];
$fanout[1]['outputs'][0]['result'] = ['step' => 'derive', 'output' => 'node'];
$fanoutPlan = $admit($fanout, ProbeOriginBuild::AtProducerWithProjections);
$ripe = array_search(['keyhash', 'ripe'], array_column($fanoutPlan['nodes'], 'at'), true);
demand($ripe !== false, 'missing-ripe');
$forwarded = $fanoutPlan['nodes'][$shaIndex]['inputs']['bytes'];
check('forwarded-projection-shares-origin-and-record', static fn () =>
    $forwarded instanceof ProbeFieldProjection && $forwarded->from === $fanoutPlan['outputs']['result']
    && $forwarded === $fanoutPlan['nodes'][$ripe]['inputs']['bytes']);

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
