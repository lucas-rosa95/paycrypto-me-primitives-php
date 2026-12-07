<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$previousChecks = count($checks);

// Compare the same detached source at the symbolic reader boundary. Production
// source types and the mechanism for proving field roles belong to later work.
final readonly class ProbeFieldProjection
{
    public function __construct(public ProbeOutputOrigin|array $from, public string $field) {}
}

function projectionCandidate(array $tuple): ProbeFieldProjection
{
    demand($tuple[0] === 'field', 'expected-field-projection');
    return new ProbeFieldProjection($tuple[1], $tuple[2]);
}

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

$admit = static fn (array $draft) => admitSelected($draft, 'public-address', ['targets' => $cases[1][1]],
    'mainnet', 'projection', ProbeOriginBuild::AtProducer);
$plan = $admit($selected);
$paths = array_column($plan['nodes'], 'at');
$payload = array_search(['encode', 'payload'], $paths, true);
$derive = array_search(['derive'], $paths, true);
demand($payload !== false && $derive !== false && $paths[$shaIndex] === ['keyhash', 'sha'], 'missing-fixture-node');
$key = $plan['nodes'][$shaIndex]['inputs']['bytes'];
$version = $plan['nodes'][$payload]['parameters']['version'];
$keyRecord = projectionCandidate($key);
$versionRecord = projectionCandidate($version);
$imported = $plan['nodes'][$derive]['inputs']['parent'];

check('ordinary-key-and-version', static fn () =>
    symbolicMember($key[1], $key[2]) === 'derived-key'
    && $keyRecord->from === $key[1] && symbolicMember($keyRecord->from, $keyRecord->field) === 'derived-key'
    && symbolicMember($version[1], $version[2]) === 'p2pkh-version'
    && symbolicMember($versionRecord->from, $versionRecord->field) === 'p2pkh-version');

// Both replacements exist. A lookup failure would hide the difference under test.
$key[1] = $imported;
$version[2] = 'p2shVersion';
check('local-tuple-edits-redirect-both-reads', static fn () =>
    symbolicMember($key[1], $key[2]) === 'imported-key' && symbolicMember($version[1], $version[2]) === 'p2sh-version');
check('original-plan-still-selects-both-members', static fn () =>
    $plan['nodes'][$shaIndex]['inputs']['bytes'][1] === $keyRecord->from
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
$wrongRecord = projectionCandidate($wrongKey);
check('both-retain-wrong-initial-source', static fn () =>
    symbolicMember($wrongKey[1], $wrongKey[2]) === 'imported-key'
    && symbolicMember($wrongRecord->from, $wrongRecord->field) === 'imported-key');
$wrong[1]['steps'][3]['inputs'][0]['bytes']['field'] = 'typo';
rejects('unknown-authored-field-still-fails', 'unknown-field-projection', static fn () => $admit($wrong));

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
