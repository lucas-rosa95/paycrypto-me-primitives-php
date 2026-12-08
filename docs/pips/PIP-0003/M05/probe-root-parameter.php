<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$previousChecks = count($checks);

function parameterProjection(array $plan, array $path, string $binding): ProbeFieldProjection
{
    $index = array_search($path, array_column($plan['nodes'], 'at'), true);
    demand($index !== false, 'missing-parameter-consumer');
    return $plan['nodes'][$index]['parameters'][$binding];
}

$markers = [
    'mainnet' => ['p2pkhVersion' => 'main-pkh', 'p2shVersion' => 'main-sh', 'segwitHrp' => 'main-hrp'],
    'testnet' => ['p2pkhVersion' => 'test-pkh', 'p2shVersion' => 'test-sh', 'segwitHrp' => 'test-hrp'],
];
$consumers = [
    'p2pkh-address' => ['payload', 'version', 'p2pkhVersion'],
    'nested-witness-address' => ['payload', 'version', 'p2shVersion'],
    'native-witness-address' => ['encode', 'hrp', 'segwitHrp'],
];
$admit = static fn (array $source, array $choices, string $network, ProbeOriginBuild $build) =>
    admitSelected($source, 'public-address', ['targets' => $choices], $network, 'parameter-fixture', $build);
foreach ($cases as [$root, $choices, $network]) {
    if ($root !== 'public-address') {
        continue;
    }
    $terminal = $choices[0]['composition'];
    [$step, $port, $field] = $consumers[$terminal];
    $tuplePlan = $admit($selected, $choices, $network, ProbeOriginBuild::WithRootInputRecords);
    $recordPlan = $admit($selected, $choices, $network, ProbeOriginBuild::WithRootParameterRecords);
    $tupleProjection = parameterProjection($tuplePlan, ['encode', $step], $port);
    $projection = parameterProjection($recordPlan, ['encode', $step], $port);
    $tuple = $tupleProjection->from;
    $origin = $projection->from;
    check("$terminal-$network-ordinary", static fn () =>
        $tuple === ['parameter', 'network', $network] && $origin instanceof ProbeRootParameter
        && $origin->port === 'network' && $origin->context === $network
        && $tupleProjection->field === $field && $projection->field === $field);
    $other = $network === 'mainnet' ? 'testnet' : 'mainnet';
    $tuple[2] = $other;
    check("$terminal-$network-copied-tuple-redirects-read", static fn () =>
        $markers[$tuple[2]][$tupleProjection->field] === $markers[$other][$field]
        && $markers[$tuple[2]][$field] !== $markers[$network][$field]
        && $tupleProjection->from[2] === $network);
    foreach (['context' => $other, 'port' => 'changed'] as $property => $replacement) {
        check("$terminal-$network-blocks-$property-at-write", static function () use (
            $origin, $property, $replacement, $network, $projection, $markers, $field
        ): bool {
            try {
                $origin->$property = $replacement;
            } catch (\Error $error) {
                return str_contains($error->getMessage(), 'readonly property ' . ProbeRootParameter::class . '::$' . $property)
                    && $origin->port === 'network' && $origin->context === $network
                    && $markers[$origin->context][$projection->field] === $markers[$network][$field];
            }
            return false;
        });
    }
}

// Two independently resolved steps consume the same root parameter through encode.
$fanout = $selected;
$copy = $fanout[2]['steps'][0];
$copy['id'] = 'second-payload';
$fanout[2]['steps'][] = $copy;
$origins = [];
foreach (['mainnet', 'testnet'] as $network) {
    $plan = $admit($fanout, $cases[1][1], $network, ProbeOriginBuild::WithRootParameterRecords);
    $first = parameterProjection($plan, ['encode', 'payload'], 'version');
    $second = parameterProjection($plan, ['encode', 'second-payload'], 'version');
    check("$network-shared-root-parameter", static fn () =>
        $first !== $second && $first->from === $second->from && $first->from->context === $network);
    $origins[$network] = $first->from;
}
check('separate-admissions-keep-independent-context', static fn () =>
    $origins['mainnet'] !== $origins['testnet'] && $origins['mainnet']->context === 'mainnet'
    && $origins['testnet']->context === 'testnet');

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
