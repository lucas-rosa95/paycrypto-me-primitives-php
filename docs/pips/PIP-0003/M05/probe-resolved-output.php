<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$previousChecks = count($checks);

// Only the source of a binding that comes from a capability output is under test.
// The destination port remains the key in the selected plan.
final readonly class ProbeOutputOrigin
{
    public function __construct(public array $path, public string $port) {}
}

function outputOriginRecord(array $source): ProbeOutputOrigin
{
    demand($source[0] === 'output', 'expected-output-origin');
    return new ProbeOutputOrigin($source[1], $source[2]);
}

// A symbolic consumer of the selected plan. Populate only earlier producers
// for a step input, or all producers for a composition export.
function producedValues(array $nodes): array
{
    $values = [];
    foreach ($nodes as $node) {
        foreach (capabilities()[$node['capability']]['outputs'] as $port => $_type) {
            $values[pathKey($node['at'])][$port] = $node['capability'];
        }
    }
    return $values;
}

function lookupProduced(array $values, array $path, string $port): string
{
    $producer = $values[pathKey($path)][$port] ?? null;
    demand($producer !== null, 'no-produced-value');
    return $producer;
}

function readOutputArray(array $source, array $values): string
{
    demand($source[0] === 'output', 'expected-output-origin');
    return lookupProduced($values, $source[1], $source[2]);
}

function outputTuple(array $path, string $port): array
{
    return ['output', $path, $port];
}

function readOutputRecord(ProbeOutputOrigin $source, array $values): string
{
    return lookupProduced($values, $source->path, $source->port);
}

function typeErrorAt(callable $call, string $function): bool
{
    try {
        $call();
    } catch (\TypeError $error) {
        return str_contains($error->getMessage(), $function . '(): Argument #');
    }
    return false;
}

$origin = $hash['nodes'][1]['inputs']['bytes'];
$earlierValues = producedValues([$hash['nodes'][0]]);
$record = outputOriginRecord($origin);
check('ripe-reads-sha-output', static fn () =>
    readOutputArray($origin, $earlierValues) === 'sha256'
    && readOutputRecord($record, $earlierValues) === 'sha256');

// Swap the two authored names before admission.
$wrongDraft = $selected;
$wrongDraft[0]['steps'][1]['inputs'][0]['bytes'] = ['step' => 'digest', 'output' => 'sha'];
rejects('swapped-authored-names', 'unknown-or-future-output', static fn () =>
    admitSelected($wrongDraft, 'hash160', ['targets' => []], 'mainnet', 'hash'));

// Swap the complete fields after resolution. Their PHP types now differ.
$swapped = ['output', $origin[2], $origin[1]];
check('array-swap-fails-at-lookup-call', static fn () =>
    typeErrorAt(static fn () => readOutputArray($swapped, $earlierValues), 'lookupProduced'));
check('record-swap-fails-at-construction', static fn () =>
    typeErrorAt(static fn () => new ProbeOutputOrigin($origin[2], $origin[1]), 'ProbeOutputOrigin::__construct'));
check('typed-tuple-factory-preserves-origin', static fn () => outputTuple($origin[1], $origin[2]) === $origin);
check('typed-tuple-factory-also-rejects-swap-at-construction', static fn () =>
    typeErrorAt(static fn () => outputTuple($origin[2], $origin[1]), 'outputTuple'));

// A projected field also has an array and a string after the variant tag.
$projection = $address['nodes'][$shaIndex]['inputs']['bytes'];
demand($projection === ['field', ['output', ['derive'], 'node'], 'publicKey'], 'expected-projection');
check('record-reader-rejects-projection-at-call', static fn () =>
    typeErrorAt(static fn () => readOutputRecord($projection, $earlierValues), 'readOutputRecord'));
rejects('array-reader-checks-origin-kind', 'expected-output-origin', static fn () =>
    readOutputArray($projection, $earlierValues));
rejects('record-adapter-checks-origin-kind', 'expected-output-origin', static fn () => outputOriginRecord($projection));
$mistagged = new ProbeOutputOrigin($projection[1], $projection[2]);
rejects('constructor-types-alone-admit-projection-payload', 'non-text-field', static fn () =>
    readOutputRecord($mistagged, $earlierValues));

// Send the valid sibling to the same consumer by mistake. The wrong value exists.
$pairValues = producedValues($pair['nodes']);
foreach (['first' => 'make-result', 'second' => 'second-result-fixture'] as $export => $producer) {
    $edge = $pair['outputs'][$export];
    check("pair-$export", static fn () => readOutputArray($edge, $pairValues) === $producer
        && readOutputRecord(outputOriginRecord($edge), $pairValues) === $producer);
}
$first = $pair['outputs']['first'];
$second = $pair['outputs']['second'];
demand($first[1] !== $second[1] && $first[2] === $second[2], 'expected-distinct-sibling-paths');
$expectedFirst = readOutputArray($first, $pairValues);
check('wrong-valid-sibling-reaches-both-consumers', static fn () =>
    readOutputArray($second, $pairValues) !== $expectedFirst
    && readOutputRecord(outputOriginRecord($second), $pairValues) !== $expectedFirst);

// A local write can also redirect a subsequent read in the same consumer.
$local = $first;
$local[1] = $second[1];
check('array-copy-local-write-redirects-only-local-read', static fn () =>
    readOutputArray($local, $pairValues) === 'second-result-fixture'
    && readOutputArray($pair['outputs']['first'], $pairValues) === 'make-result');
$firstRecord = outputOriginRecord($first);
check('readonly-path-replacement-fails-at-write', static function () use ($firstRecord, $second, $pairValues): bool {
    try {
        $firstRecord->path = $second[1];
    } catch (\Error $error) {
        return str_contains($error->getMessage(), 'readonly property')
            && readOutputRecord($firstRecord, $pairValues) === 'make-result';
    }
    return false;
});

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
