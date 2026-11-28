<?php
declare(strict_types=1);

namespace M05C2Lab;

use M05C2Lab\NamedReferences\StepOutput;

// Compare the same output reference at distinct, explicitly bounded source boundaries.
ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();
$priorCount = count($checks);

function outputFromEntries(array $entries): array
{
    $record = fields($entries, ['step', 'port']);
    return ['output', textField($record['step']), textField($record['port'])];
}

// Yield each field occurrence straight to PHP's named-argument binder.
function argumentsFromEntries(array $entries): \Generator
{
    foreach ($entries as [$field, $value]) {
        yield $field => $value;
    }
}

// Laboratory fixtures only. Exercise native duplicate-attribute rejection on original text.
// This is a reference-sized comparison, not an XML document loader or production grammar.
function outputFromXmlFixture(string $text): array
{
    demand(!str_contains($text, '<!'), 'fixture-markup-outside-scope');
    $oldMode = libxml_use_internal_errors(true);
    try {
        $doc = new \DOMDocument();
        demand($doc->loadXML($text, LIBXML_NONET), 'malformed-xml');
    } finally {
        libxml_clear_errors();
        libxml_use_internal_errors($oldMode);
    }
    $node = $doc->documentElement;
    demand($node->tagName === 'output' && !$node->hasChildNodes(), 'output-element-required');
    $entries = [];
    foreach ($node->attributes as $attribute) {
        $entries[] = [$attribute->name, $attribute->value];
    }
    return outputFromEntries($entries);
}

$entries = [['step', 'sha'], ['port', 'digest']];
$xml = '<output step="sha" port="digest"/>';
$expected = ['output', 'sha', 'digest'];
foreach (['identical' => 'sha', 'conflicting' => 'wrong'] as $label => $earlier) {
    $repeated = [['step', $earlier], ...$entries];
    rejects("entries-reject-$label-repeat", 'duplicate-field', static fn () => outputFromEntries($repeated));

    $xmlRepeat = '<output step="' . $earlier . '" step="sha" port="digest"/>';
    rejects("xml-rejects-$label-repeat", 'malformed-xml', static fn () => outputFromXmlFixture($xmlRepeat));

    nativeFailure("typed-stream-rejects-$label-repeat", \Error::class,
        static fn () => new StepOutput(...argumentsFromEntries($repeated)));
    check("materializing-stream-loses-$label-repeat", static fn () =>
        typedSource(new StepOutput(...iterator_to_array(argumentsFromEntries($repeated)))) === $expected);

    $map = array_column($repeated, 1, 0);
    check("map-loses-$label-repeat", static fn () => namedSource(['kind' => 'output', ...$map]) === $expected);
    check("typed-unpack-loses-$label-repeat", static fn () => typedSource(new StepOutput(...$map)) === $expected);
}

// Dynamic producers can present the same fragments separately or merge them first.
function fromArgumentMap(array $map): \Generator
{
    yield from $map;
}
foreach (['identical' => 'sha', 'conflicting' => 'wrong'] as $label => $earlier) {
    $first = ['step' => $earlier];
    $second = ['step' => 'sha', 'port' => 'digest'];
    nativeFailure("separate-unpacks-reject-$label-repeat", \Error::class,
        static fn () => new StepOutput(...$first, ...$second));
    $merged = array_merge($first, $second);
    check("generator-after-merge-loses-$label-repeat", static fn () =>
        typedSource(new StepOutput(...fromArgumentMap($merged))) === $expected);
}
check('separate-disjoint-unpacks-admit', static fn () =>
    typedSource(new StepOutput(...['port' => 'digest'], ...['step' => 'sha'])) === $expected);
check('generator-from-clean-map-admits', static fn () =>
    typedSource(new StepOutput(...fromArgumentMap(['step' => 'sha', 'port' => 'digest']))) === $expected);

rejects('entries-reject-unknown', 'unknown-field', static fn () => outputFromEntries([...$entries, ['typo', 'x']]));
rejects('xml-rejects-unknown-at-schema', 'unknown-field', static fn () => outputFromXmlFixture('<output step="sha" port="digest" typo="x"/>'));
rejects('entries-reject-missing', 'missing-field', static fn () => outputFromEntries([['step', 'sha']]));
rejects('xml-rejects-missing-at-schema', 'missing-field', static fn () => outputFromXmlFixture('<output step="sha"/>'));

// A PHP list received in memory cannot attest how the caller built it.
$overwrittenList = [0 => ['step', 'wrong'], 0 => ['step', 'sha'], 1 => ['port', 'digest']];
check('earlier-index-write-invisible-even-to-entry-reader', static fn () => outputFromEntries($overwrittenList) === $expected);

// JSON only preserves occurrences here because they are array elements in the original text.
$jsonPairs = '[["step","wrong"],["step","sha"],["port","digest"]]';
rejects('raw-json-entries-retain-repeat', 'duplicate-field', static fn () => outputFromEntries(json_decode($jsonPairs, true, flags: JSON_THROW_ON_ERROR)));
$jsonObject = '{"step":"wrong","step":"sha","port":"digest"}';
check('ordinary-json-object-decode-loses-repeat', static fn () => typedSource(new StepOutput(...json_decode($jsonObject, true, flags: JSON_THROW_ON_ERROR))) === $expected);

foreach ([
    'named-map' => namedSource(['kind' => 'output', 'step' => 'sha', 'port' => 'digest']),
    'named-call' => typedSource(new StepOutput(step: 'sha', port: 'digest')),
    'typed-stream' => typedSource(new StepOutput(...argumentsFromEntries(array_reverse($entries)))),
    'entries' => outputFromEntries(array_reverse($entries)),
    'raw-xml' => outputFromXmlFixture($xml),
] as $form => $reference) {
    $candidate = $normalized;
    $candidate[0]['steps'][1]['inputs'][0]['source'] = $reference;
    foreach ($cases as $i => [$root, $targets, $network]) {
        check("$form-plan-$i", static fn () => Snapshot::admit($candidate, $root, $targets, $network)->view() === $plans[$i]);
    }
}

$bad = $normalized;
$bad[0]['steps'][1]['inputs'][0]['source'] = outputFromXmlFixture('<output step="absent" port="digest"/>');
rejects('well-formed-reference-still-needs-resolution', 'unknown-or-future-output', static fn () => Snapshot::admit($bad, 'hash160', []));
echo json_encode(['php' => PHP_VERSION, 'prior' => $priorCount, 'additional' => count($checks) - $priorCount,
    'passed' => array_slice($checks, $priorCount)], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT) . "\n";
