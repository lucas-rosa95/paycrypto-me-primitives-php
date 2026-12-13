<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
$before = count($checks);

// Model only expand's local ID bookkeeping. Hold output values constant so
// the counters isolate diagnostic work. Positions in the report are one-based.
function duplicateObservation(array $steps, string $mode): array
{
    $earlier = [];
    $firstPositions = [];
    $comparisons = 0;
    foreach ($steps as $index => $call) {
        $local = $call['id'];
        if (array_key_exists($local, $earlier)) {
            $current = count($earlier) + 1;
            demand($current === $index + 1, 'unexpected-prefix-length');
            $first = null;
            if ($mode === 'scan') {
                foreach ($steps as $previous => $candidate) {
                    ++$comparisons;
                    if ($candidate['id'] === $local) {
                        $first = $previous + 1;
                        break;
                    }
                }
            } elseif ($mode === 'store') {
                $first = $firstPositions[$local];
            }
            return [$current, $first, $comparisons, count($firstPositions)];
        }
        $earlier[$local] = [];
        if ($mode === 'store') {
            $firstPositions[$local] = $index + 1;
        }
    }
    return [null, null, $comparisons, count($firstPositions)];
}

$source = $selected;
$template = $source[0]['steps'][0];
$steps = [];
for ($i = 1; $i <= 256; ++$i) {
    $steps[] = ['id' => 's' . $i] + $template;
}
$source[0]['steps'] = $steps;
$source[0]['outputs'] = [['digest' => ['step' => 's256', 'output' => 'digest']]];
$admitHash = static fn ($draft) => admitSelected($draft, 'hash160', ['targets' => []], 'mainnet', 'stress');
check('valid-long-list', static fn () => count($admitHash($source)['nodes']) === 256);
foreach ([[1, 2], [1, 256], [255, 256], [0, 0]] as [$first, $current]) {
    $draft = $source;
    if ($current > 0) {
        $draft[0]['steps'][$current - 1]['id'] = 's' . $first;
        rejects("selected-$first-$current", 'duplicate-step', static fn () => $admitHash($draft),
            "Duplicate step id 's$first' in composition 'hash160', step $current (catalogue entry 1).");
    }
    foreach (['current', 'scan', 'store'] as $mode) {
        $seen = $current === 0 ? 256 : $current - 1;
        $expected = [
            $current ?: null,
            $mode === 'current' ? null : ($first ?: null),
            $mode === 'scan' ? $first : 0,
            $mode === 'store' ? $seen : 0,
        ];
        check("$mode-$first-$current", static fn () =>
            duplicateObservation($draft[0]['steps'], $mode) === $expected);
    }
}
printf("PHP %s: %d duplicate-step controls passed.\n", PHP_VERSION, count($checks) - $before);
