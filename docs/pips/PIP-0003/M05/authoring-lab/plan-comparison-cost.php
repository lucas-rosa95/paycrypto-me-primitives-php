<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-plan-view.php';
ob_end_clean();

// Report median elapsed microseconds per call, including common loop/callback overhead.
function medianCallTime(callable $call, int $iterations): float
{
    $call();
    $samples = [];
    for ($batch = 0; $batch < 9; ++$batch) {
        $start = hrtime(true);
        for ($i = 0; $i < $iterations; ++$i) {
            $call();
        }
        $samples[] = (hrtime(true) - $start) / (1000 * $iterations);
    }
    sort($samples);
    return $samples[4];
}

$source = [$selected[0]];
$root = 'hash160';
for ($depth = 0; $depth <= 9; ++$depth) {
    if (in_array($depth, [0, 4, 7, 9], true)) {
        $admit = static fn () => admitSelected($source, $root, ['targets' => []], 'mainnet', 'cost');
        $owned = $admit();
        $independent = $admit();
        $shared = $owned;
        $early = $independent;
        $early['nodes'][0]['capability'] = 'different';
        $late = $independent;
        $late['outputs']['digest'][2] = 'different';
        $count = count($owned['nodes']);
        demand($count === 2 ** ($depth + 1) && $owned === $independent
            && $owned !== $early && $owned !== $late, 'comparison-controls');
        printf("nodes=%d authoredSteps=%d\n", $count, 2 * count($source));
        foreach (['shared' => $shared, 'independent' => $independent, 'early' => $early, 'late' => $late] as $label => $candidate) {
            $compare = static fn (): bool => $owned === $candidate;
            printf("%s %.3f us\n", $label, medianCallTime($compare, max(80, intdiv(65536, $count))));
        }
    }
    if ($depth < 9) {
        $parent = 'level-' . ($depth + 1);
        $children = [];
        foreach (['left', 'right'] as $id) {
            $children[] = ['id' => $id, 'composition' => $root,
                'inputs' => [['bytes' => ['input' => 'bytes']]], 'parameters' => []];
        }
        $source[] = ['id' => $parent, 'contract' => 'hash160', 'steps' => $children,
            'outputs' => [['digest' => ['step' => 'right', 'output' => 'digest']]]];
        $root = $parent;
    }
}

// Separate historic fixture format. Include the whole symbolic call for context.
$fresh = \fitnessAssemble(\fitnessFixture(false))['mainnet/p2pkh'];
$checkedInvoke = static function () use ($compiled, $fresh): array {
    demand($compiled === $fresh, 'different-plan');
    return \fitnessRun($compiled);
};
demand($checkedInvoke() === $invoke(), 'different-execution');
printf("symbolic nodes=%d plain=%.3f us checked=%.3f us\n", count($compiled['steps']),
    medianCallTime($invoke, 5000), medianCallTime($checkedInvoke, 5000));
