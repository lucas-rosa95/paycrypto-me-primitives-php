<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require dirname(__DIR__) . '/probe-integrated-admission.php';
ob_end_clean();

// All four paths normalize every visited record and then reject or resolve.
// The extra ordinal in "inline" belongs to the normalized private record only.
function timedCatalogue(array $source, string $mode): array
{
    $flows = [];
    foreach ($source as $index => $entry) {
        $flow = selectedFlow($entry, $index);
        $id = $flow['id'];
        if (isset($flows[$id])) {
            $first = null;
            if ($mode === 'inline') {
                $first = $flows[$id]['ordinal'];
            } elseif ($mode === 'source') {
                foreach ($source as $previous => $candidate) {
                    if ($candidate['id'] === $id) {
                        $first = $previous + 1;
                        break;
                    }
                }
            } elseif ($mode === 'keys') {
                $first = 0;
                foreach ($flows as $key => $_) {
                    ++$first;
                    if ($key === $id) {
                        break;
                    }
                }
            }
            throw new Rejected('duplicate-flow', json_encode([$id, $first, $index + 1], JSON_THROW_ON_ERROR));
        }
        if ($mode === 'inline') {
            $flow['ordinal'] = $index + 1;
        }
        $flows[$id] = $flow;
    }
    return resolvePlan($flows, 'hash160', [], 'mainnet');
}

foreach ([16, 256, 1024] as $size) {
    $clean = [$selected[0]];
    for ($ordinal = 2; $ordinal <= $size; ++$ordinal) {
        $clean[] = ['id' => "generated-$ordinal"] + $selected[0];
    }
    $expected = admitSelected($clean, 'hash160', ['targets' => []], 'mainnet', 'generated');
    foreach ([0, 2, $size - 1] as $first) {
        $draft = $clean;
        if ($first) {
            $draft[$first - 1]['id'] = "generated-$size";
        }
        $modes = ['current', 'source', 'keys', 'inline'];
        $samples = $peaks = [];
        for ($round = 0; $round <= 8; ++$round) {
            foreach ($modes as $mode) {
                $batch = max(2, intdiv(1024, $size));
                memory_reset_peak_usage();
                $startBytes = memory_get_usage();
                $start = hrtime(true);
                for ($i = 0; $i < $batch; ++$i) {
                    try {
                        $result = timedCatalogue($draft, $mode);
                        demand($first === 0 && $result === $expected, 'wrong-plan');
                    } catch (Rejected $e) {
                        demand($first > 0 && $e->reason === 'duplicate-flow' &&
                            json_decode($e->getMessage(), true) === ["generated-$size", $mode === 'current' ? null : $first, $size],
                            'wrong-collision');
                    }
                }
                $elapsed = (hrtime(true) - $start) / $batch / 1000;
                $peak = memory_get_peak_usage() - $startBytes;
                if ($round > 0) {
                    $samples[$mode][] = $elapsed;
                    $peaks[$mode][] = $peak;
                }
            }
            $modes[] = array_shift($modes);
        }
        foreach ($samples as $mode => $values) {
            sort($values);
            sort($peaks[$mode]);
            printf("%s %d %d %s %.1f [%.1f, %.1f] %.0f\n", PHP_VERSION, $size, $first, $mode,
                ($values[3] + $values[4]) / 2, min($values), max($values), ($peaks[$mode][3] + $peaks[$mode][4]) / 2);
        }
    }
}

// Isolate the resolver's actual failure branch with a prebuilt 1023-entry index.
// Keep the exception construction and catch inside each timed iteration.
$index = [];
foreach (array_slice($clean, 0, -1) as $entry) {
    $flow = selectedFlow($entry);
    indexFlow($index, $flow);
}
foreach ([2, 1023] as $first) {
    $duplicate = $index["generated-$first"];
    $samples = [];
    for ($round = 0; $round <= 8; ++$round) {
        $start = hrtime(true);
        for ($i = 0; $i < 1000; ++$i) {
            try {
                indexFlow($index, $duplicate);
            } catch (Rejected $error) {
                continue;
            }
            throw new \LogicException('Expected collision');
        }
        if ($round > 0) {
            $samples[] = (hrtime(true) - $start) / 1000000;
        }
    }
    sort($samples);
    printf("%s isolated first=%d %.2f µs\n", PHP_VERSION, $first, ($samples[3] + $samples[4]) / 2);
}
