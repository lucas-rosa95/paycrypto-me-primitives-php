<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();

// Change only the declared identity behind the right occurrence.
$alternate = $associative;
$ids = array_column($alternate, 'id');
$alternateFinish = $alternate[array_search('finish', $ids, true)];
$alternateFinish['id'] = 'finish-copy';
$alternate[] = $alternateFinish;
$alternate[array_search('pair', $ids, true)]['steps'][1]['target'] = 'finish-copy';
$admit = static fn (array $declarations): array =>
    Snapshot::admit(fromAssociative($declarations), 'pair', $pairTargets, 'synthetic')->view();
demand($admit($associative) === $admit($alternate), 'expanded-views-differ');

// Incremental live PHP heap for detached declaration arrays and scalar leaves.
// Slots and input already exist. PHP may share immutable string storage.
function retainedBytes(array $source, int $count, bool $shared): int
{
    $slots = array_fill(0, $count, null);
    $before = memory_get_usage(false);
    foreach (array_keys($slots) as $index) {
        $slots[$index] = $shared && $index > 0 ? $slots[0] : scalarSnapshot($source);
    }
    return memory_get_usage(false) - $before;
}

echo json_encode([
    'php' => PHP_VERSION,
    'different_declared_targets_same_expanded_view' => true,
    'declarations' => count($associative),
    'one_copy_bytes' => retainedBytes($associative, 1, false),
    'eight_copies_bytes' => retainedBytes($associative, 8, false),
    'one_copy_shared_eight_ways_bytes' => retainedBytes($associative, 8, true),
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . PHP_EOL;
