<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();

// Keep the selected reader, index check and resolver. Only the diagnostic varies.
function catalogueTrial(array $source, string $mode): array
{
    $flows = [];
    $positions = [];
    $comparisons = 0;
    foreach ($source as $index => $entry) {
        $flow = selectedFlow($entry, $index);
        try {
            indexFlow($flows, $flow);
        } catch (Rejected $error) {
            if ($error->reason !== 'duplicate-flow') {
                throw $error;
            }
            $id = $flow['id'];
            $diagnostic = [$error->reason, $id, $index + 1];
            if ($mode === 'scan') {
                foreach ($source as $previous => $candidate) {
                    ++$comparisons;
                    if ($candidate['id'] === $id) {
                        $diagnostic[] = $previous + 1;
                        break;
                    }
                }
            } elseif ($mode === 'store') {
                $diagnostic[] = $positions[$id];
            }
            return [$diagnostic, $comparisons, count($positions)];
        }
        if ($mode === 'store') {
            $positions[$flow['id']] = $index + 1;
        }
    }
    return [resolvePlan($flows, 'hash160', [], 'mainnet'), $comparisons, count($positions)];
}

$catalogue = [$selected[0]];
for ($ordinal = 2; $ordinal <= 256; ++$ordinal) {
    $catalogue[] = ['id' => "generated-$ordinal"] + $selected[0];
}
$admit = static fn ($draft) => admitSelected($draft, 'hash160', ['targets' => []], 'mainnet', 'generated');
$expected = $admit($catalogue);
$inputs = ['valid' => $catalogue];
foreach ([2, 249] as $first) {
    $draft = $catalogue;
    $draft[$first - 1]['id'] = $draft[255]['id'];
    rejects("actual-collision-$first", 'duplicate-flow', static fn () => $admit($draft),
        "Duplicate composition id 'generated-256' at entries $first and 256.");
    $inputs["first-$first"] = $draft;
    $repair = $draft;
    $repair[$first - 1]['id'] = "generated-$first";
    demand($repair === $catalogue && $admit($repair) === $expected, 'first-repair-failed');
    $repair = $draft;
    $repair[255]['id'] = 'replacement';
    demand($admit($repair) === $expected && $repair !== $catalogue, 'collision-only-repair');
}
foreach ($inputs as $label => $draft) {
    foreach (['current', 'scan', 'store'] as $mode) {
        [$result, $comparisons, $slots] = catalogueTrial($draft, $mode);
        if ($label === 'valid') {
            demand($result === $expected && $comparisons === 0, 'valid-plan-changed');
            $count = 256;
        } else {
            $first = $label === 'first-2' ? 2 : 249;
            $location = ['duplicate-flow', 'generated-256', 256];
            if ($mode !== 'current') {
                $location[] = $first;
            }
            demand($location === $result, 'incorrect-location');
            demand($comparisons === ($mode === 'scan' ? $first : 0), 'incorrect-scan-count');
            $count = 255;
        }
        demand($slots === ($mode === 'store' ? $count : 0), 'incorrect-position-count');
        printf("%s %s %s comparisons=%d positions=%d\n", PHP_VERSION, $label, $mode, $comparisons, $slots);
    }
}
