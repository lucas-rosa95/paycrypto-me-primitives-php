<?php
declare(strict_types=1);

namespace M05C2Lab;


ob_start();
require __DIR__ . '/probe-named-references.php';
ob_end_clean();
$priorCount = count($checks);

// Research variant. Keep the stored value typed and inspect step before assignment.
final readonly class CheckedStepOutput
{
    public string $step;

    public function __construct(mixed $step, public string $port)
    {
        $this->step = textField($step);
    }
}

foreach ([0 => 'weak', 1 => 'strict'] as $mode => $label) {
    // Compile the actual calls under each caller mode, as in the named-reference probe.
    $call = eval("declare(strict_types=$mode);" . <<<'CALLER'
        namespace M05C2Lab;
        return static function (string $form, mixed $step): array {
            if ($form === 'associative') {
                return namedSource(['kind' => 'output', 'step' => $step, 'port' => 'digest']);
            }
            $reference = match ($form) {
                'current' => new NamedReferences\StepOutput(step: $step, port: 'digest'),
                'checked' => new CheckedStepOutput(step: $step, port: 'digest'),
            };
            return ['output', $reference->step, $reference->port];
        };
        CALLER);
    foreach (['associative', 'current', 'checked'] as $form) {
        check("$label-$form-text", static fn () => $call($form, 'sha') === ['output', 'sha', 'digest']);
        if ($form !== 'current') {
            rejects("$label-$form-integer", 'non-text-field', static fn () => $call($form, 123));
        } elseif ($mode === 1) {
            nativeFailure('strict-current-integer', \TypeError::class, static fn () => $call($form, 123));
        } else {
            check('weak-current-coerces-integer', static fn () => $call($form, 123) === ['output', '123', 'digest']);
        }
    }
}
echo json_encode(['php' => PHP_VERSION, 'prior' => $priorCount, 'passed' => array_slice($checks, $priorCount)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . "\n";
