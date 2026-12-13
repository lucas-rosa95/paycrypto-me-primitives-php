<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-node-consumption.php';
ob_end_clean();
$previousChecks = count($checks);

// Negative control: accepting resolved data lets an edit reach the same reader.
final readonly class ProbeUncheckedPlan
{
    public function __construct(public array $plan) {}

    public function invoke(array $arguments): array
    {
        return nodeFixtureResult($this->plan, $arguments);
    }
}

// Two fixture owners with the same selected admission and symbolic consumption.
function fixtureAssembly(array $source, string $root, array $targets): array
{
    return admitSelected($source, $root, ['targets' => $targets], 'synthetic', 'plan-test',
        ProbeOriginBuild::WithNodeRecords);
}

final readonly class ProbeBoundPlan
{
    private array $plan;

    public function __construct(array $source, string $root, array $targets)
    {
        $this->plan = fixtureAssembly($source, $root, $targets);
    }

    public function view(): array { return $this->plan; }
    public function invoke(array $arguments): array { return nodeFixtureResult($this->plan, $arguments); }
    public function __serialize(): array { throw new Rejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new Rejected('serialization-disabled'); }
}

function boundPlanFunctions(array $source, string $root, array $targets): array
{
    $plan = fixtureAssembly($source, $root, $targets);
    return [
        static fn (): array => $plan,
        static fn (array $arguments): array => nodeFixtureResult($plan, $arguments),
    ];
}

$index = array_flip(array_column($selected, 'id'));
$reversed = $selected;
$reversed[$index['hash160']]['steps'] = array_reverse($selected[$index['hash160']]['steps']);
$swappedExports = $selected;
$swappedExports[$index['pair']]['outputs'][0]['first']['step'] = 'right';
$swappedExports[$index['pair']]['outputs'][1]['second']['step'] = 'left';

foreach (['object', 'closures'] as $owner) {
    $assemble = static function (array $source, string $root, array $targets) use ($owner): array {
        if ($owner === 'closures') {
            return boundPlanFunctions($source, $root, $targets);
        }
        $plan = new ProbeBoundPlan($source, $root, $targets);
        return [$plan->view(...), $plan->invoke(...)];
    };
    rejects("$owner-rejects-future-source-before-invocation", 'unknown-or-future-output',
        static fn () => $assemble($reversed, 'hash160', []));
    [$inspect, $invoke] = $assemble($selected, 'pair', $pairTargets);
    $edited = $inspect();
    [$edited['outputs']['first'], $edited['outputs']['second']] = [$edited['outputs']['second'], $edited['outputs']['first']];
    $address = ['address' => 'A'];
    check("$owner-detached-exports-preserve-bound-result", static fn () =>
        (new ProbeUncheckedPlan($edited))->invoke($address) === $ba && $invoke($address) === $ab);
    rejects("$owner-refuses-view-as-source", 'flows-not-list',
        static fn () => $assemble($edited, 'pair', $pairTargets));
    // Independent siblings expose a limit of checking only dependencies or return values.
    $reordered = $inspect();
    $reordered['nodes'] = array_reverse($reordered['nodes']);
    $firstPath = static fn (array $plan): array => $plan['nodes'][0]->at;
    check("$owner-independent-order-edit-is-invisible-in-result", static fn () =>
        $firstPath($reordered) === ['right', 'end', 'emit']
        && $firstPath($inspect()) === ['left', 'end', 'emit']
        && (new ProbeUncheckedPlan($reordered))->invoke($address) === $invoke($address));
    [, $other] = $assemble($swappedExports, 'pair', $pairTargets);
    check("$owner-new-declaration-can-legitimately-swap-exports", static fn () =>
        $other($address) === $ba && $invoke($address) === $ab);

    [$inspect, $invoke] = $assemble($selected, 'hash160', []);
    $edited = $inspect();
    $edited['nodes'] = array_reverse($edited['nodes']);
    $unchecked = new ProbeUncheckedPlan($edited);
    check("$owner-unchecked-order-fails-only-when-read", static function () use ($unchecked): bool {
        set_error_handler(static function (int $level, string $message): never {
            throw new \ErrorException($message, 0, $level);
        }, E_WARNING);
        try {
            $unchecked->invoke(['bytes' => 'A']);
        } catch (\ErrorException $error) {
            return str_contains($error->getMessage(), 'Undefined array key')
                && str_contains($error->getMessage(), 'sha');
        } finally {
            restore_error_handler();
        }
        return false;
    });
    check("$owner-detached-order-preserves-bound-result", static fn () =>
        $invoke(['bytes' => 'A']) === ['digest' => 'ripemd160(sha256(A))']);
}

// Isolate write protection from constructor provenance, using the same public property.
foreach (['nodes', 'outputs'] as $collection) {
    check("readonly-blocks-replacement-of-$collection", static function () use ($unchecked, $collection): bool {
        try {
            $unchecked->plan[$collection] = [];
        } catch (\Error $error) {
            return str_contains($error->getMessage(), 'readonly property ' . ProbeUncheckedPlan::class . '::$plan');
        }
        return false;
    });
}

echo json_encode(['php' => PHP_VERSION, 'passed' => array_slice($checks, $previousChecks)],
    JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
