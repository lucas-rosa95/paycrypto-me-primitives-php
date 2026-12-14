<?php
declare(strict_types=1);

namespace M05C4Lab;

// Offline boundary models only. Tokens stand for whole binary values and
// provider verdicts. No wire parsing, crypto, production API or new policy.
final class Failure extends \RuntimeException {}

final readonly class Node
{
    public function __construct(
        public string $version = 'xpub',
        public int $depth = 0,
        public string $parentFingerprint = '0000',
        public int $childNumber = 0,
        public string $chainCode = 'chain',
        public string $publicKey = 'K',
    ) {}
}

final readonly class Envelope
{
    public function __construct(public Node $fields, public int $length = 78) {}
}

final readonly class PointAdditionOutcome
{
    private function __construct(private ?string $key) {}
    public static function finite(string $key): self { return new self($key); }
    public static function confirmedInfinity(): self { return new self(null); }
    public function isInfinity(): bool { return $this->key === null; }
    public function compressedPublicKey(): string { return $this->key ?? throw new \LogicException(); }
}

final class Doubles
{
    public array $stages = [];
    public int $pointAdmissions = 0;
    public int $eccCalls = 0; // Derivation/output additions, separate from imported point admission.
    public int $hmacCalls = 0;
    public array $attempts = [];
    public array $hash160Inputs = [];
    public array $shaInputs = [];
    public array $guards = [];

    // Fixture lookup by requested child number. Unlisted edges are finite.
    public function __construct(public array $tweaks = []) {}

    public function decode(string $text, Envelope $fixture): Envelope
    {
        if ($text !== 'checked') {
            throw new Failure('MALFORMED_INPUT');
        }
        return $fixture;
    }

    public function admit(string $point): string
    {
        ++$this->pointAdmissions;
        return $point === 'off-curve' ? throw new Failure('MALFORMED_INPUT') : $point;
    }

    public function hmac(Node $parent, int $index): array
    {
        ++$this->hmacCalls;
        $this->attempts[] = [$parent->chainCode, $parent->publicKey, $index];
        return [$this->tweaks[$index] ?? "t$index", "$parent->chainCode/$index"];
    }

    public function addScalar(string $point, string $tweak): PointAdditionOutcome
    {
        ++$this->eccCalls;
        $this->admit($point);
        return match ($tweak) {
            'cancels' => PointAdditionOutcome::confirmedInfinity(),
            'zero' => PointAdditionOutcome::finite($point),
            default => PointAdditionOutcome::finite("$point+$tweak"),
        };
    }

    public function sha256(string $input): string
    {
        $this->shaInputs[] = $input;
        return "sha($input)";
    }

    public function hash160(string $key): string
    {
        $this->hash160Inputs[] = $key;
        return 'ripe(' . $this->sha256($key) . ')';
    }
}

// B exposes all five stages. After decoding they consume the same fields.
// Require full coverage but deliberately omit ordering proofs in this control.
const ORDER = ['base58check-decode', 'structure-metadata', 'version-eligibility', 'point-validity', 'intent-compatibility'];
const INTENTS = ['xpub' => ['mainnet', 'p2pkh'], 'vpub' => ['testnet', 'p2wpkh']];

function composedAdmission(Doubles $io, array $steps, string $text, Envelope $fixture, array $intent): Node
{
    if (count($steps) !== count(ORDER) || array_diff(ORDER, $steps) || $steps[0] !== ORDER[0]) {
        throw new Failure('INVALID_DEFINITION');
    }
    foreach ($steps as $stage) {
        $io->stages[] = $stage;
        switch ($stage) {
            case 'base58check-decode':
                $decoded = $io->decode($text, $fixture);
                $node = $decoded->fields;
                break;
            case 'structure-metadata':
                if ($decoded->length !== 78 || ($node->depth === 0 &&
                    ($node->parentFingerprint !== '0000' || $node->childNumber !== 0))) {
                    throw new Failure('MALFORMED_INPUT');
                }
                break;
            case 'version-eligibility':
                if (!isset(INTENTS[$node->version])) {
                    throw new Failure('UNSUPPORTED_VERSION');
                }
                break;
            case 'point-validity':
                $io->admit($node->publicKey);
                break;
            case 'intent-compatibility':
                if ((INTENTS[$node->version] ?? null) !== $intent) {
                    throw new Failure('INCOMPATIBLE_INTENT');
                }
        }
    }
    return $node;
}

// A owns the order. No catalogue argument can change it.
function admit(Doubles $io, string $text, Envelope $fixture, array $intent): Node
{
    return composedAdmission($io, ORDER, $text, $fixture, $intent);
}

// Inputs here have passed raw path admission. Only capacity depends on the node.
function remainingDepth(Doubles $io, Node $node, array $path, string $owner): array
{
    $io->guards[] = $owner;
    if (count($path) > 255 - $node->depth) {
        throw new Failure('PATH_BOUNDS');
    }
    return $path;
}

function admitWithDepth(Doubles $io, string $text, Envelope $fixture, array $intent, array $path): Node
{
    $node = admit($io, $text, $fixture, $intent);
    remainingDepth($io, $node, $path, 'admit');
    return $node;
}

// Model just the eager admission call in fromEntries, before source error mapping.
function provision(callable $admission, Doubles $io, Envelope $fixture): Node
{
    return $admission($io, 'checked', $fixture, INTENTS['xpub']);
}

// Isolated C3 rule for a single request. Origins are [occurrence path, port].
// C has only parent + request path, hence no checked origin to cross-wire.
function checkOrigins(string $placement, string $parentRequest, string $pathRequest, array $parent, ?array $checked): void
{
    if ($parentRequest !== $pathRequest || ($placement === 'A' && $parent !== $checked)) {
        throw new Failure('INVALID_DEFINITION');
    }
}

function deriveRequest(string $placement, Doubles $io, Envelope $fixture, array $path): Node
{
    $node = $placement === 'B'
        ? admitWithDepth($io, 'checked', $fixture, INTENTS['xpub'], $path)
        : admit($io, 'checked', $fixture, INTENTS['xpub']);
    if ($placement === 'A') {
        $path = remainingDepth($io, $node, $path, 'depth');
    }
    return derive($io, $node, $path);
}

function tweak(Doubles $io, string $point, string $left): string
{
    if ($left === 'out-of-range') {
        throw new Failure('INVALID_CHILD');
    }
    $sum = $io->addScalar($point, $left);
    return $sum->isInfinity() ? throw new Failure('INVALID_CHILD') : $sum->compressedPublicKey();
}

function fingerprint(Doubles $io, Node $parent): string
{
    return 'first4(' . $io->hash160($parent->publicKey) . ')';
}

function child(Node $parent, int $index, string $key, string $right, string $fingerprint): Node
{
    return new Node($parent->version, $parent->depth + 1, $fingerprint, $index, $right, $key);
}

// A: direct callers get the same protection even without a composition.
function derive(Doubles $io, Node $parent, mixed $path): Node
{
    if (!is_array($path) || !$path || count($path) > 255 || !array_is_list($path)) {
        throw new Failure('PATH_BOUNDS');
    }
    foreach ($path as $index) {
        if (!is_int($index) || $index < 0 || $index > 0x7fffffff) {
            throw new Failure('PATH_BOUNDS');
        }
    }
    remainingDepth($io, $parent, $path, 'derive');
    foreach ($path as $index) {
        [$left, $right] = $io->hmac($parent, $index);
        $key = tweak($io, $parent->publicKey, $left);
        $parent = child($parent, $index, $key, $right, fingerprint($io, $parent));
    }
    return $parent;
}

// B: allow exact-length specialization. Each group reads the previous node
// and its own path position. The guard takes an already shape-checked path.
function edgePlan(int $length): array
{
    $plan = [];
    for ($i = 0; $i < $length; ++$i) {
        foreach (['hmac-sha512', 'split', 'tweak', 'parent-fingerprint', 'child'] as $step) {
            $plan[] = [$i, $step];
        }
    }
    return $plan;
}

function runPlan(Doubles $io, Node $parent, array $path, array $plan): Node
{
    remainingDepth($io, $parent, $path, 'derive');
    if (count($plan) !== 5 * count($path)) {
        throw new Failure('INVALID_DEFINITION');
    }
    foreach ($plan as [$i, $step]) {
        match ($step) {
            'hmac-sha512' => $mac = $io->hmac($parent, $path[$i]),
            'split' => [$left, $right] = $mac,
            'tweak' => $key = tweak($io, $parent->publicKey, $left),
            'parent-fingerprint' => $fp = fingerprint($io, $parent),
            'child' => $parent = child($parent, $path[$i], $key, $right, $fp),
        };
    }
    return $parent;
}

// Fitness only. Start from a node, with no new version, policy or address binding.
function taprootOutputKey(Doubles $io, string $derivedKey): string
{
    $tagged = $io->sha256("tagged($derivedKey)");
    return $io->addScalar("internal($derivedKey)", $tagged)->compressedPublicKey();
}
