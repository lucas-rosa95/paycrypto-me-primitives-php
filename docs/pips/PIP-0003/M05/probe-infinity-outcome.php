<?php
declare(strict_types=1);

namespace M05C3Lab;

// Area 3 laboratory probe: Confirmed infinity outcome representation at the
// PublicPointOperations::addScalar -> CkdPublicDerivation boundary.
// Compares Candidate A (?string) vs. Candidate B (explicit PointAdditionOutcome value object).
// NOTE: Uses deterministic contract test doubles for secp256k1 point addition;
// NO cryptographic elliptic-curve implementation is written here.

enum C3FailureReason: string
{
    case MALFORMED_INPUT = 'malformed_input';
    case PATH_BOUNDS = 'path_bounds';
    case INVALID_CHILD = 'invalid_child';
    case PROVIDER_FAILURE = 'provider_failure';
    // Lab-only API-integrity guard matching C2's 'serialization-disabled' (distinct from MALFORMED_INPUT;
    // final production exception class for disabled serialization belongs to C6).
    case SERIALIZATION_DISABLED = 'serialization_disabled';
}

final class C3PrimitivesException extends \RuntimeException
{
    public function __construct(public readonly C3FailureReason $reason)
    {
        // Fixed safe message, code 0, no previous Throwable chain (per M02 O06 / PHP-CONTRACTS.md).
        parent::__construct($reason->value, 0, null);
    }
}

final readonly class DerivedNode
{
    public function __construct(
        public string $version,
        public int $depth,
        public string $parentFingerprint,
        public int $childNumber,
        public string $chainCode,
        public string $publicKey,
    ) {}
}

// Explicit immutable outcome value object (Candidate B).
final readonly class PointAdditionOutcome
{
    private function __construct(
        private bool $infinity,
        private ?string $compressedPublicKey,
    ) {}

    public static function finite(string $compressedPublicKey): self
    {
        if (!isValidCompressedShape($compressedPublicKey)) {
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        return new self(false, '' . $compressedPublicKey);
    }

    public static function confirmedInfinity(): self
    {
        return new self(true, null);
    }

    public function isInfinity(): bool
    {
        return $this->infinity;
    }

    public function compressedPublicKey(): string
    {
        if ($this->infinity || $this->compressedPublicKey === null) {
            throw new C3PrimitivesException(C3FailureReason::INVALID_CHILD);
        }
        return $this->compressedPublicKey;
    }

    public function __serialize(): array { throw new C3PrimitivesException(C3FailureReason::SERIALIZATION_DISABLED); }
    public function __unserialize(array $data): void { throw new C3PrimitivesException(C3FailureReason::SERIALIZATION_DISABLED); }
}

// Exact secp256k1 group order n (32-byte big-endian unsigned integer) for domain range check 0 <= scalar < n.
const SECP256K1_N_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";
const ZERO_SCALAR_BIN = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
// Valid 33-byte 0x02 compressed shape with x = secp256k1 field prime p (mathematically off-curve).
const OFF_CURVE_KEY_BIN = "\x02\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xfc\x2f";

function isValidCompressedShape(mixed $bytes): bool
{
    return is_string($bytes)
        && strlen($bytes) === 33
        && ($bytes[0] === "\x02" || $bytes[0] === "\x03");
}

function isValidScalarInRange(mixed $tweak): bool
{
    // Both strings are exact 32-byte unsigned big-endian values; strcmp compares unsigned byte-by-byte.
    return is_string($tweak)
        && strlen($tweak) === 32
        && strcmp($tweak, SECP256K1_N_BIN) < 0;
}

// Deterministic contract stub simulating a delegated ECC vendor library (Paragonie/Simplito/native).
final class StubEccBackend
{
    public int $calls = 0;
    public int $admitCalls = 0;

    /** @param array<int, string> $scriptedModes 1-based tweakAdd call index => mode */
    public function __construct(private array $scriptedModes = []) {}

    /** Simulates finite-curve point admission (PublicPointOperations::admit). */
    public function admitPoint(string $compressedKey): bool
    {
        $this->admitCalls++;
        if (($this->scriptedModes['admit'] ?? null) === 'vendor_exception') {
            throw new \RuntimeException('INTERNAL_VENDOR_SECRET_DETAIL');
        }
        return isValidCompressedShape($compressedKey) && $compressedKey !== OFF_CURVE_KEY_BIN;
    }

    /** @return array{status: string, bytes?: mixed} */
    public function tweakAdd(string $compressedKey, string $tweak): array
    {
        $this->calls++;
        $mode = $this->scriptedModes[$this->calls] ?? 'finite';
        if ($mode === 'vendor_exception') {
            throw new \RuntimeException('INTERNAL_VENDOR_SECRET_DETAIL');
        }
        if ($mode === 'raw_vendor_false') {
            return ['status' => 'raw_false', 'bytes' => false];
        }
        if ($mode === 'confirmed_infinity') {
            return ['status' => 'confirmed_infinity'];
        }
        if ($mode === 'malformed_empty') {
            return ['status' => 'finite', 'bytes' => ''];
        }
        if ($mode === 'malformed_short') {
            return ['status' => 'finite', 'bytes' => str_repeat("\x02", 32)];
        }
        if ($mode === 'malformed_uncompressed') {
            return ['status' => 'finite', 'bytes' => "\x04" . str_repeat("\x11", 32)];
        }
        if ($mode === 'malformed_type') {
            return ['status' => 'finite', 'bytes' => 123];
        }
        if ($tweak === ZERO_SCALAR_BIN) {
            return ['status' => 'finite', 'bytes' => $compressedKey];
        }
        // Deterministic symbolic 33-byte compressed key for contract testing (not real ECC).
        $digest = hash('sha256', $compressedKey . $tweak, true);
        $prefix = (ord($digest[0]) & 1) === 0 ? "\x02" : "\x03";
        return ['status' => 'finite', 'bytes' => $prefix . $digest];
    }
}

// Candidate A adapter: ?string (null has single documented meaning: confirmed infinity).
final class NullablePointOperations
{
    public function __construct(private StubEccBackend $backend) {}

    public function addScalar(mixed $compressed, mixed $tweak): ?string
    {
        if (!isValidCompressedShape($compressed) || !isValidScalarInRange($tweak)) {
            throw new C3PrimitivesException(C3FailureReason::MALFORMED_INPUT);
        }
        // Per PHP-CONTRACTS.md, addScalar runs the same finite-curve admission even for zero tweak.
        try {
            $onCurve = $this->backend->admitPoint($compressed);
        } catch (\Throwable) {
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        if (!$onCurve) {
            throw new C3PrimitivesException(C3FailureReason::MALFORMED_INPUT);
        }
        if ($tweak === ZERO_SCALAR_BIN) {
            return $compressed;
        }
        try {
            $raw = $this->backend->tweakAdd($compressed, $tweak);
        } catch (\Throwable) {
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        if ($raw['status'] === 'confirmed_infinity') {
            return null;
        }
        if ($raw['status'] !== 'finite' || !isValidCompressedShape($raw['bytes'] ?? null)) {
            // Raw vendor false, wrong type, empty string, wrong width, or wrong prefix => PROVIDER_FAILURE.
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        return $raw['bytes'];
    }
}

// Candidate B adapter: explicit immutable PointAdditionOutcome.
final class OutcomePointOperations
{
    public function __construct(private StubEccBackend $backend) {}

    public function addScalar(mixed $compressed, mixed $tweak): PointAdditionOutcome
    {
        if (!isValidCompressedShape($compressed) || !isValidScalarInRange($tweak)) {
            throw new C3PrimitivesException(C3FailureReason::MALFORMED_INPUT);
        }
        // Per PHP-CONTRACTS.md, addScalar runs the same finite-curve admission even for zero tweak.
        try {
            $onCurve = $this->backend->admitPoint($compressed);
        } catch (\Throwable) {
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        if (!$onCurve) {
            throw new C3PrimitivesException(C3FailureReason::MALFORMED_INPUT);
        }
        if ($tweak === ZERO_SCALAR_BIN) {
            return PointAdditionOutcome::finite($compressed);
        }
        try {
            $raw = $this->backend->tweakAdd($compressed, $tweak);
        } catch (\Throwable) {
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        if ($raw['status'] === 'confirmed_infinity') {
            return PointAdditionOutcome::confirmedInfinity();
        }
        if ($raw['status'] !== 'finite' || !is_string($raw['bytes'] ?? null)) {
            throw new C3PrimitivesException(C3FailureReason::PROVIDER_FAILURE);
        }
        // Value object constructor enforces exact 33-byte 0x02/0x03 shape as defense-in-depth.
        return PointAdditionOutcome::finite($raw['bytes']);
    }
}

// Consumer: CkdPublicDerivation supporting either Candidate A or Candidate B.
final class CkdPublicDerivationLab
{
    /** @param null|\Closure(string, string): string $hmacOverride */
    public function __construct(
        private NullablePointOperations|OutcomePointOperations $pointOps,
        private ?\Closure $hmacOverride = null,
    ) {}

    /** @param list<int> $relativePath */
    public function derive(DerivedNode $parent, array $relativePath): DerivedNode
    {
        if ($relativePath === [] || $parent->depth + count($relativePath) > 255) {
            throw new C3PrimitivesException(C3FailureReason::PATH_BOUNDS);
        }
        $node = $parent;
        foreach ($relativePath as $index) {
            if (!is_int($index) || $index < 0 || $index > 0x7fffffff) {
                throw new C3PrimitivesException(C3FailureReason::PATH_BOUNDS);
            }
            $data = $node->publicKey . pack('N', $index);
            $i = $this->hmacOverride !== null
                ? ($this->hmacOverride)($node->chainCode, $data)
                : hash_hmac('sha512', $data, $node->chainCode, true);
            $il = substr($i, 0, 32);
            $ir = substr($i, 32, 32);

            // BIP32 invalid condition 1: parse256(I_L) >= n fails BEFORE calling addScalar.
            if (strcmp($il, SECP256K1_N_BIN) >= 0) {
                throw new C3PrimitivesException(C3FailureReason::INVALID_CHILD);
            }

            if ($this->pointOps instanceof NullablePointOperations) {
                $childKey = $this->pointOps->addScalar($node->publicKey, $il);
                if ($childKey === null) {
                    throw new C3PrimitivesException(C3FailureReason::INVALID_CHILD);
                }
            } else {
                $outcome = $this->pointOps->addScalar($node->publicKey, $il);
                if ($outcome->isInfinity()) {
                    throw new C3PrimitivesException(C3FailureReason::INVALID_CHILD);
                }
                $childKey = $outcome->compressedPublicKey();
            }

            $parentFp = substr(hash('ripemd160', hash('sha256', $node->publicKey, true), true), 0, 4);
            $node = new DerivedNode(
                version: $node->version,
                depth: $node->depth + 1,
                parentFingerprint: $parentFp,
                childNumber: $index,
                chainCode: $ir,
                publicKey: $childKey,
            );
        }
        return $node;
    }
}

$c3Checks = [];
$check = static function (string $name, callable $test) use (&$c3Checks): void {
    if ($test() !== true) {
        throw new \RuntimeException('Area 3 control failed: ' . $name);
    }
    $c3Checks[] = $name;
};
$rejectsReason = static function (string $name, C3FailureReason $expected, callable $test) use ($check): void {
    $check($name, static function () use ($expected, $test): bool {
        try {
            $test();
        } catch (C3PrimitivesException $error) {
            return $error->reason === $expected
                && $error->getPrevious() === null
                && $error->getCode() === 0
                && !str_contains($error->getMessage(), 'INTERNAL_VENDOR_SECRET_DETAIL');
        }
        return false;
    });
};

$parentKey = "\x02" . str_repeat("\x11", 32);
$parentChain = str_repeat("\x22", 32);
$parentNode = new DerivedNode("\x04\x88\xb2\x1e", 3, "\xaa\xbb\xcc\xdd", 0x80000000, $parentChain, $parentKey);
$expectedParentFp = substr(hash('ripemd160', hash('sha256', $parentKey, true), true), 0, 4);

$makePair = static function (array $scriptedModes = [], ?\Closure $hmac = null): array {
    $backendA = new StubEccBackend($scriptedModes);
    $backendB = new StubEccBackend($scriptedModes);
    return [
        'nullable' => [$backendA, new NullablePointOperations($backendA), new CkdPublicDerivationLab(new NullablePointOperations($backendA), $hmac)],
        'outcome' => [$backendB, new OutcomePointOperations($backendB), new CkdPublicDerivationLab(new OutcomePointOperations($backendB), $hmac)],
    ];
};

// 1. Ordinary multi-level derivation parity ([0, 7]).
$pair = $makePair();
$nodeA = $pair['nullable'][2]->derive($parentNode, [0, 7]);
$nodeB = $pair['outcome'][2]->derive($parentNode, [0, 7]);
$check('ordinary-multilevel-derivation-parity', static fn (): bool =>
    $nodeA == $nodeB
    && $nodeA->depth === 5
    && $nodeA->childNumber === 7
    && $nodeA->publicKey !== $parentKey
    && $pair['nullable'][0]->calls === 2
    && $pair['outcome'][0]->calls === 2);

// 2. Zero tweak (I_L = 0x00..00): valid child, identity point, updated child metadata,
//    AND finite-curve admission MUST still run (off-curve 33-byte 0x02... key + zero tweak fails).
$zeroChain = str_repeat("\x99", 32);
$zeroHmac = static fn (string $k, string $d): string => ZERO_SCALAR_BIN . $zeroChain;
$pairZero = $makePair([], $zeroHmac);
foreach ($pairZero as $name => [$backend, $ops, $ckd]) {
    $child = $ckd->derive($parentNode, [42]);
    $check("$name-zero-tweak-admits-curve-preserves-point-and-updates-metadata", static fn (): bool =>
        $child->publicKey === $parentNode->publicKey
        && $child->depth === 4
        && $child->parentFingerprint === $expectedParentFp
        && $child->childNumber === 42
        && $child->chainCode === $zeroChain
        && $backend->admitCalls === 1
        && $backend->calls === 0); // curve admission ran; scalar multiply short-circuited
    // Zero tweak must NEVER bypass point shape admission.
    $rejectsReason("$name-zero-tweak-with-invalid-shape-still-fails", C3FailureReason::MALFORMED_INPUT, static fn () =>
        $ops->addScalar("\x04" . str_repeat("\x11", 32), ZERO_SCALAR_BIN));
    // Zero tweak must NEVER bypass finite-curve admission for an off-curve 33-byte 0x02... key.
    $check("$name-off-curve-fixture-has-valid-33b-shape", static fn (): bool =>
        strlen(OFF_CURVE_KEY_BIN) === 33 && isValidCompressedShape(OFF_CURVE_KEY_BIN));
    $offCurveCallsBefore = $backend->admitCalls;
    $rejectsReason("$name-zero-tweak-with-off-curve-33b-key-fails-malformed", C3FailureReason::MALFORMED_INPUT, static fn () =>
        $ops->addScalar(OFF_CURVE_KEY_BIN, ZERO_SCALAR_BIN));
    $check("$name-zero-tweak-off-curve-invoked-admit-not-tweak", static fn (): bool =>
        $backend->admitCalls === $offCurveCallsBefore + 1 && $backend->calls === 0);
}

// F5: Vendor exception during admitPoint() must map to PROVIDER_FAILURE (even on zero tweak) with zero vendor leakage.
foreach ($makePair(['admit' => 'vendor_exception']) as $name => [$backend, $ops, $ckd]) {
    $rejectsReason("$name-f5-zero-tweak-admit-vendor-exception-maps-to-provider-failure", C3FailureReason::PROVIDER_FAILURE, static fn () =>
        $ops->addScalar($parentKey, ZERO_SCALAR_BIN));
    $check("$name-f5-zero-tweak-admit-vendor-exception-never-called-tweak", static fn (): bool =>
        $backend->admitCalls === 1 && $backend->calls === 0);
    $rejectsReason("$name-f5-ckd-admit-vendor-exception-maps-to-provider-failure", C3FailureReason::PROVIDER_FAILURE, static fn () =>
        $ckd->derive($parentNode, [0]));
}

// 2b. Outcome value object immutability & bypass controls (consistent serialization-disabled reason).
$check('outcome-blocks-direct-constructor-bypass', static function () use ($parentKey): bool {
    try {
        new PointAdditionOutcome(false, $parentKey);
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'private');
    }
    return false;
});
$rejectsReason('outcome-blocks-unserialize-bypass', C3FailureReason::SERIALIZATION_DISABLED, static function (): void {
    $cls = PointAdditionOutcome::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
});

// 3. Scalar >= n (I_L = n and I_L = n+1) => INVALID_CHILD before calling addScalar (0 backend calls).
$nPlusOne = SECP256K1_N_BIN;
$nPlusOne[31] = chr(ord($nPlusOne[31]) + 1);
foreach (['eq-n' => SECP256K1_N_BIN, 'gt-n' => $nPlusOne] as $label => $badScalar) {
    $badHmac = static fn (string $k, string $d): string => $badScalar . str_repeat("\x33", 32);
    foreach ($makePair([], $badHmac) as $name => [$backend, $ops, $ckd]) {
        $rejectsReason("$name-ckd-scalar-$label-invalid-child", C3FailureReason::INVALID_CHILD, static fn () =>
            $ckd->derive($parentNode, [0, 1]));
        $check("$name-ckd-scalar-$label-zero-backend-calls", static fn (): bool => $backend->calls === 0);
        // Direct addScalar call also rejects scalar >= n without modulo reduction.
        $rejectsReason("$name-direct-addScalar-$label-malformed", C3FailureReason::MALFORMED_INPUT, static fn () =>
            $ops->addScalar($parentKey, $badScalar));
    }
}

// 4. Confirmed infinity at level 0, 1, 2 of [0, 1, 2] => immediate INVALID_CHILD, exact call count, no advancement.
foreach ([1 => 'first', 2 => 'intermediate', 3 => 'last'] as $failCall => $position) {
    foreach ($makePair([$failCall => 'confirmed_infinity']) as $name => [$backend, $_ops, $ckd]) {
        $rejectsReason("$name-confirmed-infinity-at-$position-level", C3FailureReason::INVALID_CHILD, static fn () =>
            $ckd->derive($parentNode, [0, 1, 2]));
        $check("$name-confirmed-infinity-at-$position-aborts-with-exact-calls", static fn (): bool =>
            $backend->calls === $failCall);
    }
}

// 5. Raw vendor `false` => PROVIDER_FAILURE (NEVER INVALID_CHILD!).
foreach ($makePair([1 => 'raw_vendor_false']) as $name => [$backend, $_ops, $ckd]) {
    $rejectsReason("$name-raw-vendor-false-maps-to-provider-failure", C3FailureReason::PROVIDER_FAILURE, static fn () =>
        $ckd->derive($parentNode, [0, 1]));
    $check("$name-raw-vendor-false-stops-immediately", static fn (): bool => $backend->calls === 1);
}

// 6. Malformed provider outputs & vendor exceptions => PROVIDER_FAILURE with zero vendor leakage.
foreach (['malformed_empty', 'malformed_short', 'malformed_uncompressed', 'malformed_type', 'vendor_exception'] as $fault) {
    foreach ($makePair([1 => $fault]) as $name => [$backend, $_ops, $ckd]) {
        $rejectsReason("$name-$fault-maps-to-provider-failure", C3FailureReason::PROVIDER_FAILURE, static fn () =>
            $ckd->derive($parentNode, [0]));
    }
}

// 7. Weak-caller raw input rejection on addScalar (no scalar coercion of int/bool/null).
foreach ($makePair() as $name => [$_backend, $ops, $_ckd]) {
    $rejectsReason("$name-weak-caller-non-string-rejected", C3FailureReason::MALFORMED_INPUT, static function () use ($ops): void {
        eval('declare(strict_types=0); return $ops->addScalar(123, false);');
    });
}

// =========================================================================
// UNBIASED COMPARISON CONTROLS: Candidate A (?string) vs. Candidate B (Outcome)
// =========================================================================

// Symmetric buggy-adapter control: BOTH ?string AND PointAdditionOutcome can be broken by a buggy
// adapter that maps raw vendor `false` onto its infinity representation. Neither return type replaces
// adapter-level Q12 negative tests verifying raw vendor `false` => PROVIDER_FAILURE.
$buggyNullableAdapter = new class {
    public function addScalar(string $k, string $t): ?string
    {
        $vendorReturn = false; // e.g., uma/secp256k1-php ambiguous false
        return is_string($vendorReturn) ? $vendorReturn : null;
    }
};
$buggyOutcomeAdapter = new class {
    public function addScalar(string $k, string $t): PointAdditionOutcome
    {
        $vendorReturn = false; // exact same normalization bug on Candidate B
        return is_string($vendorReturn)
            ? PointAdditionOutcome::finite($vendorReturn)
            : PointAdditionOutcome::confirmedInfinity();
    }
};
$check('symmetric-buggy-nullable-adapter-collapses-false-to-infinity', static fn (): bool =>
    $buggyNullableAdapter->addScalar($parentKey, str_repeat("\x01", 32)) === null);
$check('symmetric-buggy-outcome-adapter-collapses-false-to-infinity', static fn (): bool =>
    $buggyOutcomeAdapter->addScalar($parentKey, str_repeat("\x01", 32))->isInfinity() === true);

// Genuine distinction 1: Type-level 33-byte compressed shape enforcement at construction.
// PointAdditionOutcome::finite() rejects non-strings and malformed byte widths/prefixes inside the value object;
// ?string cannot enforce 33-byte compressed shape in its PHP return type alone.
$check('genuine-distinction-1-outcome-enforces-33b-compressed-shape-at-boundary', static function (): bool {
    $blocked = 0;
    foreach ([false, null, '', str_repeat("\x02", 32), "\x04" . str_repeat("\x11", 32)] as $bad) {
        try {
            PointAdditionOutcome::finite($bad);
        } catch (\TypeError|C3PrimitivesException) {
            $blocked++;
        }
    }
    return $blocked === 5;
});

// Genuine distinction 2: Omitted infinity check in a weak-typed internal consumer (`strlen($result)`).
// Under ?string, weak mode silently coerces null -> "" (with deprecation, not a hard TypeError).
// Under PointAdditionOutcome, weak mode throws TypeError immediately and compressedPublicKey() throws INVALID_CHILD.
$check('genuine-distinction-2-nullable-weak-caller-coerces-null-to-empty-string', static function (): bool {
    $observedDeprecation = false;
    set_error_handler(static function (int $severity) use (&$observedDeprecation): bool {
        if ($severity === E_DEPRECATED) {
            $observedDeprecation = true;
            return true;
        }
        return false;
    });
    try {
        $maybeKey = null;
        $len = eval('declare(strict_types=0); return strlen($maybeKey);');
    } finally {
        restore_error_handler();
    }
    return $len === 0 && $observedDeprecation;
});
$check('genuine-distinction-2-outcome-blocks-weak-caller-string-coercion', static function (): bool {
    $infinity = PointAdditionOutcome::confirmedInfinity();
    $threwTypeError = false;
    try {
        eval('declare(strict_types=0); return strlen($infinity);');
    } catch (\TypeError) {
        $threwTypeError = true;
    }
    $threwOwned = false;
    try {
        $infinity->compressedPublicKey();
    } catch (C3PrimitivesException $e) {
        $threwOwned = $e->reason === C3FailureReason::INVALID_CHILD;
    }
    return $threwTypeError && $threwOwned;
});

// 8. Micro-cost measurement: 10,000 symbolic edges (Candidate A vs Candidate B).
$iterations = 10000;
$benchTweak = str_repeat("\x01", 32);
$benchSamples = 15;
$measureEdgeNs = static function (callable $step) use ($iterations, $benchSamples): array {
    $samples = [];
    memory_reset_peak_usage();
    $memStart = memory_get_usage(false);
    for ($s = 0; $s < $benchSamples; ++$s) {
        $t0 = hrtime(true);
        for ($i = 0; $i < $iterations; ++$i) {
            $step();
        }
        $samples[] = (hrtime(true) - $t0) / $iterations;
    }
    $peakDelta = memory_get_peak_usage(false) - $memStart;
    sort($samples);
    return [
        'median_ns_per_edge' => round($samples[(int) ($benchSamples / 2)], 1),
        'extra_peak_bytes' => $peakDelta,
    ];
};

$fixedKey = "\x02" . str_repeat("\x44", 32);
$costNullable = $measureEdgeNs(static function () use ($fixedKey): void {
    $res = isValidCompressedShape($fixedKey) ? $fixedKey : null;
    if ($res === null) {
        throw new C3PrimitivesException(C3FailureReason::INVALID_CHILD);
    }
    $_ = $res;
});
$costOutcome = $measureEdgeNs(static function () use ($fixedKey): void {
    $outcome = PointAdditionOutcome::finite($fixedKey);
    if ($outcome->isInfinity()) {
        throw new C3PrimitivesException(C3FailureReason::INVALID_CHILD);
    }
    $_ = $outcome->compressedPublicKey();
});

echo json_encode([
    'php' => PHP_VERSION,
    'probe' => 'c3-area3-infinity-outcome',
    'checks_passed' => count($c3Checks),
    'passed' => $c3Checks,
    'boundary_micro_cost_10k_edges' => [
        'candidate_a_nullable_string' => $costNullable,
        'candidate_b_outcome_object' => $costOutcome,
        'delta_ns_per_edge' => round($costOutcome['median_ns_per_edge'] - $costNullable['median_ns_per_edge'], 1),
    ],
    'symmetric_buggy_adapter_finding' => 'Neither ?string nor PointAdditionOutcome replaces adapter Q12 tests for raw vendor false: an equally buggy Outcome adapter can still mis-map false -> confirmedInfinity().',
    'limits' => [
        'Uses deterministic contract stubs (including off-curve x=p admission check), not real GMP secp256k1 point multiplication; M03/M05 provider probes own real ECC vectors.',
        'Per-edge ns micro-cost measures wrapper/allocation overhead only; real GMP scalar multiplication is ~3-4 orders of magnitude larger.',
    ],
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
