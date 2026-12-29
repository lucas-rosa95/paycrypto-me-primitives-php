<?php
declare(strict_types=1);

// Research-only multi-mode probe for Issue #50 M05 Frontier A/B/C deepening.
// Run offline inside a container with the target candidate graph mounted :ro
// at /trial (and /research symlinked to /trial).

$mode = $argv[1] ?? '';
$allowedModes = ['simplito-parity', 'paragonie-jacobian-parity', 'ecc-cold-bench', 'base58-compare', 'segwit-deep'];
if (!in_array($mode, $allowedModes, true)) {
    throw new InvalidArgumentException(
        'Invalid mode; expected one of: ' . implode(', ', $allowedModes)
    );
}

const ORDER_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';
const FIELD_PRIME_HEX = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';
const GENERATOR_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const DOUBLE_GENERATOR_HEX = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';

final class DeepeningProbeFailure extends RuntimeException
{
    public function __construct(public readonly string $category)
    {
        parent::__construct($category);
    }
}

function assertDeep(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

function percentile(array $sortedValues, float $p): float
{
    $count = count($sortedValues);
    if ($count === 0) {
        return 0.0;
    }
    $idx = (int) floor(($count - 1) * $p);
    return (float) $sortedValues[$idx];
}

function latencyStats(array $samplesUs): array
{
    sort($samplesUs, SORT_NUMERIC);
    return [
        'iterations' => count($samplesUs),
        'min_us' => round((float) $samplesUs[0], 3),
        'median_us' => round(percentile($samplesUs, 0.50), 3),
        'p95_us' => round(percentile($samplesUs, 0.95), 3),
        'max_us' => round((float) $samplesUs[count($samplesUs) - 1], 3),
    ];
}

function severityNameDeep(int $severity): string
{
    return match ($severity) {
        E_ERROR => 'E_ERROR',
        E_WARNING => 'E_WARNING',
        E_PARSE => 'E_PARSE',
        E_NOTICE => 'E_NOTICE',
        E_CORE_ERROR => 'E_CORE_ERROR',
        E_CORE_WARNING => 'E_CORE_WARNING',
        E_COMPILE_ERROR => 'E_COMPILE_ERROR',
        E_COMPILE_WARNING => 'E_COMPILE_WARNING',
        E_USER_ERROR => 'E_USER_ERROR',
        E_USER_WARNING => 'E_USER_WARNING',
        E_USER_NOTICE => 'E_USER_NOTICE',
        2048 => 'E_STRICT',
        E_RECOVERABLE_ERROR => 'E_RECOVERABLE_ERROR',
        E_DEPRECATED => 'E_DEPRECATED',
        E_USER_DEPRECATED => 'E_USER_DEPRECATED',
        default => 'E_UNKNOWN_' . $severity,
    };
}

function installStrictErrorHandler(): void
{
    set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
        if (!(error_reporting() & $severity)) {
            return false;
        }
        throw new ErrorException($message, 0, $severity, $file, $line);
    });
}

function collectVendorProvenance(): array
{
    $installedPackages = [];
    $rootName = \Composer\InstalledVersions::getRootPackage()['name'];
    foreach (\Composer\InstalledVersions::getInstalledPackages() as $package) {
        if ($package === $rootName) {
            continue;
        }
        $installedPackages[$package] = [
            'version' => \Composer\InstalledVersions::getVersion($package),
            'reference' => \Composer\InstalledVersions::getReference($package),
        ];
    }
    ksort($installedPackages);

    $loadedVendorFiles = [];
    foreach (get_included_files() as $file) {
        foreach (['/trial/vendor/', '/research/vendor/'] as $prefix) {
            if (str_starts_with($file, $prefix) && !str_starts_with(substr($file, strlen($prefix)), 'composer/')) {
                $loadedVendorFiles[substr($file, strlen($prefix))] = hash_file('sha256', $file);
            }
        }
    }
    ksort($loadedVendorFiles);

    return [
        'installed_packages' => $installedPackages,
        'loaded_vendor_files_count' => count($loadedVendorFiles),
        'loaded_vendor_files_sha256' => $loadedVendorFiles,
    ];
}

function hash160Deep(string $bytes): string
{
    $sha = hash('sha256', $bytes, true);
    assertDeep(is_string($sha) && strlen($sha) === 32, 'SHA-256 facility');
    $ripe = hash('ripemd160', $sha, true);
    assertDeep(is_string($ripe) && strlen($ripe) === 20, 'RIPEMD-160 facility');
    return $ripe;
}

function simplitoAdmitAndParse(string $point, \Elliptic\EC $ec, string $fieldPrimeBytes): array
{
    if (
        strlen($point) !== 33
        || !in_array(ord($point[0]), [2, 3], true)
        || strcmp(substr($point, 1), $fieldPrimeBytes) >= 0
    ) {
        throw new DeepeningProbeFailure('malformed_point');
    }

    try {
        $key = $ec->keyFromPublic(bin2hex($point), 'hex');
    } catch (\Exception $error) {
        if ($error::class === \Exception::class && $error->getMessage() === 'Invalid point') {
            throw new DeepeningProbeFailure('malformed_point');
        }
        throw new DeepeningProbeFailure('provider_failure');
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    try {
        $validation = $key->validate();
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    if (
        !is_array($validation)
        || !array_key_exists('result', $validation)
        || !is_bool($validation['result'])
        || $validation['result'] !== true
    ) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    try {
        $serialized = $key->getPublic(true, 'hex');
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    $canonical = hex2bin($serialized);
    if ($canonical !== $point) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    return ['canonical' => $canonical, 'parsed' => $key->getPublic()];
}

function simplitoTweak(
    string $point,
    string $scalar,
    \Elliptic\EC $ec,
    string $fieldPrimeBytes,
    string $orderBytes
): ?string {
    $admitted = simplitoAdmitAndParse($point, $ec, $fieldPrimeBytes);

    if (strlen($scalar) !== 32 || strcmp($scalar, $orderBytes) >= 0) {
        throw new DeepeningProbeFailure('invalid_scalar');
    }

    if ($scalar === str_repeat("\0", 32)) {
        return $admitted['canonical'];
    }

    try {
        $sum = $admitted['parsed']->add($ec->g->mul(new \BN\BN(bin2hex($scalar), 16)));
        if ($sum->isInfinity()) {
            return null;
        }
        $serialized = $sum->encode('hex', true);
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    return hex2bin($serialized);
}

function paragonieAdmitAndParse(
    string $point,
    \Mdanter\Ecc\Primitives\CurveFpInterface $curve,
    \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer $serializer,
    string $fieldPrimeBytes
): array {
    if (
        strlen($point) !== 33
        || !in_array(ord($point[0]), [2, 3], true)
        || strcmp(substr($point, 1), $fieldPrimeBytes) >= 0
    ) {
        throw new DeepeningProbeFailure('malformed_point');
    }

    try {
        $parsed = $serializer->unserialize($curve, bin2hex($point));
    } catch (\Mdanter\Ecc\Exception\PointRecoveryException) {
        throw new DeepeningProbeFailure('malformed_point');
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    try {
        $serialized = $serializer->serialize($parsed);
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    $canonical = hex2bin($serialized);
    if ($canonical !== $point) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    return ['canonical' => $canonical, 'parsed' => $parsed];
}

function paragonieTweak(
    string $point,
    string $scalar,
    \Mdanter\Ecc\Primitives\GeneratorPoint $generator,
    \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer $serializer,
    string $fieldPrimeBytes,
    string $orderBytes
): ?string {
    $admitted = paragonieAdmitAndParse($point, $generator->getCurve(), $serializer, $fieldPrimeBytes);

    if (strlen($scalar) !== 32 || strcmp($scalar, $orderBytes) >= 0) {
        throw new DeepeningProbeFailure('invalid_scalar');
    }

    if ($scalar === str_repeat("\0", 32)) {
        return $admitted['canonical'];
    }

    try {
        $sum = $admitted['parsed']->add($generator->mul(gmp_init(bin2hex($scalar), 16)));
        if ($sum->isInfinity()) {
            return null;
        }
        $serialized = $serializer->serialize($sum);
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    return hex2bin($serialized);
}

function paragonieJacobianTweak(
    string $point,
    string $scalar,
    \Mdanter\Ecc\Primitives\CurveFpInterface $curve,
    \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer $serializer,
    \Mdanter\Ecc\Primitives\JacobianPoint $jacHelper,
    \Mdanter\Ecc\Primitives\JacobianPoint $jacBase,
    string $fieldPrimeBytes,
    string $orderBytes
): ?string {
    $admitted = paragonieAdmitAndParse($point, $curve, $serializer, $fieldPrimeBytes);

    if (strlen($scalar) !== 32 || strcmp($scalar, $orderBytes) >= 0) {
        throw new DeepeningProbeFailure('invalid_scalar');
    }

    if ($scalar === str_repeat("\0", 32)) {
        return $admitted['canonical'];
    }

    try {
        $sum = $jacHelper->fromAffine($admitted['parsed'])->add(
            $jacBase->multiplyUnsafe(gmp_init(bin2hex($scalar), 16))
        );
        if (gmp_cmp($sum->getZ(), 0) === 0) {
            return null;
        }
        $affine = $sum->toAffine();
        $affinePoint = $curve->getPoint($affine->getX(), $affine->getY());
        $serialized = $serializer->serialize($affinePoint);
    } catch (Throwable) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new DeepeningProbeFailure('provider_failure');
    }

    return hex2bin($serialized);
}

function runEccParitySuite(
    string $modeName,
    callable $admitFn,
    callable $tweakFn,
    ?callable $rawProviderFn = null
): array {

    $officialInvalid = json_decode(
        file_get_contents(__DIR__ . '/../../M03/ecc-official-invalid-points.json'),
        true,
        512,
        JSON_THROW_ON_ERROR
    );
    $nativeProbe = json_decode(
        file_get_contents(__DIR__ . '/../../M03/native-probe-php83.json'),
        true,
        512,
        JSON_THROW_ON_ERROR
    );

    $generatorBytes = hex2bin(GENERATOR_HEX);
    $orderBytes = hex2bin(ORDER_HEX);
    $fieldPrimeBytes = hex2bin(FIELD_PRIME_HEX);
    $orderMinusOne = hex2bin('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140');
    $orderMinusTwo = hex2bin('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f');
    $orderPlusOne = hex2bin('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142');

    $points = [
        'generator' => $generatorBytes,
        'negative_generator' => hex2bin('03' . substr(GENERATOR_HEX, 2)),
        'double_generator' => hex2bin(DOUBLE_GENERATOR_HEX),
        'short' => substr($generatorBytes, 0, 32),
        'long' => $generatorBytes . "\0",
        'bad_prefix' => "\x04" . substr($generatorBytes, 1),
        'x_zero' => "\x02" . str_repeat("\0", 32),
        'x_over_field' => "\x02" . str_repeat("\xff", 32),
        'x_at_field_prime' => "\x02" . $fieldPrimeBytes,
        'x_field_prime_minus_one' => "\x02" . hex2bin('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e'),
    ];
    foreach ($officialInvalid as $label => $fixture) {
        $points[$label] = hex2bin($fixture['point']);
    }

    $scalars = [
        'zero' => str_repeat("\0", 32),
        'one' => str_repeat("\0", 31) . "\x01",
        'order_minus_one' => $orderMinusOne,
        'order_minus_two' => $orderMinusTwo,
        'order' => $orderBytes,
        'order_plus_one' => $orderPlusOne,
        'max_256_bit' => str_repeat("\xff", 32),
        'short' => str_repeat("\0", 31),
        'long' => str_repeat("\0", 32) . "\x01",
    ];

    // Section A: Raw provider behavior (NO adapter pre-check), when requested.
    $sectionA = null;
    if ($rawProviderFn !== null) {
        $sectionA = [];
        foreach ($points as $label => $point) {
            $sectionA[$label] = $rawProviderFn($point);
        }
    }

    // Section B: Adapter boundary admit() vs M03/native-probe-php83.json.
    $sectionB = [];
    foreach ($points as $label => $point) {
        try {
            $canonical = $admitFn($point);
            $outcome = ['kind' => 'point', 'value' => bin2hex($canonical)];
        } catch (DeepeningProbeFailure $e) {
            $outcome = ['kind' => $e->category];
        }
        $sectionB[$label] = $outcome;

        $native = $nativeProbe['points'][$label];
        if ($native['kind'] === 'point') {
            assertDeep(
                $outcome['kind'] === 'point' && $outcome['value'] === $native['value'],
                "Section B point mismatch for {$label}"
            );
        } else {
            assertDeep(
                $native['kind'] === 'invalid' && $outcome['kind'] === 'malformed_point',
                "Section B invalid mismatch for {$label}"
            );
        }
    }

    // Section C: Adapter tweak() + cross-point infinity vs M03/native-probe-php83.json.
    $recordTweak = static function (callable $fn): array {
        try {
            $res = $fn();
            return $res === null
                ? ['kind' => 'infinity', 'value' => null]
                : ['kind' => 'point', 'value' => bin2hex($res)];
        } catch (DeepeningProbeFailure $e) {
            return ['kind' => $e->category];
        } catch (Throwable $e) {
            return ['kind' => 'provider_failure', 'class' => $e::class, 'message' => $e->getMessage()];
        }
    };

    $sectionCTweaks = [];
    foreach ($scalars as $label => $scalar) {
        $outcome = $recordTweak(
            static fn () => $tweakFn($generatorBytes, $scalar)
        );
        $sectionCTweaks[$label] = $outcome;

        $native = $nativeProbe['tweaks'][$label];
        if ($native['kind'] === 'point') {
            assertDeep(
                $outcome['kind'] === 'point' && $outcome['value'] === $native['value'],
                "Section C tweak mismatch for {$label}"
            );
        } elseif ($label === 'order_minus_one') {
            assertDeep(
                $native['kind'] === 'false' && $outcome['kind'] === 'infinity',
                "Section C infinity mismatch for {$label}"
            );
        } else {
            assertDeep(
                $native['kind'] !== 'point' && $outcome['kind'] === 'invalid_scalar',
                "Section C invalid scalar mismatch for {$label}"
            );
        }
    }

    $crossTweaks = [
        'double_generator_plus_order_minus_two' => [$points['double_generator'], $orderMinusTwo],
        'negative_generator_plus_one' => [$points['negative_generator'], $scalars['one']],
    ];
    $sectionCCross = [];
    foreach ($crossTweaks as $label => [$point, $scalar]) {
        $outcome = $recordTweak(
            static fn () => $tweakFn($point, $scalar)
        );
        $sectionCCross[$label] = $outcome;

        $native = $nativeProbe['cross_tweaks'][$label];
        assertDeep(
            $native['kind'] === 'false' && $outcome['kind'] === 'infinity',
            "Section C cross-tweak mismatch for {$label}"
        );
    }

    // Section D: C3 zero-tweak malformed-parent admission regression.
    $zeroScalar = $scalars['zero'];
    $invalidLabels = [
        'short',
        'long',
        'bad_prefix',
        'x_zero',
        'x_over_field',
        'x_at_field_prime',
        'x_field_prime_minus_one',
        'bip32_vector_5_prefix_04',
        'bip32_vector_5_prefix_01',
        'bip32_vector_5_off_curve_02',
    ];
    $validLabels = ['generator', 'negative_generator', 'double_generator'];

    $sectionD = ['invalid_parents' => [], 'valid_parents' => []];
    foreach ($invalidLabels as $label) {
        $outcome = $recordTweak(
            static fn () => $tweakFn($points[$label], $zeroScalar)
        );
        assertDeep(
            $outcome['kind'] === 'malformed_point',
            "Section D C3 zero-tweak failed to reject invalid parent {$label}"
        );
        $sectionD['invalid_parents'][$label] = $outcome;
    }
    foreach ($validLabels as $label) {
        $outcome = $recordTweak(
            static fn () => $tweakFn($points[$label], $zeroScalar)
        );
        assertDeep(
            $outcome['kind'] === 'point' && $outcome['value'] === bin2hex($points[$label]),
            "Section D C3 zero-tweak failed identity for valid parent {$label}"
        );
        $sectionD['valid_parents'][$label] = $outcome;
    }

    $provenance = collectVendorProvenance();
    $report = [
        'mode' => $modeName,
        'php' => PHP_VERSION,
        'integer_bytes' => PHP_INT_SIZE,
        'extensions' => [
            'gmp' => phpversion('gmp') ?: null,
            'hash' => phpversion('hash') ?: null,
            'ctype' => phpversion('ctype') ?: null,
            'sodium' => phpversion('sodium') ?: null,
        ],
    ];
    if ($sectionA !== null) {
        $report['section_a_raw_provider'] = $sectionA;
    }
    $report['section_b_admit'] = $sectionB;
    $report['section_c_tweaks'] = $sectionCTweaks;
    $report['section_c_cross_tweaks'] = $sectionCCross;
    $report['section_d_c3_zero_tweak_regression'] = $sectionD;
    $report['installed_packages'] = $provenance['installed_packages'];
    $report['loaded_vendor_files_count'] = $provenance['loaded_vendor_files_count'];
    $report['loaded_vendor_files_sha256'] = $provenance['loaded_vendor_files_sha256'];

    return $report;
}

// -----------------------------------------------------------------------------
// Mode 1: simplito-parity
// -----------------------------------------------------------------------------
if ($mode === 'simplito-parity') {
    installStrictErrorHandler();
    require '/trial/vendor/autoload.php';

    $ec = new \Elliptic\EC('secp256k1');
    $fieldPrimeBytes = hex2bin(FIELD_PRIME_HEX);
    $orderBytes = hex2bin(ORDER_HEX);

    $report = runEccParitySuite(
        'simplito-parity',
        static fn (string $p): string => simplitoAdmitAndParse($p, $ec, $fieldPrimeBytes)['canonical'],
        static fn (string $p, string $s): ?string => simplitoTweak($p, $s, $ec, $fieldPrimeBytes, $orderBytes),
        static function (string $point) use ($ec): array {
            try {
                $key = $ec->keyFromPublic(bin2hex($point), 'hex');
                $validation = $key->validate();
                $serialized = $key->getPublic(true, 'hex');
                return [
                    'kind' => 'point',
                    'validate_result' => $validation['result'] ?? null,
                    'value' => $serialized,
                    'matches_input' => ($serialized === bin2hex($point)),
                ];
            } catch (Throwable $e) {
                return [
                    'kind' => 'exception',
                    'class' => $e::class,
                    'message' => $e->getMessage(),
                ];
            }
        }
    );

    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
    exit(0);
}

// -----------------------------------------------------------------------------
// Mode 1b: paragonie-jacobian-parity
// -----------------------------------------------------------------------------
if ($mode === 'paragonie-jacobian-parity') {
    installStrictErrorHandler();
    require '/trial/vendor/autoload.php';

    $math = new \Mdanter\Ecc\Math\GmpMath();
    $generator = (new \Mdanter\Ecc\Curves\SecgCurve($math))->generator256k1(null, false);
    $curve = $generator->getCurve();
    $serializer = new \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer($math);
    $jacHelper = new \Mdanter\Ecc\Primitives\JacobianPoint();
    $jacBase = $jacHelper->getBase();
    $fieldPrimeBytes = hex2bin(FIELD_PRIME_HEX);
    $orderBytes = hex2bin(ORDER_HEX);

    $report = runEccParitySuite(
        'paragonie-jacobian-parity',
        static fn (string $p): string => paragonieAdmitAndParse($p, $curve, $serializer, $fieldPrimeBytes)['canonical'],
        static fn (string $p, string $s): ?string => paragonieJacobianTweak(
            $p,
            $s,
            $curve,
            $serializer,
            $jacHelper,
            $jacBase,
            $fieldPrimeBytes,
            $orderBytes
        )
    );

    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
    exit(0);
}

// -----------------------------------------------------------------------------
// Mode 2: ecc-cold-bench
// -----------------------------------------------------------------------------
if ($mode === 'ecc-cold-bench') {
    $provider = $argv[2] ?? '';
    if ($provider === 'paragonie') {
        $provider = 'paragonie-ladder';
    }
    if (!in_array($provider, ['paragonie-ladder', 'paragonie-jacobian', 'simplito'], true)) {
        throw new InvalidArgumentException(
            'Invalid ECC provider; expected paragonie-ladder, paragonie-jacobian, or simplito'
        );
    }

    installStrictErrorHandler();

    $fixtures = json_decode(
        file_get_contents(__DIR__ . '/../../M03/ckdpub-public-fixtures.json'),
        true,
        512,
        JSON_THROW_ON_ERROR
    );
    $vec2Hop = $fixtures['official_vectors']['vector_1_hardened_parent_to_2_to_1000000000'];
    $parentNodeBytes = hex2bin($vec2Hop['parent']);
    $expected2HopBytes = hex2bin($vec2Hop['expected']);
    $hopIndices = $vec2Hop['path'];

    $generatorBytes = hex2bin(GENERATOR_HEX);
    $scalarOne = str_repeat("\0", 31) . "\x01";
    $fieldPrimeBytes = hex2bin(FIELD_PRIME_HEX);
    $orderBytes = hex2bin(ORDER_HEX);

    gc_collect_cycles();
    $baseMem = memory_get_usage(false);
    $basePeak = memory_get_peak_usage(false);

    // Phase 1: cold_autoload
    $t0 = hrtime(true);
    require '/trial/vendor/autoload.php';
    $t1 = hrtime(true);
    $memAfterAutoload = memory_get_usage(false);
    $peakAfterAutoload = memory_get_peak_usage(false);
    $autoloadRetained = $memAfterAutoload - $baseMem;
    $autoloadPeak = $peakAfterAutoload - $basePeak;
    $phaseAutoload = [
        'wall_us' => round(($t1 - $t0) / 1000.0, 3),
        'retained_delta_bytes' => $autoloadRetained,
        'retained_delta_kib' => round($autoloadRetained / 1024.0, 1),
        'peak_delta_bytes' => $autoloadPeak,
        'peak_delta_kib' => round($autoloadPeak / 1024.0, 1),
    ];

    // Phase 2: cold_provider_init
    $t2 = hrtime(true);
    if ($provider === 'paragonie-ladder' || $provider === 'paragonie-jacobian') {
        $math = new \Mdanter\Ecc\Math\GmpMath();
        $generator = (new \Mdanter\Ecc\Curves\SecgCurve($math))->generator256k1(null, false);
        $curve = $generator->getCurve();
        $serializer = new \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer($math);
        if ($provider === 'paragonie-jacobian') {
            $jacHelper = new \Mdanter\Ecc\Primitives\JacobianPoint();
            $jacBase = $jacHelper->getBase();
        }
    } else {
        $ec = new \Elliptic\EC('secp256k1');
    }
    $t3 = hrtime(true);
    $memAfterInit = memory_get_usage(false);
    $peakAfterInit = memory_get_peak_usage(false);
    $initRetained = $memAfterInit - $memAfterAutoload;
    $initPeak = $peakAfterInit - $peakAfterAutoload;
    $phaseInit = [
        'wall_us' => round(($t3 - $t2) / 1000.0, 3),
        'retained_delta_bytes' => $initRetained,
        'retained_delta_kib' => round($initRetained / 1024.0, 1),
        'peak_delta_bytes' => $initPeak,
        'peak_delta_kib' => round($initPeak / 1024.0, 1),
    ];

    $admitFn = ($provider === 'paragonie-ladder' || $provider === 'paragonie-jacobian')
        ? static fn (string $p): string => paragonieAdmitAndParse($p, $curve, $serializer, $fieldPrimeBytes)['canonical']
        : static fn (string $p): string => simplitoAdmitAndParse($p, $ec, $fieldPrimeBytes)['canonical'];

    if ($provider === 'paragonie-ladder') {
        $tweakFn = static fn (string $p, string $s): ?string => paragonieTweak(
            $p,
            $s,
            $generator,
            $serializer,
            $fieldPrimeBytes,
            $orderBytes
        );
    } elseif ($provider === 'paragonie-jacobian') {
        $tweakFn = static fn (string $p, string $s): ?string => paragonieJacobianTweak(
            $p,
            $s,
            $curve,
            $serializer,
            $jacHelper,
            $jacBase,
            $fieldPrimeBytes,
            $orderBytes
        );
    } else {
        $tweakFn = static fn (string $p, string $s): ?string => simplitoTweak($p, $s, $ec, $fieldPrimeBytes, $orderBytes);
    }

    $runCkdpub2Hop = static function () use ($parentNodeBytes, $hopIndices, $tweakFn): string {
        $node = $parentNodeBytes;
        foreach ($hopIndices as $index) {
            $version = substr($node, 0, 4);
            $depth = ord($node[4]);
            $chainCode = substr($node, 13, 32);
            $parentPub = substr($node, 45, 33);
            $hmac = hash_hmac('sha512', $parentPub . pack('N', $index), $chainCode, true);
            $il = substr($hmac, 0, 32);
            $ir = substr($hmac, 32, 32);
            $childPub = $tweakFn($parentPub, $il);
            assertDeep($childPub !== null, 'CKDpub hop hit infinity');
            $fingerprint = substr(hash160Deep($parentPub), 0, 4);
            $node = $version . chr($depth + 1) . $fingerprint . pack('N', $index) . $ir . $childPub;
        }
        return $node;
    };

    // Phase 3: cold_first_ckdpub_2hop (very first real crypto call after init)
    $t4 = hrtime(true);
    $first2HopNode = $runCkdpub2Hop();
    $t5 = hrtime(true);
    assertDeep($first2HopNode === $expected2HopBytes, 'cold_first_ckdpub_2hop mismatch');
    $memAfterFirst2Hop = memory_get_usage(false);
    $peakAfterFirst2Hop = memory_get_peak_usage(false);
    $first2HopRetained = $memAfterFirst2Hop - $memAfterInit;
    $first2HopPeak = $peakAfterFirst2Hop - $peakAfterInit;
    $phaseFirst2Hop = [
        'wall_us' => round(($t5 - $t4) / 1000.0, 3),
        'retained_delta_bytes' => $first2HopRetained,
        'retained_delta_kib' => round($first2HopRetained / 1024.0, 1),
        'peak_delta_bytes' => $first2HopPeak,
        'peak_delta_kib' => round($first2HopPeak / 1024.0, 1),
    ];

    // Phase 4: steady_state (50 iterations each)
    $admitSamples = [];
    for ($i = 0; $i < 50; $i++) {
        $s = hrtime(true);
        $out = $admitFn($generatorBytes);
        $e = hrtime(true);
        assertDeep($out === $generatorBytes, 'admit steady state mismatch');
        $admitSamples[] = ($e - $s) / 1000.0;
    }

    $tweakSamples = [];
    for ($i = 0; $i < 50; $i++) {
        $s = hrtime(true);
        $out = $tweakFn($generatorBytes, $scalarOne);
        $e = hrtime(true);
        assertDeep($out === hex2bin(DOUBLE_GENERATOR_HEX), 'tweak_1hop steady state mismatch');
        $tweakSamples[] = ($e - $s) / 1000.0;
    }

    $ckdpub2HopSamples = [];
    for ($i = 0; $i < 50; $i++) {
        $s = hrtime(true);
        $node = $runCkdpub2Hop();
        $e = hrtime(true);
        assertDeep($node === $expected2HopBytes, 'CKDpub 2-hop mismatch');
        $ckdpub2HopSamples[] = ($e - $s) / 1000.0;
    }

    $provenance = collectVendorProvenance();
    $totalColdPeakDelta = $peakAfterFirst2Hop - $basePeak;
    $totalColdRetainedDelta = $memAfterFirst2Hop - $baseMem;

    $report = [
        'mode' => 'ecc-cold-bench',
        'provider' => $provider,
        'php' => PHP_VERSION,
        'opcache_enabled' => (bool) ini_get('opcache.enable_cli'),
        'baseline_memory_bytes' => $baseMem,
        'baseline_peak_bytes' => $basePeak,
        'cold_autoload' => $phaseAutoload,
        'cold_provider_init' => $phaseInit,
        'cold_first_ckdpub_2hop' => $phaseFirst2Hop,
        'cold_single_request_2hop_wall_us' => round(
            $phaseAutoload['wall_us'] + $phaseInit['wall_us'] + $phaseFirst2Hop['wall_us'],
            3
        ),
        'total_cold_peak_delta_bytes' => $totalColdPeakDelta,
        'total_cold_peak_delta_kib' => round($totalColdPeakDelta / 1024.0, 1),
        'total_cold_retained_delta_bytes' => $totalColdRetainedDelta,
        'total_cold_retained_delta_kib' => round($totalColdRetainedDelta / 1024.0, 1),
        'steady_state' => [
            'admit_us' => latencyStats($admitSamples),
            'tweak_1hop_us' => latencyStats($tweakSamples),
            'ckdpub_2hop_us' => latencyStats($ckdpub2HopSamples),
        ],
        'loaded_vendor_files_count' => $provenance['loaded_vendor_files_count'],
        'installed_packages' => $provenance['installed_packages'],
    ];

    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
    exit(0);
}

// -----------------------------------------------------------------------------
// Mode 3: base58-compare
// -----------------------------------------------------------------------------
if ($mode === 'base58-compare') {
    installStrictErrorHandler();
    require '/trial/vendor/autoload.php';

    $encoders = [
        'PhpEncoder' => \Tuupola\Base58\PhpEncoder::class,
        'GmpEncoder' => \Tuupola\Base58\GmpEncoder::class,
    ];

    $encodeOutcome = static function (callable $fn): array {
        try {
            $res = $fn();
            if (is_string($res)) {
                return [
                    'status' => 'returned',
                    'returned_hex' => bin2hex($res),
                    'returned_len' => strlen($res),
                    'returned_ascii' => ctype_print($res) ? $res : null,
                ];
            }
            return [
                'status' => 'returned_non_string',
                'type' => get_debug_type($res),
            ];
        } catch (Throwable $e) {
            $msg = $e->getMessage();
            $utf8Valid = preg_match('//u', $msg) === 1;
            return [
                'status' => 'exception',
                'class' => $e::class,
                'message_utf8_valid' => $utf8Valid,
                'message' => $utf8Valid ? $msg : null,
                'message_hex' => $utf8Valid ? null : bin2hex($msg),
            ];
        }
    };

    // 1. All-'1' checksum-bypass probe
    $allOnesInputs = [
        '1_char' => '1',
        '5_chars' => '11111',
        '8_chars' => '11111111',
        '82_chars' => str_repeat('1', 82),
    ];
    $allOnesProbe = [];
    foreach ($encoders as $encName => $encClass) {
        $checkedZero = new $encClass([
            'characters' => \Tuupola\Base58::BITCOIN,
            'check' => true,
            'version' => 0x00,
        ]);
        $allOnesProbe[$encName] = [];
        foreach ($allOnesInputs as $label => $input) {
            $res = $encodeOutcome(static fn () => $checkedZero->decode($input));
            $allOnesProbe[$encName][$label] = $res;
            if ($encName === 'PhpEncoder' && in_array($label, ['5_chars', '8_chars', '82_chars'], true)) {
                assertDeep(
                    $res['status'] === 'exception' && $res['class'] === \RuntimeException::class,
                    "PhpEncoder must throw RuntimeException on all-'1' input {$label}"
                );
            }
        }
    }

    // 2. Leading-zero valid payloads + 6 BIP32/SLIP-132 public version envelopes
    $bip32File = file_get_contents(__DIR__ . '/../../M00/reviews/bitwasp-public-derivation/bip-0032.mediawiki');
    assertDeep(preg_match('/^\*\* ext pub: (xpub\S+)/m', $bip32File, $m) === 1, 'pinned BIP32 root xpub');
    $rootXpub = $m[1];

    $rawPhp = new \Tuupola\Base58\PhpEncoder(['characters' => \Tuupola\Base58::BITCOIN]);
    $rawRoot = $rawPhp->decode($rootXpub);
    assertDeep(strlen($rawRoot) === 82, 'root xpub raw decode length');
    $rootBody74 = substr($rawRoot, 4, 74);

    $validPayloads = [
        'p2pkh_all_zero_hash160' => [
            'version' => 0x00,
            'payload' => str_repeat("\x00", 20),
            'expected' => '1111111111111111111114oLvT2',
        ],
        'p2pkh_lead_2_zeros' => [
            'version' => 0x00,
            'payload' => "\x00\x00" . str_repeat("\xab", 18),
            'expected' => null,
        ],
        'p2pkh_lead_4_zeros' => [
            'version' => 0x00,
            'payload' => "\x00\x00\x00\x00" . str_repeat("\x42", 16),
            'expected' => null,
        ],
        'bip49_nested' => [
            'version' => 0xc4,
            'payload' => hex2bin('336caa13e08b96080a32b5d818d59b4ab3b36742'),
            'expected' => '2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2',
        ],
    ];

    $slip132Versions = ['0488b21e', '049d7cb2', '04b24746', '043587cf', '044a5262', '045f1cf6'];
    foreach ($slip132Versions as $verHex) {
        $verBytes = hex2bin($verHex);
        $validPayloads['bip32_' . $verHex] = [
            'version' => ord($verBytes[0]),
            'payload' => substr($verBytes, 1) . $rootBody74,
            'expected' => null,
        ];
    }

    $leadingZeroResults = [];
    foreach ($encoders as $encName => $encClass) {
        $leadingZeroResults[$encName] = [];
        foreach ($validPayloads as $label => $spec) {
            $enc = new $encClass([
                'characters' => \Tuupola\Base58::BITCOIN,
                'check' => true,
                'version' => $spec['version'],
            ]);
            $encoded = $enc->encode($spec['payload']);
            if ($spec['expected'] !== null) {
                assertDeep($encoded === $spec['expected'], "{$encName} {$label} expected mismatch: {$encoded}");
            }
            $decoded = $enc->decode($encoded);
            $roundTripOk = ($decoded === $spec['payload']);
            assertDeep($roundTripOk, "{$encName} {$label} round-trip mismatch");

            // Also verify raw-decode + checked-decode pattern for 4-byte version envelopes
            $rawEnc = new $encClass(['characters' => \Tuupola\Base58::BITCOIN]);
            $rawBytes = $rawEnc->decode($encoded);
            $rawFirstOk = (strlen($rawBytes) >= 5 && ord($rawBytes[0]) === $spec['version']);
            assertDeep($rawFirstOk, "{$encName} {$label} raw first byte mismatch");

            $leadingZeroResults[$encName][$label] = [
                'encoded' => $encoded,
                'round_trip_ok' => $roundTripOk,
                'decoded_len' => strlen($decoded),
            ];
        }
    }

    // Cross-encoder equality on all valid payloads
    foreach (array_keys($validPayloads) as $label) {
        assertDeep(
            $leadingZeroResults['PhpEncoder'][$label]['encoded'] === $leadingZeroResults['GmpEncoder'][$label]['encoded'],
            "Encoder disagreement on {$label}"
        );
    }

    // 3. Malformed input classification matrix
    $corruptXpub = substr($rootXpub, 0, -1) . ($rootXpub[-1] === '1' ? '2' : '1');
    $malformedInputs = [
        'empty' => '',
        'char_0' => '0',
        'char_O' => 'O',
        'char_I' => 'I',
        'char_l' => 'l',
        'nul_byte' => "\0",
        'non_ascii_e_acute' => 'é',
        'corrupt_xpub' => $corruptXpub,
    ];

    $malformedMatrix = [];
    foreach ($encoders as $encName => $encClass) {
        $rawEnc = new $encClass(['characters' => \Tuupola\Base58::BITCOIN]);
        $chkEnc = new $encClass(['characters' => \Tuupola\Base58::BITCOIN, 'check' => true, 'version' => 0x04]);
        $malformedMatrix[$encName] = ['raw' => [], 'checked' => []];
        foreach ($malformedInputs as $label => $input) {
            $malformedMatrix[$encName]['raw'][$label] = $encodeOutcome(static fn () => $rawEnc->decode($input));
            $malformedMatrix[$encName]['checked'][$label] = $encodeOutcome(static fn () => $chkEnc->decode($input));
        }
    }

    // 4. Performance & memory (200 iterations each)
    $p2pkhPayload = str_repeat("\x00", 20);
    $perfResults = [];
    foreach ($encoders as $encName => $encClass) {
        $rawEnc = new $encClass(['characters' => \Tuupola\Base58::BITCOIN]);
        $chkZero = new $encClass(['characters' => \Tuupola\Base58::BITCOIN, 'check' => true, 'version' => 0x00]);

        $decodeSamples = [];
        for ($i = 0; $i < 200; $i++) {
            $s = hrtime(true);
            $raw = $rawEnc->decode($rootXpub);
            $first = ord($raw[0]);
            $chk = new $encClass(['characters' => \Tuupola\Base58::BITCOIN, 'check' => true, 'version' => $first]);
            $body = $chk->decode($rootXpub);
            $e = hrtime(true);
            assertDeep(strlen($body) === 77, 'xpub body length');
            $decodeSamples[] = ($e - $s) / 1000.0;
        }

        $encodeSamples = [];
        for ($i = 0; $i < 200; $i++) {
            $s = hrtime(true);
            $addr = $chkZero->encode($p2pkhPayload);
            $e = hrtime(true);
            assertDeep($addr === '1111111111111111111114oLvT2', 'p2pkh encode mismatch');
            $encodeSamples[] = ($e - $s) / 1000.0;
        }

        $perfResults[$encName] = [
            'decode_xpub_checked_us' => latencyStats($decodeSamples),
            'encode_p2pkh_checked_us' => latencyStats($encodeSamples),
        ];
    }

    $provenance = collectVendorProvenance();
    $report = [
        'mode' => 'base58-compare',
        'php' => PHP_VERSION,
        'all_ones_checksum_bypass_probe' => $allOnesProbe,
        'leading_zero_and_versions' => $leadingZeroResults,
        'malformed_input_matrix' => $malformedMatrix,
        'performance_200_iter' => $perfResults,
        'installed_packages' => $provenance['installed_packages'],
        'loaded_vendor_files_count' => $provenance['loaded_vendor_files_count'],
    ];

    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
    exit(0);
}

// -----------------------------------------------------------------------------
// Mode 4: segwit-deep
// -----------------------------------------------------------------------------
if ($mode === 'segwit-deep') {
    $segwit = $argv[2] ?? '';
    $startupMode = $argv[3] ?? '';

    $allowedSegwit = ['bitwasp', 'cardano', 'brooksyang'];
    $allowedStartup = ['ordinary', 'strict_pre_autoload', 'strict_post_autoload'];

    if (!in_array($segwit, $allowedSegwit, true)) {
        throw new InvalidArgumentException('Invalid segwit candidate; expected bitwasp, cardano, or brooksyang');
    }
    if (!in_array($startupMode, $allowedStartup, true)) {
        throw new InvalidArgumentException('Invalid startup mode; expected ordinary, strict_pre_autoload, or strict_post_autoload');
    }

    $currentPhase = 'composer_startup';
    $diagnostics = [];

    $makeHandler = static function (bool $throwOnDiagnostic) use (&$currentPhase, &$diagnostics): Closure {
        return static function (int $severity, string $message, string $file, int $line) use (&$currentPhase, &$diagnostics, $throwOnDiagnostic): bool {
            if (!(error_reporting() & $severity)) {
                return false;
            }
            $diagnostics[] = [
                'phase' => $currentPhase,
                'severity' => $severity,
                'severity_name' => severityNameDeep($severity),
                'message' => $message,
                'file' => $file,
                'line' => $line,
            ];
            if ($throwOnDiagnostic) {
                throw new ErrorException($message, 0, $severity, $file, $line);
            }
            return false;
        };
    };

    set_error_handler($makeHandler($startupMode === 'strict_pre_autoload'));

    gc_collect_cycles();
    $baseMem = memory_get_usage(false);
    $basePeak = memory_get_peak_usage(false);

    $phases = [
        'composer_startup' => ['status' => 'unreached'],
        'class_loading' => ['status' => 'unreached'],
        'encode_and_edges' => ['status' => 'unreached'],
    ];
    $firstFailingPhase = null;
    $autoloadMemDelta = null;
    $autoloadPeakDelta = null;
    $totalColdPeakDelta = null;
    $encode200Stats = null;
    $encodings = [];
    $p2wshPadCheck = null;

    // Phase 1: composer_startup
    try {
        $t0 = hrtime(true);
        require '/trial/vendor/autoload.php';
        $t1 = hrtime(true);
        $autoloadMemDelta = memory_get_usage(false) - $baseMem;
        $autoloadPeakDelta = memory_get_peak_usage(false) - $basePeak;
        $phases['composer_startup'] = [
            'status' => 'passed',
            'wall_us' => round(($t1 - $t0) / 1000.0, 3),
        ];
    } catch (Throwable $e) {
        $phases['composer_startup'] = [
            'status' => 'failed',
            'error_class' => $e::class,
            'message' => $e->getMessage(),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
        ];
        $firstFailingPhase = 'composer_startup';
    }

    if ($firstFailingPhase === null && $startupMode === 'strict_post_autoload') {
        set_error_handler($makeHandler(true));
    }

    // Phase 2: class_loading
    if ($firstFailingPhase === null) {
        $currentPhase = 'class_loading';
        try {
            $t2 = hrtime(true);
            if ($segwit === 'bitwasp') {
                assertDeep(function_exists('BitWasp\\Bech32\\encodeSegwit'), 'BitWasp encodeSegwit missing');
            } elseif ($segwit === 'cardano') {
                assertDeep(class_exists(\CardanoPhp\Bech32\Bech32::class, true), 'Cardano Bech32 class missing');
            } elseif ($segwit === 'brooksyang') {
                assertDeep(function_exists('BrooksYang\\Bech32m\\encodeSegwit'), 'BrooksYang encodeSegwit missing');
            }
            $t3 = hrtime(true);
            $phases['class_loading'] = [
                'status' => 'passed',
                'wall_us' => round(($t3 - $t2) / 1000.0, 3),
            ];
        } catch (Throwable $e) {
            $phases['class_loading'] = [
                'status' => 'failed',
                'error_class' => $e::class,
                'message' => $e->getMessage(),
                'file' => $e->getFile(),
                'line' => $e->getLine(),
            ];
            $firstFailingPhase = 'class_loading';
        }
    }

    $encodeSegwitV0 = static function (string $hrp, string $program) use ($segwit): string {
        if ($segwit === 'bitwasp') {
            return \BitWasp\Bech32\encodeSegwit($hrp, 0, $program);
        }
        if ($segwit === 'cardano') {
            $words = \CardanoPhp\Bech32\Bech32::hexToByteArray(bin2hex($program));
            return \CardanoPhp\Bech32\Bech32::encode($hrp, array_merge([0], $words));
        }
        return \BrooksYang\Bech32m\encodeSegwit($hrp, 0, $program, \BrooksYang\Bech32m\BECH32);
    };

    // Phase 3: encode_and_edges (3 published + 12 differential 20B + 1 P2WSH 32B pad check)
    if ($firstFailingPhase === null) {
        $currentPhase = 'encode_and_edges';
        try {
            $published = [
                'bip173_mainnet' => ['bc', hex2bin('751e76e8199196d454941c45d1b3a323f1433bd6'), 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
                'bip173_testnet' => ['tb', hex2bin('751e76e8199196d454941c45d1b3a323f1433bd6'), 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'],
                'bip84_mainnet' => ['bc', hex2bin('c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2'), 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'],
            ];
            foreach ($published as $name => [$hrp, $prog, $expected]) {
                $actual = $encodeSegwitV0($hrp, $prog);
                assertDeep($actual === $expected, "Published vector mismatch for {$name}: {$actual}");
                $encodings[$name] = $actual;
            }

            $edgePrograms = [
                'all_zero' => str_repeat("\x00", 20),
                'all_ff' => str_repeat("\xff", 20),
                'alt_55' => str_repeat("\x55", 20),
                'alt_aa' => str_repeat("\xaa", 20),
                'ascending' => implode('', array_map('chr', range(0, 19))),
                'last_bit_01' => str_repeat("\x00", 19) . "\x01",
            ];
            foreach (['bc', 'tb'] as $hrp) {
                foreach ($edgePrograms as $edgeName => $prog) {
                    $key = $hrp . '_' . $edgeName;
                    $encodings[$key] = $encodeSegwitV0($hrp, $prog);
                }
            }

            // 32-byte P2WSH witness-v0 program (256 bits = non-multiple of 5)
            $p2wshProgram = hash('sha256', 'paycrypto-p2wsh-pad-check', true);
            $p2wshPadCheck = [
                'program_hex' => bin2hex($p2wshProgram),
                'address' => $encodeSegwitV0('bc', $p2wshProgram),
            ];
            if ($segwit === 'cardano') {
                $words32 = \CardanoPhp\Bech32\Bech32::hexToByteArray(bin2hex($p2wshProgram));
                $p2wshPadCheck['cardano_words_count'] = count($words32);
            }

            $totalColdPeakDelta = memory_get_peak_usage(false) - $basePeak;

            // 200-iteration steady-state encode benchmark
            $benchProg = hex2bin('751e76e8199196d454941c45d1b3a323f1433bd6');
            $samples = [];
            for ($i = 0; $i < 200; $i++) {
                $s = hrtime(true);
                $out = $encodeSegwitV0('bc', $benchProg);
                $e = hrtime(true);
                assertDeep($out === 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', '200-iter encode mismatch');
                $samples[] = ($e - $s) / 1000.0;
            }
            $encode200Stats = latencyStats($samples);

            $phases['encode_and_edges'] = ['status' => 'passed'];
        } catch (Throwable $e) {
            $phases['encode_and_edges'] = [
                'status' => 'failed',
                'error_class' => $e::class,
                'message' => $e->getMessage(),
                'file' => $e->getFile(),
                'line' => $e->getLine(),
            ];
            $firstFailingPhase = 'encode_and_edges';
        }
    }

    $provenance = $phases['composer_startup']['status'] === 'passed'
        ? collectVendorProvenance()
        : ['installed_packages' => null, 'loaded_vendor_files_count' => 0, 'loaded_vendor_files_sha256' => []];

    $pkgMap = [
        'bitwasp' => 'bitwasp/bech32',
        'cardano' => 'cardano-php/bech32',
        'brooksyang' => 'brooksyang/bech32m',
    ];
    $licenseCheck = ['package' => $pkgMap[$segwit], 'found' => false, 'files' => []];
    if ($phases['composer_startup']['status'] === 'passed') {
        $installPath = \Composer\InstalledVersions::getInstallPath($pkgMap[$segwit]);
        if (is_string($installPath) && is_dir($installPath)) {
            foreach (['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'license', 'license.md', 'license.txt'] as $candFile) {
                $full = $installPath . DIRECTORY_SEPARATOR . $candFile;
                if (is_file($full)) {
                    $licenseCheck['found'] = true;
                    $licenseCheck['files'][] = $candFile;
                }
            }
        }
    }

    $report = [
        'mode' => 'segwit-deep',
        'segwit' => $segwit,
        'startup_mode' => $startupMode,
        'php' => PHP_VERSION,
        'all_phases_completed' => ($firstFailingPhase === null),
        'first_failing_phase' => $firstFailingPhase,
        'phases' => $phases,
        'autoload_retained_delta_bytes' => $autoloadMemDelta,
        'autoload_peak_delta_bytes' => $autoloadPeakDelta,
        'total_cold_peak_delta_bytes' => $totalColdPeakDelta,
        'encode_200_median_us' => $encode200Stats['median_us'] ?? null,
        'encode_200_p95_us' => $encode200Stats['p95_us'] ?? null,
        'encode_200_stats' => $encode200Stats,
        'encodings_15' => $encodings,
        'p2wsh_32b_pad_check' => $p2wshPadCheck,
        'diagnostics' => $diagnostics,
        'diagnostic_count' => count($diagnostics),
        'loaded_vendor_files_count' => $provenance['loaded_vendor_files_count'],
        'license_check' => $licenseCheck,
        'installed_packages' => $provenance['installed_packages'],
    ];

    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
    exit(0);
}
