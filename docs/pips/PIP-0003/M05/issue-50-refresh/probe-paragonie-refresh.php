<?php
declare(strict_types=1);

// Research-only probe for Issue #50 (M05 empirical provider qualification refresh).
// Run offline inside a container with the isolated candidate graph mounted :ro
// at /trial (and /research symlinked to /trial).

$graphLabel = $argv[1] ?? '';
$allowedGraphs = [
    'paragonie-bitwasp',
    'paragonie-2.6.1-bitwasp',
    'paragonie-cardano',
    'paragonie-2.6.1-cardano',
];
if (!in_array($graphLabel, $allowedGraphs, true)) {
    throw new InvalidArgumentException(
        'Invalid graph label; expected one of: ' . implode(', ', $allowedGraphs)
    );
}

require '/trial/vendor/autoload.php';

const ORDER_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';
const FIELD_PRIME_HEX = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';
const GENERATOR_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const DOUBLE_GENERATOR_HEX = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';

final class RefreshProbeFailure extends RuntimeException
{
    public function __construct(public readonly string $category)
    {
        parent::__construct($category);
    }
}

function assertCondition(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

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

$math = new \Mdanter\Ecc\Math\GmpMath();
$generator = (new \Mdanter\Ecc\Curves\SecgCurve($math))->generator256k1(null, false);
$curve = $generator->getCurve();
$serializer = new \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer($math);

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

/**
 * Admit and parse a compressed secp256k1 point, returning canonical bytes and the parsed point.
 *
 * @return array{canonical: string, parsed: \Mdanter\Ecc\Primitives\PointInterface}
 */
function admitAndParsePoint(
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
        throw new RefreshProbeFailure('malformed_point');
    }

    try {
        $parsed = $serializer->unserialize($curve, bin2hex($point));
    } catch (\Mdanter\Ecc\Exception\PointRecoveryException) {
        throw new RefreshProbeFailure('malformed_point');
    } catch (Throwable) {
        throw new RefreshProbeFailure('provider_failure');
    }

    try {
        $serialized = $serializer->serialize($parsed);
    } catch (Throwable) {
        throw new RefreshProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new RefreshProbeFailure('provider_failure');
    }

    $canonical = hex2bin($serialized);
    if ($canonical !== $point) {
        throw new RefreshProbeFailure('provider_failure');
    }

    return ['canonical' => $canonical, 'parsed' => $parsed];
}

function admitPoint(
    string $point,
    \Mdanter\Ecc\Primitives\CurveFpInterface $curve,
    \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer $serializer,
    string $fieldPrimeBytes
): string {
    return admitAndParsePoint($point, $curve, $serializer, $fieldPrimeBytes)['canonical'];
}

function tweakPoint(
    string $point,
    string $scalar,
    \Mdanter\Ecc\Primitives\GeneratorPoint $generator,
    \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer $serializer,
    string $fieldPrimeBytes,
    string $orderBytes
): ?string {
    $admitted = admitAndParsePoint($point, $generator->getCurve(), $serializer, $fieldPrimeBytes);

    if (strlen($scalar) !== 32 || strcmp($scalar, $orderBytes) >= 0) {
        throw new RefreshProbeFailure('invalid_scalar');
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
        throw new RefreshProbeFailure('provider_failure');
    }

    if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
        throw new RefreshProbeFailure('provider_failure');
    }

    return hex2bin($serialized);
}

// Section A: Raw provider behavior (NO adapter pre-check).
$sectionA = [];
foreach ($points as $label => $point) {
    try {
        $parsed = $serializer->unserialize($curve, bin2hex($point));
        $serialized = $serializer->serialize($parsed);
        $sectionA[$label] = [
            'kind' => 'point',
            'value' => $serialized,
            'matches_input' => ($serialized === bin2hex($point)),
        ];
    } catch (Throwable $e) {
        $sectionA[$label] = [
            'kind' => 'exception',
            'class' => $e::class,
            'message' => $e->getMessage(),
        ];
    }
}

// Section B: Adapter boundary admit() vs native M03/native-probe-php83.json.
$sectionB = [];
foreach ($points as $label => $point) {
    try {
        $canonical = admitPoint($point, $curve, $serializer, $fieldPrimeBytes);
        $outcome = ['kind' => 'point', 'value' => bin2hex($canonical)];
    } catch (RefreshProbeFailure $e) {
        $outcome = ['kind' => $e->category];
    }
    $sectionB[$label] = $outcome;

    $native = $nativeProbe['points'][$label];
    if ($native['kind'] === 'point') {
        assertCondition(
            $outcome['kind'] === 'point' && $outcome['value'] === $native['value'],
            "Section B point mismatch for {$label}"
        );
    } else {
        assertCondition(
            $native['kind'] === 'invalid' && $outcome['kind'] === 'malformed_point',
            "Section B invalid mismatch for {$label}"
        );
    }
}

// Section C: Adapter tweak() + cross-point infinity vs native M03/native-probe-php83.json.
$recordTweakOutcome = static function (callable $fn): array {
    try {
        $res = $fn();
        return $res === null
            ? ['kind' => 'infinity', 'value' => null]
            : ['kind' => 'point', 'value' => bin2hex($res)];
    } catch (RefreshProbeFailure $e) {
        return ['kind' => $e->category];
    } catch (Throwable $e) {
        return ['kind' => 'provider_failure', 'class' => $e::class, 'message' => $e->getMessage()];
    }
};

$sectionCTweaks = [];
foreach ($scalars as $label => $scalar) {
    $outcome = $recordTweakOutcome(
        static fn () => tweakPoint($generatorBytes, $scalar, $generator, $serializer, $fieldPrimeBytes, $orderBytes)
    );
    $sectionCTweaks[$label] = $outcome;

    $native = $nativeProbe['tweaks'][$label];
    if ($native['kind'] === 'point') {
        assertCondition(
            $outcome['kind'] === 'point' && $outcome['value'] === $native['value'],
            "Section C tweak mismatch for {$label}"
        );
    } elseif ($label === 'order_minus_one') {
        assertCondition(
            $native['kind'] === 'false' && $outcome['kind'] === 'infinity',
            "Section C infinity mismatch for {$label}"
        );
    } else {
        assertCondition(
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
    $outcome = $recordTweakOutcome(
        static fn () => tweakPoint($point, $scalar, $generator, $serializer, $fieldPrimeBytes, $orderBytes)
    );
    $sectionCCross[$label] = $outcome;

    $native = $nativeProbe['cross_tweaks'][$label];
    assertCondition(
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
    $outcome = $recordTweakOutcome(
        static fn () => tweakPoint($points[$label], $zeroScalar, $generator, $serializer, $fieldPrimeBytes, $orderBytes)
    );
    assertCondition(
        $outcome['kind'] === 'malformed_point',
        "Section D C3 zero-tweak failed to reject invalid parent {$label}"
    );
    $sectionD['invalid_parents'][$label] = $outcome;
}
foreach ($validLabels as $label) {
    $outcome = $recordTweakOutcome(
        static fn () => tweakPoint($points[$label], $zeroScalar, $generator, $serializer, $fieldPrimeBytes, $orderBytes)
    );
    assertCondition(
        $outcome['kind'] === 'point' && $outcome['value'] === bin2hex($points[$label]),
        "Section D C3 zero-tweak failed identity for valid parent {$label}"
    );
    $sectionD['valid_parents'][$label] = $outcome;
}

// Section E: Provenance & key file hashes.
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

$keyFiles = [
    'CompressedPointSerializer.php' => '/trial/vendor/paragonie/ecc/src/Serializer/Point/CompressedPointSerializer.php',
    'SecgCurve.php' => '/trial/vendor/paragonie/ecc/src/Curves/SecgCurve.php',
    'CurveFp.php' => '/trial/vendor/paragonie/ecc/src/Primitives/CurveFp.php',
    'GmpMath.php' => '/trial/vendor/paragonie/ecc/src/Math/GmpMath.php',
];
$keyFileHashes = [];
foreach ($keyFiles as $name => $path) {
    assertCondition(is_file($path), "Missing expected Paragonie ECC file: {$path}");
    $keyFileHashes[$name] = hash_file('sha256', $path);
}

$loadedVendorFiles = [];
foreach (get_included_files() as $file) {
    foreach (['/trial/vendor/', '/research/vendor/'] as $prefix) {
        if (str_starts_with($file, $prefix) && !str_starts_with(substr($file, strlen($prefix)), 'composer/')) {
            $loadedVendorFiles[substr($file, strlen($prefix))] = hash_file('sha256', $file);
        }
    }
}
ksort($loadedVendorFiles);

$report = [
    'graph' => $graphLabel,
    'php' => PHP_VERSION,
    'integer_bytes' => PHP_INT_SIZE,
    'extensions' => [
        'gmp' => phpversion('gmp') ?: null,
        'hash' => phpversion('hash') ?: null,
        'ctype' => phpversion('ctype') ?: null,
        'sodium' => phpversion('sodium') ?: null,
    ],
    'section_a_raw_provider' => $sectionA,
    'section_b_admit' => $sectionB,
    'section_c_tweaks' => $sectionCTweaks,
    'section_c_cross_tweaks' => $sectionCCross,
    'section_d_c3_zero_tweak_regression' => $sectionD,
    'installed_packages' => $installedPackages,
    'paragonie_key_files_sha256' => $keyFileHashes,
    'loaded_vendor_files_sha256' => $loadedVendorFiles,
];

echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
