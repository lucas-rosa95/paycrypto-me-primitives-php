<?php
declare(strict_types=1);

// Fresh-process probe isolating Phase 1 (composer_startup), Phase 2 (class_loading),
// and Phase 3 (first_valid_encode) for cjpgdk, bitwasp, and cardano.

$segwit = $argv[1] ?? '';
$mode = $argv[2] ?? '';

$allowedSegwit = ['cjpgdk', 'bitwasp', 'cardano'];
$allowedModes = ['ordinary', 'strict_pre_autoload', 'strict_post_autoload'];

if (!in_array($segwit, $allowedSegwit, true)) {
    throw new InvalidArgumentException(
        'Invalid segwit candidate; expected one of: ' . implode(', ', $allowedSegwit)
    );
}
if (!in_array($mode, $allowedModes, true)) {
    throw new InvalidArgumentException(
        'Invalid mode; expected one of: ' . implode(', ', $allowedModes)
    );
}

$vectors = [
    'bip173_mainnet' => ['bc', '751e76e8199196d454941c45d1b3a323f1433bd6', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
    'bip173_testnet' => ['tb', '751e76e8199196d454941c45d1b3a323f1433bd6', 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'],
    'bip84_mainnet' => ['bc', 'c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'],
];

function severityName(int $severity): string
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
            'severity_name' => severityName($severity),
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

set_error_handler($makeHandler($mode === 'strict_pre_autoload'));

$phases = [
    'composer_startup' => ['status' => 'unreached'],
    'class_loading' => ['status' => 'unreached'],
    'first_valid_encode' => ['status' => 'unreached'],
];
$startupCompleted = false;
$firstFailingPhase = null;
$allVectorsMatched = null;
$installedPackages = null;

// Phase 1: composer_startup
try {
    require '/trial/vendor/autoload.php';
    $phases['composer_startup'] = ['status' => 'passed'];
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

if ($firstFailingPhase === null && $mode === 'strict_post_autoload') {
    set_error_handler($makeHandler(true));
}

// Phase 2: class_loading
if ($firstFailingPhase === null) {
    $currentPhase = 'class_loading';
    try {
        if ($segwit === 'cjpgdk') {
            if (!class_exists(\Bech32\Bech32::class, true)) {
                throw new RuntimeException('Bech32 class missing');
            }
            $phases['class_loading'] = ['status' => 'passed'];
        } elseif ($segwit === 'cardano') {
            if (!class_exists(\CardanoPhp\Bech32\Bech32::class, true)) {
                throw new RuntimeException('Cardano Bech32 class missing');
            }
            $phases['class_loading'] = ['status' => 'passed'];
        } elseif ($segwit === 'bitwasp') {
            if (!function_exists('BitWasp\\Bech32\\encodeSegwit')) {
                throw new RuntimeException('BitWasp encodeSegwit missing');
            }
            $phases['class_loading'] = [
                'status' => 'passed',
                'note' => 'function-based autoload.files loaded in composer_startup; no separate class file',
            ];
        }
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

// Phase 3: first_valid_encode
if ($firstFailingPhase === null) {
    $currentPhase = 'first_valid_encode';
    try {
        $vectorResults = [];
        $allMatched = true;
        foreach ($vectors as $name => [$hrp, $hex, $expected]) {
            $program = hex2bin($hex);
            if ($segwit === 'cjpgdk') {
                $actual = null;
                if (!\Bech32\Bech32::encodeSegWit($program, $hrp, 0, $actual) || !is_string($actual)) {
                    throw new RuntimeException('cjpgdk encodeSegWit returned false or non-string');
                }
            } elseif ($segwit === 'bitwasp') {
                $actual = \BitWasp\Bech32\encodeSegwit($hrp, 0, $program);
            } else {
                $words = \CardanoPhp\Bech32\Bech32::hexToByteArray($hex);
                $actual = \CardanoPhp\Bech32\Bech32::encode($hrp, array_merge([0], $words));
            }
            $matches = ($actual === $expected);
            if (!$matches) {
                $allMatched = false;
            }
            $vectorResults[$name] = [
                'expected' => $expected,
                'observed' => $actual,
                'matches' => $matches,
            ];
        }
        $allVectorsMatched = $allMatched;
        if (!$allMatched) {
            throw new RuntimeException('One or more Bech32 test vectors did not match expected output');
        }
        $phases['first_valid_encode'] = [
            'status' => 'passed',
            'vectors' => $vectorResults,
        ];
        $startupCompleted = true;
    } catch (Throwable $e) {
        $phases['first_valid_encode'] = [
            'status' => 'failed',
            'error_class' => $e::class,
            'message' => $e->getMessage(),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
        ];
        if (isset($vectorResults)) {
            $phases['first_valid_encode']['vectors'] = $vectorResults;
        }
        $firstFailingPhase = 'first_valid_encode';
    }
}

if ($phases['composer_startup']['status'] === 'passed') {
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
}

$report = [
    'php' => PHP_VERSION,
    'segwit' => $segwit,
    'mode' => $mode,
    'composer_startup_completed' => ($phases['composer_startup']['status'] === 'passed'),
    'all_phases_completed' => $startupCompleted,
    'startup_completed' => $startupCompleted,
    'first_failing_phase' => $firstFailingPhase,
    'phases' => $phases,
    'diagnostics' => $diagnostics,
    'diagnostic_count' => count($diagnostics),
    'all_vectors_matched' => $allVectorsMatched,
    'installed_packages' => $installedPackages,
];

echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n";
