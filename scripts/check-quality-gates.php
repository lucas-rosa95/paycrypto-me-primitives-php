<?php

declare(strict_types=1);

/**
 * Unified Architecture, Public API Manifest & Quality Gate Suite (Checks 1-9).
 *
 * Usage: php scripts/check-quality-gates.php [--root=/path/to/repo] [--write-manifest]
 * Exit codes: 0 on pass, 1 on gate failures, 2 on usage/autoload error.
 */

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Bitcoin\Address\PublicAddressResult;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\PortOrigin;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Inspection\StepInspectionView;
use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreIdentifiers;
use PayCryptoMe\Primitives\Internal\Core\ProtocolAssembly;
use PayCryptoMe\Primitives\Internal\Core\ProviderBoundary;
use PayCryptoMe\Primitives\Internal\Shared\Bip32PackOps;
use PayCryptoMe\Primitives\Provider\Base58Check;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Provider\HmacSha512;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Ripemd160;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;
use PayCryptoMe\Primitives\Provider\Sha256;

const PUBLIC_API_DIRS = ['src/Failure/', 'src/Inspection/', 'src/Provider/', 'src/Bitcoin/'];
const SENSITIVE_PARAMS = ['extendedPublicKey', 'relativePath', 'compressedPublicKey', 'publicKey', 'chainCode', 'tweak', 'bytes', 'payload', 'text', 'key', 'data', 'program', 'point', 'xpub', 'secret', 'request', 'frame', 'rootInputs', 'rootParams', 'entries'];
// Non-secret public network parameter definitions (M02 O05), schema, and lineage-only lookups whose parameter names coincide with SENSITIVE_PARAMS.
const SENSITIVE_ALLOWLIST = [
    'src/Internal/Core/ProtocolAssembly.php::boundNetwork' => true,
    'src/Internal/Core/ProtocolNetworkDefinition.php::field' => true,
    'src/Internal/Core/BoundRoute.php::resolveFact' => true,
    'src/Internal/Bitcoin/BitcoinPackOps.php::verifyHash160Export' => true,
    'src/Internal/Bitcoin/BitcoinPackOps.php::verifyKeyHashAddressExport' => true,
    'src/Internal/Bitcoin/BitcoinPackOps.php::verifyPublicAddressExport' => true,
];
const FORBIDDEN_SUPERGLOBALS = ['$_GET', '$_POST', '$_SERVER', '$_ENV', '$_COOKIE', '$_FILES', '$_REQUEST', '$_SESSION', '$GLOBALS'];
const FORBIDDEN_SRC_FUNCS = ['getenv', 'time', 'microtime', 'date', 'rand', 'mt_rand', 'random_bytes', 'file_get_contents', 'file_put_contents', 'fopen', 'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'var_dump', 'print_r', 'dd', 'extract', 'compact'];
const OWNED_EXCEPTIONS = [PrimitivesException::class, CoreException::class];
const SERIALIZATION_METHODS = ['serialize', 'unserialize', '__serialize', '__unserialize'];

$rootDir = dirname(__DIR__);
$writeManifest = false;
$rawArgv = $_SERVER['argv'] ?? [];
if (is_array($rawArgv)) {
    foreach (array_slice($rawArgv, 1) as $arg) {
        if (!is_string($arg)) {
            continue;
        }
        if (str_starts_with($arg, '--root=')) {
            $value = substr($arg, 7);
            if ($value === '') {
                fwrite(STDERR, "Usage: php scripts/check-quality-gates.php [--root=/path/to/repo] [--write-manifest]\n");
                exit(2);
            }
            $rootDir = rtrim($value, '/');
        } elseif ($arg === '--write-manifest') {
            $writeManifest = true;
        } else {
            fwrite(STDERR, "Unknown argument: {$arg}\nUsage: php scripts/check-quality-gates.php [--root=/path/to/repo] [--write-manifest]\n");
            exit(2);
        }
    }
}

$autoloadPath = $rootDir . '/vendor/autoload.php';
if (!is_file($autoloadPath)) {
    fwrite(STDERR, "Autoloader not found: {$autoloadPath}\n");
    exit(2);
}
require_once $autoloadPath;

exit(runUnifiedQualityGates($rootDir, $writeManifest));

function runUnifiedQualityGates(string $rootDir, bool $writeManifest): int
{
    $src = collectPhpFiles($rootDir . '/src');
    $tests = collectPhpFiles($rootDir . '/tests');
    $examples = collectPhpFiles($rootDir . '/examples');
    $scripts = collectPhpFiles($rootDir . '/scripts');

    /** @var list<string> $fails */
    $fails = [];
    $fail = static function (string $gate, string $loc, string $msg) use (&$fails): void {
        $fails[] = "[{$gate}] {$loc}: {$msg}";
    };

    if ($src === []) {
        fwrite(STDERR, "[Check1:SymbolDiscovery] src/: No PHP files found under src/.\n");

        return 1;
    }

    if ($writeManifest) {
        $scan = scanRepositoryFiles($rootDir, $src, $fail, true);
        if ($fails !== []) {
            foreach ($fails as $line) {
                fwrite(STDERR, $line . "\n");
            }

            return 1;
        }
        $manifest = extractPublicApiManifest($scan['publicSymbols']);
        $manifestPath = $rootDir . '/public-api-manifest.json';
        if (file_put_contents($manifestPath, formatPublicApiManifest($manifest)) === false) {
            fwrite(STDERR, "Failed to write manifest: {$manifestPath}\n");

            return 1;
        }
        printf("WROTE MANIFEST: %s (%d symbols)\n", $manifestPath, count($manifest));

        return 0;
    }

    $allFiles = array_merge($src, $scripts, $examples, $tests);
    $scan = scanRepositoryFiles($rootDir, $allFiles, $fail, false);

    // Check 1: Bidirectional src <-> public-api-manifest.json parity & public naming.
    checkManifestParityAndNaming($rootDir . '/public-api-manifest.json', $scan['publicSymbols'], $fail);

    // Check 2: Fail-closed Deptrac layer coverage across all src/ symbols.
    checkDeptracCoverage($rootDir . '/deptrac.yaml', $scan['declaredSymbols'], $fail);

    // Checks 3, 4, 5, 6: Reflection-backed invariants across all src/ symbols.
    checkReflectionInvariants(
        $scan['reflectionsByFqcn'],
        $scan['publicSymbols'],
        $scan['internalImportsByFile'],
        $scan['deferredSelfThrows'],
        $fail,
    );

    // Check 6: Explicit critical-method #[\SensitiveParameter] contract checklist.
    checkExplicitSensitiveChecklist($fail);

    // Check 8: Behavioral non-serialization across all concrete non-enum public classes.
    $serializationTargetCount = checkBehavioralNonSerialization($scan['publicSymbols'], $fail);

    // Check 9: Tooling configuration scope (lint, PHP-CS-Fixer strict & weak, PHPStan).
    checkToolingScope($rootDir, $examples, $scripts, $fail);

    printf(
        "AUDIT TARGET: %s (src=%d, symbols=%d, serialization_targets=%d, tests=%d, examples=%d, scripts_php=%d)\nSUMMARY: FAIL=%d\n",
        $rootDir,
        count($src),
        count($scan['declaredSymbols']),
        $serializationTargetCount,
        count($tests),
        count($examples),
        count($scripts),
        count($fails),
    );
    if ($fails !== []) {
        printf("\n=== FAIL (%d) ===\n%s\n", count($fails), implode("\n", $fails));

        return 1;
    }

    fwrite(STDOUT, "[OK] All 9 unified quality gates passed.\n");

    return 0;
}

/**
 * Collects all PHP files under $dir sorted deterministically.
 *
 * @return list<string>
 */
function collectPhpFiles(string $dir): array
{
    $files = [];
    if (!is_dir($dir)) {
        return $files;
    }

    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
    );
    foreach ($it as $file) {
        if ($file instanceof SplFileInfo && $file->isFile() && $file->getExtension() === 'php') {
            $files[] = $file->getPathname();
        }
    }
    sort($files, SORT_STRING);

    return $files;
}

/**
 * Returns non-whitespace/non-comment token index stepping from $start by $step (+1 or -1).
 *
 * @param list<array{0: int, 1: string, 2: int}|string> $tokens
 */
function adjacentTokenIndex(array $tokens, int $start, int $step): ?int
{
    $count = count($tokens);
    for ($i = $start + $step; $i >= 0 && $i < $count; $i += $step) {
        $tok = $tokens[$i];
        if (is_array($tok) && ($tok[0] === T_WHITESPACE || $tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT)) {
            continue;
        }

        return $i;
    }

    return null;
}

function encodeJsonValue(mixed $value): string
{
    try {
        return json_encode(
            $value,
            JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR,
        );
    } catch (JsonException) {
        return '<unencodable>';
    }
}

function normalizeManifestValue(mixed $value): mixed
{
    if ($value instanceof UnitEnum) {
        return ['$enum' => $value::class . '::' . $value->name];
    }
    if (is_array($value)) {
        $normalized = [];
        foreach ($value as $k => $v) {
            $normalized[$k] = normalizeManifestValue($v);
        }

        return $normalized;
    }

    return $value;
}

/**
 * Formats a ReflectionType using canonical FQCNs and parenthesized DNF unions (e.g. `(Foo&Bar)|null`).
 */
function formatReflectionType(?ReflectionType $type, string $selfFqcn = ''): string
{
    if ($type === null) {
        return '';
    }
    if ($type instanceof ReflectionNamedType) {
        $name = ltrim($type->getName(), '\\');
        if ($selfFqcn !== '' && strtolower($name) === 'self') {
            $name = ltrim($selfFqcn, '\\');
        }
        if ($type->allowsNull() && $name !== 'mixed' && $name !== 'null') {
            return '?' . $name;
        }

        return $name;
    }
    if ($type instanceof ReflectionIntersectionType) {
        $members = [];
        foreach ($type->getTypes() as $sub) {
            $members[] = formatReflectionType($sub, $selfFqcn);
        }
        sort($members, SORT_STRING);

        return implode('&', $members);
    }
    if ($type instanceof ReflectionUnionType) {
        $members = [];
        foreach ($type->getTypes() as $sub) {
            $formatted = formatReflectionType($sub, $selfFqcn);
            $members[] = $sub instanceof ReflectionIntersectionType ? '(' . $formatted . ')' : $formatted;
        }
        sort($members, SORT_STRING);

        return implode('|', $members);
    }

    return '';
}

/**
 * Splits a type expression on top-level delimiter occurrences outside parentheses.
 *
 * @return list<string>
 */
function splitTopLevelType(string $type, string $delimiter): array
{
    $parts = [];
    $buf = '';
    $parenDepth = 0;
    $len = strlen($type);
    for ($i = 0; $i < $len; $i++) {
        $ch = $type[$i];
        if ($ch === '(') {
            $parenDepth++;
            $buf .= $ch;
        } elseif ($ch === ')') {
            if ($parenDepth > 0) {
                $parenDepth--;
            }
            $buf .= $ch;
        } elseif ($ch === $delimiter && $parenDepth === 0) {
            $parts[] = trim($buf);
            $buf = '';
        } else {
            $buf .= $ch;
        }
    }
    $parts[] = trim($buf);

    return $parts;
}

/**
 * Normalizes a manifest type string preserving full FQCNs and parenthesized DNF unions.
 */
function normalizeManifestTypeString(string $type, string $selfFqcn = ''): string
{
    $trimmed = trim($type);
    if ($trimmed === '') {
        return '';
    }

    $normalizeAtom = static function (string $atom) use ($selfFqcn): string {
        $clean = ltrim(trim($atom), '\\');
        if ($selfFqcn !== '' && strtolower($clean) === 'self') {
            return ltrim($selfFqcn, '\\');
        }

        return $clean;
    };

    if (str_starts_with($trimmed, '?')) {
        return '?' . $normalizeAtom(substr($trimmed, 1));
    }

    $unionParts = splitTopLevelType($trimmed, '|');
    if (count($unionParts) > 1) {
        $normalizedMembers = [];
        foreach ($unionParts as $part) {
            if (str_starts_with($part, '(') && str_ends_with($part, ')')) {
                $inner = substr($part, 1, -1);
                $interParts = array_map($normalizeAtom, splitTopLevelType($inner, '&'));
                sort($interParts, SORT_STRING);
                $normalizedMembers[] = '(' . implode('&', $interParts) . ')';
            } else {
                $normalizedMembers[] = $normalizeAtom($part);
            }
        }
        sort($normalizedMembers, SORT_STRING);

        return implode('|', $normalizedMembers);
    }

    $interParts = splitTopLevelType($trimmed, '&');
    if (count($interParts) > 1) {
        $normalizedMembers = array_map($normalizeAtom, $interParts);
        sort($normalizedMembers, SORT_STRING);

        return implode('&', $normalizedMembers);
    }

    return $normalizeAtom($trimmed);
}

function typeContainsInternal(?ReflectionType $type): bool
{
    if ($type === null) {
        return false;
    }
    if ($type instanceof ReflectionNamedType) {
        return str_starts_with($type->getName(), 'PayCryptoMe\\Primitives\\Internal\\');
    }
    if ($type instanceof ReflectionUnionType || $type instanceof ReflectionIntersectionType) {
        foreach ($type->getTypes() as $sub) {
            if (typeContainsInternal($sub)) {
                return true;
            }
        }
    }

    return false;
}

/**
 * Resolves a class/exception type token name to an unprefixed FQCN using namespace and use-imports.
 *
 * @param array<string, string> $useMap
 */
function resolveClassName(string $rawName, string $namespace, array $useMap): string
{
    $trimmed = trim($rawName);
    if ($trimmed === '') {
        return '';
    }
    if (str_starts_with($trimmed, '\\')) {
        return ltrim($trimmed, '\\');
    }
    $slashPos = strpos($trimmed, '\\');
    if ($slashPos !== false) {
        $head = substr($trimmed, 0, $slashPos);
        $tail = substr($trimmed, $slashPos + 1);
        if (isset($useMap[$head])) {
            return $useMap[$head] . '\\' . $tail;
        }

        return $namespace !== '' ? $namespace . '\\' . $trimmed : $trimmed;
    }
    if (isset($useMap[$trimmed])) {
        return $useMap[$trimmed];
    }

    return $namespace !== '' ? $namespace . '\\' . $trimmed : $trimmed;
}

function isPublicApiPath(string $relPath): bool
{
    foreach (PUBLIC_API_DIRS as $dir) {
        if (str_starts_with($relPath, $dir)) {
            return true;
        }
    }

    return false;
}

/**
 * @param ReflectionClass<object> $rc
 * @return array{
 *     fqcn: string,
 *     kind: string,
 *     final: bool,
 *     readonly: bool,
 *     parent: ?string,
 *     interfaces: list<string>,
 *     backingType: ?string,
 *     cases: array<string, int|string|null>,
 *     constants: array<string, array{type: string, value: mixed}>,
 *     properties: array<string, array{type: string, readonly: bool, static: bool}>,
 *     methods: array<string, array{static: bool, return: string, params: list<array{name: string, type: string, sensitive: bool, byRef: bool, variadic: bool, hasDefault: bool, default: mixed}>}>
 * }
 */
function extractSymbolManifest(ReflectionClass $rc): array
{
    $fqcn = $rc->getName();
    $re = is_a($fqcn, UnitEnum::class, true) ? new ReflectionEnum($fqcn) : null;
    $isEnum = $re !== null;
    $kind = $isEnum ? 'enum' : ($rc->isInterface() ? 'interface' : 'class');
    $parentClass = $rc->getParentClass();
    $parent = $parentClass !== false ? $parentClass->getName() : null;
    $interfaces = $rc->getInterfaceNames();
    sort($interfaces, SORT_STRING);

    $backingType = null;
    $cases = [];
    if ($re !== null) {
        if ($re->isBacked()) {
            $backingType = $re->getBackingType()->getName();
        }
        foreach ($re->getCases() as $case) {
            $cases[$case->getName()] = $case instanceof ReflectionEnumBackedCase ? $case->getBackingValue() : null;
        }
        ksort($cases, SORT_STRING);
    }

    $constants = [];
    foreach ($rc->getReflectionConstants(ReflectionClassConstant::IS_PUBLIC) as $const) {
        if ($const->getDeclaringClass()->getName() !== $fqcn) {
            continue;
        }
        if ($re !== null && $re->hasCase($const->getName())) {
            continue;
        }
        $constants[$const->getName()] = [
            'type' => formatReflectionType($const->getType(), $fqcn),
            'value' => normalizeManifestValue($const->getValue()),
        ];
    }
    ksort($constants, SORT_STRING);

    $properties = [];
    if (!$isEnum) {
        foreach ($rc->getProperties(ReflectionProperty::IS_PUBLIC) as $prop) {
            if ($prop->getDeclaringClass()->getName() !== $fqcn) {
                continue;
            }
            $properties[$prop->getName()] = [
                'type' => formatReflectionType($prop->getType(), $fqcn),
                'readonly' => $prop->isReadOnly(),
                'static' => $prop->isStatic(),
            ];
        }
        ksort($properties, SORT_STRING);
    }

    $methods = [];
    foreach ($rc->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
        if ($method->getDeclaringClass()->getName() !== $fqcn) {
            continue;
        }
        $mname = $method->getName();
        if ($isEnum && in_array($mname, ['cases', 'from', 'tryFrom'], true)) {
            continue;
        }
        $params = [];
        foreach ($method->getParameters() as $param) {
            $hasDefault = $param->isDefaultValueAvailable();
            $params[] = [
                'name' => $param->getName(),
                'type' => formatReflectionType($param->getType(), $fqcn),
                'sensitive' => $param->getAttributes(SensitiveParameter::class) !== [],
                'byRef' => $param->isPassedByReference(),
                'variadic' => $param->isVariadic(),
                'hasDefault' => $hasDefault,
                'default' => $hasDefault ? normalizeManifestValue($param->getDefaultValue()) : null,
            ];
        }
        $methods[$mname] = [
            'static' => $method->isStatic(),
            'return' => formatReflectionType($method->getReturnType(), $fqcn),
            'params' => $params,
        ];
    }
    ksort($methods, SORT_STRING);

    return [
        'fqcn' => $fqcn,
        'kind' => $kind,
        'final' => $rc->isFinal(),
        'readonly' => $rc->isReadOnly(),
        'parent' => $parent,
        'interfaces' => $interfaces,
        'backingType' => $backingType,
        'cases' => $cases,
        'constants' => $constants,
        'properties' => $properties,
        'methods' => $methods,
    ];
}

/**
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $publicSymbols
 * @return list<array{
 *     fqcn: string,
 *     kind: string,
 *     final: bool,
 *     readonly: bool,
 *     parent: ?string,
 *     interfaces: list<string>,
 *     backingType: ?string,
 *     cases: array<string, int|string|null>,
 *     constants: array<string, array{type: string, value: mixed}>,
 *     properties: array<string, array{type: string, readonly: bool, static: bool}>,
 *     methods: array<string, array{static: bool, return: string, params: list<array{name: string, type: string, sensitive: bool, byRef: bool, variadic: bool, hasDefault: bool, default: mixed}>}>
 * }>
 */
function extractPublicApiManifest(array $publicSymbols): array
{
    ksort($publicSymbols, SORT_STRING);
    $symbols = [];
    foreach ($publicSymbols as ['rc' => $rc]) {
        $symbols[] = extractSymbolManifest($rc);
    }

    return $symbols;
}

/**
 * @param list<array{
 *     fqcn: string,
 *     kind: string,
 *     final: bool,
 *     readonly: bool,
 *     parent: ?string,
 *     interfaces: list<string>,
 *     backingType: ?string,
 *     cases: array<string, int|string|null>,
 *     constants: array<string, array{type: string, value: mixed}>,
 *     properties: array<string, array{type: string, readonly: bool, static: bool}>,
 *     methods: array<string, array{static: bool, return: string, params: list<array{name: string, type: string, sensitive: bool, byRef: bool, variadic: bool, hasDefault: bool, default: mixed}>}>
 * }> $symbols
 */
function formatPublicApiManifest(array $symbols): string
{
    $encoded = [];
    foreach ($symbols as $sym) {
        $encoded[] = [
            'fqcn' => $sym['fqcn'],
            'kind' => $sym['kind'],
            'final' => $sym['final'],
            'readonly' => $sym['readonly'],
            'parent' => $sym['parent'],
            'interfaces' => $sym['interfaces'],
            'backingType' => $sym['backingType'],
            'cases' => $sym['cases'] === [] ? new stdClass() : $sym['cases'],
            'constants' => $sym['constants'] === [] ? new stdClass() : $sym['constants'],
            'properties' => $sym['properties'] === [] ? new stdClass() : $sym['properties'],
            'methods' => $sym['methods'] === [] ? new stdClass() : $sym['methods'],
        ];
    }

    return json_encode(
        ['symbols' => $encoded],
        JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR,
    ) . "\n";
}

/**
 * Check 1: Bidirectional public-api-manifest.json parity and public naming checks.
 *
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $publicSymbols
 * @param Closure(string, string, string): void $fail
 */
function checkManifestParityAndNaming(string $manifestPath, array $publicSymbols, Closure $fail): void
{
    $chk = static function (string $loc, string $what, string $name) use ($fail): void {
        if (strlen($name) < 3) {
            $fail('Check1:PublicNaming', $loc, "Cryptic {$what} '{$name}' (< 3 chars).");
        }
    };
    foreach ($publicSymbols as ['rc' => $rc, 'rel' => $rel]) {
        $chk($rel, 'public symbol', $rc->getShortName());
        foreach ($rc->getProperties(ReflectionProperty::IS_PUBLIC) as $rp) {
            if ($rp->getDeclaringClass()->getName() === $rc->getName()) {
                $chk($rel, 'public property', $rp->getName());
            }
        }
        foreach ($rc->getMethods(ReflectionMethod::IS_PUBLIC) as $rm) {
            if ($rm->getDeclaringClass()->getName() === $rc->getName()) {
                $startLine = $rm->getStartLine();
                $loc = $rel . ':' . ($startLine !== false ? (string) $startLine : '1');
                $chk($loc, 'public method', $rm->getName());
                foreach ($rm->getParameters() as $rp) {
                    $chk($loc, 'public param', $rp->getName());
                }
            }
        }
    }

    $raw = is_file($manifestPath) ? file_get_contents($manifestPath) : false;
    if (!is_string($raw)) {
        $fail('Check1:ApiManifest', 'public-api-manifest.json', 'Manifest file missing or unreadable.');

        return;
    }
    try {
        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException $e) {
        $fail('Check1:ApiManifest', 'public-api-manifest.json', 'Invalid JSON: ' . $e->getMessage());

        return;
    }
    if (!is_array($decoded) || !isset($decoded['symbols']) || !is_array($decoded['symbols']) || !array_is_list($decoded['symbols'])) {
        $fail('Check1:ApiManifest', 'public-api-manifest.json', 'Top-level "symbols" list missing or malformed.');

        return;
    }

    /** @var array<string, array<mixed, mixed>> $expectedByFqcn */
    $expectedByFqcn = [];
    $prevFqcn = null;
    foreach ($decoded['symbols'] as $idx => $entry) {
        if (!is_array($entry) || !isset($entry['fqcn']) || !is_string($entry['fqcn']) || $entry['fqcn'] === '') {
            $fail('Check1:ApiManifest', "public-api-manifest.json[{$idx}]", 'Symbol entry missing valid string fqcn.');
            continue;
        }
        $fqcn = $entry['fqcn'];
        if (isset($expectedByFqcn[$fqcn])) {
            $fail('Check1:ApiManifest', $fqcn, 'Duplicate fqcn entry in public-api-manifest.json.');
            continue;
        }
        if ($prevFqcn !== null && strcmp($prevFqcn, $fqcn) > 0) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest symbols must be sorted alphabetically by fqcn ('{$fqcn}' after '{$prevFqcn}').");
        }
        $prevFqcn = $fqcn;
        $expectedByFqcn[$fqcn] = $entry;
    }

    $actualByFqcn = [];
    foreach (extractPublicApiManifest($publicSymbols) as $act) {
        $actualByFqcn[$act['fqcn']] = $act;
    }

    foreach ($expectedByFqcn as $fqcn => $_exp) {
        if (!isset($actualByFqcn[$fqcn])) {
            $fail('Check1:ApiManifest', $fqcn, 'Symbol declared in public-api-manifest.json is missing from src/.');
        }
    }
    foreach ($actualByFqcn as $fqcn => $act) {
        if (!isset($expectedByFqcn[$fqcn])) {
            $fail('Check1:ApiManifest', $fqcn, 'Public symbol in src/ is missing from public-api-manifest.json.');
            continue;
        }
        compareSymbolManifest($fqcn, $expectedByFqcn[$fqcn], $act, $fail);
    }
}

/**
 * @param array<mixed, mixed> $exp
 * @param array{
 *     fqcn: string,
 *     kind: string,
 *     final: bool,
 *     readonly: bool,
 *     parent: ?string,
 *     interfaces: list<string>,
 *     backingType: ?string,
 *     cases: array<string, int|string|null>,
 *     constants: array<string, array{type: string, value: mixed}>,
 *     properties: array<string, array{type: string, readonly: bool, static: bool}>,
 *     methods: array<string, array{static: bool, return: string, params: list<array{name: string, type: string, sensitive: bool, byRef: bool, variadic: bool, hasDefault: bool, default: mixed}>}>
 * } $act
 * @param Closure(string, string, string): void $fail
 */
function compareSymbolManifest(string $fqcn, array $exp, array $act, Closure $fail): void
{
    foreach (['kind', 'final', 'readonly', 'parent', 'backingType'] as $scalarKey) {
        if (!array_key_exists($scalarKey, $exp)) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest missing key '{$scalarKey}'.");
        } elseif ($exp[$scalarKey] !== $act[$scalarKey]) {
            $fail(
                'Check1:ApiManifest',
                $fqcn,
                "Field '{$scalarKey}' drift (manifest=" . encodeJsonValue($exp[$scalarKey]) . ', src=' . encodeJsonValue($act[$scalarKey]) . ').',
            );
        }
    }

    if (!isset($exp['interfaces']) || !is_array($exp['interfaces']) || !array_is_list($exp['interfaces'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest field 'interfaces' must be a list.");
    } else {
        $expIfaces = [];
        $validIfaces = true;
        foreach ($exp['interfaces'] as $iface) {
            if (!is_string($iface)) {
                $fail('Check1:ApiManifest', $fqcn, "Manifest field 'interfaces' must contain only strings.");
                $validIfaces = false;
                break;
            }
            $expIfaces[] = $iface;
        }
        if ($validIfaces) {
            $sortedExpIfaces = $expIfaces;
            sort($sortedExpIfaces, SORT_STRING);
            if ($expIfaces !== $sortedExpIfaces) {
                $fail('Check1:ApiManifest', $fqcn, "Manifest field 'interfaces' must be sorted alphabetically.");
            }
            if ($sortedExpIfaces !== $act['interfaces']) {
                $fail(
                    'Check1:ApiManifest',
                    $fqcn,
                    'Interfaces drift (manifest=' . encodeJsonValue($expIfaces) . ', src=' . encodeJsonValue($act['interfaces']) . ').',
                );
            }
        }
    }

    compareManifestCases($fqcn, $exp, $act['cases'], $fail);
    compareManifestConstants($fqcn, $exp, $act['constants'], $fail);
    compareManifestProperties($fqcn, $exp, $act['properties'], $fail);
    compareManifestMethods($fqcn, $exp, $act['methods'], $fail);
}

/**
 * @param array<mixed, mixed> $exp
 * @param array<string, int|string|null> $actCases
 * @param Closure(string, string, string): void $fail
 */
function compareManifestCases(string $fqcn, array $exp, array $actCases, Closure $fail): void
{
    if (!isset($exp['cases']) || !is_array($exp['cases'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'cases' map.");

        return;
    }
    foreach ($exp['cases'] as $name => $val) {
        if (!is_string($name)) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest 'cases' keys must be strings.");
            continue;
        }
        if (!array_key_exists($name, $actCases)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Enum case in manifest is missing from src/.');
        } elseif ($val !== $actCases[$name]) {
            $fail(
                'Check1:ApiManifest',
                "{$fqcn}::{$name}",
                'Enum case value drift (manifest=' . encodeJsonValue($val) . ', src=' . encodeJsonValue($actCases[$name]) . ').',
            );
        }
    }
    foreach ($actCases as $name => $_val) {
        if (!array_key_exists($name, $exp['cases'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Enum case in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<mixed, mixed> $exp
 * @param array<string, array{type: string, value: mixed}> $actConsts
 * @param Closure(string, string, string): void $fail
 */
function compareManifestConstants(string $fqcn, array $exp, array $actConsts, Closure $fail): void
{
    if (!isset($exp['constants']) || !is_array($exp['constants'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'constants' map.");

        return;
    }
    foreach ($exp['constants'] as $name => $ec) {
        if (!is_string($name)) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest 'constants' keys must be strings.");
            continue;
        }
        if (!array_key_exists($name, $actConsts)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Public constant in manifest is missing from src/.');
            continue;
        }
        if (!is_array($ec) || !isset($ec['type']) || !is_string($ec['type']) || !array_key_exists('value', $ec)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Malformed constant entry in public-api-manifest.json.');
            continue;
        }
        $expType = normalizeManifestTypeString($ec['type'], $fqcn);
        if ($expType !== $actConsts[$name]['type']) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", "Constant type drift (manifest='{$expType}', src='{$actConsts[$name]['type']}').");
        }
        if ($ec['value'] !== $actConsts[$name]['value']) {
            $fail(
                'Check1:ApiManifest',
                "{$fqcn}::{$name}",
                'Constant value drift (manifest=' . encodeJsonValue($ec['value']) . ', src=' . encodeJsonValue($actConsts[$name]['value']) . ').',
            );
        }
    }
    foreach ($actConsts as $name => $_ac) {
        if (!array_key_exists($name, $exp['constants'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Public constant in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<mixed, mixed> $exp
 * @param array<string, array{type: string, readonly: bool, static: bool}> $actProps
 * @param Closure(string, string, string): void $fail
 */
function compareManifestProperties(string $fqcn, array $exp, array $actProps, Closure $fail): void
{
    if (!isset($exp['properties']) || !is_array($exp['properties'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'properties' map.");

        return;
    }
    foreach ($exp['properties'] as $name => $ep) {
        if (!is_string($name)) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest 'properties' keys must be strings.");
            continue;
        }
        if (!array_key_exists($name, $actProps)) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Public property in manifest is missing from src/.');
            continue;
        }
        if (!is_array($ep) || !isset($ep['type'], $ep['readonly'], $ep['static']) || !is_string($ep['type']) || !is_bool($ep['readonly']) || !is_bool($ep['static'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Malformed property entry in public-api-manifest.json.');
            continue;
        }
        $expType = normalizeManifestTypeString($ep['type'], $fqcn);
        if ($expType !== $actProps[$name]['type']) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", "Property type drift (manifest='{$expType}', src='{$actProps[$name]['type']}').");
        }
        if ($ep['readonly'] !== $actProps[$name]['readonly']) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Property readonly flag drift.');
        }
        if ($ep['static'] !== $actProps[$name]['static']) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Property static flag drift.');
        }
    }
    foreach ($actProps as $name => $_ap) {
        if (!array_key_exists($name, $exp['properties'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Public property in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<mixed, mixed> $exp
 * @param array<string, array{static: bool, return: string, params: list<array{name: string, type: string, sensitive: bool, byRef: bool, variadic: bool, hasDefault: bool, default: mixed}>}> $actMethods
 * @param Closure(string, string, string): void $fail
 */
function compareManifestMethods(string $fqcn, array $exp, array $actMethods, Closure $fail): void
{
    if (!isset($exp['methods']) || !is_array($exp['methods'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'methods' map.");

        return;
    }
    foreach ($exp['methods'] as $mname => $em) {
        if (!is_string($mname)) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest 'methods' keys must be strings.");
            continue;
        }
        if (!array_key_exists($mname, $actMethods)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", 'Public method in manifest is missing from src/.');
            continue;
        }
        if (!is_array($em) || !isset($em['static'], $em['return'], $em['params']) || !is_bool($em['static']) || !is_string($em['return']) || !is_array($em['params']) || !array_is_list($em['params'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", 'Malformed method entry in public-api-manifest.json.');
            continue;
        }
        $am = $actMethods[$mname];
        if ($em['static'] !== $am['static']) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", 'Method static flag drift.');
        }
        $expRet = normalizeManifestTypeString($em['return'], $fqcn);
        if ($expRet !== $am['return']) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", "Return type drift (manifest='{$expRet}', src='{$am['return']}').");
        }
        if (count($em['params']) !== count($am['params'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", 'Parameter count drift (manifest=' . count($em['params']) . ', src=' . count($am['params']) . ').');
            continue;
        }
        foreach ($em['params'] as $i => $ep) {
            if (
                !is_array($ep)
                || !array_key_exists('default', $ep)
                || !isset($ep['name'], $ep['type'], $ep['sensitive'], $ep['byRef'], $ep['variadic'], $ep['hasDefault'])
                || !is_string($ep['name'])
                || !is_string($ep['type'])
                || !is_bool($ep['sensitive'])
                || !is_bool($ep['byRef'])
                || !is_bool($ep['variadic'])
                || !is_bool($ep['hasDefault'])
            ) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", "Malformed parameter #{$i} in public-api-manifest.json.");
                continue;
            }
            $ap = $am['params'][$i];
            if ($ep['name'] !== $ap['name']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", "Param #{$i} name drift (manifest='\${$ep['name']}', src='\${$ap['name']}').");
            }
            $expParamType = normalizeManifestTypeString($ep['type'], $fqcn);
            if ($expParamType !== $ap['type']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", "Param type drift (manifest='{$expParamType}', src='{$ap['type']}').");
            }
            if ($ep['sensitive'] !== $ap['sensitive']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param #[\\SensitiveParameter] drift (manifest=' . encodeJsonValue($ep['sensitive']) . ', src=' . encodeJsonValue($ap['sensitive']) . ').');
            }
            if ($ep['byRef'] !== $ap['byRef']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param by-reference drift (manifest=' . encodeJsonValue($ep['byRef']) . ', src=' . encodeJsonValue($ap['byRef']) . ').');
            }
            if ($ep['variadic'] !== $ap['variadic']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param variadic drift (manifest=' . encodeJsonValue($ep['variadic']) . ', src=' . encodeJsonValue($ap['variadic']) . ').');
            }
            if ($ep['hasDefault'] !== $ap['hasDefault']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param hasDefault drift (manifest=' . encodeJsonValue($ep['hasDefault']) . ', src=' . encodeJsonValue($ap['hasDefault']) . ').');
            }
            if ($ep['default'] !== $ap['default']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param default value drift (manifest=' . encodeJsonValue($ep['default']) . ', src=' . encodeJsonValue($ap['default']) . ').');
            }
        }
    }
    foreach ($actMethods as $mname => $_am) {
        if (!array_key_exists($mname, $exp['methods'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", 'Public method in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * Check 2: Fail-closed Deptrac layer coverage (requires layers:, ruleset:, >=1 collector per layer, exact 1-layer match).
 *
 * @param array<string, string> $declaredSymbols
 * @param Closure(string, string, string): void $fail
 */
function checkDeptracCoverage(string $yamlPath, array $declaredSymbols, Closure $fail): void
{
    $lines = is_file($yamlPath) ? file($yamlPath, FILE_IGNORE_NEW_LINES) : false;
    if (!is_array($lines)) {
        $fail('Check2:DeptracCoverage', 'deptrac.yaml', 'Unable to read deptrac.yaml.');

        return;
    }

    /** @var array<string, list<string>> $layers */
    $layers = [];
    $foundLayers = false;
    $foundRuleset = false;
    $inLayers = false;
    $currentLayer = null;

    foreach ($lines as $line) {
        if (preg_match('/^\s*layers:\s*$/', $line) === 1) {
            $foundLayers = true;
            $inLayers = true;
            continue;
        }
        if (preg_match('/^\s*ruleset:\s*$/', $line) === 1) {
            $foundRuleset = true;
            $inLayers = false;
            continue;
        }
        if (!$inLayers) {
            continue;
        }
        if (preg_match('/^\s*-\s*name:\s*([A-Za-z0-9_]+)\s*$/', $line, $m) === 1) {
            $layerName = $m[1];
            if (isset($layers[$layerName])) {
                $fail('Check2:DeptracCoverage', 'deptrac.yaml', "Duplicate layer declaration '{$layerName}'.");
            }
            $currentLayer = $layerName;
            $layers[$currentLayer] = [];
            continue;
        }
        if ($currentLayer !== null && preg_match("/value:\s*'((?:[^']|'')*)'/", $line, $m) === 1) {
            $layers[$currentLayer][] = str_replace("''", "'", $m[1]);
        }
    }

    if (!$foundLayers) {
        $fail('Check2:DeptracCoverage', 'deptrac.yaml', 'Missing required `layers:` section.');

        return;
    }
    if (!$foundRuleset) {
        $fail('Check2:DeptracCoverage', 'deptrac.yaml', 'Missing required `ruleset:` section.');

        return;
    }
    if ($layers === []) {
        $fail('Check2:DeptracCoverage', 'deptrac.yaml', 'No layers parsed from `layers:` section.');

        return;
    }

    foreach ($layers as $layerName => $regexes) {
        if ($regexes === []) {
            $fail('Check2:DeptracCoverage', 'deptrac.yaml', "Layer '{$layerName}' declares zero collector regexes.");
        }
    }

    foreach ($declaredSymbols as $fqcn => $relPath) {
        $matchedLayers = [];
        foreach ($layers as $layerName => $regexes) {
            foreach ($regexes as $regex) {
                $escaped = str_replace('#', '\\#', $regex);
                $matched = preg_match('#' . $escaped . '#', $fqcn);
                if ($matched === false) {
                    $fail('Check2:DeptracCoverage', 'deptrac.yaml', "Invalid collector regex in layer '{$layerName}': {$regex}");
                    continue;
                }
                if ($matched === 1) {
                    $matchedLayers[] = $layerName;
                    break;
                }
            }
        }
        if (count($matchedLayers) !== 1) {
            $list = $matchedLayers === [] ? 'none' : implode(', ', $matchedLayers);
            $fail(
                'Check2:DeptracCoverage',
                $relPath,
                "Symbol {$fqcn} matched " . count($matchedLayers) . " Deptrac layers ({$list}); expected exactly 1.",
            );
        }
    }
}

/**
 * Checks 3, 4, 5, 6 (Reflection phase): static properties, finality, inheritance, Internal\ leakage,
 * native property/constant types, G5 mixed narrowing, IDENTIFIER_PATTERN parity, deferred self-throws,
 * and automatic #[\SensitiveParameter] coverage.
 *
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $reflectionsByFqcn
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $publicSymbols
 * @param array<string, list<string>> $internalImportsByFile
 * @param list<array{class: string, method: string, rel: string, line: int}> $deferredSelfThrows
 * @param Closure(string, string, string): void $fail
 */
function checkReflectionInvariants(
    array $reflectionsByFqcn,
    array $publicSymbols,
    array $internalImportsByFile,
    array $deferredSelfThrows,
    Closure $fail,
): void {
    $canonicalIdentifierPattern = null;
    if (isset($reflectionsByFqcn[CoreIdentifiers::class])) {
        $coreConst = $reflectionsByFqcn[CoreIdentifiers::class]['rc']->getReflectionConstant('IDENTIFIER_PATTERN');
        if ($coreConst !== false) {
            $corePatternValue = $coreConst->getValue();
            if (is_string($corePatternValue) && $corePatternValue !== '') {
                $canonicalIdentifierPattern = $corePatternValue;
            }
        }
    }
    if ($canonicalIdentifierPattern === null) {
        $fail('Check5:IdentifierPattern', 'src/Internal/Core/CoreIdentifiers.php', 'CoreIdentifiers::IDENTIFIER_PATTERN string constant is missing.');
    }

    foreach ($reflectionsByFqcn as $fqcn => ['rel' => $rel, 'rc' => $rc]) {
        // Check 3: Zero static properties.
        if ($rc->getProperties(ReflectionProperty::IS_STATIC) !== []) {
            $fail('Check3:StaticState', $rel, "Symbol {$fqcn} declares static properties.");
        }

        // Check 4: Finality and inheritance boundaries.
        if ($rc->isInterface()) {
            if ($rc->getInterfaceNames() !== []) {
                $fail('Check4:Inheritance', $rel, "Interface {$fqcn} must not extend other interfaces.");
            }
        } elseif (!$rc->isTrait() && !$rc->isEnum()) {
            if ($rc->isAbstract() || !$rc->isFinal()) {
                $fail('Check4:Finality', $rel, "Concrete class {$fqcn} must be final.");
            }
            $parent = $rc->getParentClass();
            if ($parent !== false) {
                $allowedException = in_array($fqcn, OWNED_EXCEPTIONS, true)
                    && $parent->getName() === RuntimeException::class;
                if (!$allowedException) {
                    $fail('Check4:Inheritance', $rel, "Class {$fqcn} extends {$parent->getName()}; only PrimitivesException and CoreException may extend \\RuntimeException.");
                }
            }
        }

        // Check 4: Zero Internal\ type or docblock leakage on public symbols.
        if (isset($publicSymbols[$fqcn])) {
            $internalAliases = $internalImportsByFile[$rel] ?? [];
            $findInternalDocLeak = static function (string|false $doc) use ($internalAliases): ?string {
                if (!is_string($doc)) {
                    return null;
                }
                if (str_contains($doc, 'Internal\\')) {
                    return 'Internal\\';
                }
                foreach ($internalAliases as $alias) {
                    if (preg_match('/\b' . preg_quote($alias, '/') . '\b/', $doc) === 1) {
                        return $alias;
                    }
                }

                return null;
            };

            $classLeak = $findInternalDocLeak($rc->getDocComment());
            if ($classLeak !== null) {
                $fail('Check4:InternalLeak', $rel, "Public class {$fqcn} docblock mentions {$classLeak}.");
            }
            foreach ($rc->getReflectionConstants(ReflectionClassConstant::IS_PUBLIC) as $const) {
                $constLeak = $findInternalDocLeak($const->getDocComment());
                if ($constLeak !== null) {
                    $fail('Check4:InternalLeak', $rel, "Public constant {$fqcn}::{$const->getName()} docblock mentions {$constLeak}.");
                }
            }
            foreach ($rc->getProperties(ReflectionProperty::IS_PUBLIC) as $prop) {
                if (typeContainsInternal($prop->getType())) {
                    $fail('Check4:InternalLeak', $rel, "Public property {$fqcn}::\${$prop->getName()} exposes Internal\\ type.");
                }
                $propLeak = $findInternalDocLeak($prop->getDocComment());
                if ($propLeak !== null) {
                    $fail('Check4:InternalLeak', $rel, "Public property {$fqcn}::\${$prop->getName()} docblock mentions {$propLeak}.");
                }
            }
            foreach ($rc->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
                if ($method->getDeclaringClass()->getName() !== $fqcn) {
                    continue;
                }
                if (typeContainsInternal($method->getReturnType())) {
                    $fail('Check4:InternalLeak', $rel, "Public method {$fqcn}::{$method->getName()}() return type exposes Internal\\.");
                }
                foreach ($method->getParameters() as $param) {
                    if (typeContainsInternal($param->getType())) {
                        $fail('Check4:InternalLeak', $rel, "Public method {$fqcn}::{$method->getName()}(\${$param->getName()}) parameter exposes Internal\\.");
                    }
                }
                $methodLeak = $findInternalDocLeak($method->getDocComment());
                if ($methodLeak !== null) {
                    $fail('Check4:InternalLeak', $rel, "Public method {$fqcn}::{$method->getName()}() docblock mentions {$methodLeak}.");
                }
            }
        }

        // Check 5: Explicit native PHP 8.3 types on properties & non-enum-case constants.
        $re = is_a($fqcn, UnitEnum::class, true) ? new ReflectionEnum($fqcn) : null;
        foreach ($rc->getProperties() as $prop) {
            if ($prop->getDeclaringClass()->getName() === $fqcn && !$prop->hasType()) {
                $fail('Check5:NativeType', $rel, "Property '\${$prop->getName()}' lacks explicit native PHP 8.3 type.");
            }
        }
        foreach ($rc->getReflectionConstants() as $const) {
            if ($const->getDeclaringClass()->getName() !== $fqcn) {
                continue;
            }
            if ($re !== null && $re->hasCase($const->getName())) {
                continue;
            }
            if (!$const->hasType()) {
                $fail('Check5:NativeType', $rel, "Constant '{$const->getName()}' lacks explicit native PHP 8.3 type.");
            }
            // Check 5: IDENTIFIER_PATTERN parity across every src/ class declaring it.
            if ($const->getName() === 'IDENTIFIER_PATTERN' && $canonicalIdentifierPattern !== null) {
                $patternValue = $const->getValue();
                if (!is_string($patternValue) || $patternValue !== $canonicalIdentifierPattern) {
                    $fail(
                        'Check5:IdentifierPattern',
                        $rel,
                        "Constant {$fqcn}::IDENTIFIER_PATTERN drifted from CoreIdentifiers::IDENTIFIER_PATTERN.",
                    );
                }
            }
        }

        // Check 5 (G5 mixed narrowing) & Check 6 (automatic #[\SensitiveParameter] coverage).
        foreach ($rc->getMethods() as $rm) {
            if ($rm->getDeclaringClass()->getName() !== $fqcn) {
                continue;
            }
            $mname = $rm->getName();
            $startLine = $rm->getStartLine();
            $loc = $rel . ':' . ($startLine !== false ? (string) $startLine : '1');
            $doc = $rm->getDocComment();
            $tpl = [];
            if (is_string($doc)) {
                $tplCount = preg_match_all('/@template\s+([A-Za-z_][A-Za-z0-9_]*)/', $doc, $tm);
                if (is_int($tplCount) && $tplCount > 0) {
                    $tpl = $tm[1];
                }
            }
            $skipSens = in_array($mname, ['__unserialize', 'unserialize'], true)
                || isset(SENSITIVE_ALLOWLIST["{$rel}::{$mname}"]);
            foreach ($rm->getParameters() as $rp) {
                $paramType = $rp->getType();
                if (
                    is_string($doc)
                    && str_contains($doc, '@param')
                    && $paramType instanceof ReflectionNamedType
                    && $paramType->getName() === 'mixed'
                    && preg_match('/(?:^|\*)\s*@param\s+([^*\r\n]+?)\s+\$' . preg_quote($rp->getName(), '/') . '\b/', $doc, $pm) === 1
                ) {
                    $docType = trim($pm[1]);
                    if ($docType !== 'mixed' && !in_array($docType, $tpl, true)) {
                        $fail('Check5:G5MixedDoc', $loc, "G5 violation: `mixed \${$rp->getName()}` narrowed to `@param {$docType}` on {$mname}().");
                    }
                }
                if (!$skipSens && in_array($rp->getName(), SENSITIVE_PARAMS, true) && $rp->getAttributes(SensitiveParameter::class) === []) {
                    $fail('Check6:SensitiveParam', $loc, "{$mname}(\${$rp->getName()}) lacks #[\\SensitiveParameter].");
                }
            }
        }
    }

    // Check 5: Verify `throw self::helper(...)` methods return strictly an owned exception type.
    foreach ($deferredSelfThrows as $entry) {
        $cls = $entry['class'];
        $methodName = $entry['method'];
        $loc = "{$entry['rel']}:{$entry['line']}";
        if (!isset($reflectionsByFqcn[$cls])) {
            $fail('Check5:OwnedException', $loc, "Unable to reflect {$cls}::{$methodName}() for thrown helper verification.");
            continue;
        }
        $rc = $reflectionsByFqcn[$cls]['rc'];
        if (!$rc->hasMethod($methodName)) {
            $fail('Check5:OwnedException', $loc, "Thrown helper {$cls}::{$methodName}() does not exist.");
            continue;
        }
        $retType = $rc->getMethod($methodName)->getReturnType();
        if (
            !$retType instanceof ReflectionNamedType
            || $retType->allowsNull()
            || !in_array($retType->getName(), OWNED_EXCEPTIONS, true)
        ) {
            $fail('Check5:OwnedException', $loc, "Thrown helper {$cls}::{$methodName}() must declare a non-nullable PrimitivesException or CoreException return type.");
        }
    }
}

/**
 * Check 6: Explicit critical-method #[\SensitiveParameter] reflection checklist.
 *
 * @param Closure(string, string, string): void $fail
 */
function checkExplicitSensitiveChecklist(Closure $fail): void
{
    /** @var list<array{class-string, string, list<string>}> $sensitiveRequirements */
    $sensitiveRequirements = [
        [DerivePublicAddress::class, 'derive', ['extendedPublicKey', 'relativePath']],
        [PublicAddressResult::class, '__construct', ['relativePath']],
        [SetupDiagnostic::class, 'create', ['code', 'field', 'entryIndex', 'duplicateEntryIndex']],
        [Sha256::class, 'hash', ['bytes']],
        [Ripemd160::class, 'hash', ['bytes']],
        [HmacSha512::class, 'mac', ['key', 'data']],
        [Secp256k1PointOperations::class, 'admit', ['compressedPublicKey']],
        [Secp256k1PointOperations::class, 'addScalar', ['compressedPublicKey', 'tweak']],
        [Base58Check::class, 'decode', ['text']],
        [Base58Check::class, 'encode', ['payload']],
        [SegwitV0KeyHashEncoder::class, 'encode', ['program']],
        [PointAdditionOutcome::class, 'finite', ['compressedPublicKey']],
        [ProtocolAssembly::class, 'execute', ['request']],
        [ProviderBoundary::class, 'call', ['call']],
        [Bip32PackOps::class, 'admitKey', ['in', 'params', 'wiring', 'ctx']],
        [Bip32PackOps::class, 'ckdPath', ['in', 'params', 'wiring', 'ctx']],
    ];

    foreach ($sensitiveRequirements as [$className, $methodName, $paramNames]) {
        try {
            $rm = new ReflectionMethod($className, $methodName);
        } catch (ReflectionException $e) {
            $fail('Check6:SensitiveChecklist', "{$className}::{$methodName}()", "Missing method: {$e->getMessage()}");
            continue;
        }

        /** @var array<string, ReflectionParameter> $byName */
        $byName = [];
        foreach ($rm->getParameters() as $param) {
            $byName[$param->getName()] = $param;
        }

        foreach ($paramNames as $paramName) {
            if (!isset($byName[$paramName])) {
                $fail('Check6:SensitiveChecklist', "{$className}::{$methodName}()", "Missing parameter \${$paramName}.");
                continue;
            }
            if ($byName[$paramName]->getAttributes(SensitiveParameter::class) === []) {
                $fail('Check6:SensitiveChecklist', "{$className}::{$methodName}()", "Parameter \${$paramName} must carry #[\\SensitiveParameter].");
            }
        }
    }
}

/**
 * Check 8: Behavioral non-serialization across all dynamically discovered concrete non-enum public classes.
 *
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $publicSymbols
 * @param Closure(string, string, string): void $fail
 */
function checkBehavioralNonSerialization(array $publicSymbols, Closure $fail): int
{
    set_error_handler(static function (int $severity, string $message, string $file, int $line): never {
        throw new ErrorException($message, 0, $severity, $file, $line);
    });

    $serializationTargetCount = 0;
    try {
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get(BitcoinNetwork::MAINNET);
        $providers = BitcoinProviders::default();
        $derive = DerivePublicAddress::default();
        $assemblyView = $derive->inspect();
        $routeView = $derive->inspectRoute($mainnet, AddressPolicy::P2PKH);
        if ($routeView->steps === []) {
            $fail('Check8:NonSerialization', 'setup', 'RouteInspectionView::steps is empty.');

            return 0;
        }
        $stepView = $routeView->steps[0];

        /** @var array<class-string, object> $serializationTargets */
        $serializationTargets = [
            SetupDiagnostic::class => SetupDiagnostic::create(),
            PrimitivesException::class => new PrimitivesException(FailureReason::MALFORMED_INPUT),
            PortOrigin::class => PortOrigin::input('request'),
            StepInspectionView::class => $stepView,
            RouteInspectionView::class => $routeView,
            AssemblyInspectionView::class => $assemblyView,
            PointAdditionOutcome::class => PointAdditionOutcome::infinity(),
            BitcoinProviders::class => $providers,
            NetworkDefinition::class => $mainnet,
            NetworkDefinitions::class => $networks,
            PublicAddressResult::class => new PublicAddressResult(
                '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
                'mainnet',
                AddressPolicy::P2PKH,
                [0],
            ),
            DerivePublicAddress::class => $derive,
        ];

        /** @var list<class-string> $discoveredTargets */
        $discoveredTargets = [];
        foreach ($publicSymbols as $fqcn => ['rel' => $rel, 'rc' => $rc]) {
            if ($rc->isEnum() || $rc->isInterface() || $rc->isAbstract() || $rc->isTrait()) {
                continue;
            }
            $className = $rc->getName();
            $discoveredTargets[] = $className;
            if (!isset($serializationTargets[$className])) {
                $fail('Check8:NonSerialization', $rel, "Discovered concrete public class {$fqcn} lacks a serialization target instance.");
            }
        }
        foreach ($serializationTargets as $fqcn => $_obj) {
            if (!isset($publicSymbols[$fqcn])) {
                $fail('Check8:NonSerialization', $fqcn, 'Serialization target is not a discovered concrete public class in a public API directory.');
            }
        }

        foreach ($discoveredTargets as $cls) {
            if (!isset($serializationTargets[$cls])) {
                continue;
            }
            $obj = $serializationTargets[$cls];
            ++$serializationTargetCount;

            if ($obj instanceof Serializable) {
                $fail('Check8:NonSerialization', $cls, 'Must not implement \\Serializable.');
            }
            if (method_exists($obj, 'serialize') || method_exists($obj, 'unserialize')) {
                $fail('Check8:NonSerialization', $cls, 'Must not expose serialize() or unserialize().');
            }

            /** @var array<string, Closure(): mixed> $operations */
            $operations = [
                'serialize()' => static fn(): string => serialize($obj),
                '__serialize()' => static function () use ($obj): mixed {
                    $rm = new ReflectionMethod($obj, '__serialize');

                    return $rm->invoke($obj);
                },
                '__unserialize([])' => static function () use ($obj): mixed {
                    $rm = new ReflectionMethod($obj, '__unserialize');

                    return $rm->invoke($obj, []);
                },
                'unserialize(O:)' => static fn(): mixed => unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}'),
            ];

            foreach ($operations as $opLabel => $op) {
                $threw = false;
                try {
                    $op();
                } catch (BadMethodCallException) {
                    $threw = true;
                } catch (Throwable $e) {
                    $fail('Check8:NonSerialization', $cls, "{$opLabel} threw " . $e::class . " ({$e->getMessage()}) instead of \\BadMethodCallException.");
                    $threw = true;
                }
                if (!$threw) {
                    $fail('Check8:NonSerialization', $cls, "{$opLabel} did not throw \\BadMethodCallException.");
                }
            }
        }
    } catch (Throwable $e) {
        $fail('Check8:NonSerialization', 'setup', 'Setup/execution failure: ' . $e::class . ': ' . $e->getMessage());
    } finally {
        restore_error_handler();
    }

    return $serializationTargetCount;
}

/**
 * Token-level repository scanner covering Check 1 (NB2 symbol discovery), Check 3 (free functions & static state),
 * Check 4 (Internal\ imports & forbidden tokens), Check 5 (owned exceptions, catch blocks, determinism),
 * Check 7 (repeated magic strings), and Check 9 (strict_types, final tests, test oracles).
 *
 * @param list<string> $files
 * @param Closure(string, string, string): void $fail
 * @return array{
 *     declaredSymbols: array<string, string>,
 *     reflectionsByFqcn: array<string, array{rel: string, rc: ReflectionClass<object>}>,
 *     publicSymbols: array<string, array{rel: string, rc: ReflectionClass<object>}>,
 *     internalImportsByFile: array<string, list<string>>,
 *     deferredSelfThrows: list<array{class: string, method: string, rel: string, line: int}>
 * }
 */
function scanRepositoryFiles(string $rootDir, array $files, Closure $fail, bool $discoveryOnly): array
{
    /** @var array<string, string> $declaredSymbols */
    $declaredSymbols = [];
    /** @var array<string, array{rel: string, rc: ReflectionClass<object>}> $reflectionsByFqcn */
    $reflectionsByFqcn = [];
    /** @var array<string, array{rel: string, rc: ReflectionClass<object>}> $publicSymbols */
    $publicSymbols = [];
    /** @var array<string, list<string>> $internalImportsByFile */
    $internalImportsByFile = [];
    /** @var list<array{class: string, method: string, rel: string, line: int}> $deferredSelfThrows */
    $deferredSelfThrows = [];

    $disallowedPrevCall = [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_CONST, T_CLASS, T_NEW];
    $forbiddenTokens = [
        '/\bVIEW_ONLY\b/' => 'VIEW_ONLY',
        '/\bSECRET\b/' => 'SECRET',
        '/\bclearsSensitivity\b/' => 'clearsSensitivity',
        '/\bclass_alias\b/' => 'class_alias',
        '/\beval\s*\(/' => 'eval(',
        '/[\'"]decoded:[\'"]/' => "'decoded:'",
        '/[\'"]fixture-key[\'"]/' => "'fixture-key'",
        '/[\'"]malformed-key:[\'"]/' => "'malformed-key:'",
        '/Taproot/' => 'Taproot',
        '/XOnly/' => 'XOnly',
        '/Monero/' => 'Monero',
        '/BitcoinCash/' => 'BitcoinCash',
    ];

    foreach ($files as $file) {
        $rel = str_starts_with($file, $rootDir . '/') ? substr($file, strlen($rootDir) + 1) : $file;
        $code = file_get_contents($file);
        if (!is_string($code)) {
            $fail('Check1:SymbolDiscovery', $rel, 'Unable to read PHP file.');
            continue;
        }

        $isSrc = str_starts_with($rel, 'src/');
        $isTest = str_starts_with($rel, 'tests/');
        $isPublicFile = isPublicApiPath($rel);

        if (!$discoveryOnly) {
            $expectedStrict = str_starts_with($rel, 'tests/WeakCaller/') ? '0' : '1';
            if (
                preg_match('/\A<\?php\s+(?:\/\*[\s\S]*?\*\/\s*|\/\/[^\r\n]*\R\s*|#[^\r\n]*\R\s*)*declare\s*\(\s*strict_types\s*=\s*([01])\s*\)\s*;/', $code, $sm) !== 1
                || $sm[1] !== $expectedStrict
            ) {
                $fail(
                    'Check9:StrictTypes',
                    "{$rel}:1",
                    isset($sm[1])
                        ? "Expected declare(strict_types={$expectedStrict}); found {$sm[1]}."
                        : "Missing declare(strict_types={$expectedStrict});.",
                );
            }

            if (
                str_ends_with($rel, 'Test.php')
                && preg_match('/^\s*(?!final\b)(?:abstract\s+|readonly\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)/m', $code, $cm) === 1
            ) {
                $fail('Check9:FinalTestClass', $rel, "Test class '{$cm[1]}' must be final.");
            }
        }

        $tokens = token_get_all($code);
        $tokenCount = count($tokens);
        $namespace = '';
        /** @var array<string, string> $useMap */
        $useMap = [];
        $depth = 0;
        $parenDepth = 0;
        $bracketDepth = 0;
        /** @var list<array{depth: int, fqcn: ?string}> $classStack */
        $classStack = [];
        /** @var list<array{parenDepth: int, fqcn: ?string}> $pendingClasses */
        $pendingClasses = [];
        /** @var list<array{depth: int, var: string, owned: bool}> $catchVarStack */
        $catchVarStack = [];
        /** @var ?array{var: string, owned: bool} $pendingCatch */
        $pendingCatch = null;
        $curFn = '';
        $inConstOrEnumCase = false;
        $constParenBase = 0;
        $constBracketBase = 0;
        $codeWithoutComments = '';
        /** @var list<string> $fileDeclaredFqcns */
        $fileDeclaredFqcns = [];
        /** @var array<string, int> $publicLiteralCounts */
        $publicLiteralCounts = [];
        /** @var array<string, int> $comparisonLiteralCounts */
        $comparisonLiteralCounts = [];

        for ($i = 0; $i < $tokenCount; $i++) {
            $tok = $tokens[$i];

            if (is_array($tok) && ($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT)) {
                $codeWithoutComments .= ' ';
                if (!$discoveryOnly) {
                    $commentText = $tok[1];
                    $commentLine = $tok[2];
                    if ($isSrc && str_contains($commentText, '@phpstan-ignore') && preg_match('/@phpstan-ignore\s+[A-Za-z0-9_.-]+\s+\([^)]+\)/', $commentText) !== 1) {
                        $fail('Check5:StaticIgnore', "{$rel}:{$commentLine}", 'Unjustified @phpstan-ignore without identifier + (reason).');
                    } elseif ($isTest && str_contains($commentText, '@doesNotPerformAssertions')) {
                        $fail('Check9:TestOracle', "{$rel}:{$commentLine}", 'Forbidden @doesNotPerformAssertions annotation.');
                    }
                }
                continue;
            }

            $codeWithoutComments .= is_array($tok) ? $tok[1] : $tok;

            if (!is_array($tok)) {
                if ($tok === '@' && $isSrc && !$discoveryOnly) {
                    $fail('Check5:Determinism', $rel, 'Forbidden `@` error suppression operator.');
                } elseif ($tok === '(') {
                    $parenDepth++;
                } elseif ($tok === ')') {
                    $parenDepth--;
                } elseif ($tok === '[') {
                    $bracketDepth++;
                } elseif ($tok === ']') {
                    $bracketDepth--;
                } elseif ($tok === '{') {
                    $depth++;
                    if ($pendingClasses !== [] && $pendingClasses[count($pendingClasses) - 1]['parenDepth'] === $parenDepth) {
                        $pending = array_pop($pendingClasses);
                        $classStack[] = ['depth' => $depth, 'fqcn' => $pending['fqcn']];
                    }
                    if ($pendingCatch !== null) {
                        $catchVarStack[] = [
                            'depth' => $depth,
                            'var' => $pendingCatch['var'],
                            'owned' => $pendingCatch['owned'],
                        ];
                        $pendingCatch = null;
                    }
                } elseif ($tok === '}') {
                    if ($classStack !== [] && $classStack[count($classStack) - 1]['depth'] === $depth) {
                        array_pop($classStack);
                        $curFn = '';
                    }
                    if ($catchVarStack !== [] && $catchVarStack[count($catchVarStack) - 1]['depth'] === $depth) {
                        array_pop($catchVarStack);
                    }
                    $depth--;
                } elseif ($tok === ';') {
                    if ($inConstOrEnumCase && $parenDepth === $constParenBase && $bracketDepth === $constBracketBase) {
                        $inConstOrEnumCase = false;
                    }
                }
                continue;
            }

            [$id, $text, $line] = $tok;

            if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
                continue;
            }

            if ($isSrc) {
                if ($id === T_NAMESPACE) {
                    $prevIdx = adjacentTokenIndex($tokens, $i, -1);
                    $nextIdx = adjacentTokenIndex($tokens, $i, 1);
                    if ($nextIdx !== null && is_array($tokens[$nextIdx]) && $tokens[$nextIdx][0] !== T_NS_SEPARATOR) {
                        if ($prevIdx === null || !is_array($tokens[$prevIdx]) || $tokens[$prevIdx][0] !== T_DOUBLE_COLON) {
                            $nsParts = '';
                            for ($j = $nextIdx; $j < $tokenCount; $j++) {
                                $t = $tokens[$j];
                                if ($t === ';' || $t === '{') {
                                    break;
                                }
                                if (is_array($t) && ($t[0] === T_STRING || $t[0] === T_NAME_QUALIFIED || $t[0] === T_NS_SEPARATOR)) {
                                    $nsParts .= $t[1];
                                }
                            }
                            $namespace = trim($nsParts, '\\');
                        }
                    }
                    continue;
                }

                if ($id === T_USE && $classStack === []) {
                    $prevIdx = adjacentTokenIndex($tokens, $i, -1);
                    if ($prevIdx === null || $tokens[$prevIdx] !== ')') {
                        $clause = '';
                        for ($j = $i + 1; $j < $tokenCount; $j++) {
                            $t = $tokens[$j];
                            if ($t === ';') {
                                break;
                            }
                            if (is_array($t)) {
                                if ($t[0] === T_COMMENT || $t[0] === T_DOC_COMMENT) {
                                    continue;
                                }
                                $clause .= $t[0] === T_WHITESPACE ? ' ' : $t[1];
                            } else {
                                $clause .= $t;
                            }
                        }
                        $collapsed = preg_replace('/\s+/', ' ', $clause);
                        $clause = trim(is_string($collapsed) ? $collapsed : $clause);
                        $isClassImport = preg_match('/^(?:function|const)\s+/i', $clause) !== 1;
                        $strippedClause = preg_replace('/^(?:function|const)\s+/i', '', $clause);
                        $clause = is_string($strippedClause) ? $strippedClause : $clause;
                        if ($clause !== '') {
                            $prefix = '';
                            $itemsPart = $clause;
                            if (preg_match('/^([^{]+)\{([^}]*)\}$/', $clause, $gm) === 1) {
                                $prefix = ltrim(trim($gm[1]), '\\');
                                $itemsPart = $gm[2];
                            }
                            foreach (explode(',', $itemsPart) as $item) {
                                $item = trim($item);
                                if ($item === '') {
                                    continue;
                                }
                                $itemIsClass = $isClassImport && preg_match('/^(?:function|const)\s+/i', $item) !== 1;
                                $parts = preg_split('/\s+as\s+/i', $item, 2);
                                if (!is_array($parts)) {
                                    continue;
                                }
                                $rawStripped = preg_replace('/^(?:function|const)\s+/i', '', ltrim(trim($parts[0]), '\\'));
                                $rawPath = is_string($rawStripped) ? $rawStripped : ltrim(trim($parts[0]), '\\');
                                $fqn = $prefix !== '' ? $prefix . $rawPath : $rawPath;
                                if (isset($parts[1]) && trim($parts[1]) !== '') {
                                    $short = trim($parts[1]);
                                } else {
                                    $slashPos = strrpos($fqn, '\\');
                                    $short = $slashPos !== false ? substr($fqn, $slashPos + 1) : $fqn;
                                }
                                if ($short !== '') {
                                    if ($itemIsClass) {
                                        $useMap[$short] = $fqn;
                                    }
                                    if ($isPublicFile && str_starts_with($fqn, 'PayCryptoMe\\Primitives\\Internal\\')) {
                                        $internalImportsByFile[$rel][] = $short;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }

                // Token-based symbol discovery (NB2): class, interface, trait, enum (including anonymous classes on stack).
                if ($id === T_CLASS || $id === T_INTERFACE || $id === T_TRAIT || $id === T_ENUM) {
                    $prevIdx = adjacentTokenIndex($tokens, $i, -1);
                    $isDoubleColon = $prevIdx !== null && is_array($tokens[$prevIdx]) && $tokens[$prevIdx][0] === T_DOUBLE_COLON;
                    if (!$isDoubleColon) {
                        $nextIdx = adjacentTokenIndex($tokens, $i, 1);
                        $declaredFqcn = null;
                        if ($nextIdx !== null && is_array($tokens[$nextIdx]) && $tokens[$nextIdx][0] === T_STRING) {
                            $shortName = $tokens[$nextIdx][1];
                            $declaredFqcn = $namespace !== '' ? $namespace . '\\' . $shortName : $shortName;
                            $fileDeclaredFqcns[] = $declaredFqcn;
                            $declaredSymbols[$declaredFqcn] = $rel;
                        }
                        $pendingClasses[] = ['parenDepth' => $parenDepth, 'fqcn' => $declaredFqcn];
                    }
                    continue;
                }

                if ($discoveryOnly) {
                    continue;
                }

                if (($id === T_CONST || $id === T_CASE) && $classStack !== [] && $depth === $classStack[count($classStack) - 1]['depth']) {
                    $inConstOrEnumCase = true;
                    $constParenBase = $parenDepth;
                    $constBracketBase = $bracketDepth;
                    continue;
                }

                // Check 3: Zero free functions in src/ (including nested named functions).
                if ($id === T_FUNCTION) {
                    $prevIdx = adjacentTokenIndex($tokens, $i, -1);
                    if ($prevIdx !== null && is_array($tokens[$prevIdx]) && $tokens[$prevIdx][0] === T_USE) {
                        continue;
                    }
                    $nextIdx = adjacentTokenIndex($tokens, $i, 1);
                    if ($nextIdx !== null && $tokens[$nextIdx] === '&') {
                        $nextIdx = adjacentTokenIndex($tokens, $nextIdx, 1);
                    }
                    if ($nextIdx !== null && is_array($tokens[$nextIdx]) && $tokens[$nextIdx][0] === T_STRING) {
                        if ($classStack === [] || $depth !== $classStack[count($classStack) - 1]['depth']) {
                            $fail('Check3:FreeFunction', "{$rel}:{$line}", "Free function '{$tokens[$nextIdx][1]}' declared in src/.");
                        } else {
                            $curFn = $tokens[$nextIdx][1];
                        }
                    }
                    continue;
                }

                // Check 3: Zero mutable static state (class static properties or local static $var).
                if ($id === T_STATIC) {
                    $prevIdx = adjacentTokenIndex($tokens, $i, -1);
                    if ($prevIdx !== null) {
                        $prevTok = $tokens[$prevIdx];
                        if (
                            (is_array($prevTok) && ($prevTok[0] === T_NEW || $prevTok[0] === T_INSTANCEOF))
                            || $prevTok === ':'
                            || $prevTok === '|'
                            || $prevTok === '&'
                            || $prevTok === '?'
                        ) {
                            continue;
                        }
                    }
                    $nextIdx = adjacentTokenIndex($tokens, $i, 1);
                    if ($nextIdx === null) {
                        continue;
                    }
                    $nextTok = $tokens[$nextIdx];
                    if (is_array($nextTok)) {
                        if ($nextTok[0] === T_FUNCTION || $nextTok[0] === T_FN || $nextTok[0] === T_DOUBLE_COLON) {
                            continue;
                        }
                        if ($nextTok[0] === T_VARIABLE) {
                            $fail('Check3:StaticState', "{$rel}:{$line}", "Mutable static variable '{$nextTok[1]}' in src/.");
                            continue;
                        }
                    } elseif ($nextTok === ';' || $nextTok === '{' || $nextTok === ')') {
                        continue;
                    }

                    if ($classStack !== [] && $depth === $classStack[count($classStack) - 1]['depth']) {
                        $parenBalance = 0;
                        for ($j = $nextIdx; $j < $tokenCount; $j++) {
                            $t = $tokens[$j];
                            if ($t === '(') {
                                $parenBalance++;
                                continue;
                            }
                            if ($t === ')') {
                                if ($parenBalance > 0) {
                                    $parenBalance--;
                                    continue;
                                }
                                break;
                            }
                            if ($parenBalance > 0) {
                                continue;
                            }
                            if ($t === ';' || $t === '=' || $t === '{') {
                                break;
                            }
                            if (is_array($t) && ($t[0] === T_FUNCTION || $t[0] === T_FN)) {
                                break;
                            }
                            if (is_array($t) && $t[0] === T_VARIABLE) {
                                $fail('Check3:StaticState', "{$rel}:{$line}", "Mutable static property '{$t[1]}' in src/.");
                                break;
                            }
                        }
                    }
                    continue;
                }

                // Check 5: Catch block parsing (owned-catch scope tracking + empty/semicolon-only catch ban).
                if ($id === T_CATCH) {
                    $openParen = adjacentTokenIndex($tokens, $i, 1);
                    if ($openParen !== null && $tokens[$openParen] === '(') {
                        /** @var list<string> $caughtTypes */
                        $caughtTypes = [];
                        $currentTypeBuf = '';
                        $catchVar = null;
                        $closeParen = null;
                        for ($j = $openParen + 1; $j < $tokenCount; $j++) {
                            $t = $tokens[$j];
                            if ($t === ')') {
                                if ($currentTypeBuf !== '') {
                                    $caughtTypes[] = $currentTypeBuf;
                                }
                                $closeParen = $j;
                                break;
                            }
                            if ($t === '|') {
                                if ($currentTypeBuf !== '') {
                                    $caughtTypes[] = $currentTypeBuf;
                                    $currentTypeBuf = '';
                                }
                                continue;
                            }
                            if (is_array($t)) {
                                if ($t[0] === T_VARIABLE) {
                                    $catchVar = $t[1];
                                } elseif (in_array($t[0], [T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED, T_STRING, T_NS_SEPARATOR], true)) {
                                    $currentTypeBuf .= $t[1];
                                }
                            }
                        }
                        if ($catchVar !== null) {
                            $allOwned = $caughtTypes !== [];
                            foreach ($caughtTypes as $rawCaught) {
                                $resolvedCaught = resolveClassName($rawCaught, $namespace, $useMap);
                                if (!in_array($resolvedCaught, OWNED_EXCEPTIONS, true)) {
                                    $allOwned = false;
                                    break;
                                }
                            }
                            $pendingCatch = ['var' => $catchVar, 'owned' => $allOwned];
                        }
                        if ($closeParen !== null) {
                            $openBrace = adjacentTokenIndex($tokens, $closeParen, 1);
                            if ($openBrace !== null && $tokens[$openBrace] === '{') {
                                $catchBraceDepth = 1;
                                $hasExecutableToken = false;
                                for ($k = $openBrace + 1; $k < $tokenCount && $catchBraceDepth > 0; $k++) {
                                    $bt = $tokens[$k];
                                    if ($bt === '{') {
                                        $catchBraceDepth++;
                                        continue;
                                    }
                                    if ($bt === '}') {
                                        $catchBraceDepth--;
                                        continue;
                                    }
                                    if ($bt === ';') {
                                        continue;
                                    }
                                    if (is_array($bt) && ($bt[0] === T_WHITESPACE || $bt[0] === T_COMMENT || $bt[0] === T_DOC_COMMENT)) {
                                        continue;
                                    }
                                    if (is_array($bt) && ($bt[0] === T_CURLY_OPEN || $bt[0] === T_DOLLAR_OPEN_CURLY_BRACES)) {
                                        $catchBraceDepth++;
                                        $hasExecutableToken = true;
                                        break;
                                    }
                                    $hasExecutableToken = true;
                                    break;
                                }
                                if (!$hasExecutableToken) {
                                    $fail('Check5:Determinism', "{$rel}:{$line}", 'Empty or no-op catch block silently swallows exception.');
                                }
                            }
                        }
                    }
                    continue;
                }

                // Check 5: Owned exception throws only (closes `throw $var` & unverified helper bypasses).
                if ($id === T_THROW) {
                    $nx = adjacentTokenIndex($tokens, $i, 1);
                    if ($nx === null) {
                        $fail('Check5:OwnedException', "{$rel}:{$line}", 'Malformed throw expression.');
                        continue;
                    }
                    $nextTok = $tokens[$nx];
                    if (is_array($nextTok) && $nextTok[0] === T_NEW) {
                        $cn = adjacentTokenIndex($tokens, $nx, 1);
                        if ($cn !== null && is_array($tokens[$cn]) && in_array($tokens[$cn][0], [T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED, T_STRING], true)) {
                            $resolvedThrow = resolveClassName($tokens[$cn][1], $namespace, $useMap);
                            $allowedNew = in_array($resolvedThrow, OWNED_EXCEPTIONS, true)
                                || ($resolvedThrow === BadMethodCallException::class && in_array($curFn, SERIALIZATION_METHODS, true));
                            if (!$allowedNew) {
                                $fail('Check5:OwnedException', "{$rel}:{$line}", "Forbidden thrown exception '{$tokens[$cn][1]}' in {$curFn}().");
                            }
                        } else {
                            $fail('Check5:OwnedException', "{$rel}:{$line}", "Dynamic `throw new` expression is forbidden in {$curFn}().");
                        }
                        continue;
                    }
                    if (is_array($nextTok) && $nextTok[0] === T_VARIABLE) {
                        $varName = $nextTok[1];
                        $afterVarIdx = adjacentTokenIndex($tokens, $nx, 1);
                        $afterVarTok = $afterVarIdx !== null ? $tokens[$afterVarIdx] : null;
                        $isPlainRethrow = in_array($afterVarTok, [';', ')', ',', ']'], true);
                        $ownedRethrow = false;
                        if ($isPlainRethrow) {
                            for ($ci = count($catchVarStack) - 1; $ci >= 0; $ci--) {
                                if ($catchVarStack[$ci]['var'] === $varName) {
                                    $ownedRethrow = $catchVarStack[$ci]['owned'];
                                    break;
                                }
                            }
                        }
                        if (!$ownedRethrow) {
                            $fail('Check5:OwnedException', "{$rel}:{$line}", "Disallowed bare `throw {$varName}` outside an owned PrimitivesException/CoreException catch block.");
                        }
                        continue;
                    }
                    if (is_array($nextTok) && (($nextTok[0] === T_STRING && strtolower($nextTok[1]) === 'self') || $nextTok[0] === T_STATIC)) {
                        $dcIdx = adjacentTokenIndex($tokens, $nx, 1);
                        $mnIdx = $dcIdx !== null ? adjacentTokenIndex($tokens, $dcIdx, 1) : null;
                        $lpIdx = $mnIdx !== null ? adjacentTokenIndex($tokens, $mnIdx, 1) : null;
                        $currentFqcn = $classStack !== [] ? $classStack[count($classStack) - 1]['fqcn'] : null;
                        if (
                            $currentFqcn !== null
                            && $dcIdx !== null
                            && is_array($tokens[$dcIdx])
                            && $tokens[$dcIdx][0] === T_DOUBLE_COLON
                            && $mnIdx !== null
                            && is_array($tokens[$mnIdx])
                            && $tokens[$mnIdx][0] === T_STRING
                            && $lpIdx !== null
                            && $tokens[$lpIdx] === '('
                        ) {
                            $deferredSelfThrows[] = [
                                'class' => $currentFqcn,
                                'method' => $tokens[$mnIdx][1],
                                'rel' => $rel,
                                'line' => $line,
                            ];
                            continue;
                        }
                    }
                    $fail('Check5:OwnedException', "{$rel}:{$line}", "Disallowed dynamic throw expression in {$curFn}().");
                    continue;
                }

                // Check 5: Determinism & forbidden runtime constructs in src/.
                if ($id === T_EXIT || $id === T_GOTO || ($id === T_VARIABLE && in_array($text, FORBIDDEN_SUPERGLOBALS, true))) {
                    $fail('Check5:Determinism', "{$rel}:{$line}", "Forbidden construct '{$text}' in src/.");
                    continue;
                }
                if (
                    ($id === T_STRING || $id === T_NAME_FULLY_QUALIFIED)
                    && ($nx = adjacentTokenIndex($tokens, $i, 1)) !== null
                    && $tokens[$nx] === '('
                ) {
                    $lower = strtolower(ltrim($text, '\\'));
                    $pv = adjacentTokenIndex($tokens, $i, -1);
                    $isMemberOrDecl = $pv !== null && is_array($tokens[$pv]) && in_array($tokens[$pv][0], $disallowedPrevCall, true);
                    if (!$isMemberOrDecl && (in_array($lower, FORBIDDEN_SRC_FUNCS, true) || str_starts_with($lower, 'curl_'))) {
                        $fail('Check5:Determinism', "{$rel}:{$line}", "Forbidden call '{$text}()' in src/.");
                    }
                    continue;
                }

                // Check 7: Repeated magic-string lint — flags domain literals (/^[a-z][a-z0-9_-]{2,}$/) repeated >=3x in public src/ outside const/case/array keys/subscripts, or >=3x in ===/!== comparisons in any src/ file.
                if ($id === T_CONSTANT_ENCAPSED_STRING && strlen($text) >= 5) {
                    $unquoted = substr($text, 1, -1);
                    if (preg_match('/\A[a-z][a-z0-9_-]{2,}\z/', $unquoted) === 1) {
                        $prevIdx = adjacentTokenIndex($tokens, $i, -1);
                        $nextIdx = adjacentTokenIndex($tokens, $i, 1);
                        $prevTok = $prevIdx !== null ? $tokens[$prevIdx] : null;
                        $nextTok = $nextIdx !== null ? $tokens[$nextIdx] : null;

                        $isComparison = (is_array($prevTok) && ($prevTok[0] === T_IS_IDENTICAL || $prevTok[0] === T_IS_NOT_IDENTICAL))
                            || (is_array($nextTok) && ($nextTok[0] === T_IS_IDENTICAL || $nextTok[0] === T_IS_NOT_IDENTICAL));
                        $isArrayKey = is_array($nextTok) && $nextTok[0] === T_DOUBLE_ARROW;
                        $isArraySubscript = $prevTok === '[' && $nextTok === ']';

                        if ($isPublicFile && !$inConstOrEnumCase && !$isArrayKey && !$isArraySubscript) {
                            $publicLiteralCounts[$unquoted] = ($publicLiteralCounts[$unquoted] ?? 0) + 1;
                        }
                        if ($isComparison) {
                            $comparisonLiteralCounts[$unquoted] = ($comparisonLiteralCounts[$unquoted] ?? 0) + 1;
                        }
                    }
                }
            } elseif (!$discoveryOnly && $isTest && $id === T_STRING) {
                // Check 9: Test oracle integrity (no skipped/incomplete/no-assertion/tautological assertions including 2-arg message form).
                $lower = strtolower($text);
                if ($lower === 'doesnotperformassertions') {
                    $pv = adjacentTokenIndex($tokens, $i, -1);
                    if ($pv !== null && is_array($tokens[$pv]) && $tokens[$pv][0] === T_ATTRIBUTE) {
                        $fail('Check9:TestOracle', "{$rel}:{$line}", 'Forbidden #[DoesNotPerformAssertions] attribute.');
                    }
                } elseif (($p1 = adjacentTokenIndex($tokens, $i, 1)) !== null && $tokens[$p1] === '(') {
                    if (in_array($lower, ['marktestskipped', 'marktestincomplete'], true)) {
                        $fail('Check9:TestOracle', "{$rel}:{$line}", "Forbidden {$text}() in test.");
                    } elseif (in_array($lower, ['asserttrue', 'assertfalse'], true)) {
                        $p2 = adjacentTokenIndex($tokens, $p1, 1);
                        $expectedBool = $lower === 'asserttrue' ? 'true' : 'false';
                        if (
                            $p2 !== null
                            && is_array($tokens[$p2])
                            && $tokens[$p2][0] === T_STRING
                            && strtolower($tokens[$p2][1]) === $expectedBool
                        ) {
                            $p3 = adjacentTokenIndex($tokens, $p2, 1);
                            if ($p3 !== null && ($tokens[$p3] === ')' || $tokens[$p3] === ',')) {
                                $fail('Check9:TestOracle', "{$rel}:{$line}", "Tautological {$text}({$expectedBool}).");
                            }
                        }
                    }
                }
            }
        }

        if ($isSrc) {
            // NB2 fail-closed src/ symbol discovery & Reflection loading.
            $reflectedInFile = 0;
            foreach ($fileDeclaredFqcns as $fqcn) {
                if (!class_exists($fqcn) && !interface_exists($fqcn) && !enum_exists($fqcn) && !trait_exists($fqcn)) {
                    $fail('Check1:SymbolDiscovery', $rel, "Autoloader could not load declared symbol {$fqcn}.");
                    continue;
                }
                /** @var class-string $fqcn */
                $rc = new ReflectionClass($fqcn);
                $reflectionsByFqcn[$fqcn] = ['rel' => $rel, 'rc' => $rc];
                if ($isPublicFile) {
                    $publicSymbols[$fqcn] = ['rel' => $rel, 'rc' => $rc];
                }
                $reflectedInFile++;
            }
            if ($reflectedInFile === 0) {
                $fail('Check1:SymbolDiscovery', $rel, 'PHP file under src/ yielded zero declared/reflected symbols.');
            }

            if (!$discoveryOnly) {
                // Check 4: Forbidden tokens & layer-namespace leakage outside comments across src/.
                foreach ($forbiddenTokens as $pattern => $label) {
                    if (preg_match($pattern, $codeWithoutComments) === 1) {
                        $fail('Check4:ForbiddenToken', $rel, "Forbidden token {$label} found in src/.");
                    }
                }
                if (str_starts_with($rel, 'src/Internal/Shared/') && preg_match('/Bitcoin/', $codeWithoutComments) === 1) {
                    $fail('Check4:ForbiddenToken', $rel, "Forbidden 'Bitcoin' symbol found in src/Internal/Shared/.");
                }
                if (str_starts_with($rel, 'src/Internal/Core/') && preg_match('/(Bitcoin|Bip32|P2pkh|Segwit|PublicAddress)/', $codeWithoutComments) === 1) {
                    $fail('Check4:ForbiddenToken', $rel, 'Forbidden protocol symbol found in src/Internal/Core/.');
                }

                // Check 7: Emit repeated magic-string findings for this src/ file.
                foreach ($publicLiteralCounts as $lit => $count) {
                    if ($count >= 3) {
                        $fail('Check7:MagicString', $rel, "Repeated magic string '{$lit}' ({$count}x) in public src/ file; extract a constant or enum.");
                    }
                }
                foreach ($comparisonLiteralCounts as $lit => $count) {
                    if ($count >= 3) {
                        $fail('Check7:MagicString', $rel, "Repeated comparison magic string '{$lit}' ({$count}x) in src/ file; extract a constant or enum.");
                    }
                }
            }
        }
    }

    return [
        'declaredSymbols' => $declaredSymbols,
        'reflectionsByFqcn' => $reflectionsByFqcn,
        'publicSymbols' => $publicSymbols,
        'internalImportsByFile' => $internalImportsByFile,
        'deferredSelfThrows' => $deferredSelfThrows,
    ];
}

/**
 * Check 9: Verify composer.json, PHP-CS-Fixer (strict + weak), and PHPStan cover all expected directories.
 *
 * @param list<string> $examples
 * @param list<string> $scripts
 * @param Closure(string, string, string): void $fail
 */
function checkToolingScope(string $rootDir, array $examples, array $scripts, Closure $fail): void
{
    $composerRaw = is_file($rootDir . '/composer.json') ? file_get_contents($rootDir . '/composer.json') : false;
    $composer = is_string($composerRaw) ? json_decode($composerRaw, true) : null;
    $composerScripts = is_array($composer) && isset($composer['scripts']) && is_array($composer['scripts']) ? $composer['scripts'] : [];

    $lint = $composerScripts['lint'] ?? '';
    $lintText = '';
    if (is_string($lint)) {
        $lintText = $lint;
    } elseif (is_array($lint)) {
        $parts = [];
        foreach ($lint as $v) {
            if (is_string($v)) {
                $parts[] = $v;
            }
        }
        $lintText = implode(' ', $parts);
    }

    $csRaw = is_file($rootDir . '/.php-cs-fixer.dist.php') ? file_get_contents($rootDir . '/.php-cs-fixer.dist.php') : false;
    $csText = is_string($csRaw) ? $csRaw : '';
    $csWeakRaw = is_file($rootDir . '/.php-cs-fixer.weak.dist.php') ? file_get_contents($rootDir . '/.php-cs-fixer.weak.dist.php') : false;
    $csWeakText = is_string($csWeakRaw) ? $csWeakRaw : '';
    $stanRaw = is_file($rootDir . '/phpstan.neon.dist') ? file_get_contents($rootDir . '/phpstan.neon.dist') : false;
    $stanText = is_string($stanRaw) ? $stanRaw : '';

    foreach (['examples' => $examples, 'scripts' => $scripts] as $dir => $files) {
        if ($files !== [] && !str_contains($lintText, $dir)) {
            $fail('Check9:ToolingScope', 'composer.json', "{$dir}/ PHP files are excluded from `scripts.lint`.");
        }
        if ($files !== [] && !str_contains($csText, "'/{$dir}'") && !str_contains($csText, "'{$dir}'") && !str_contains($csText, "\"{$dir}\"")) {
            $fail('Check9:ToolingScope', '.php-cs-fixer.dist.php', "{$dir}/ PHP files are excluded from `cs`.");
        }
    }

    if ($csWeakText === '') {
        $fail('Check9:ToolingScope', '.php-cs-fixer.weak.dist.php', 'Missing `.php-cs-fixer.weak.dist.php` for tests/WeakCaller/.');
    } else {
        if (!str_contains($csWeakText, 'tests/WeakCaller')) {
            $fail('Check9:ToolingScope', '.php-cs-fixer.weak.dist.php', 'Must target `tests/WeakCaller`.');
        }
        if (str_contains($csWeakText, 'declare_strict_types')) {
            $fail('Check9:ToolingScope', '.php-cs-fixer.weak.dist.php', 'Must not enable `declare_strict_types` on WeakCaller tests.');
        }
    }

    $csWeakScript = $composerScripts['cs-weak'] ?? null;
    if (!is_string($csWeakScript) || !str_contains($csWeakScript, '.php-cs-fixer.weak.dist.php')) {
        $fail('Check9:ToolingScope', 'composer.json', '`scripts.cs-weak` must run PHP-CS-Fixer with `.php-cs-fixer.weak.dist.php`.');
    }

    $gatesScript = $composerScripts['gates'] ?? null;
    if (!is_string($gatesScript) || !str_contains($gatesScript, 'scripts/check-quality-gates.php')) {
        $fail('Check9:ToolingScope', 'composer.json', '`scripts.gates` must invoke `scripts/check-quality-gates.php`.');
    }

    $ciScripts = $composerScripts['ci'] ?? null;
    if (!is_array($ciScripts) || !in_array('@gates', $ciScripts, true) || !in_array('@cs-weak', $ciScripts, true)) {
        $fail('Check9:ToolingScope', 'composer.json', '`scripts.ci` must include both `@gates` and `@cs-weak`.');
    }

    if ($examples !== [] && preg_match('/^\s*-\s*examples\b/m', $stanText) !== 1) {
        $fail('Check9:ToolingScope', 'phpstan.neon.dist', 'examples/ PHP files are excluded from `analyse`.');
    }
    if ($scripts !== [] && preg_match('/^\s*-\s*scripts\b/m', $stanText) !== 1) {
        $fail('Check9:ToolingScope', 'phpstan.neon.dist', 'scripts/ PHP files are excluded from `analyse`.');
    }
}
