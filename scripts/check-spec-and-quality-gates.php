<?php

declare(strict_types=1);

/**
 * Public API Manifest Parity & Clean-Code Quality Gate Suite (Checks 1-5).
 * Usage: php scripts/check-spec-and-quality-gates.php [--root=/path/to/repo] [--write-manifest]
 */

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

$rootDir = dirname(__DIR__);
$writeManifest = false;
foreach (array_slice($argv ?? [], 1) as $arg) {
    if (str_starts_with($arg, '--root=') && strlen($arg) > 7) {
        $rootDir = rtrim(substr($arg, 7), '/');
    } elseif ($arg === '--write-manifest') {
        $writeManifest = true;
    }
}
if (!is_file($rootDir . '/vendor/autoload.php')) {
    fwrite(STDERR, "Autoloader not found: {$rootDir}/vendor/autoload.php\n");
    exit(2);
}
require_once $rootDir . '/vendor/autoload.php';
exit(runQualityGates($rootDir, $writeManifest));

function runQualityGates(string $rootDir, bool $writeManifest): int
{
    $collect = static function (string $dir): array {
        $files = [];
        if (is_dir($dir)) {
            foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $f) {
                if ($f instanceof SplFileInfo && $f->isFile() && $f->getExtension() === 'php') {
                    $files[] = $f->getPathname();
                }
            }
            sort($files, SORT_STRING);
        }

        return $files;
    };
    [$src, $tests, $examples, $scripts] = array_map(static fn(string $d): array => $collect($rootDir . '/' . $d), ['src', 'tests', 'examples', 'scripts']);
    /** @var list<string> $fails */
    $fails = [];
    $fail = static function (string $gate, string $loc, string $msg) use (&$fails): void {
        $fails[] = "[{$gate}] {$loc}: {$msg}";
    };
    if ($writeManifest) {
        [, $public] = scanFiles($rootDir, $src, $fail);
        if ($fails !== []) {
            foreach ($fails as $f) {
                fwrite(STDERR, $f . "\n");
            }

            return 1;
        }
        $manifest = extractPublicApiManifest($public);
        $manifestPath = $rootDir . '/public-api-manifest.json';
        if (file_put_contents($manifestPath, formatPublicApiManifest($manifest)) === false) {
            fwrite(STDERR, "Failed to write manifest: {$manifestPath}\n");

            return 1;
        }
        printf("WROTE MANIFEST: %s (%d symbols)\n", $manifestPath, count($manifest));

        return 0;
    }
    [$reflections, $public] = scanFiles($rootDir, array_merge($src, $scripts, $examples, $tests), $fail);
    checkManifestParityAndNaming($rootDir . '/public-api-manifest.json', $public, $fail);
    checkReflectionInvariants($reflections, $fail);
    checkToolingScope($rootDir, $examples, $scripts, $fail);
    printf("AUDIT TARGET: %s (src=%d, tests=%d, examples=%d, scripts_php=%d)\nSUMMARY: FAIL=%d\n", $rootDir, count($src), count($tests), count($examples), count($scripts), count($fails));
    if ($fails !== []) {
        printf("\n=== FAIL (%d) ===\n%s\n", count($fails), implode("\n", $fails));
    }

    return $fails !== [] ? 1 : 0;
}

/** @param list<array{0: int, 1: string, 2: int}|string> $tokens */
function adjTok(array $tokens, int $start, int $step): ?int
{
    for ($i = $start + $step, $n = count($tokens); $i >= 0 && $i < $n; $i += $step) {
        if (!is_array($tokens[$i]) || !in_array($tokens[$i][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            return $i;
        }
    }

    return null;
}

function normType(string $type, string $selfClass = ''): string
{
    $short = static function (string $n) use ($selfClass): string {
        $t = ltrim(trim($n), '\\');
        $s = ($p = strrpos($t, '\\')) !== false ? substr($t, $p + 1) : $t;

        return ($selfClass !== '' && $s === 'self') ? $selfClass : $s;
    };
    if (($type = trim($type)) === '' || str_starts_with($type, '?')) {
        return $type === '' ? '' : '?' . $short(substr($type, 1));
    }
    if (($sep = str_contains($type, '&') ? '&' : (str_contains($type, '|') ? '|' : '')) === '') {
        return $short($type);
    }
    $m = array_map($short, explode($sep, $type));
    if ($sep === '|' && count($m) === 2 && in_array('null', $m, true)) {
        return '?' . ($m[0] === 'null' ? $m[1] : $m[0]);
    }
    sort($m, SORT_STRING);

    return implode($sep, $m);
}

function reflType(?ReflectionType $type, string $selfClass = ''): string
{
    return match (true) {
        $type instanceof ReflectionNamedType => ($type->allowsNull() && ($s = normType($type->getName(), $selfClass)) !== 'mixed' && $s !== 'null') ? '?' . $s : normType($type->getName(), $selfClass),
        $type instanceof ReflectionUnionType, $type instanceof ReflectionIntersectionType => normType(implode($type instanceof ReflectionUnionType ? '|' : '&', array_map(static fn(ReflectionType $t): string => reflType($t, $selfClass), $type->getTypes())), $selfClass),
        default => '',
    };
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
    $shortName = $rc->getShortName();
    $isEnum = $rc->isEnum();
    $kind = $isEnum ? 'enum' : ($rc->isInterface() ? 'interface' : 'class');
    $parentClass = $rc->getParentClass();
    $parent = $parentClass !== false ? $parentClass->getName() : null;
    $interfaces = $rc->getInterfaceNames();
    sort($interfaces, SORT_STRING);

    $backingType = null;
    $cases = [];
    $re = null;
    if ($isEnum) {
        $re = new ReflectionEnum($fqcn);
        if ($re->isBacked()) {
            $bt = $re->getBackingType();
            $backingType = $bt instanceof ReflectionNamedType ? $bt->getName() : null;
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
            'type' => reflType($const->getType(), $shortName),
            'value' => $const->getValue(),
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
                'type' => reflType($prop->getType(), $shortName),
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
                'type' => reflType($param->getType(), $shortName),
                'sensitive' => $param->getAttributes(SensitiveParameter::class) !== [],
                'byRef' => $param->isPassedByReference(),
                'variadic' => $param->isVariadic(),
                'hasDefault' => $hasDefault,
                'default' => $hasDefault ? $param->getDefaultValue() : null,
            ];
        }
        $methods[$mname] = [
            'static' => $method->isStatic(),
            'return' => reflType($method->getReturnType(), $shortName),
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
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $public
 * @return list<array<string, mixed>>
 */
function extractPublicApiManifest(array $public): array
{
    ksort($public, SORT_STRING);
    $symbols = [];
    foreach ($public as ['rc' => $rc]) {
        $symbols[] = extractSymbolManifest($rc);
    }

    return $symbols;
}

/**
 * @param list<array<string, mixed>> $symbols
 */
function formatPublicApiManifest(array $symbols): string
{
    $encoded = [];
    foreach ($symbols as $sym) {
        foreach (['cases', 'constants', 'properties', 'methods'] as $mapKey) {
            if (isset($sym[$mapKey]) && $sym[$mapKey] === []) {
                $sym[$mapKey] = new stdClass();
            }
        }
        $encoded[] = $sym;
    }

    return json_encode(
        ['symbols' => $encoded],
        JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR,
    ) . "\n";
}

/**
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $public
 * @param Closure(string, string, string): void $fail
 */
function checkManifestParityAndNaming(string $manifestPath, array $public, Closure $fail): void
{
    $chk = static function (string $loc, string $what, string $name) use ($fail): void {
        if (strlen($name) < 3) {
            $fail('Check1:PublicNaming', $loc, "Cryptic {$what} '{$name}' (< 3 chars).");
        }
    };
    foreach ($public as ['rc' => $rc, 'rel' => $rel]) {
        $chk($rel, 'public symbol', $rc->getShortName());
        foreach ($rc->getProperties(ReflectionProperty::IS_PUBLIC) as $rp) {
            if ($rp->getDeclaringClass()->getName() === $rc->getName()) {
                $chk($rel, 'public property', $rp->getName());
            }
        }
        foreach ($rc->getMethods(ReflectionMethod::IS_PUBLIC) as $rm) {
            if ($rm->getDeclaringClass()->getName() === $rc->getName()) {
                $loc = $rel . ':' . (($l = $rm->getStartLine()) !== false ? (string) $l : '1');
                $chk($loc, 'public method', $rm->getName());
                foreach ($rm->getParameters() as $rp) {
                    $chk($loc, 'public param', $rp->getName());
                }
            }
        }
    }

    $raw = is_file($manifestPath) ? file_get_contents($manifestPath) : false;
    if ($raw === false) {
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

    /** @var array<string, array<string, mixed>> $expectedByFqcn */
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

    /** @var array<string, array<string, mixed>> $actualByFqcn */
    $actualByFqcn = [];
    foreach (extractPublicApiManifest($public) as $act) {
        $actualByFqcn[(string) $act['fqcn']] = $act;
    }

    foreach ($expectedByFqcn as $fqcn => $exp) {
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
 * @param array<string, mixed> $exp
 * @param array<string, mixed> $act
 * @param Closure(string, string, string): void $fail
 */
function compareSymbolManifest(string $fqcn, array $exp, array $act, Closure $fail): void
{
    $shortName = ($pos = strrpos($fqcn, '\\')) !== false ? substr($fqcn, $pos + 1) : $fqcn;

    foreach (['kind', 'final', 'readonly', 'parent', 'backingType'] as $scalarKey) {
        if (!array_key_exists($scalarKey, $exp)) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest missing key '{$scalarKey}'.");
        } elseif ($exp[$scalarKey] !== $act[$scalarKey]) {
            $fail(
                'Check1:ApiManifest',
                $fqcn,
                "Field '{$scalarKey}' drift (manifest=" . json_encode($exp[$scalarKey]) . ', src=' . json_encode($act[$scalarKey]) . ').',
            );
        }
    }

    if (!isset($exp['interfaces']) || !is_array($exp['interfaces']) || !array_is_list($exp['interfaces'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest field 'interfaces' must be a list.");
    } else {
        $expIfaces = $exp['interfaces'];
        $sortedExpIfaces = $expIfaces;
        sort($sortedExpIfaces, SORT_STRING);
        if ($expIfaces !== $sortedExpIfaces) {
            $fail('Check1:ApiManifest', $fqcn, "Manifest field 'interfaces' must be sorted alphabetically.");
        }
        if ($sortedExpIfaces !== $act['interfaces']) {
            $fail(
                'Check1:ApiManifest',
                $fqcn,
                'Interfaces drift (manifest=' . json_encode($expIfaces) . ', src=' . json_encode($act['interfaces']) . ').',
            );
        }
    }

    compareManifestCases($fqcn, $exp, $act, $fail);
    compareManifestConstants($fqcn, $shortName, $exp, $act, $fail);
    compareManifestProperties($fqcn, $shortName, $exp, $act, $fail);
    compareManifestMethods($fqcn, $shortName, $exp, $act, $fail);
}

/**
 * @param array<string, mixed> $exp
 * @param array<string, mixed> $act
 * @param Closure(string, string, string): void $fail
 */
function compareManifestCases(string $fqcn, array $exp, array $act, Closure $fail): void
{
    if (!isset($exp['cases']) || !is_array($exp['cases'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'cases' map.");

        return;
    }
    /** @var array<string, mixed> $expCases */
    $expCases = $exp['cases'];
    /** @var array<string, int|string|null> $actCases */
    $actCases = $act['cases'];
    foreach ($expCases as $name => $val) {
        if (!array_key_exists($name, $actCases)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Enum case in manifest is missing from src/.');
        } elseif ($val !== $actCases[$name]) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Enum case value drift (manifest=' . json_encode($val) . ', src=' . json_encode($actCases[$name]) . ').');
        }
    }
    foreach ($actCases as $name => $val) {
        if (!array_key_exists($name, $expCases)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Enum case in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<string, mixed> $exp
 * @param array<string, mixed> $act
 * @param Closure(string, string, string): void $fail
 */
function compareManifestConstants(string $fqcn, string $shortName, array $exp, array $act, Closure $fail): void
{
    if (!isset($exp['constants']) || !is_array($exp['constants'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'constants' map.");

        return;
    }
    /** @var array<string, mixed> $expConsts */
    $expConsts = $exp['constants'];
    /** @var array<string, array{type: string, value: mixed}> $actConsts */
    $actConsts = $act['constants'];
    foreach ($expConsts as $name => $ec) {
        if (!array_key_exists($name, $actConsts)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Public constant in manifest is missing from src/.');
            continue;
        }
        if (!is_array($ec) || !isset($ec['type']) || !is_string($ec['type']) || !array_key_exists('value', $ec)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Malformed constant entry in public-api-manifest.json.');
            continue;
        }
        $expType = normType($ec['type'], $shortName);
        if ($expType !== $actConsts[$name]['type']) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", "Constant type drift (manifest='{$expType}', src='{$actConsts[$name]['type']}').");
        }
        if ($ec['value'] !== $actConsts[$name]['value']) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Constant value drift (manifest=' . json_encode($ec['value']) . ', src=' . json_encode($actConsts[$name]['value']) . ').');
        }
    }
    foreach ($actConsts as $name => $ac) {
        if (!array_key_exists($name, $expConsts)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$name}", 'Public constant in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<string, mixed> $exp
 * @param array<string, mixed> $act
 * @param Closure(string, string, string): void $fail
 */
function compareManifestProperties(string $fqcn, string $shortName, array $exp, array $act, Closure $fail): void
{
    if (!isset($exp['properties']) || !is_array($exp['properties'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'properties' map.");

        return;
    }
    /** @var array<string, mixed> $expProps */
    $expProps = $exp['properties'];
    /** @var array<string, array{type: string, readonly: bool, static: bool}> $actProps */
    $actProps = $act['properties'];
    foreach ($expProps as $name => $ep) {
        if (!array_key_exists($name, $actProps)) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Public property in manifest is missing from src/.');
            continue;
        }
        if (!is_array($ep) || !isset($ep['type'], $ep['readonly'], $ep['static']) || !is_string($ep['type']) || !is_bool($ep['readonly']) || !is_bool($ep['static'])) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Malformed property entry in public-api-manifest.json.');
            continue;
        }
        $expType = normType($ep['type'], $shortName);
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
    foreach ($actProps as $name => $ap) {
        if (!array_key_exists($name, $expProps)) {
            $fail('Check1:ApiManifest', "{$fqcn}::\${$name}", 'Public property in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<string, mixed> $exp
 * @param array<string, mixed> $act
 * @param Closure(string, string, string): void $fail
 */
function compareManifestMethods(string $fqcn, string $shortName, array $exp, array $act, Closure $fail): void
{
    if (!isset($exp['methods']) || !is_array($exp['methods'])) {
        $fail('Check1:ApiManifest', $fqcn, "Manifest missing 'methods' map.");

        return;
    }
    /** @var array<string, mixed> $expMethods */
    $expMethods = $exp['methods'];
    /** @var array<string, array{static: bool, return: string, params: list<array{name: string, type: string, sensitive: bool, byRef: bool, variadic: bool, hasDefault: bool, default: mixed}>}> $actMethods */
    $actMethods = $act['methods'];
    foreach ($expMethods as $mname => $em) {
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
        $expRet = normType($em['return'], $shortName);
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
            $expParamType = normType($ep['type'], $shortName);
            if ($expParamType !== $ap['type']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", "Param type drift (manifest='{$expParamType}', src='{$ap['type']}').");
            }
            if ($ep['sensitive'] !== $ap['sensitive']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param #[\\SensitiveParameter] drift (manifest=' . json_encode($ep['sensitive']) . ', src=' . json_encode($ap['sensitive']) . ').');
            }
            if ($ep['byRef'] !== $ap['byRef']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param by-reference drift (manifest=' . json_encode($ep['byRef']) . ', src=' . json_encode($ap['byRef']) . ').');
            }
            if ($ep['variadic'] !== $ap['variadic']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param variadic drift (manifest=' . json_encode($ep['variadic']) . ', src=' . json_encode($ap['variadic']) . ').');
            }
            if ($ep['hasDefault'] !== $ap['hasDefault']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param hasDefault drift (manifest=' . json_encode($ep['hasDefault']) . ', src=' . json_encode($ap['hasDefault']) . ').');
            }
            if ($ep['default'] !== $ap['default']) {
                $fail('Check1:ApiManifest', "{$fqcn}::{$mname}(\${$ap['name']})", 'Param default value drift (manifest=' . json_encode($ep['default']) . ', src=' . json_encode($ap['default']) . ').');
            }
        }
    }
    foreach ($actMethods as $mname => $am) {
        if (!array_key_exists($mname, $expMethods)) {
            $fail('Check1:ApiManifest', "{$fqcn}::{$mname}()", 'Public method in src/ is missing from public-api-manifest.json.');
        }
    }
}

/**
 * @param array<string, ReflectionClass<object>> $reflections
 * @param Closure(string, string, string): void $fail
 */
function checkReflectionInvariants(array $reflections, Closure $fail): void
{
    foreach ($reflections as $rel => $rc) {
        $cname = $rc->getName();
        $re = is_a($cname, UnitEnum::class, true) ? new ReflectionEnum($cname) : null;
        foreach (array_merge($rc->getProperties(), $rc->getReflectionConstants()) as $m) {
            if ($m->getDeclaringClass()->getName() === $cname && !($m instanceof ReflectionClassConstant && $re !== null && $re->hasCase($m->getName())) && !$m->hasType()) {
                $fail('Check2:NativeType', $rel, ($m instanceof ReflectionProperty ? "Property '\${$m->getName()}'" : "Constant '{$m->getName()}'") . ' lacks explicit native PHP 8.3 type.');
            }
        }
        foreach ($rc->getMethods() as $rm) {
            if ($rm->getDeclaringClass()->getName() !== $cname) {
                continue;
            }
            $mname = $rm->getName();
            $loc = $rel . ':' . (($l = $rm->getStartLine()) !== false ? (string) $l : '1');
            $doc = $rm->getDocComment();
            $tpl = ($doc !== false && preg_match_all('/@template\s+([A-Za-z_][A-Za-z0-9_]*)/', $doc, $tm) > 0) ? $tm[1] : [];
            $skipSens = in_array($mname, ['__unserialize', 'unserialize'], true) || isset(SENSITIVE_ALLOWLIST["{$rel}::{$mname}"]);
            foreach ($rm->getParameters() as $rp) {
                if (
                    $doc !== false && str_contains($doc, '@param') && ($t = $rp->getType()) instanceof ReflectionNamedType && $t->getName() === 'mixed'
                    && preg_match('/(?:^|\*)\s*@param\s+([^*\r\n]+?)\s+\$' . preg_quote($rp->getName(), '/') . '\b/', $doc, $pm) === 1
                    && ($docType = trim($pm[1])) !== 'mixed' && !in_array($docType, $tpl, true)
                ) {
                    $fail('Check2:G5MixedDoc', $loc, "G5 violation: `mixed \${$rp->getName()}` narrowed to `@param {$docType}` on {$mname}().");
                }
                if (!$skipSens && in_array($rp->getName(), SENSITIVE_PARAMS, true) && $rp->getAttributes(SensitiveParameter::class) === []) {
                    $fail('Check3:SensitiveParam', $loc, "{$mname}(\${$rp->getName()}) lacks #[\\SensitiveParameter].");
                }
            }
        }
    }
}

/**
 * @param list<string> $files
 * @param Closure(string, string, string): void $fail
 * @return array{array<string, ReflectionClass<object>>, array<string, array{rel: string, rc: ReflectionClass<object>}>}
 */
function scanFiles(string $rootDir, array $files, Closure $fail): array
{
    [$reflections, $public] = [[], []];
    $disallowedPrev = [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_CONST, T_CLASS, T_NEW];
    foreach ($files as $file) {
        if (($code = file_get_contents($file)) === false) {
            continue;
        }
        $rel = str_starts_with($file, $rootDir . '/') ? substr($file, strlen($rootDir) + 1) : $file;
        [$isSrc, $isTest, $exp] = [str_starts_with($rel, 'src/'), str_starts_with($rel, 'tests/'), str_starts_with($rel, 'tests/WeakCaller/') ? '0' : '1'];
        if (preg_match('/\A<\?php\s+(?:\/\*[\s\S]*?\*\/\s*|\/\/[^\r\n]*\R\s*|#[^\r\n]*\R\s*)*declare\s*\(\s*strict_types\s*=\s*([01])\s*\)\s*;/', $code, $sm) !== 1 || $sm[1] !== $exp) {
            $fail('Check4:StrictTypes', "{$rel}:1", !isset($sm[1]) ? "Missing declare(strict_types={$exp});." : "Expected declare(strict_types={$exp}); found {$sm[1]}.");
        }
        if (
            $isSrc && preg_match('/^\s*namespace\s+([^;{]+)[;{]/m', $code, $nm) === 1
            && preg_match('/^\s*(?:final\s+|readonly\s+|abstract\s+)*(?:class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/m', $code, $cm) === 1
            && (class_exists($fqcn = trim($nm[1]) . '\\' . $cm[1]) || interface_exists($fqcn) || enum_exists($fqcn))
        ) {
            $reflections[$rel] = $rc = new ReflectionClass($fqcn);
            foreach (PUBLIC_API_DIRS as $dir) {
                if (str_starts_with($rel, $dir)) {
                    $public[$rc->getName()] = ['rel' => $rel, 'rc' => $rc];
                    break;
                }
            }
        } elseif (str_ends_with($rel, 'Test.php') && preg_match('/^\s*(?!final\b)(?:abstract\s+|readonly\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)/m', $code, $cm) === 1) {
            $fail('Check5:FinalTestClass', $rel, "Test class '{$cm[1]}' must be final.");
        }
        $curFn = '';
        $tokens = token_get_all($code);
        for ($i = 0, $n = count($tokens); $i < $n; $i++) {
            $tok = $tokens[$i];
            if ($tok === '@' && $isSrc) {
                $fail('Check2:Determinism', $rel, 'Forbidden `@` error suppression operator.');
            }
            if (!is_array($tok)) {
                continue;
            }
            [$id, $text, $line] = $tok;
            if (in_array($id, [T_COMMENT, T_DOC_COMMENT], true)) {
                if ($isSrc && str_contains($text, '@phpstan-ignore') && preg_match('/@phpstan-ignore\s+[A-Za-z0-9_.-]+\s+\([^)]+\)/', $text) !== 1) {
                    $fail('Check2:StaticIgnore', "{$rel}:{$line}", 'Unjustified @phpstan-ignore without identifier + (reason).');
                } elseif ($isTest && str_contains($text, '@doesNotPerformAssertions')) {
                    $fail('Check5:TestOracle', "{$rel}:{$line}", 'Forbidden @doesNotPerformAssertions annotation.');
                }
            } elseif ($isSrc) {
                if ($id === T_FUNCTION && ($nx = adjTok($tokens, $i, 1)) !== null && is_array($tokens[$nx]) && $tokens[$nx][0] === T_STRING) {
                    $curFn = $tokens[$nx][1];
                } elseif (
                    $id === T_THROW && ($nx = adjTok($tokens, $i, 1)) !== null && is_array($tokens[$nx]) && $tokens[$nx][0] === T_NEW
                    && ($cn = adjTok($tokens, $nx, 1)) !== null && is_array($tokens[$cn]) && in_array($tokens[$cn][0], [T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED, T_STRING], true)
                    && !in_array($short = normType($tokens[$cn][1]), ['PrimitivesException', 'CoreException'], true)
                    && !($short === 'BadMethodCallException' && in_array($curFn, ['serialize', 'unserialize', '__serialize', '__unserialize'], true))
                ) {
                    $fail('Check2:OwnedException', "{$rel}:{$line}", "Forbidden thrown exception '{$tokens[$cn][1]}' in {$curFn}().");
                } elseif ($id === T_CATCH && ($o = adjTok($tokens, $i, 1)) !== null && $tokens[$o] === '(') {
                    $j = $o + 1;
                    while ($j < $n && $tokens[$j] !== ')') {
                        $j++;
                    }
                    if (($b = adjTok($tokens, $j, 1)) !== null && $tokens[$b] === '{' && ($a = adjTok($tokens, $b, 1)) !== null && $tokens[$a] === '}') {
                        $fail('Check2:Determinism', "{$rel}:{$line}", 'Empty catch block silently swallows exception.');
                    }
                } elseif ($id === T_EXIT || $id === T_GOTO || ($id === T_VARIABLE && in_array($text, FORBIDDEN_SUPERGLOBALS, true))) {
                    $fail('Check2:Determinism', "{$rel}:{$line}", "Forbidden construct '{$text}' in src/.");
                } elseif (
                    ($id === T_STRING || $id === T_NAME_FULLY_QUALIFIED) && ($nx = adjTok($tokens, $i, 1)) !== null && $tokens[$nx] === '('
                    && (in_array($lower = strtolower(ltrim($text, '\\')), FORBIDDEN_SRC_FUNCS, true) || str_starts_with($lower, 'curl_'))
                    && !(($pv = adjTok($tokens, $i, -1)) !== null && is_array($tokens[$pv]) && in_array($tokens[$pv][0], $disallowedPrev, true))
                ) {
                    $fail('Check2:Determinism', "{$rel}:{$line}", "Forbidden call '{$text}()' in src/.");
                }
            } elseif ($isTest && $id === T_STRING) {
                $lower = strtolower($text);
                if ($lower === 'doesnotperformassertions' && ($pv = adjTok($tokens, $i, -1)) !== null && is_array($tokens[$pv]) && $tokens[$pv][0] === T_ATTRIBUTE) {
                    $fail('Check5:TestOracle', "{$rel}:{$line}", 'Forbidden #[DoesNotPerformAssertions] attribute.');
                } elseif (($p1 = adjTok($tokens, $i, 1)) !== null && $tokens[$p1] === '(') {
                    if (in_array($lower, ['marktestskipped', 'marktestincomplete'], true)) {
                        $fail('Check5:TestOracle', "{$rel}:{$line}", "Forbidden {$text}() in test.");
                    } elseif (
                        in_array($lower, ['asserttrue', 'assertfalse'], true) && ($p2 = adjTok($tokens, $p1, 1)) !== null && is_array($tokens[$p2])
                        && $tokens[$p2][0] === T_STRING && strtolower($tokens[$p2][1]) === ($lower === 'asserttrue' ? 'true' : 'false')
                        && ($p3 = adjTok($tokens, $p2, 1)) !== null && $tokens[$p3] === ')'
                    ) {
                        $fail('Check5:TestOracle', "{$rel}:{$line}", "Tautological {$text}(" . strtolower($tokens[$p2][1]) . ').');
                    }
                }
            }
        }
    }

    return [$reflections, $public];
}

/**
 * @param list<string> $examples
 * @param list<string> $scripts
 * @param Closure(string, string, string): void $fail
 */
function checkToolingScope(string $rootDir, array $examples, array $scripts, Closure $fail): void
{
    $composer = is_file($rootDir . '/composer.json') ? json_decode((string) file_get_contents($rootDir . '/composer.json'), true) : null;
    $lint = is_array($composer) && isset($composer['scripts']) && is_array($composer['scripts']) ? ($composer['scripts']['lint'] ?? '') : '';
    $lintText = is_array($lint) ? implode(' ', array_map(static fn(mixed $v): string => is_scalar($v) ? (string) $v : '', $lint)) : (is_string($lint) ? $lint : '');
    $csText = is_file($rootDir . '/.php-cs-fixer.dist.php') ? (string) file_get_contents($rootDir . '/.php-cs-fixer.dist.php') : '';
    $stanText = is_file($rootDir . '/phpstan.neon.dist') ? (string) file_get_contents($rootDir . '/phpstan.neon.dist') : '';
    foreach (['examples' => $examples, 'scripts' => $scripts] as $dir => $files) {
        if ($files !== [] && !str_contains($lintText, $dir)) {
            $fail('Check4:ToolingScope', 'composer.json', "{$dir}/ PHP files are excluded from `scripts.lint`.");
        }
        if ($files !== [] && !str_contains($csText, "'/{$dir}'") && !str_contains($csText, "'{$dir}'") && !str_contains($csText, "\"{$dir}\"")) {
            $fail('Check4:ToolingScope', '.php-cs-fixer.dist.php', "{$dir}/ PHP files are excluded from `cs`.");
        }
    }
    if ($examples !== [] && preg_match('/^\s*-\s*examples\b/m', $stanText) !== 1) {
        $fail('Check4:ToolingScope', 'phpstan.neon.dist', 'examples/ PHP files are excluded from `analyse`.');
    }
}
