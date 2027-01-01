<?php

declare(strict_types=1);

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

$rootDir = dirname(__DIR__);
require $rootDir . '/vendor/autoload.php';

$srcDir = $rootDir . '/src';
$deptracFile = $rootDir . '/deptrac.yaml';

/** @var list<string> $errors */
$errors = [];

/**
 * Collects all PHP files sorted deterministically.
 *
 * @return list<string>
 */
$collectPhpFiles = static function (string $dir): array {
    $files = [];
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
};

/**
 * Parses deptrac.yaml layers => list of classLike regexes.
 *
 * @return array<string, list<string>>
 */
$parseDeptracLayers = static function (string $yamlPath) use (&$errors): array {
    $lines = file($yamlPath, FILE_IGNORE_NEW_LINES);
    if (!is_array($lines)) {
        $errors[] = 'Check 1: Unable to read deptrac.yaml.';

        return [];
    }

    $layers = [];
    $inLayers = false;
    $currentLayer = null;

    foreach ($lines as $line) {
        if (preg_match('/^\s*layers:\s*$/', $line) === 1) {
            $inLayers = true;
            continue;
        }
        if ($inLayers && preg_match('/^\s*ruleset:\s*$/', $line) === 1) {
            break;
        }
        if (!$inLayers) {
            continue;
        }
        if (preg_match('/^\s*-\s*name:\s*([A-Za-z0-9_]+)\s*$/', $line, $m) === 1) {
            $currentLayer = $m[1];
            $layers[$currentLayer] = [];
            continue;
        }
        if ($currentLayer !== null && preg_match("/value:\s*'((?:[^']|'')*)'/", $line, $m) === 1) {
            $regex = str_replace("''", "'", $m[1]);
            $layers[$currentLayer][] = $regex;
        }
    }

    return $layers;
};

/**
 * Returns non-whitespace/non-comment token index stepping from $start by $step (+1 or -1).
 *
 * @param list<array{0: int, 1: string, 2: int}|string> $tokens
 */
$adjacentTokenIndex = static function (array $tokens, int $start, int $step): ?int {
    $count = count($tokens);
    for ($i = $start + $step; $i >= 0 && $i < $count; $i += $step) {
        $tok = $tokens[$i];
        if (is_array($tok) && ($tok[0] === T_WHITESPACE || $tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT)) {
            continue;
        }

        return $i;
    }

    return null;
};

$phpFiles = $collectPhpFiles($srcDir);
if ($phpFiles === []) {
    fwrite(STDERR, "[FAIL] No PHP files found under src/.\n");
    exit(1);
}

/** @var array<string, string> $declaredSymbols FQCN => relative file path */
$declaredSymbols = [];
/** @var array<string, string> $publicSymbols FQCN => relative file path */
$publicSymbols = [];
/** @var array<string, list<string>> $internalImportsByFile relative file path => imported Internal\ short names/aliases */
$internalImportsByFile = [];

foreach ($phpFiles as $filePath) {
    $relPath = ltrim(substr($filePath, strlen($rootDir)), '/');
    $source = file_get_contents($filePath);
    if (!is_string($source)) {
        $errors[] = "Unable to read {$relPath}.";
        continue;
    }

    $isPublicFile = str_starts_with($relPath, 'src/Failure/')
        || str_starts_with($relPath, 'src/Inspection/')
        || str_starts_with($relPath, 'src/Provider/')
        || str_starts_with($relPath, 'src/Bitcoin/');

    $tokens = token_get_all($source);
    $tokenCount = count($tokens);
    $namespace = '';
    $depth = 0;
    $parenDepth = 0;
    /** @var list<int> $classDepthStack */
    $classDepthStack = [];
    /** @var list<int> $pendingClassParenDepths */
    $pendingClassParenDepths = [];
    $codeWithoutComments = '';

    for ($i = 0; $i < $tokenCount; $i++) {
        $tok = $tokens[$i];

        if (is_array($tok) && ($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT)) {
            $codeWithoutComments .= ' ';
            continue;
        }

        $codeWithoutComments .= is_array($tok) ? $tok[1] : $tok;

        if (!is_array($tok)) {
            if ($tok === '(') {
                $parenDepth++;
            } elseif ($tok === ')') {
                $parenDepth--;
            } elseif ($tok === '{') {
                $depth++;
                if ($pendingClassParenDepths !== [] && end($pendingClassParenDepths) === $parenDepth) {
                    $classDepthStack[] = $depth;
                    array_pop($pendingClassParenDepths);
                }
            } elseif ($tok === '}') {
                if ($classDepthStack !== [] && end($classDepthStack) === $depth) {
                    array_pop($classDepthStack);
                }
                $depth--;
            }
            continue;
        }

        $id = $tok[0];
        $line = $tok[2];

        if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            $depth++;
            continue;
        }

        if ($id === T_NAMESPACE) {
            $prevIdx = $adjacentTokenIndex($tokens, $i, -1);
            $nextIdx = $adjacentTokenIndex($tokens, $i, 1);
            // Ignore namespace-relative operator `namespace\Foo`.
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

        // Collect namespace-level `use PayCryptoMe\Primitives\Internal\...` imports in public files for Check 5a.
        if ($id === T_USE && $isPublicFile && $classDepthStack === []) {
            $prevIdx = $adjacentTokenIndex($tokens, $i, -1);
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
                $clause = trim((string) preg_replace('/\s+/', ' ', $clause));
                $clause = (string) preg_replace('/^(?:function|const)\s+/i', '', $clause);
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
                        $parts = preg_split('/\s+as\s+/i', $item, 2);
                        if (!is_array($parts) || $parts === []) {
                            continue;
                        }
                        $rawPath = (string) preg_replace('/^(?:function|const)\s+/i', '', ltrim(trim($parts[0]), '\\'));
                        $fqn = $prefix !== '' ? $prefix . $rawPath : $rawPath;
                        if (!str_starts_with($fqn, 'PayCryptoMe\\Primitives\\Internal\\')) {
                            continue;
                        }
                        if (isset($parts[1]) && trim($parts[1]) !== '') {
                            $short = trim($parts[1]);
                        } else {
                            $slashPos = strrpos($fqn, '\\');
                            $short = $slashPos !== false ? substr($fqn, $slashPos + 1) : $fqn;
                        }
                        if ($short !== '') {
                            $internalImportsByFile[$relPath][] = $short;
                        }
                    }
                }
            }
            continue;
        }

        // Track class/interface/trait/enum declarations (including anonymous classes on $classDepthStack).
        if ($id === T_CLASS || $id === T_INTERFACE || $id === T_TRAIT || $id === T_ENUM) {
            $prevIdx = $adjacentTokenIndex($tokens, $i, -1);
            $isDoubleColon = $prevIdx !== null && is_array($tokens[$prevIdx]) && $tokens[$prevIdx][0] === T_DOUBLE_COLON;
            if (!$isDoubleColon) {
                $nextIdx = $adjacentTokenIndex($tokens, $i, 1);
                if ($nextIdx !== null && is_array($tokens[$nextIdx]) && $tokens[$nextIdx][0] === T_STRING) {
                    $shortName = $tokens[$nextIdx][1];
                    $fqcn = $namespace !== '' ? $namespace . '\\' . $shortName : $shortName;
                    $declaredSymbols[$fqcn] = $relPath;
                    if ($isPublicFile) {
                        $publicSymbols[$fqcn] = $relPath;
                    }
                }
                $pendingClassParenDepths[] = $parenDepth;
            }
            continue;
        }

        // Check 2: No cross-layer free functions in src/ (including nested named functions inside methods/closures).
        if ($id === T_FUNCTION) {
            $prevIdx = $adjacentTokenIndex($tokens, $i, -1);
            if ($prevIdx !== null && is_array($tokens[$prevIdx]) && $tokens[$prevIdx][0] === T_USE) {
                continue;
            }
            $nextIdx = $adjacentTokenIndex($tokens, $i, 1);
            if ($nextIdx !== null && $tokens[$nextIdx] === '&') {
                $nextIdx = $adjacentTokenIndex($tokens, $nextIdx, 1);
            }
            if ($nextIdx !== null && is_array($tokens[$nextIdx]) && $tokens[$nextIdx][0] === T_STRING) {
                if ($classDepthStack === [] || $depth !== end($classDepthStack)) {
                    $errors[] = "Check 2: Free function '{$tokens[$nextIdx][1]}' declared in {$relPath}:{$line}.";
                }
            }
            continue;
        }

        // Check 3: Zero mutable static state (class static properties or local static $var).
        if ($id === T_STATIC) {
            $prevIdx = $adjacentTokenIndex($tokens, $i, -1);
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
            $nextIdx = $adjacentTokenIndex($tokens, $i, 1);
            if ($nextIdx === null) {
                continue;
            }
            $nextTok = $tokens[$nextIdx];
            if (is_array($nextTok)) {
                if ($nextTok[0] === T_FUNCTION || $nextTok[0] === T_FN || $nextTok[0] === T_DOUBLE_COLON) {
                    continue;
                }
                if ($nextTok[0] === T_VARIABLE) {
                    $errors[] = "Check 3: Mutable static variable '{$nextTok[1]}' in {$relPath}:{$line}.";
                    continue;
                }
            } elseif ($nextTok === ';' || $nextTok === '{' || $nextTok === ')') {
                continue;
            }

            // Catch typed/DNF/asymmetric-visibility static class properties (named or anonymous classes).
            if ($classDepthStack !== [] && $depth === end($classDepthStack)) {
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
                        $errors[] = "Check 3: Mutable static property '{$t[1]}' in {$relPath}:{$line}.";
                        break;
                    }
                }
            }
        }
    }

    // Check 5b: Forbidden tokens outside comments across src/.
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
    foreach ($forbiddenTokens as $pattern => $label) {
        if (preg_match($pattern, $codeWithoutComments) === 1) {
            $errors[] = "Check 5: Forbidden token {$label} found in {$relPath}.";
        }
    }

    if (str_starts_with($relPath, 'src/Internal/Shared/')) {
        if (preg_match('/Bitcoin/', $codeWithoutComments) === 1) {
            $errors[] = "Check 5: Forbidden 'Bitcoin' symbol found in {$relPath}.";
        }
    }

    if (str_starts_with($relPath, 'src/Internal/Core/')) {
        if (preg_match('/(Bitcoin|Bip32|P2pkh|Segwit|PublicAddress)/', $codeWithoutComments) === 1) {
            $errors[] = "Check 5: Forbidden protocol symbol found in {$relPath}.";
        }
    }
}

// Check 1: 100% Deptrac layer coverage.
$layers = $parseDeptracLayers($deptracFile);
if ($layers === []) {
    $errors[] = 'Check 1: No layers parsed from deptrac.yaml.';
} else {
    foreach ($declaredSymbols as $fqcn => $relPath) {
        $matchedLayers = [];
        foreach ($layers as $layerName => $regexes) {
            foreach ($regexes as $regex) {
                $escaped = str_replace('#', '\\#', $regex);
                if (preg_match('#' . $escaped . '#', $fqcn) === 1) {
                    $matchedLayers[] = $layerName;
                    break;
                }
            }
        }
        if (count($matchedLayers) !== 1) {
            $list = $matchedLayers === [] ? 'none' : implode(', ', $matchedLayers);
            $errors[] = "Check 1: Symbol {$fqcn} ({$relPath}) matched " . count($matchedLayers) . " Deptrac layers ({$list}); expected exactly 1.";
        }
    }
}

/**
 * Checks whether a ReflectionType contains an Internal\ namespace reference.
 */
$typeContainsInternal = static function (?\ReflectionType $type) use (&$typeContainsInternal): bool {
    if ($type === null) {
        return false;
    }
    if ($type instanceof \ReflectionNamedType) {
        return str_starts_with($type->getName(), 'PayCryptoMe\\Primitives\\Internal\\');
    }
    if ($type instanceof \ReflectionUnionType || $type instanceof \ReflectionIntersectionType) {
        foreach ($type->getTypes() as $sub) {
            if ($typeContainsInternal($sub)) {
                return true;
            }
        }
    }

    return false;
};

// Check 4 & Check 5a: Reflection checks across all src/ symbols.
foreach ($declaredSymbols as $fqcn => $relPath) {
    if (!class_exists($fqcn) && !interface_exists($fqcn) && !enum_exists($fqcn) && !trait_exists($fqcn)) {
        $errors[] = "Check 4: Autoloader could not load {$fqcn} ({$relPath}).";
        continue;
    }

    /** @var class-string $fqcn */
    $rc = new \ReflectionClass($fqcn);
    if ($rc->getProperties(\ReflectionProperty::IS_STATIC) !== []) {
        $errors[] = "Check 3: Symbol {$fqcn} ({$relPath}) declares static properties.";
    }
    if ($rc->isInterface()) {
        if ($rc->getInterfaceNames() !== []) {
            $errors[] = "Check 4: Interface {$fqcn} must not extend other interfaces.";
        }
    } elseif (!$rc->isTrait() && !$rc->isEnum()) {
        if ($rc->isAbstract() || !$rc->isFinal()) {
            $errors[] = "Check 4: Concrete class {$fqcn} ({$relPath}) must be final.";
        }
        $parent = $rc->getParentClass();
        if ($parent !== false) {
            $allowedException = ($fqcn === PrimitivesException::class || $fqcn === CoreException::class)
                && $parent->getName() === \RuntimeException::class;
            if (!$allowedException) {
                $errors[] = "Check 4: Class {$fqcn} ({$relPath}) extends {$parent->getName()}; only PrimitivesException and CoreException may extend \\RuntimeException.";
            }
        }
    }

    if (isset($publicSymbols[$fqcn])) {
        $internalAliases = $internalImportsByFile[$relPath] ?? [];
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

        if (($leak = $findInternalDocLeak($rc->getDocComment())) !== null) {
            $errors[] = "Check 5: Public class {$fqcn} docblock mentions {$leak}.";
        }

        foreach ($rc->getReflectionConstants(\ReflectionClassConstant::IS_PUBLIC) as $const) {
            if (($leak = $findInternalDocLeak($const->getDocComment())) !== null) {
                $errors[] = "Check 5: Public constant {$fqcn}::{$const->getName()} docblock mentions {$leak}.";
            }
        }

        foreach ($rc->getProperties(\ReflectionProperty::IS_PUBLIC) as $prop) {
            if ($typeContainsInternal($prop->getType())) {
                $errors[] = "Check 5: Public property {$fqcn}::\${$prop->getName()} exposes Internal\\ type.";
            }
            if (($leak = $findInternalDocLeak($prop->getDocComment())) !== null) {
                $errors[] = "Check 5: Public property {$fqcn}::\${$prop->getName()} docblock mentions {$leak}.";
            }
        }

        foreach ($rc->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
            if ($method->getDeclaringClass()->getName() !== $fqcn) {
                continue;
            }
            if ($typeContainsInternal($method->getReturnType())) {
                $errors[] = "Check 5: Public method {$fqcn}::{$method->getName()}() return type exposes Internal\\.";
            }
            foreach ($method->getParameters() as $param) {
                if ($typeContainsInternal($param->getType())) {
                    $errors[] = "Check 5: Public method {$fqcn}::{$method->getName()}(\${$param->getName()}) parameter exposes Internal\\.";
                }
            }
            if (($leak = $findInternalDocLeak($method->getDocComment())) !== null) {
                $errors[] = "Check 5: Public method {$fqcn}::{$method->getName()}() docblock mentions {$leak}.";
            }
        }
    }
}

// Check 6: Reflection #[\SensitiveParameter] coverage.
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
        $rm = new \ReflectionMethod($className, $methodName);
    } catch (\ReflectionException $e) {
        $errors[] = "Check 6: Missing method {$className}::{$methodName}(): {$e->getMessage()}";
        continue;
    }

    /** @var array<string, \ReflectionParameter> $byName */
    $byName = [];
    foreach ($rm->getParameters() as $param) {
        $byName[$param->getName()] = $param;
    }

    foreach ($paramNames as $paramName) {
        if (!isset($byName[$paramName])) {
            $errors[] = "Check 6: Missing parameter \${$paramName} on {$className}::{$methodName}().";
            continue;
        }
        if ($byName[$paramName]->getAttributes(\SensitiveParameter::class) === []) {
            $errors[] = "Check 6: Parameter \${$paramName} on {$className}::{$methodName}() must carry #[\\SensitiveParameter].";
        }
    }
}

// Check 7: Behavioral non-serialization contract across all concrete non-enum public classes.
set_error_handler(static function (int $severity, string $message, string $file, int $line): never {
    throw new \ErrorException($message, 0, $severity, $file, $line);
});

$serializationTargetCount = 0;
try {
    $networks = NetworkDefinitions::shipped();
    $mainnet = $networks->get(BitcoinNetwork::MAINNET);
    $providers = BitcoinProviders::default();
    $derive = DerivePublicAddress::default();
    $assemblyView = $derive->inspect();
    $routeView = $derive->inspectRoute($mainnet, AddressPolicy::P2PKH);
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
    foreach ($publicSymbols as $fqcn => $relPath) {
        if (!class_exists($fqcn)) {
            continue;
        }
        $discoveredRc = new \ReflectionClass($fqcn);
        if ($discoveredRc->isEnum() || $discoveredRc->isInterface() || $discoveredRc->isAbstract()) {
            continue;
        }
        $discoveredTargets[] = $fqcn;
        if (!isset($serializationTargets[$fqcn])) {
            $errors[] = "Check 7: Discovered concrete public class {$fqcn} ({$relPath}) lacks a serialization target instance.";
        }
    }
    foreach ($serializationTargets as $fqcn => $_obj) {
        if (!isset($publicSymbols[$fqcn])) {
            $errors[] = "Check 7: Serialization target {$fqcn} is not a discovered concrete public class in a public API directory.";
        }
    }

    foreach ($discoveredTargets as $cls) {
        if (!isset($serializationTargets[$cls])) {
            continue;
        }
        $obj = $serializationTargets[$cls];
        ++$serializationTargetCount;

        if ($obj instanceof \Serializable) {
            $errors[] = "Check 7: {$cls} must not implement \\Serializable.";
        }
        if (method_exists($obj, 'serialize') || method_exists($obj, 'unserialize')) {
            $errors[] = "Check 7: {$cls} must not expose serialize() or unserialize().";
        }

        $operations = [
            'serialize()' => static fn() => serialize($obj),
            '__serialize()' => static fn() => $obj->__serialize(),
            '__unserialize([])' => static fn() => $obj->__unserialize([]),
            'unserialize(O:)' => static fn() => unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}'),
        ];

        foreach ($operations as $opLabel => $op) {
            $threw = false;
            try {
                $op();
            } catch (\BadMethodCallException) {
                $threw = true;
            } catch (\Throwable $e) {
                $errors[] = "Check 7: {$cls} {$opLabel} threw " . $e::class . " ({$e->getMessage()}) instead of \\BadMethodCallException.";
                $threw = true;
            }
            if (!$threw) {
                $errors[] = "Check 7: {$cls} {$opLabel} did not throw \\BadMethodCallException.";
            }
        }
    }
} catch (\Throwable $e) {
    $errors[] = 'Check 7: Setup/execution failure: ' . $e::class . ': ' . $e->getMessage();
} finally {
    restore_error_handler();
}

if ($errors !== []) {
    foreach ($errors as $error) {
        fwrite(STDERR, "[FAIL] {$error}\n");
    }
    exit(1);
}

fwrite(STDOUT, "[OK] All 7 architecture invariant checks passed (" . count($declaredSymbols) . " symbols, {$serializationTargetCount} serialization targets).\n");
exit(0);
