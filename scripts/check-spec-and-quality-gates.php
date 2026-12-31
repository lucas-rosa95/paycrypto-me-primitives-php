<?php

declare(strict_types=1);

/**
 * Spec-to-Code Parity & Clean-Code Quality Gate Suite (Checks 1-5).
 * Usage: php scripts/check-spec-and-quality-gates.php [--root=/path/to/repo]
 */

const PUBLIC_API_DIRS = ['src/Failure/', 'src/Inspection/', 'src/Provider/', 'src/Bitcoin/'];
const SENSITIVE_PARAMS = ['extendedPublicKey', 'relativePath', 'compressedPublicKey', 'publicKey', 'chainCode', 'tweak', 'bytes', 'payload', 'text', 'key', 'program', 'point', 'xpub', 'secret', 'request', 'frame', 'rootInputs', 'rootParams', 'entries'];
// Non-secret public network parameter definitions (M02 O05), schema, and lineage-only lookups whose parameter names coincide with SENSITIVE_PARAMS.
const SENSITIVE_ALLOWLIST = [
    'src/Bitcoin/Address/NetworkDefinition.php::fromEntries' => true,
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
foreach (array_slice($argv ?? [], 1) as $arg) {
    if (str_starts_with($arg, '--root=') && strlen($arg) > 7) {
        $rootDir = rtrim(substr($arg, 7), '/');
    }
}
if (!is_file($rootDir . '/vendor/autoload.php')) {
    fwrite(STDERR, "Autoloader not found: {$rootDir}/vendor/autoload.php\n");
    exit(2);
}
require_once $rootDir . '/vendor/autoload.php';
exit(runQualityGates($rootDir));

function runQualityGates(string $rootDir): int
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
    [$reflections, $public] = scanFiles($rootDir, array_merge($src, $scripts, $examples, $tests), $fail);
    checkSpecParityAndNaming(parseFrozenSpec($rootDir . '/docs/pips/PIP-0003/M05/PUBLIC-API-FREEZE.md', $fail), $public, $fail);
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
 * @param Closure(string, string, string): void $fail
 * @return array<string, array{methods: array<string, array{static: bool, params: list<array{name: string, type: string, sensitive: bool}>, return: string}>, properties: list<string>}>
 */
function parseFrozenSpec(string $freezeDocPath, Closure $fail): array
{
    $text = is_file($freezeDocPath) ? file_get_contents($freezeDocPath) : false;
    if ($text === false || preg_match('/## 3\. Literal Frozen Public PHP Signatures([\s\S]*?)## 4\./', $text, $sec) !== 1) {
        $fail('Check1:SpecParity', 'PUBLIC-API-FREEZE.md', 'Section 3 not found or unreadable.');

        return [];
    }
    [$frozen, $rawMethods] = [[], []];
    if (is_int($nb = preg_match_all('/```php\R([\s\S]*?)```/', $sec[1], $blocks)) && $nb > 0) {
        foreach ($blocks[1] as $block) {
            $slices = is_int($nc = preg_match_all('/\b(?:final\s+|readonly\s+)*(?:class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/', $block, $cls, PREG_OFFSET_CAPTURE)) && $nc > 0
                ? array_map(static fn(int $i): array => [$cls[1][$i][0], substr($block, $s = $cls[1][$i][1] + strlen($cls[1][$i][0]), ($i + 1 < $nc ? $cls[0][$i + 1][1] : strlen($block)) - $s)], range(0, $nc - 1))
                : (str_contains($block, 'withSha256') ? [['BitcoinProviders', $block]] : []);
            foreach ($slices as [$cname, $body]) {
                if (is_int($nm = preg_match_all('/public\s+(?P<static>static\s+)?function\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>[^;{}]*?)\)(?:\s*:\s*(?P<ret>[^{;]+?))?\s*(?:\{|;)/', $body, $ms, PREG_SET_ORDER)) && $nm > 0) {
                    foreach ($ms as $m) {
                        $rawMethods[] = [$cname, $m['name'], $m['static'] !== '', $m['params'], $m['ret'] ?? ''];
                    }
                }
                if (is_int($np = preg_match_all('/^\s*public\s+(?:readonly\s+)?[^\s;$]+\s+\$([A-Za-z_][A-Za-z0-9_]*)\s*;/m', $body, $ps)) && $np > 0) {
                    $frozen[$cname] ??= ['methods' => [], 'properties' => []];
                    array_push($frozen[$cname]['properties'], ...$ps[1]);
                }
            }
        }
    }
    if (is_int($nr = preg_match_all('/^\|\s*`([A-Za-z0-9_]+)::([A-Za-z0-9_]+)\(([^|)]*)\):\s*([^`]+)`/m', $sec[1], $rows, PREG_SET_ORDER)) && $nr > 0) {
        foreach ($rows as $r) {
            $rawMethods[] = [$r[1], $r[2], false, $r[3], $r[4]];
        }
    }
    foreach ($rawMethods as [$cname, $mname, $static, $pstr, $ret]) {
        $frozen[$cname] ??= ['methods' => [], 'properties' => []];
        $params = [];
        foreach (explode(',', $pstr) as $raw) {
            $head = trim((string) preg_replace('/#\[[^\]]*\]/', '', explode('=', $raw, 2)[0]));
            if (preg_match('/^(?:(?P<pub>public)\s+)?(?:readonly\s+)?(?P<type>[^$]*?)\s*\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)$/', $head, $m) === 1) {
                $params[] = ['name' => $m['name'], 'type' => normType($m['type'], $cname), 'sensitive' => str_contains(strtolower($raw), 'sensitiveparameter')];
                if ($mname === '__construct' && $m['pub'] !== '') {
                    $frozen[$cname]['properties'][] = $m['name'];
                }
            }
        }
        $frozen[$cname]['methods'][$mname] = ['static' => $static, 'params' => $params, 'return' => normType($ret, $cname)];
    }

    return $frozen;
}

/**
 * @param array<string, array{methods: array<string, array{static: bool, params: list<array{name: string, type: string, sensitive: bool}>, return: string}>, properties: list<string>}> $frozen
 * @param array<string, array{rel: string, rc: ReflectionClass<object>}> $public
 * @param Closure(string, string, string): void $fail
 */
function checkSpecParityAndNaming(array $frozen, array $public, Closure $fail): void
{
    $chk = static function (string $loc, string $what, string $name) use ($fail): void {
        if (strlen($name) < 3) {
            $fail('Check1:PublicNaming', $loc, "Cryptic {$what} '{$name}' (< 3 chars).");
        }
    };
    foreach ($frozen as $cname => $fsym) {
        foreach ($fsym['properties'] as $p) {
            $chk("PUBLIC-API-FREEZE.md ({$cname})", 'frozen property', $p);
        }
        if (!isset($public[$cname])) {
            $fail('Check1:SpecParity', "PUBLIC-API-FREEZE.md -> {$cname}", "Frozen public symbol {$cname} missing in src/.");
            continue;
        }
        ['rc' => $rc, 'rel' => $rel] = $public[$cname];
        foreach ($fsym['methods'] as $mname => $fspec) {
            $chk("PUBLIC-API-FREEZE.md ({$cname}::{$mname})", 'frozen method', $mname);
            foreach ($fspec['params'] as $fp) {
                $chk("PUBLIC-API-FREEZE.md ({$cname}::{$mname})", 'frozen param', $fp['name']);
            }
            if (!$rc->hasMethod($mname) || !($rm = $rc->getMethod($mname))->isPublic()) {
                $fail('Check1:SpecParity', $rel, "Frozen method {$cname}::{$mname}() missing or non-public in src/.");
                continue;
            }
            $loc = $rel . ':' . (($l = $rm->getStartLine()) !== false ? (string) $l : '1');
            $ap = $rm->getParameters();
            if ($fspec['static'] !== $rm->isStatic()) {
                $fail('Check1:SpecParity', $loc, "{$cname}::{$mname}() static parity mismatch.");
            }
            if ($fspec['return'] !== '' && $fspec['return'] !== ($ret = reflType($rm->getReturnType(), $cname))) {
                $fail('Check1:SpecParity', $loc, "{$cname}::{$mname}() return mismatch (spec='{$fspec['return']}', code='{$ret}').");
            }
            if (count($fspec['params']) !== count($ap)) {
                $fail('Check1:SpecParity', $loc, "{$cname}::{$mname}() param count mismatch.");
                continue;
            }
            foreach ($fspec['params'] as $i => $fp) {
                if ($fp['name'] !== $ap[$i]->getName()) {
                    $fail('Check1:SpecParity', $loc, "{$cname}::{$mname}() param name drift: spec '\${$fp['name']}', code '\${$ap[$i]->getName()}'.");
                }
                if ($fp['type'] !== ($act = reflType($ap[$i]->getType(), $cname))) {
                    $fail('Check1:SpecParity', $loc, "{$cname}::{$mname}(\${$ap[$i]->getName()}) type drift (spec='{$fp['type']}', code='{$act}').");
                }
                if ($fp['sensitive'] && $ap[$i]->getAttributes(SensitiveParameter::class) === []) {
                    $fail('Check1:SpecParity', $loc, "{$cname}::{$mname}(\${$ap[$i]->getName()}) missing #[\\SensitiveParameter].");
                }
            }
        }
    }
    foreach ($public as $cname => ['rc' => $rc, 'rel' => $rel]) {
        $chk($rel, 'public symbol', $cname);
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
                    $public[$rc->getShortName()] = ['rel' => $rel, 'rc' => $rc];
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
