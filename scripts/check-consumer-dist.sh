#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
php_bin='php'
archive_dir=''
offline_vendor=''

usage() {
    cat <<'EOF'
Usage: bash scripts/check-consumer-dist.sh [--php-bin BIN] [--archive-dir DIR] [--offline-vendor [DIR]]

Validates the exported Composer dist archive (`git archive HEAD`) in an isolated
black-box consumer project with zero `Internal\*` imports.

Options:
  --php-bin BIN           PHP CLI binary to execute the smoke script (default: php).
  --archive-dir DIR       Use an already-extracted dist directory instead of `git archive HEAD`.
  --offline-vendor [DIR]  Verify against an existing local vendor/ without network access
                          (rebinds PayCryptoMe\Primitives\ strictly to the extracted dist src/).
  -h, --help              Show this help message.
EOF
}

while (($#)); do
    case "$1" in
        --php-bin)
            php_bin="${2:?Missing value for --php-bin}"
            shift 2
            ;;
        --php-bin=*)
            php_bin="${1#*=}"
            shift
            ;;
        --archive-dir)
            archive_dir="${2:?Missing value for --archive-dir}"
            shift 2
            ;;
        --archive-dir=*)
            archive_dir="${1#*=}"
            shift
            ;;
        --offline-vendor)
            if (($# >= 2)) && [[ "$2" != -* ]]; then
                offline_vendor="$2"
                shift 2
            else
                offline_vendor="$repo_root/vendor"
                shift
            fi
            ;;
        --offline-vendor=*)
            offline_vendor="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

work_tmp=$(mktemp -d "${TMPDIR:-/tmp}/primitives-consumer-dist.XXXXXX")
trap 'rm -rf "$work_tmp"' EXIT

if [[ -n "$archive_dir" ]]; then
    if [[ ! -d "$archive_dir" ]]; then
        echo "Archive directory not found: $archive_dir" >&2
        exit 1
    fi
    dist_dir="$(cd "$archive_dir" && pwd)"
else
    dist_dir="$work_tmp/dist"
    mkdir -p "$dist_dir"
    git -C "$repo_root" -c "safe.directory=$repo_root" archive HEAD | tar -xf - -C "$dist_dir"
fi

if [[ ! -f "$dist_dir/composer.json" || ! -d "$dist_dir/src" ]]; then
    echo "Dist archive is missing composer.json or src/: $dist_dir" >&2
    exit 1
fi

consumer_dir="$work_tmp/consumer"
mkdir -p "$consumer_dir"

cat > "$consumer_dir/ConsumerBase58CheckSpy.php" <<'PHP'
<?php

declare(strict_types=1);

use PayCryptoMe\Primitives\Provider\Base58Check;

final class ConsumerBase58CheckSpy implements Base58Check
{
    public int $decodeCalls = 0;
    public int $encodeCalls = 0;

    public function __construct(private readonly Base58Check $inner) {}

    public function decode(
        #[\SensitiveParameter]
        string $text,
    ): string {
        $this->decodeCalls++;

        return $this->inner->decode($text);
    }

    public function encode(
        #[\SensitiveParameter]
        string $payload,
    ): string {
        $this->encodeCalls++;

        return $this->inner->encode($payload);
    }
}
PHP

cat > "$consumer_dir/ConsumerSegwitV0Spy.php" <<'PHP'
<?php

declare(strict_types=1);

use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;

final class ConsumerSegwitV0Spy implements SegwitV0KeyHashEncoder
{
    public function encode(
        string $hrp,
        #[\SensitiveParameter]
        string $program,
    ): string {
        return $hrp . '1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpjp5fw';
    }
}
PHP

cat > "$consumer_dir/smoke.php" <<'PHP'
<?php

declare(strict_types=1);

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Inspection\PortOrigin;
use PayCryptoMe\Primitives\Inspection\SecurityTier;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;

if ($argc < 3) {
    fwrite(STDERR, "Usage: smoke.php <autoload.php> <expected-src-dir> [--rebind-psr4]\n");
    exit(2);
}

$autoloadPath = $argv[1];
$expectedSrcDir = realpath($argv[2]);
$rebindPsr4 = in_array('--rebind-psr4', array_slice($argv, 3), true);

if (!is_file($autoloadPath) || $expectedSrcDir === false || !is_dir($expectedSrcDir)) {
    fwrite(STDERR, "Invalid autoloader or expected src directory.\n");
    exit(2);
}

$loader = require $autoloadPath;
if ($rebindPsr4) {
    if (!is_object($loader) || !method_exists($loader, 'setPsr4')) {
        fwrite(STDERR, "Expected Composer ClassLoader for --rebind-psr4 mode.\n");
        exit(2);
    }
    $loader->setPsr4('PayCryptoMe\\Primitives\\', [$expectedSrcDir]);
    $loader->setPsr4('PayCryptoMe\\Primitives\\Tests\\', []);
}
require __DIR__ . '/ConsumerBase58CheckSpy.php';
require __DIR__ . '/ConsumerSegwitV0Spy.php';

$fail = static function (string $message): never {
    fwrite(STDERR, "[FAIL] {$message}\n");
    exit(1);
};

// 1. Confirm library classes load strictly from the extracted dist archive src/.
$facadeFile = (new ReflectionClass(DerivePublicAddress::class))->getFileName();
$resolvedFacade = is_string($facadeFile) ? realpath($facadeFile) : false;
if ($resolvedFacade === false || !str_starts_with($resolvedFacade, $expectedSrcDir . DIRECTORY_SEPARATOR)) {
    $fail('DerivePublicAddress loaded from unexpected path: ' . var_export($facadeFile, true));
}

// 2. Verify DerivePublicAddress::default()->derive() on mainnet and testnet.
$service = DerivePublicAddress::default();
$networks = NetworkDefinitions::shipped();
$mainnet = $networks->get(BitcoinNetwork::MAINNET);
$testnet = $networks->get(BitcoinNetwork::TESTNET);

$mainnetXpub = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
$testnetTpub = 'tpubDDfL2NTwFPJYae4hLev6qSEJNWB7of1mJreoK32H1t96fLTbDXho74vzuSG56div6cLQHkNjiDpmz5AX1xYsRQeAmLHTjGkS16psNfh4WCC';

$mainnetResult = $service->derive($mainnetXpub, [0, 0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
if (
    $mainnetResult->address !== '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA'
    || $mainnetResult->networkId !== 'mainnet'
    || $mainnetResult->policy !== AddressPolicy::P2PKH
    || $mainnetResult->relativePath !== [0, 0]
) {
    $fail('Mainnet P2PKH derivation mismatch.');
}

$testnetResult = $service->derive($testnetTpub, [0, 0], $testnet, AddressPolicy::P2PKH);
if (
    $testnetResult->address !== 'mgiHMN7dJsANUWwLfgbiw7hc4kR5xMjPhw'
    || $testnetResult->networkId !== 'testnet'
    || $testnetResult->policy !== AddressPolicy::P2PKH
    || $testnetResult->relativePath !== [0, 0]
) {
    $fail('Testnet P2PKH derivation mismatch.');
}

// 3. Verify PrimitivesException(UNSUPPORTED_INTENT) on p2wpkh.
$rejected = false;
try {
    $service->derive($mainnetXpub, [0, 0], $mainnet, AddressPolicy::P2WPKH);
} catch (PrimitivesException $e) {
    if ($e->reason !== FailureReason::UNSUPPORTED_INTENT || $e->setupDiagnostic !== null) {
        $fail("Expected UNSUPPORTED_INTENT with null diagnostic for p2wpkh, got {$e->reason->value}.");
    }
    $rejected = true;
}
if (!$rejected) {
    $fail('Expected PrimitivesException for p2wpkh route.');
}

// 4. Verify BitcoinProviders::default()->withBase58Check(...) swap and optional encoder bind + clear.
$defaultProviders = BitcoinProviders::default();
$dummySegwit = new ConsumerSegwitV0Spy();
$withSegwit = $defaultProviders->withSegwitV0KeyHashEncoder($dummySegwit);
if ($withSegwit->segwitV0KeyHashEncoder() !== $dummySegwit) {
    $fail('withSegwitV0KeyHashEncoder(...) did not bind the SegWit v0 encoder.');
}
if ($withSegwit->withSegwitV0KeyHashEncoder(null)->segwitV0KeyHashEncoder() !== null) {
    $fail('withSegwitV0KeyHashEncoder(null) did not clear the bound SegWit v0 encoder.');
}
$spy = new ConsumerBase58CheckSpy($defaultProviders->base58Check());
$swapped = DerivePublicAddress::withProviders($defaultProviders->withBase58Check($spy));
$swappedResult = $swapped->derive($mainnetXpub, [0, 0], $mainnet, AddressPolicy::P2PKH);
if ($swappedResult->address !== '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA') {
    $fail('Swapped Base58Check provider produced wrong address.');
}
if ($spy->decodeCalls !== 1 || $spy->encodeCalls !== 1) {
    $fail("Expected 1 decode and 1 encode call on swapped provider, got {$spy->decodeCalls}/{$spy->encodeCalls}.");
}
$swappedAssembly = $swapped->inspect();
if (($swappedAssembly->providerBindings['base58check'] ?? null) !== ConsumerBase58CheckSpy::class) {
    $fail('Swapped Base58Check provider label was not reflected in inspect()->providerBindings.');
}

// 5. Verify inspect() & inspectRoute() and zero Internal\ object/field leakage.
$assembly = $service->inspect();
if (
    $assembly->protocolId !== 'bitcoin'
    || $assembly->revisionId !== 'bitcoin-m06-p2pkh-v1'
    || $assembly->maxSecurityTier !== SecurityTier::PUBLIC_ONLY
    || $assembly->supportedRoutes !== ['mainnet/p2pkh', 'testnet/p2pkh']
) {
    $fail('AssemblyInspectionView metadata mismatch.');
}

$route = $service->inspectRoute($mainnet, AddressPolicy::P2PKH);
if (
    $route->routeKey !== 'mainnet/p2pkh'
    || $route->stepCount < 1
    || $route->stepCount !== count($route->steps)
) {
    $fail('RouteInspectionView metadata mismatch.');
}
if ($route->outputs === []) {
    $fail('RouteInspectionView outputs missing.');
}
foreach ($route->outputs as $port => $origin) {
    if (!$origin instanceof PortOrigin) {
        $fail("RouteInspectionView output '{$port}' is not a PortOrigin.");
    }
}

$seenObjects = [];
$assertNoInternalObjects = static function (mixed $node) use (&$assertNoInternalObjects, &$seenObjects, $fail): void {
    if (is_array($node)) {
        foreach ($node as $v) {
            $assertNoInternalObjects($v);
        }

        return;
    }
    if (!is_object($node)) {
        return;
    }
    $id = spl_object_id($node);
    if (isset($seenObjects[$id])) {
        return;
    }
    $seenObjects[$id] = true;
    $cls = $node::class;
    if (str_contains($cls, '\\Internal\\') || str_starts_with($cls, 'PayCryptoMe\\Primitives\\Internal\\')) {
        $fail("Internal object leaked into public result/view: {$cls}");
    }
    foreach (get_object_vars($node) as $prop => $val) {
        if (in_array($prop, ['clearsSensitivity', 'bindingSetId', 'targetsDigest', 'occurrenceCompositionMap'], true)) {
            $fail("Internal field leaked into public view: {$cls}::\${$prop}");
        }
        $assertNoInternalObjects($val);
    }
};

foreach ([$mainnetResult, $testnetResult, $assembly, $route, $swappedAssembly] as $publicObject) {
    $assertNoInternalObjects($publicObject);
}

fwrite(STDOUT, "[OK] Black-box consumer dist smoke passed (src={$expectedSrcDir}).\n");
PHP

if [[ -n "$offline_vendor" ]]; then
    if [[ ! -f "$offline_vendor/autoload.php" ]]; then
        echo "Offline vendor autoloader not found: $offline_vendor/autoload.php" >&2
        exit 1
    fi
    "$php_bin" -d error_reporting=E_ALL -d display_errors=stderr \
        "$consumer_dir/smoke.php" "$offline_vendor/autoload.php" "$dist_dir/src" --rebind-psr4
    exit 0
fi

export COMPOSER_HOME="${COMPOSER_HOME:-$work_tmp/composer-home}"
export COMPOSER_CACHE_DIR="${COMPOSER_CACHE_DIR:-$work_tmp/composer-cache}"
mkdir -p "$COMPOSER_HOME" "$COMPOSER_CACHE_DIR"

DIST_DIR="$dist_dir" "$php_bin" -r '
$json = [
    "name" => "paycrypto-me/primitives-consumer-smoke",
    "type" => "project",
    "minimum-stability" => "stable",
    "prefer-stable" => true,
    "repositories" => [
        [
            "type" => "path",
            "url" => getenv("DIST_DIR"),
            "options" => [
                "symlink" => false,
                "versions" => [
                    "paycrypto-me/primitives" => "0.1.0",
                ],
            ],
        ],
    ],
    "require" => [
        "paycrypto-me/primitives" => "0.1.0",
    ],
];
echo json_encode($json, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
' > "$consumer_dir/composer.json"

composer install --no-dev --no-interaction --prefer-dist --working-dir="$consumer_dir"

for forbidden in \
    "$consumer_dir/vendor/phpunit" \
    "$consumer_dir/vendor/phpstan" \
    "$consumer_dir/vendor/deptrac" \
    "$consumer_dir/vendor/friendsofphp" \
    "$consumer_dir/vendor/shipmonk" \
    "$consumer_dir/vendor/paycrypto-me/primitives/tests" \
    "$consumer_dir/vendor/paycrypto-me/primitives/scripts" \
    "$consumer_dir/vendor/paycrypto-me/primitives/tools" \
    "$consumer_dir/vendor/paycrypto-me/primitives/public-api-manifest.json"; do
    if [[ -e "$forbidden" ]]; then
        echo "Dev dependency or excluded directory leaked into --no-dev consumer install: $forbidden" >&2
        exit 1
    fi
done

"$php_bin" -d error_reporting=E_ALL -d display_errors=stderr \
    "$consumer_dir/smoke.php" \
    "$consumer_dir/vendor/autoload.php" \
    "$consumer_dir/vendor/paycrypto-me/primitives/src"
