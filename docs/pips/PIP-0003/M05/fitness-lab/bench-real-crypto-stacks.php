<?php
declare(strict_types=1);

// Reproducible offline REAL-CRYPTO head-to-head benchmark comparing:
//   1. bitwasp-monolith     : bitwasp/bitcoin v1.1.0 reference installation (mounted :ro)
//   2. bare-paragonie-bw    : Zero-engine raw PHP calls over paragonie/ecc 2.6.0 + tuupola/base58 2.2.0 + bitwasp/bech32 0.0.1
//   3. cand-a-paragonie-bw  : Candidate A Core + real paragonie/ecc 2.6.0 + tuupola/base58 2.2.0 + bitwasp/bech32 0.0.1
//   4. cand-b-paragonie-bw  : Candidate B Lean + real paragonie/ecc 2.6.0 + tuupola/base58 2.2.0 + bitwasp/bech32 0.0.1
//   5. cand-a-simplito-cj   : Candidate A Core + real simplito/elliptic-php 1.0.12 + tuupola/base58 2.2.0 + cjpgdk/bech32 0.1.2
//   6. cand-a-paragonie-crd : Candidate A Core + real paragonie/ecc 2.6.0 + tuupola/base58 2.2.0 + cardano-php/bech32 1.1.0
//
// Research/evidence harness only. Zero vendor files are committed to the repository; install pinned M05 graphs
// from docs/pips/PIP-0003/M05/graphs/*/composer.{json,lock} into an isolated /tmp directory and run offline
// (--network=none, :ro, -d opcache.enable_cli=0).
//
// Usage: php bench-real-crypto-stacks.php <mode> <vendor_autoload_path> [iterations=15]

$mode = $argv[1] ?? '';
$autoload = $argv[2] ?? '';
$iters = (int) ($argv[3] ?? 15);
if ($mode === '' || $autoload === '' || !is_file($autoload) || $iters < 1) {
    fwrite(STDERR, "Usage: php bench-real-crypto-stacks.php <mode> <vendor_autoload_path> [iterations]\n");
    exit(2);
}

$diagCount = 0;
set_error_handler(static function (int $severity, string $msg) use (&$diagCount): bool {
    ++$diagCount;
    return true;
});

$tBoot0 = hrtime(true);
require $autoload;

const XPUB_P2PKH = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
const ZPUB_P2WPKH = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
const EXPECTED_BIP84_ADDR_0_0 = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';

/**
 * @param list<int> $samplesNs
 * @return array{median_ms: float, p95_ms: float, avg_ms: float}
 */
function statsMs(array $samplesNs): array
{
    sort($samplesNs);
    $n = count($samplesNs);
    $med = $samplesNs[(int) floor($n / 2)] / 1_000_000.0;
    $p95 = $samplesNs[(int) min($n - 1, floor($n * 0.95))] / 1_000_000.0;
    $avg = (array_sum($samplesNs) / $n) / 1_000_000.0;
    return [
        'median_ms' => round($med, 3),
        'p95_ms' => round($p95, 3),
        'avg_ms' => round($avg, 3),
    ];
}

if ($mode === 'bitwasp-monolith') {
    $factory = new \BitWasp\Bitcoin\Key\Factory\HierarchicalKeyFactory();
    $network = \BitWasp\Bitcoin\Network\NetworkFactory::bitcoin();
    $scripts = \BitWasp\Bitcoin\Script\ScriptFactory::scriptPubKey();
    $creator = new \BitWasp\Bitcoin\Address\AddressCreator();

    $rawZ = \BitWasp\Bitcoin\Base58::decodeCheck(ZPUB_P2WPKH);
    $zAsXpub = \BitWasp\Bitcoin\Base58::encodeCheck(
        \BitWasp\Buffertools\Buffer::hex($network->getHDPubByte() . substr($rawZ->getHex(), 8))
    );

    $deriveBw = static function (string $extKey, string $path, string $policy) use ($factory, $network, $scripts, $creator): string {
        $key = $factory->fromExtended($extKey, $network)->derivePath($path);
        $hash = $key->getPublicKey()->getPubKeyHash();
        return match ($policy) {
            'p2pkh' => $creator->fromOutputScript($scripts->payToPubKeyHash($hash))->getAddress($network),
            'p2sh-p2wpkh' => $creator->fromOutputScript($scripts->payToScriptHash($scripts->witnessKeyHash($hash)->getScriptHash()))->getAddress($network),
            'p2wpkh' => (new \BitWasp\Bitcoin\Address\SegwitAddress(\BitWasp\Bitcoin\Script\WitnessProgram::v0($hash)))->getAddress($network),
        };
    };

    $aP2pkh = $deriveBw(XPUB_P2PKH, '0/0', 'p2pkh');
    $aP2sh = $deriveBw($zAsXpub, '0/0', 'p2sh-p2wpkh');
    $aP2wpkh = $deriveBw($zAsXpub, '0/0', 'p2wpkh');
    $coldMs = round((hrtime(true) - $tBoot0) / 1_000_000.0, 2);
    $coldPeakB = memory_get_peak_usage();
    $includedFiles = count(get_included_files());

    if ($aP2wpkh !== EXPECTED_BIP84_ADDR_0_0) {
        throw new \RuntimeException("BitWasp BIP84 mismatch: $aP2wpkh");
    }

    $timings = ['p2pkh' => [], 'p2sh-p2wpkh' => [], 'p2wpkh' => []];
    for ($i = 0; $i < $iters; ++$i) {
        $p = '0/' . $i;
        $t0 = hrtime(true); $deriveBw(XPUB_P2PKH, $p, 'p2pkh'); $timings['p2pkh'][] = hrtime(true) - $t0;
        $t0 = hrtime(true); $deriveBw($zAsXpub, $p, 'p2sh-p2wpkh'); $timings['p2sh-p2wpkh'][] = hrtime(true) - $t0;
        $t0 = hrtime(true); $deriveBw($zAsXpub, $p, 'p2wpkh'); $timings['p2wpkh'][] = hrtime(true) - $t0;
    }

    echo json_encode([
        'mode' => $mode,
        'php' => PHP_VERSION,
        'diagnostics' => $diagCount,
        'included_files' => $includedFiles,
        'cold_total_ms' => $coldMs,
        'cold_process_peak_kib' => round($coldPeakB / 1024, 1),
        'warm_setup_us' => null,
        'warm_setup_peak_kib' => null,
        'addresses_0_0' => ['p2pkh' => $aP2pkh, 'p2sh-p2wpkh' => $aP2sh, 'p2wpkh' => $aP2wpkh],
        'derivation_2hop' => [
            'p2pkh' => statsMs($timings['p2pkh']),
            'p2sh-p2wpkh' => statsMs($timings['p2sh-p2wpkh']),
            'p2wpkh' => statsMs($timings['p2wpkh']),
        ],
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(0);
}

final class RealBase58Tuupola
{
    public string $label = 'real:tuupola/base58:2.2.0';
    private \Tuupola\Base58\PhpEncoder $rawEnc;
    /** @var array<int, \Tuupola\Base58\PhpEncoder> */
    private array $checkedCache = [];

    public function __construct()
    {
        $this->rawEnc = new \Tuupola\Base58\PhpEncoder(['characters' => \Tuupola\Base58::BITCOIN]);
    }

    private function checked(int $ver): \Tuupola\Base58\PhpEncoder
    {
        return $this->checkedCache[$ver] ??= new \Tuupola\Base58\PhpEncoder([
            'characters' => \Tuupola\Base58::BITCOIN,
            'check' => true,
            'version' => $ver,
        ]);
    }

    public function decode(#[\SensitiveParameter] string $text): string
    {
        $raw = $this->rawEnc->decode($text);
        if (!is_string($raw) || strlen($raw) < 5) {
            throw new \RuntimeException('bad-b58');
        }
        $first = ord($raw[0]);
        $body = $this->checked($first)->decode($text);
        return chr($first) . $body;
    }

    public function encode(string $payload): string
    {
        return $this->checked(ord($payload[0]))->encode(substr($payload, 1));
    }
}

final class RealParagonieEcc
{
    public string $label = 'real:paragonie/ecc:2.6.0';
    private \Mdanter\Ecc\Primitives\GeneratorPoint $gen;
    private \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer $ser;

    public function __construct()
    {
        $math = new \Mdanter\Ecc\Math\GmpMath();
        $this->gen = (new \Mdanter\Ecc\Curves\SecgCurve($math))->generator256k1(null, false);
        $this->ser = new \Mdanter\Ecc\Serializer\Point\CompressedPointSerializer($math);
    }

    public function admit(#[\SensitiveParameter] string $compressed): string
    {
        $pt = $this->ser->unserialize($this->gen->getCurve(), bin2hex($compressed));
        return hex2bin($this->ser->serialize($pt));
    }

    public function tweakBytes(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): ?string
    {
        $pt = $this->ser->unserialize($this->gen->getCurve(), bin2hex($compressed));
        $sum = $pt->add($this->gen->mul(gmp_init(bin2hex($tweak), 16)));
        return $sum->isInfinity() ? null : hex2bin($this->ser->serialize($sum));
    }
}

final class RealSimplitoEcc
{
    public string $label = 'real:simplito/elliptic-php:1.0.12';
    private \Elliptic\EC $curve;

    public function __construct()
    {
        $this->curve = new \Elliptic\EC('secp256k1');
    }

    public function admit(#[\SensitiveParameter] string $compressed): string
    {
        $key = $this->curve->keyFromPublic(bin2hex($compressed), 'hex');
        $v = $key->validate();
        if (!($v['result'] ?? false)) {
            throw new \RuntimeException('invalid-point');
        }
        return hex2bin($key->getPublic(true, 'hex'));
    }

    public function tweakBytes(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): ?string
    {
        $pt = $this->curve->keyFromPublic(bin2hex($compressed), 'hex')->getPublic();
        $sum = $pt->add($this->curve->g->mul(new \BN\BN(bin2hex($tweak), 16)));
        return $sum->isInfinity() ? null : hex2bin($sum->encode('hex', true));
    }
}

$realB58 = new RealBase58Tuupola();
$rawZBytes = $realB58->decode(ZPUB_P2WPKH);
$ypubP2sh = $realB58->encode("\x04\x9d\x7c\xb2" . substr($rawZBytes, 4));

if ($mode === 'bare-paragonie-bw') {
    $ecc = new RealParagonieEcc();
    $deriveBare = static function (string $extKey, array $path, string $policy) use ($realB58, $ecc): string {
        $raw = $realB58->decode($extKey);
        $cc = substr($raw, 13, 32);
        $pub = $ecc->admit(substr($raw, 45, 33));
        foreach ($path as $idx) {
            $hmac = hash_hmac('sha512', $pub . pack('N', $idx), $cc, true);
            $pub = $ecc->tweakBytes($pub, substr($hmac, 0, 32));
            $cc = substr($hmac, 32, 32);
        }
        $h160 = hash('ripemd160', hash('sha256', $pub, true), true);
        return match ($policy) {
            'p2pkh' => $realB58->encode("\x00" . $h160),
            'p2sh-p2wpkh' => $realB58->encode("\x05" . hash('ripemd160', hash('sha256', "\x00\x14" . $h160, true), true)),
            'p2wpkh' => \BitWasp\Bech32\encodeSegwit('bc', 0, $h160),
        };
    };

    $aP2pkh = $deriveBare(XPUB_P2PKH, [0, 0], 'p2pkh');
    $aP2sh = $deriveBare($ypubP2sh, [0, 0], 'p2sh-p2wpkh');
    $aP2wpkh = $deriveBare(ZPUB_P2WPKH, [0, 0], 'p2wpkh');
    $coldMs = round((hrtime(true) - $tBoot0) / 1_000_000.0, 2);
    $coldPeakB = memory_get_peak_usage();
    $includedFiles = count(get_included_files());

    if ($aP2wpkh !== EXPECTED_BIP84_ADDR_0_0) {
        throw new \RuntimeException("Bare BIP84 mismatch: $aP2wpkh");
    }

    $timings = ['p2pkh' => [], 'p2sh-p2wpkh' => [], 'p2wpkh' => []];
    for ($i = 0; $i < $iters; ++$i) {
        $p = [0, $i];
        $t0 = hrtime(true); $deriveBare(XPUB_P2PKH, $p, 'p2pkh'); $timings['p2pkh'][] = hrtime(true) - $t0;
        $t0 = hrtime(true); $deriveBare($ypubP2sh, $p, 'p2sh-p2wpkh'); $timings['p2sh-p2wpkh'][] = hrtime(true) - $t0;
        $t0 = hrtime(true); $deriveBare(ZPUB_P2WPKH, $p, 'p2wpkh'); $timings['p2wpkh'][] = hrtime(true) - $t0;
    }

    echo json_encode([
        'mode' => $mode,
        'php' => PHP_VERSION,
        'diagnostics' => $diagCount,
        'included_files' => $includedFiles,
        'cold_total_ms' => $coldMs,
        'cold_process_peak_kib' => round($coldPeakB / 1024, 1),
        'warm_setup_us' => 0.0,
        'warm_setup_peak_kib' => 0.0,
        'addresses_0_0' => ['p2pkh' => $aP2pkh, 'p2sh-p2wpkh' => $aP2sh, 'p2wpkh' => $aP2wpkh],
        'derivation_2hop' => [
            'p2pkh' => statsMs($timings['p2pkh']),
            'p2sh-p2wpkh' => statsMs($timings['p2sh-p2wpkh']),
            'p2wpkh' => statsMs($timings['p2wpkh']),
        ],
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(0);
}

require_once __DIR__ . '/protocol-core-candidate-a.php';
require_once __DIR__ . '/protocol-packs-fitness.php';
if (str_starts_with($mode, 'cand-b-')) {
    require_once __DIR__ . '/candidate-b-minimal-seams.php';
}

$shaReal = new class implements \PayCryptoMe\FitnessLab\Packs\Sha256Provider {
    public string $label = 'real:php-ext-hash:sha256';
    public function hash(#[\SensitiveParameter] string $bytes): string { return hash('sha256', $bytes, true); }
};
$ripeReal = new class implements \PayCryptoMe\FitnessLab\Packs\Ripemd160Provider {
    public string $label = 'real:php-ext-hash:ripemd160';
    public function hash(#[\SensitiveParameter] string $bytes): string { return hash('ripemd160', $bytes, true); }
};
$hmacReal = new class implements \PayCryptoMe\FitnessLab\Packs\HmacSha512Provider {
    public string $label = 'real:php-ext-hash:hmac-sha512';
    public function mac(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $data): string { return hash_hmac('sha512', $data, $key, true); }
};
$b58Adapter = new class($realB58) implements \PayCryptoMe\FitnessLab\Packs\Base58CheckProvider {
    public string $label = 'real:tuupola/base58:2.2.0';
    public function __construct(private RealBase58Tuupola $inner) {}
    public function decode(#[\SensitiveParameter] string $text): string { return $this->inner->decode($text); }
    public function encode(string $payload): string { return $this->inner->encode($payload); }
};

$eccImpl = str_contains($mode, 'simplito') ? new RealSimplitoEcc() : new RealParagonieEcc();
$eccAdapter = new class($eccImpl) implements \PayCryptoMe\FitnessLab\Packs\Secp256k1PointProvider {
    public string $label;
    public function __construct(private RealParagonieEcc|RealSimplitoEcc $inner) { $this->label = $inner->label; }
    public function admit(#[\SensitiveParameter] string $compressed): string { return $this->inner->admit($compressed); }
    public function addScalarOutcome(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): \PayCryptoMe\FitnessLab\Packs\PointAdditionOutcome {
        $res = $this->inner->tweakBytes($compressed, $tweak);
        return $res === null
            ? \PayCryptoMe\FitnessLab\Packs\PointAdditionOutcome::confirmedInfinity()
            : \PayCryptoMe\FitnessLab\Packs\PointAdditionOutcome::finite($res);
    }
    public function tweakXOnlyOutcome(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): \PayCryptoMe\FitnessLab\Packs\XOnlyPointOutcome {
        throw new \BadMethodCallException('not used in M07');
    }
};

$bechAdapter = match (true) {
    str_ends_with($mode, '-bw') => new class implements \PayCryptoMe\FitnessLab\Packs\SegwitV0EncoderProvider {
        public string $label = 'real:bitwasp/bech32:0.0.1';
        public function encode(string $hrp, string $program20): string { return \BitWasp\Bech32\encodeSegwit($hrp, 0, $program20); }
    },
    str_ends_with($mode, '-cj') => new class implements \PayCryptoMe\FitnessLab\Packs\SegwitV0EncoderProvider {
        public string $label = 'real:cjpgdk/bech32:0.1.2';
        public function encode(string $hrp, string $program20): string {
            $addr = null;
            if (!\Bech32\Bech32::encodeSegWit($program20, $hrp, 0, $addr) || !is_string($addr)) {
                throw new \RuntimeException('cjpgdk-fail');
            }
            return $addr;
        }
    },
    str_ends_with($mode, '-crd') => new class implements \PayCryptoMe\FitnessLab\Packs\SegwitV0EncoderProvider {
        public string $label = 'real:cardano-php/bech32:1.1.0';
        public function encode(string $hrp, string $program20): string {
            $words = \CardanoPhp\Bech32\Bech32::hexToByteArray(bin2hex($program20));
            return \CardanoPhp\Bech32\Bech32::encode($hrp, array_merge([0], $words));
        }
    },
    default => throw new \InvalidArgumentException("Unknown mode $mode"),
};

if (str_starts_with($mode, 'cand-a-')) {
    $wiring = \PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring::fromMap([
        'sha256' => $shaReal,
        'ripemd160' => $ripeReal,
        'hmac-sha512' => $hmacReal,
        'secp256k1-point-ops' => $eccAdapter,
        'base58check' => $b58Adapter,
        'segwit-v0-keyhash-encoder' => $bechAdapter,
    ], \PayCryptoMe\FitnessLab\Packs\BITCOIN_M07_REQUIRED_CONTRACTS);

    $pack = \PayCryptoMe\FitnessLab\Packs\buildBitcoinM07Pack();
    $asm = \PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly::fromPack($pack, $wiring);
    $aP2pkh = $asm->execute('mainnet', 'p2pkh', ['extendedPublicKey' => XPUB_P2PKH, 'relativePath' => [0, 0]])->address;
    $aP2sh = $asm->execute('mainnet', 'p2sh-p2wpkh', ['extendedPublicKey' => $ypubP2sh, 'relativePath' => [0, 0]])->address;
    $aP2wpkh = $asm->execute('mainnet', 'p2wpkh', ['extendedPublicKey' => ZPUB_P2WPKH, 'relativePath' => [0, 0]])->address;

    $coldMs = round((hrtime(true) - $tBoot0) / 1_000_000.0, 2);
    $coldPeakB = memory_get_peak_usage();
    $includedFiles = count(get_included_files());

    gc_collect_cycles();
    memory_reset_peak_usage();
    $p0 = memory_get_peak_usage();
    $t0 = hrtime(true);
    $asmWarm = \PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly::fromPack($pack, $wiring);
    $warmUs = round((hrtime(true) - $t0) / 1000.0, 2);
    $warmPeakB = memory_get_peak_usage() - $p0;

    $derive = static fn (string $k, array $p, string $pol): string =>
        $asmWarm->execute('mainnet', $pol, ['extendedPublicKey' => $k, 'relativePath' => $p])->address;
} else {
    $wiring = \PayCryptoMe\FitnessLab\CandidateB\BitcoinProviderWiring::forM07(
        $shaReal, $ripeReal, $hmacReal, $eccAdapter, $b58Adapter, $bechAdapter,
    );
    $mainnet = \PayCryptoMe\FitnessLab\CandidateB\BitcoinNetworkDefinitions::shippedM07()->resolve('mainnet');
    $asm = \PayCryptoMe\FitnessLab\CandidateB\BitcoinPublicAddressAssembly::buildM07($wiring);
    $aP2pkh = $asm->derivePublic(XPUB_P2PKH, [0, 0], $mainnet, 'p2pkh')->address;
    $aP2sh = $asm->derivePublic($ypubP2sh, [0, 0], $mainnet, 'p2sh-p2wpkh')->address;
    $aP2wpkh = $asm->derivePublic(ZPUB_P2WPKH, [0, 0], $mainnet, 'p2wpkh')->address;

    $coldMs = round((hrtime(true) - $tBoot0) / 1_000_000.0, 2);
    $coldPeakB = memory_get_peak_usage();
    $includedFiles = count(get_included_files());

    gc_collect_cycles();
    memory_reset_peak_usage();
    $p0 = memory_get_peak_usage();
    $t0 = hrtime(true);
    $asmWarm = \PayCryptoMe\FitnessLab\CandidateB\BitcoinPublicAddressAssembly::buildM07($wiring);
    $warmUs = round((hrtime(true) - $t0) / 1000.0, 2);
    $warmPeakB = memory_get_peak_usage() - $p0;

    $derive = static fn (string $k, array $p, string $pol): string =>
        $asmWarm->derivePublic($k, $p, $mainnet, $pol)->address;
}

if ($aP2wpkh !== EXPECTED_BIP84_ADDR_0_0) {
    throw new \RuntimeException("$mode BIP84 mismatch: $aP2wpkh");
}

$timings = ['p2pkh' => [], 'p2sh-p2wpkh' => [], 'p2wpkh' => []];
for ($i = 0; $i < $iters; ++$i) {
    $p = [0, $i];
    $t0 = hrtime(true); $derive(XPUB_P2PKH, $p, 'p2pkh'); $timings['p2pkh'][] = hrtime(true) - $t0;
    $t0 = hrtime(true); $derive($ypubP2sh, $p, 'p2sh-p2wpkh'); $timings['p2sh-p2wpkh'][] = hrtime(true) - $t0;
    $t0 = hrtime(true); $derive(ZPUB_P2WPKH, $p, 'p2wpkh'); $timings['p2wpkh'][] = hrtime(true) - $t0;
}

echo json_encode([
    'mode' => $mode,
    'php' => PHP_VERSION,
    'diagnostics' => $diagCount,
    'included_files' => $includedFiles,
    'cold_total_ms' => $coldMs,
    'cold_process_peak_kib' => round($coldPeakB / 1024, 1),
    'warm_setup_us' => $warmUs,
    'warm_setup_peak_kib' => round($warmPeakB / 1024, 1),
    'addresses_0_0' => ['p2pkh' => $aP2pkh, 'p2sh-p2wpkh' => $aP2sh, 'p2wpkh' => $aP2wpkh],
    'derivation_2hop' => [
        'p2pkh' => statsMs($timings['p2pkh']),
        'p2sh-p2wpkh' => statsMs($timings['p2sh-p2wpkh']),
        'p2wpkh' => statsMs($timings['p2wpkh']),
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
