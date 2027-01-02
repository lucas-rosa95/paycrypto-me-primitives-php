<?php

declare(strict_types=1);

use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Provider\Base58Check;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Provider\HmacSha512;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Ripemd160;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;
use PayCryptoMe\Primitives\Provider\Sha256;

$rootDir = dirname(__DIR__);
$autoloadPath = $rootDir . '/vendor/autoload.php';
if (!is_file($autoloadPath)) {
    fwrite(STDERR, "Autoloader not found: {$autoloadPath}\n");
    exit(2);
}

$opcacheCli = ini_get('opcache.enable_cli');
if ($opcacheCli !== false && $opcacheCli !== '' && $opcacheCli !== '0' && strtolower($opcacheCli) !== 'off') {
    fwrite(
        STDERR,
        "[NOTE] opcache.enable_cli={$opcacheCli}; pass -d opcache.enable_cli=0 for uncached cold-setup baseline.\n",
    );
}

require_once $autoloadPath;

$doubles = BitcoinProviders::explicit(
    new class implements Sha256 {
        public function hash(
            #[\SensitiveParameter]
            string $bytes,
        ): string {
            return str_repeat("\x00", 32);
        }
    },
    new class implements Ripemd160 {
        public function hash(
            #[\SensitiveParameter]
            string $bytes,
        ): string {
            return str_repeat("\x00", 20);
        }
    },
    new class implements HmacSha512 {
        public function mac(
            #[\SensitiveParameter]
            string $key,
            #[\SensitiveParameter]
            string $data,
        ): string {
            return str_repeat("\x00", 64);
        }
    },
    new class implements Secp256k1PointOperations {
        public function admit(
            #[\SensitiveParameter]
            string $compressedPublicKey,
        ): string {
            return "\x02" . str_repeat("\x01", 32);
        }

        public function addScalar(
            #[\SensitiveParameter]
            string $compressedPublicKey,
            #[\SensitiveParameter]
            string $tweak,
        ): PointAdditionOutcome {
            return PointAdditionOutcome::finite("\x02" . str_repeat("\x01", 32));
        }
    },
    new class implements Base58Check {
        public function decode(
            #[\SensitiveParameter]
            string $text,
        ): string {
            return str_repeat("\x00", 78);
        }

        public function encode(
            #[\SensitiveParameter]
            string $payload,
        ): string {
            return '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
        }
    },
);

// Warm autoloading once before sampling.
$warm = DerivePublicAddress::withProviders($doubles);
unset($warm);
gc_collect_cycles();

$budgetBytes = 131072;
$sampleCount = 200;
$maxRetainedBytes = 0;
$maxPeakBytes = 0;
$retainedCrossings = 0;
$peakCrossings = 0;

for ($sample = 0; $sample < $sampleCount; $sample++) {
    gc_collect_cycles();
    $before = memory_get_usage(false);
    memory_reset_peak_usage();
    $instance = DerivePublicAddress::withProviders($doubles);
    $after = memory_get_usage(false);
    $peak = memory_get_peak_usage(false);
    unset($instance);

    $retainedDelta = $after - $before;
    $peakDelta = $peak - $before;

    if ($retainedDelta > $maxRetainedBytes) {
        $maxRetainedBytes = $retainedDelta;
    }
    if ($peakDelta > $maxPeakBytes) {
        $maxPeakBytes = $peakDelta;
    }
    if ($retainedDelta >= $budgetBytes) {
        $retainedCrossings++;
    }
    if ($peakDelta >= $budgetBytes) {
        $peakCrossings++;
    }
}

$maxRetainedKiB = number_format($maxRetainedBytes / 1024, 2);
$maxPeakKiB = number_format($maxPeakBytes / 1024, 2);

if ($retainedCrossings > 0 || $peakCrossings > 0) {
    fwrite(
        STDERR,
        "[FAIL] Cold setup memory budget (< {$budgetBytes} B) exceeded across {$sampleCount} samples: "
        . "max_retained={$maxRetainedBytes} B ({$maxRetainedKiB} KiB, crossings={$retainedCrossings}), "
        . "max_peak={$maxPeakBytes} B ({$maxPeakKiB} KiB, crossings={$peakCrossings}).\n",
    );
    exit(1);
}

fwrite(
    STDOUT,
    "[OK] Cold setup memory budget passed ({$sampleCount} samples, 0 crossings of {$budgetBytes} B): "
    . "max_retained={$maxRetainedBytes} B ({$maxRetainedKiB} KiB), "
    . "max_peak={$maxPeakBytes} B ({$maxPeakKiB} KiB).\n",
);
exit(0);
