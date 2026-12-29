<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Base58Check;

final readonly class GmpBase58CheckAdapter implements Base58Check
{
    private const string ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

    public function decode(
        #[\SensitiveParameter]
        mixed $text,
    ): string {
        if (
            !is_string($text)
            || $text === ''
            || strlen($text) > 160
            || preg_match('/\A[1-9A-HJ-NP-Za-km-z]+\z/', $text) !== 1
        ) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $len = strlen($text);
        $leadingOnes = 0;
        while ($leadingOnes < $len && $text[$leadingOnes] === '1') {
            ++$leadingOnes;
        }

        $num = gmp_init(0, 10);
        for ($i = $leadingOnes; $i < $len; ++$i) {
            $pos = strpos(self::ALPHABET, $text[$i]);
            if ($pos === false) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            $num = gmp_add(gmp_mul($num, 58), $pos);
        }

        $decodedBytes = gmp_cmp($num, 0) === 0
            ? ''
            : gmp_export($num, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN);

        $raw = str_repeat("\x00", $leadingOnes) . $decodedBytes;
        if (strlen($raw) < 5) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $payload = substr($raw, 0, -4);
        $checksum = substr($raw, -4);
        $expectedChecksum = substr(hash('sha256', hash('sha256', $payload, true), true), 0, 4);

        if (!hash_equals($expectedChecksum, $checksum)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return $payload;
    }

    public function encode(
        #[\SensitiveParameter]
        mixed $payload,
    ): string {
        if (!is_string($payload) || $payload === '' || strlen($payload) > 78) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $checksum = substr(hash('sha256', hash('sha256', $payload, true), true), 0, 4);
        $raw = $payload . $checksum;
        $rawLen = strlen($raw);

        $leadingZeros = 0;
        while ($leadingZeros < $rawLen && $raw[$leadingZeros] === "\x00") {
            ++$leadingZeros;
        }

        $num = gmp_import($raw, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN);

        $encoded = '';
        while (gmp_cmp($num, 0) > 0) {
            $qr = gmp_div_qr($num, 58);
            $q = $qr[0] ?? null;
            $rem = $qr[1] ?? null;
            if (!$q instanceof \GMP || !$rem instanceof \GMP) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            $num = $q;
            $encoded = self::ALPHABET[gmp_intval($rem)] . $encoded;
        }

        return str_repeat('1', $leadingZeros) . $encoded;
    }
}
