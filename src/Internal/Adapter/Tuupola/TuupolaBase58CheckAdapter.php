<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Tuupola;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Base58Check;

/**
 * Exact Issue #50 + M04 Tuupola Base58 2.2.0 PhpEncoder adapter obligations:
 * - Uses Tuupola\Base58 (PhpEncoder, never GmpEncoder due to all-'1' checksum bypass)
 * - Enforces 1..160B decode / 1..78B encode bounds and >= 5B raw checked envelope
 * - Applies exact M04 differential re-encode rule on checked-decode RuntimeException
 *   to distinguish bad checksum (MALFORMED_INPUT) from provider fault on self-consistent text (PROVIDER_FAILURE)
 * - Policy P3 fresh rethrow prevents raw non-UTF-8 vendor InvalidArgumentException echo
 *
 * @internal
 */
final class TuupolaBase58CheckAdapter implements Base58Check
{
    private ?\Tuupola\Base58 $rawBase58 = null;

    public function __construct(
        private readonly ?\Closure $checkedDecodeOverride = null,
        private readonly ?\Closure $encodeOverride = null,
    ) {}

    public static function assertAvailable(): void
    {
        if (
            !extension_loaded('hash')
            || !in_array('sha256', hash_algos(), true)
            || !class_exists(\Tuupola\Base58::class)
            || !class_exists(\Tuupola\Base58\PhpEncoder::class)
        ) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }
    }

    public function decode(
        #[\SensitiveParameter]
        mixed $text,
    ): string {
        if (!is_string($text) || $text === '' || strlen($text) > 160) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        self::assertAvailable();

        $rawBase58 = $this->rawBase58();

        try {
            $raw = $rawBase58->decode($text);
        } catch (\InvalidArgumentException) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        if (strlen($raw) < 5) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $first = ord($raw[0]);
        $payload = substr($raw, 0, -4);

        try {
            $checked = new \Tuupola\Base58\PhpEncoder([
                'characters' => \Tuupola\Base58::BITCOIN,
                'check' => true,
                'version' => $first,
            ]);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        try {
            $body = $this->checkedDecodeOverride !== null
                ? ($this->checkedDecodeOverride)($text)
                : $checked->decode($text);
        } catch (\RuntimeException) {
            try {
                $reencoded = $checked->encode(substr($payload, 1));
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            throw new PrimitivesException(
                $reencoded === $text ? FailureReason::PROVIDER_FAILURE : FailureReason::MALFORMED_INPUT,
            );
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        if (!is_string($body) || chr($first) . $body !== $payload) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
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
        self::assertAvailable();

        try {
            $checked = new \Tuupola\Base58\PhpEncoder([
                'characters' => \Tuupola\Base58::BITCOIN,
                'check' => true,
                'version' => ord($payload[0]),
            ]);
            $text = $this->encodeOverride !== null
                ? ($this->encodeOverride)($payload)
                : $checked->encode(substr($payload, 1));
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        $rawLen = strlen($payload) + 4;
        $maxLen = (int) ceil($rawLen * log(256) / log(58));
        if (
            !is_string($text)
            || strlen($text) < $rawLen
            || strlen($text) > $maxLen
            || preg_match('/\A[1-9A-HJ-NP-Za-km-z]+\z/', $text) !== 1
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return $text;
    }

    private function rawBase58(): \Tuupola\Base58
    {
        if ($this->rawBase58 === null) {
            try {
                $this->rawBase58 = new \Tuupola\Base58([
                    'characters' => \Tuupola\Base58::BITCOIN,
                    'encoder' => new \Tuupola\Base58\PhpEncoder(['characters' => \Tuupola\Base58::BITCOIN]),
                ]);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
        }

        return $this->rawBase58;
    }
}
