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
    private readonly bool $available;

    public function __construct()
    {
        $this->available = extension_loaded('hash')
            && in_array('sha256', hash_algos(), true)
            && class_exists(\Tuupola\Base58::class)
            && class_exists(\Tuupola\Base58\PhpEncoder::class);
    }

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
        string $text,
    ): string {
        if ($text === '' || strlen($text) > 160) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if (!$this->available) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }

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
            $body = $checked->decode($text);
        } catch (\RuntimeException) {
            try {
                $reencoded = $checked->encode(substr($payload, 1));
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            throw new PrimitivesException(
                TuupolaPayloadValidator::classifyDecodeRuntimeException($text, $reencoded),
            );
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        TuupolaPayloadValidator::assertDecodedBody($first, $payload, $body);

        return $payload;
    }

    public function encode(
        #[\SensitiveParameter]
        string $payload,
    ): string {
        if ($payload === '' || strlen($payload) > 78) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if (!$this->available) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }

        try {
            $checked = new \Tuupola\Base58\PhpEncoder([
                'characters' => \Tuupola\Base58::BITCOIN,
                'check' => true,
                'version' => ord($payload[0]),
            ]);
            $text = $checked->encode(substr($payload, 1));
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return TuupolaPayloadValidator::assertEncodedText($payload, $text);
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
