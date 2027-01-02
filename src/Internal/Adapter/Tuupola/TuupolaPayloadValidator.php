<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Tuupola;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

/**
 * Pure post-condition validation and differential fault classification helpers for Tuupola Base58 responses.
 *
 * @internal
 */
final class TuupolaPayloadValidator
{
    private function __construct() {}

    public static function assertDecodedBody(
        int $firstByte,
        #[\SensitiveParameter]
        string $expectedPayload,
        #[\SensitiveParameter]
        mixed $body,
    ): void {
        if (
            $firstByte < 0
            || $firstByte > 255
            || !is_string($body)
            || chr($firstByte) . $body !== $expectedPayload
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }
    }

    public static function classifyDecodeRuntimeException(
        #[\SensitiveParameter]
        string $text,
        #[\SensitiveParameter]
        mixed $reencoded,
    ): FailureReason {
        if (!is_string($reencoded) || $reencoded === $text) {
            return FailureReason::PROVIDER_FAILURE;
        }

        return FailureReason::MALFORMED_INPUT;
    }

    public static function assertEncodedText(
        #[\SensitiveParameter]
        string $payload,
        #[\SensitiveParameter]
        mixed $text,
    ): string {
        if ($payload === '') {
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
}
