<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Simplito;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

/**
 * Pure post-parse validation helpers for Simplito elliptic-php responses.
 *
 * @internal
 */
final class SimplitoPointValidator
{
    private function __construct() {}

    public static function assertValidationResult(mixed $validation): void
    {
        if (
            !is_array($validation)
            || !array_key_exists('result', $validation)
            || !is_bool($validation['result'])
            || $validation['result'] !== true
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }
    }

    public static function extractCanonicalPoint(
        #[\SensitiveParameter]
        string $expectedPoint,
        #[\SensitiveParameter]
        mixed $serialized,
        #[\SensitiveParameter]
        mixed $parsedPoint,
    ): string {
        if (
            !is_object($parsedPoint)
            || !is_string($serialized)
            || strlen($serialized) !== 66
            || !ctype_xdigit($serialized)
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        $canonical = hex2bin(strtolower($serialized));
        if (!is_string($canonical) || $canonical !== $expectedPoint) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return $canonical;
    }
}
