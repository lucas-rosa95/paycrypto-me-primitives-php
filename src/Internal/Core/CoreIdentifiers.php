<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class CoreIdentifiers
{
    public const int MAX_IDENTIFIER_BYTES = 64;
    public const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    public static function validateIdentifier(
        #[\SensitiveParameter]
        mixed $value,
        string $detail = 'invalid-identifier',
    ): string {
        if (
            !is_string($value)
            || $value === ''
            || strlen($value) > self::MAX_IDENTIFIER_BYTES
            || preg_match(self::IDENTIFIER_PATTERN, $value) !== 1
        ) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, $detail);
        }

        return $value;
    }

    public static function validateNonEmptyString(
        #[\SensitiveParameter]
        mixed $value,
        CoreFailureReason $reason = CoreFailureReason::MALFORMED_INPUT,
        ?string $detail = null,
    ): string {
        if (!is_string($value) || $value === '') {
            throw new CoreException($reason, $detail);
        }

        return $value;
    }
}
