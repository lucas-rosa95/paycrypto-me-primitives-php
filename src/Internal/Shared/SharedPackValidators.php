<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;

/**
 * @internal
 */
final class SharedPackValidators
{
    private function __construct() {}

    public static function hexByte(
        #[\SensitiveParameter]
        mixed $raw,
    ): string {
        if (!is_string($raw) || preg_match('/\A[0-9a-f]{2}\z/', $raw) !== 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hex-byte');
        }
        $bin = hex2bin($raw);
        if (!is_string($bin) || strlen($bin) !== 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hex-byte');
        }

        return $bin;
    }

    public static function hrpString(
        #[\SensitiveParameter]
        mixed $raw,
    ): string {
        if (!is_string($raw) || preg_match('/\A[a-z0-9]{1,83}\z/', $raw) !== 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hrp');
        }

        return $raw;
    }

    /** @return array{publicVersion: string} */
    public static function bip32PolicyMeta(
        string $policy,
        #[\SensitiveParameter]
        mixed $raw,
    ): array {
        if (
            $policy === ''
            || !is_array($raw)
            || !isset($raw['publicVersion'])
            || !is_string($raw['publicVersion'])
            || preg_match('/\A[0-9a-f]{8}\z/', $raw['publicVersion']) !== 1
        ) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-public-version');
        }

        return ['publicVersion' => $raw['publicVersion']];
    }

    public static function bytes32(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): string {
        return (is_string($val) && $port !== '' && strlen($val) === 32)
            ? $val
            : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes20(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): string {
        return (is_string($val) && $port !== '' && strlen($val) === 20)
            ? $val
            : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes21(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): string {
        return (is_string($val) && $port !== '' && strlen($val) === 21)
            ? $val
            : throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
    }

    public static function bytes22(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): string {
        return (is_string($val) && $port !== '' && strlen($val) === 22)
            ? $val
            : throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
    }

    public static function nonEmptyString(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): string {
        return (is_string($val) && $port !== '' && $val !== '')
            ? $val
            : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function extendedNode(
        string $port,
        #[\SensitiveParameter]
        mixed $val,
    ): ExtendedPublicNode {
        return ($val instanceof ExtendedPublicNode && $port !== '')
            ? $val
            : throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
    }
}
