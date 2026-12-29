<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Runtime;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Ripemd160;

/**
 * @internal
 */
final readonly class PhpRuntimeRipemd160 implements Ripemd160
{
    public function hash(
        #[\SensitiveParameter]
        mixed $bytes,
    ): string {
        if (!is_string($bytes)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if (!extension_loaded('hash') || !in_array('ripemd160', hash_algos(), true)) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }
        try {
            $digest = hash('ripemd160', $bytes, true);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }
        if (strlen($digest) !== 20) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return $digest;
    }
}
