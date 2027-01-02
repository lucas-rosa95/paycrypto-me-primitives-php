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
    private bool $available;

    public function __construct()
    {
        $this->available = extension_loaded('hash') && in_array('ripemd160', hash_algos(), true);
    }

    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string {
        if (!$this->available) {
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
