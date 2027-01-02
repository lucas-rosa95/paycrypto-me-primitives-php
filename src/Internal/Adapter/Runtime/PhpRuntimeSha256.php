<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Runtime;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Sha256;

/**
 * @internal
 */
final readonly class PhpRuntimeSha256 implements Sha256
{
    private bool $available;

    public function __construct()
    {
        $this->available = extension_loaded('hash') && in_array('sha256', hash_algos(), true);
    }

    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string {
        if (!$this->available) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }
        try {
            $digest = hash('sha256', $bytes, true);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }
        if (strlen($digest) !== 32) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return $digest;
    }
}
