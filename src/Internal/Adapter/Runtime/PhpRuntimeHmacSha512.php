<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Runtime;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\HmacSha512;

/**
 * @internal
 */
final readonly class PhpRuntimeHmacSha512 implements HmacSha512
{
    private bool $available;

    public function __construct()
    {
        $this->available = extension_loaded('hash') && in_array('sha512', hash_hmac_algos(), true);
    }

    public function mac(
        #[\SensitiveParameter]
        string $key,
        #[\SensitiveParameter]
        string $data,
    ): string {
        if (!$this->available) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }
        try {
            $mac = hash_hmac('sha512', $data, $key, true);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }
        if (strlen($mac) !== 64) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return $mac;
    }
}
