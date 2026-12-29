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
    public function mac(
        #[\SensitiveParameter]
        mixed $key,
        #[\SensitiveParameter]
        mixed $data,
    ): string {
        if (!is_string($key) || !is_string($data)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        if (!extension_loaded('hash') || !in_array('sha512', hash_hmac_algos(), true)) {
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
