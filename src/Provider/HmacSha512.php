<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;

interface HmacSha512
{
    /**
     * Computes a raw 64-byte binary HMAC-SHA512 authentication code.
     *
     * @param string $key Raw binary MAC key bytes.
     * @param string $data Raw binary message bytes.
     * @return string Exact 64-byte raw binary HMAC-SHA512 digest.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function mac(
        #[\SensitiveParameter]
        string $key,
        #[\SensitiveParameter]
        string $data,
    ): string;
}
