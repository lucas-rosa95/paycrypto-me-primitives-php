<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;

interface Ripemd160
{
    /**
     * Computes a raw 20-byte binary RIPEMD-160 digest over arbitrary binary bytes.
     *
     * @return string Exact 20-byte raw binary RIPEMD-160 digest.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string;
}
