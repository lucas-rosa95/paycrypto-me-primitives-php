<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;

interface Sha256
{
    /**
     * Computes a raw 32-byte binary SHA-256 digest over arbitrary binary bytes.
     *
     * @return string Exact 32-byte raw binary SHA-256 digest.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string;
}
