<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;

interface SegwitV0KeyHashEncoder
{
    /**
     * Encodes a witness version 0 key-hash program as a lowercase Bech32 (BIP173) address.
     *
     * @param string $hrp Lowercase Bech32 human-readable part (1..83 ASCII alphanumeric characters).
     * @param string $program Exact 20-byte raw binary witness v0 key-hash program.
     * @return string Lowercase Bech32 SegWit v0 address string.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function encode(
        string $hrp,
        #[\SensitiveParameter]
        string $program,
    ): string;
}
