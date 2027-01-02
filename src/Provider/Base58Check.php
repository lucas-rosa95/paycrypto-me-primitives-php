<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;

interface Base58Check
{
    /**
     * Decodes and verifies a Bitcoin Base58Check string (1..160 ASCII characters)
     * into its raw binary payload (excluding the verified 4-byte checksum).
     *
     * @param string $text Base58Check-encoded ASCII string (1..160 characters).
     * @return string Verified raw binary payload bytes.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function decode(
        #[\SensitiveParameter]
        string $text,
    ): string;

    /**
     * Encodes a raw binary payload (1..78 bytes) into a Bitcoin Base58Check ASCII string.
     *
     * @param string $payload Raw binary payload (1..78 bytes).
     * @return string Base58Check-encoded ASCII string.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function encode(
        #[\SensitiveParameter]
        string $payload,
    ): string;
}
