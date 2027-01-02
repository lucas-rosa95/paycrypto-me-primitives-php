<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;

interface Secp256k1PointOperations
{
    /**
     * Validates and canonically admits a 33-byte compressed secp256k1 public key
     * (0x02 or 0x03 prefix, 0 < x < field prime p, on-curve finite point).
     *
     * @param string $compressedPublicKey Exact 33-byte compressed SEC1 public key (0x02/0x03 prefix).
     * @return string Canonical 33-byte compressed SEC1 public key matching the input point.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function admit(
        #[\SensitiveParameter]
        string $compressedPublicKey,
    ): string;

    /**
     * Computes P + tweak*G on secp256k1 for a validated 33-byte compressed public key
     * and a 32-byte unsigned big-endian scalar tweak (0 <= tweak < curve order n).
     *
     * @param string $compressedPublicKey Exact 33-byte compressed SEC1 public key (0x02/0x03 prefix).
     * @param string $tweak Exact 32-byte unsigned big-endian scalar satisfying 0 <= tweak < n.
     * @return PointAdditionOutcome Finite 33-byte compressed public key or point at infinity.
     * @throws PrimitivesException MALFORMED_INPUT | ENVIRONMENT_FAILURE | PROVIDER_FAILURE
     */
    public function addScalar(
        #[\SensitiveParameter]
        string $compressedPublicKey,
        #[\SensitiveParameter]
        string $tweak,
    ): PointAdditionOutcome;
}
