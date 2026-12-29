<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

interface Secp256k1PointOperations
{
    public function admit(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
    ): string;

    public function addScalar(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
        #[\SensitiveParameter]
        mixed $tweak,
    ): PointAdditionOutcome;
}
