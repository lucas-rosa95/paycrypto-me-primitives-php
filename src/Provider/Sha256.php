<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

interface Sha256
{
    public function hash(
        #[\SensitiveParameter]
        mixed $bytes,
    ): string;
}
