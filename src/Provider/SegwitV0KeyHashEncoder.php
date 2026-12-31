<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

interface SegwitV0KeyHashEncoder
{
    public function encode(
        mixed $hrp,
        #[\SensitiveParameter]
        mixed $program,
    ): string;
}
